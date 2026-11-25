"""Tamarin invocation, result classification, metrics, and report writing."""

from __future__ import annotations

import csv
import hashlib
import json
import os
import platform
import re
import signal
import shlex
import shutil
import subprocess
import time
from contextvars import copy_context
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from pathlib import Path
from typing import Callable, Iterable, Sequence

from .. import __version__
from ..constraints import make_verifier_constraint
from .bounded_process import DEFAULT_MAX_MEMORY_BYTES, run_bounded
from .source_snapshot import bound_source_snapshot, validate_bound_arguments
from ..evaluation.execution_budget import check_execution_deadline, reserve_execution_call


ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")

PARSE_ERROR_PATTERNS = (
    re.compile(r"\bparse\s+error\b", re.IGNORECASE),
    re.compile(r"\berror\s+parsing\b", re.IGNORECASE),
    re.compile(r"\bcannot\s+parse\b", re.IGNORECASE),
    re.compile(r"\blex(?:er|ical)\s+error\b", re.IGNORECASE),
    re.compile(r"\bunexpected\s+(?:token|character|keyword|end|input)\b", re.IGNORECASE),
    re.compile(r"\bunexpected\b.*\bexpect(?:ed|ing)\b", re.IGNORECASE),
)

WELLFORMED_ERROR_PATTERNS = (
    re.compile(r"well[- ]?formedness\s+checks?\s+failed", re.IGNORECASE),
    re.compile(r"well[- ]?formedness\s+(?:error|warning)", re.IGNORECASE),
    re.compile(r"the following wellformedness checks failed", re.IGNORECASE),
)

DERIVATION_TIMEOUT_PATTERNS = (
    re.compile(r"derivation\s+checks?\s+timed\s+out", re.IGNORECASE),
)


class CheckStatus(str, Enum):
    PASSED = "passed"
    PARSE_ERROR = "parse_error"
    WELLFORMED_ERROR = "wellformed_error"
    TIMEOUT = "timeout"
    TOOL_ERROR = "tool_error"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class CheckConfig:
    tamarin: str
    timeout_seconds: float = 60.0
    extra_args: tuple[str, ...] = ()
    output_tail_lines: int = 80
    max_output_chars: int = 1_000_000
    cancelled: Callable[[], bool] | None = field(default=None, repr=False, compare=False)
    max_memory_bytes: int = DEFAULT_MAX_MEMORY_BYTES


@dataclass
class CheckResult:
    path: str
    source_sha256: str
    status: str
    syntax_ok: bool | None
    wellformed_ok: bool | None
    return_code: int | None
    duration_seconds: float
    command: list[str]
    diagnostic: str
    stdout: str
    stderr: str
    output_truncated: bool
    constraints: list[dict[str, object]] = field(default_factory=list)
    stdout_preview: str = ""
    stderr_preview: str = ""
    execution_command: list[str] = field(default_factory=list)
    runtime_identity: dict | None = None
    execution_snapshot_path: str = ""
    execution_timeout_seconds: float | None = None
    source_bundle_sha256: str = ""
    source_bundle_manifest: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.constraints or self.status == CheckStatus.PASSED.value:
            return
        code = {
            CheckStatus.PARSE_ERROR.value: "tamarin.parse_error",
            CheckStatus.WELLFORMED_ERROR.value: "tamarin.wellformed_error",
            CheckStatus.TIMEOUT.value: "tamarin.check_timeout",
            CheckStatus.TOOL_ERROR.value: "tamarin.tool_error",
        }.get(self.status, "tamarin.unknown_result")
        self.constraints = [
            make_verifier_constraint(
                code,
                self.diagnostic,
                source="tamarin",
                phase="tamarin_static_check",
                target=self.path,
                evidence_refs=[f"source_sha256:{self.source_sha256}"],
                facts={"return_code": self.return_code},
            )
        ]

    @property
    def is_unknown(self) -> bool:
        return self.status in {CheckStatus.TIMEOUT.value, CheckStatus.TOOL_ERROR.value, CheckStatus.CANCELLED.value}


@dataclass
class Summary:
    total_files: int
    scorable_files: int
    unknown_files: int
    parse_passed: int
    wellformed_passed: int
    parse_errors: int
    wellformed_errors: int
    timeouts: int
    tool_errors: int
    pr: float | None
    pr_scorable: float | None
    wfr_overall: float | None
    wfr_scorable: float | None
    wfr_given_parse: float | None
    ssr: float | None
    cancelled: int = 0


def _clean_output(text: str | bytes | None) -> str:
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    return ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


def _tail(text: str, line_count: int) -> str:
    if line_count <= 0:
        return text
    lines = text.splitlines()
    return "\n".join(lines[-line_count:])


def _clip_output(text: str, limit: int) -> tuple[str, bool]:
    if limit <= 0 or len(text) <= limit:
        return text, False
    half = max(1, limit // 2)
    marker = "\n... [output truncated by Sylph-TR] ...\n"
    return f"{text[:half]}{marker}{text[-half:]}", True


def _matches_any(text: str, patterns: Sequence[re.Pattern[str]]) -> bool:
    return any(pattern.search(text) for pattern in patterns)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _diagnostic_excerpt(text: str, patterns: Sequence[re.Pattern[str]], radius: int = 4) -> str:
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if any(pattern.search(line) for pattern in patterns):
            start = max(0, index - radius)
            end = min(len(lines), index + radius + 1)
            return "\n".join(lines[start:end]).strip()
    nonempty = [line.strip() for line in lines if line.strip()]
    return "\n".join(nonempty[-8:])


def resolve_tamarin_binary(value: str | None = None) -> str:
    candidate = value or os.environ.get("TAMARIN_PROVER") or "tamarin-prover"
    candidate_path = Path(candidate).expanduser()
    if candidate_path.is_file():
        return str(candidate_path.resolve())
    resolved = shutil.which(candidate)
    if resolved:
        return resolved
    raise FileNotFoundError(
        "未找到 tamarin-prover。请安装 Tamarin，或使用 --tamarin 指定可执行文件路径，"
        "也可以设置 TAMARIN_PROVER 环境变量。"
    )


def get_tamarin_version(tamarin: str, timeout_seconds: float = 10.0) -> str:
    try:
        completed = subprocess.run(
            [tamarin, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_seconds,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return f"unknown ({type(exc).__name__}: {exc})"
    if completed.returncode != 0:
        return f"unknown (return code {completed.returncode})"
    output = _clean_output((completed.stdout or "") + "\n" + (completed.stderr or "")).strip()
    return output.splitlines()[0] if output else "unknown"


def classify_result(return_code: int, stdout: str, stderr: str) -> tuple[CheckStatus, bool | None, bool | None, str]:
    # Strip comments in each stream separately: echoed candidate documentation
    # must not act as a diagnostic, nor swallow real stderr with an open comment.
    def diagnostic_text(text: str) -> str:
        return re.sub(r"/\*.*?(?:\*/|\Z)|//[^\n]*", "", text, flags=re.DOTALL)
    combined = f"{diagnostic_text(stderr)}\n{diagnostic_text(stdout)}".strip()
    has_derivation_timeout = _matches_any(combined, DERIVATION_TIMEOUT_PATTERNS)
    has_wellformed_error = _matches_any(combined, WELLFORMED_ERROR_PATTERNS)
    has_parse_error = _matches_any(combined, PARSE_ERROR_PATTERNS)

    # Tamarin prints an internal derivation-check timeout as a well-formedness
    # warning. It is inconclusive, not proof that the submitted theory is
    # malformed, so preserve it as an unknown result.
    if has_derivation_timeout:
        return (
            CheckStatus.TIMEOUT,
            True,
            None,
            _diagnostic_excerpt(combined, DERIVATION_TIMEOUT_PATTERNS),
        )

    # Canonical well-formedness warnings are stronger evidence than generic
    # parser words that may also occur inside a candidate model's comments.
    if has_wellformed_error:
        return (
            CheckStatus.WELLFORMED_ERROR,
            True,
            False,
            _diagnostic_excerpt(combined, WELLFORMED_ERROR_PATTERNS),
        )
    if has_parse_error:
        return (
            CheckStatus.PARSE_ERROR,
            False,
            False,
            _diagnostic_excerpt(combined, PARSE_ERROR_PATTERNS),
        )
    if re.search(r"(?im)^[ \t]*(?:fatal(?: error)?\b|error\s*:|maude returned (?:an )?error\b)", combined):
        return CheckStatus.TOOL_ERROR, None, None, _diagnostic_excerpt(combined, ())
    if return_code == 0:
        return CheckStatus.PASSED, True, True, "Tamarin 解析和良构检查均通过。"
    return (
        CheckStatus.TOOL_ERROR,
        None,
        None,
        _diagnostic_excerpt(combined, ()) or f"Tamarin 异常退出，return code={return_code}",
    )


def _terminate_process_tree(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            capture_output=True,
            check=False,
        )
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        process.kill()
    except OSError:
        pass


def check_file(path: str | Path, config: CheckConfig) -> CheckResult:
    source = Path(path).resolve()
    source_sha256 = ""
    command = [config.tamarin, source.name, "--quit-on-warning", *config.extra_args]
    start = time.perf_counter()
    try:
        validate_bound_arguments(config.extra_args, proof=False)
        with bound_source_snapshot(source) as snapshot:
            source_sha256 = snapshot.sha256
            timeout = reserve_execution_call("tamarin", config.timeout_seconds)
            execution = run_bounded(command, cwd=snapshot.path.parent, timeout_seconds=timeout,
                                max_output_bytes=config.max_output_chars, cancelled=config.cancelled,
                                max_memory_bytes=config.max_memory_bytes)
            check_execution_deadline()
        stdout = _clean_output(execution.stdout)
        stderr = _clean_output(execution.stderr)
        if execution.stop_reason:
            status = {"timeout": CheckStatus.TIMEOUT, "cancelled": CheckStatus.CANCELLED}.get(
                execution.stop_reason, CheckStatus.TOOL_ERROR)
            syntax_ok, wellformed_ok = None, None
            diagnostic = f"Tamarin invocation stopped: {execution.stop_reason}; no conclusive evidence."
        elif _sha256_file(source) != source_sha256:
            status, syntax_ok, wellformed_ok = CheckStatus.TOOL_ERROR, None, None
            diagnostic = "Model bytes changed during static check; evidence rejected."
        else:
            status, syntax_ok, wellformed_ok, diagnostic = classify_result(execution.return_code, stdout, stderr)
        return CheckResult(
            path=str(source),
            source_sha256=source_sha256,
            status=status.value,
            syntax_ok=syntax_ok,
            wellformed_ok=wellformed_ok,
            return_code=execution.return_code,
            duration_seconds=execution.duration_seconds,
            command=command,
            diagnostic=diagnostic,
            stdout=stdout,
            stderr=stderr,
            output_truncated=execution.stop_reason in {"output_limit", "output_read_error", "termination_failed"},
            stdout_preview=_tail(stdout, config.output_tail_lines),
            stderr_preview=_tail(stderr, config.output_tail_lines),
            execution_command=list(execution.execution_command), runtime_identity=execution.runtime_identity,
            execution_snapshot_path=str(snapshot.path), execution_timeout_seconds=timeout,
            source_bundle_sha256=snapshot.bundle_sha256, source_bundle_manifest=snapshot.manifest,
        )
    except (OSError, ValueError) as exc:
        duration = time.perf_counter() - start
        return CheckResult(
            path=str(source),
            source_sha256=source_sha256,
            status=CheckStatus.TOOL_ERROR.value,
            syntax_ok=None,
            wellformed_ok=None,
            return_code=None,
            duration_seconds=round(duration, 6),
            command=command,
            diagnostic=f"无法启动 Tamarin：{type(exc).__name__}: {exc}",
            stdout="",
            stderr="",
            output_truncated=False,
        )


def discover_spthy_files(
    inputs: Iterable[str | Path],
    *,
    recursive: bool = True,
    all_spthy: bool = False,
    entry_name: str = "main.spthy",
) -> list[Path]:
    discovered: set[Path] = set()
    for raw in inputs:
        path = Path(raw).expanduser().resolve()
        if path.is_file():
            if path.suffix.lower() != ".spthy":
                raise ValueError(f"不是 .spthy 文件：{path}")
            discovered.add(path)
            continue
        if not path.is_dir():
            raise FileNotFoundError(f"输入路径不存在：{path}")
        iterator = path.rglob("*.spthy") if recursive else path.glob("*.spthy")
        candidates = sorted(p.resolve() for p in iterator if p.is_file())
        if all_spthy:
            discovered.update(candidates)
            continue
        entries = {p for p in candidates if p.name.lower() == entry_name.lower()}
        if not entries:
            discovered.update(candidates)
            continue

        # Each entry owns only its own directory subtree. Standalone theories
        # outside those subtrees must remain discoverable when a benchmark root
        # contains both modular projects and individual .spthy files.
        entry_roots = {entry.parent for entry in entries}
        discovered.update(entries)
        for candidate in candidates:
            if candidate in entries:
                continue
            belongs_to_modular_project = any(
                root == candidate.parent or root in candidate.parents for root in entry_roots
            )
            if not belongs_to_modular_project:
                discovered.add(candidate)
    return sorted(discovered, key=lambda item: str(item).lower())


def evaluate(files: Sequence[Path], config: CheckConfig, jobs: int = 1) -> list[CheckResult]:
    if jobs <= 1:
        return [check_file(path, config) for path in files]

    results_by_path: dict[str, CheckResult] = {}
    with ThreadPoolExecutor(max_workers=jobs) as executor:
        futures = {executor.submit(copy_context().run, check_file, path, config): path for path in files}
        for future in as_completed(futures):
            result = future.result()
            results_by_path[result.path] = result
    return [results_by_path[str(path.resolve())] for path in files]


def _rate(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


def summarize(results: Sequence[CheckResult]) -> Summary:
    counts = {status.value: 0 for status in CheckStatus}
    for result in results:
        counts[result.status] += 1

    passed = counts[CheckStatus.PASSED.value]
    wellformed_errors = counts[CheckStatus.WELLFORMED_ERROR.value]
    parse_errors = counts[CheckStatus.PARSE_ERROR.value]
    timeouts = counts[CheckStatus.TIMEOUT.value]
    tool_errors = counts[CheckStatus.TOOL_ERROR.value]
    cancelled = counts[CheckStatus.CANCELLED.value]
    parse_passed = passed + wellformed_errors
    scorable = passed + wellformed_errors + parse_errors
    total = len(results)

    return Summary(
        total_files=total,
        scorable_files=scorable,
        unknown_files=timeouts + tool_errors + cancelled,
        parse_passed=parse_passed,
        wellformed_passed=passed,
        parse_errors=parse_errors,
        wellformed_errors=wellformed_errors,
        timeouts=timeouts,
        tool_errors=tool_errors,
        pr=_rate(parse_passed, total),
        pr_scorable=_rate(parse_passed, scorable),
        wfr_overall=_rate(passed, total),
        wfr_scorable=_rate(passed, scorable),
        wfr_given_parse=_rate(passed, parse_passed),
        ssr=_rate(passed, total),
        cancelled=cancelled,
    )


def _safe_log_name(index: int, path: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(path).stem).strip("._") or "case"
    return f"{index:04d}_{stem}.log"


def write_reports(
    output_dir: str | Path,
    results: Sequence[CheckResult],
    summary: Summary,
    *,
    tamarin_version: str,
    config: CheckConfig,
    write_logs: bool = True,
) -> None:
    out = Path(output_dir).resolve()
    out.mkdir(parents=True, exist_ok=True)
    metadata = {
        "schema_version": "1.0",
        "checker_version": __version__,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tamarin_version": tamarin_version,
        "tamarin_binary": config.tamarin,
        "timeout_seconds": config.timeout_seconds,
        "extra_args": list(config.extra_args),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
    }
    (out / "summary.json").write_text(
        json.dumps(
            {"metadata": metadata, "summary": asdict(summary)},
            ensure_ascii=False,
            indent=2,
        ),
        encoding="utf-8",
    )
    with (out / "per_file.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
        for result in results:
            handle.write(json.dumps(asdict(result), ensure_ascii=False) + "\n")

    fieldnames = [
        "path",
        "source_sha256",
        "status",
        "syntax_ok",
        "wellformed_ok",
        "return_code",
        "duration_seconds",
        "diagnostic",
    ]
    with (out / "results.csv").open("w", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for result in results:
            row = asdict(result)
            writer.writerow({name: row[name] for name in fieldnames})

    logs_dir = out / "logs"
    if logs_dir.is_dir():
        for stale_log in logs_dir.glob("[0-9][0-9][0-9][0-9]_*.log"):
            stale_log.unlink()

    if write_logs:
        logs_dir.mkdir(exist_ok=True)
        for index, result in enumerate(results, start=1):
            content = (
                f"path: {result.path}\n"
                f"status: {result.status}\n"
                f"command: {shlex.join(result.command)}\n"
                f"return_code: {result.return_code}\n"
                f"duration_seconds: {result.duration_seconds}\n"
                f"output_truncated: {result.output_truncated}\n"
                f"diagnostic:\n{result.diagnostic}\n\n"
                f"----- stdout (tail) -----\n{result.stdout}\n\n"
                f"----- stderr (tail) -----\n{result.stderr}\n"
            )
            (logs_dir / _safe_log_name(index, result.path)).write_text(content, encoding="utf-8")
