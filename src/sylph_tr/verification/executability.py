"""Layer-2 exists-trace verification for Tamarin models."""

from __future__ import annotations

import hashlib
import re
import subprocess
import time
from dataclasses import dataclass
from enum import Enum
from pathlib import Path


ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


class ExecutabilityStatus(str, Enum):
    VERIFIED = "verified"
    FALSIFIED = "falsified"
    MISSING_LEMMA = "missing_lemma"
    NOT_EXISTS_TRACE = "not_exists_trace"
    TIMEOUT = "timeout"
    TOOL_ERROR = "tool_error"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ExecutabilityConfig:
    tamarin: str
    timeout_seconds: float = 120.0
    extra_args: tuple[str, ...] = ()
    output_tail_lines: int = 120


@dataclass
class ExecutabilityResult:
    path: str
    source_sha256: str
    lemma: str
    status: str
    executable: bool | None
    return_code: int | None
    duration_seconds: float
    command: list[str]
    diagnostic: str
    stdout: str
    stderr: str


def _clean_output(text: str | bytes | None) -> str:
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    return ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


def _tail(text: str, line_count: int) -> str:
    return "\n".join(text.splitlines()[-line_count:])


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _strip_comments(source: str) -> str:
    without_blocks = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"(?m)//.*$", "", without_blocks)


def inspect_executability_lemma(source: str, lemma: str) -> ExecutabilityStatus | None:
    """Return a contract error, or None when the named exists-trace lemma exists."""

    uncommented = _strip_comments(source)
    declaration = re.compile(
        rf"(?im)^[ \t]*lemma[ \t]+{re.escape(lemma)}\b"
        rf"(?:\s*\[[^\]]*\])?\s*:\s*(?P<kind>exists-trace\b)?"
    ).search(uncommented)
    if declaration is None:
        return ExecutabilityStatus.MISSING_LEMMA
    if declaration.group("kind") is None:
        return ExecutabilityStatus.NOT_EXISTS_TRACE
    return None


def classify_executability_output(
    lemma: str,
    return_code: int,
    stdout: str,
    stderr: str,
) -> tuple[ExecutabilityStatus, bool | None, str]:
    """Parse the canonical Tamarin proof-summary line for the selected lemma."""

    combined = f"{stdout}\n{stderr}".strip()
    summary = re.search(
        rf"(?im)^[ \t]*{re.escape(lemma)}[ \t]+"
        rf"\(exists-trace\)[ \t]*:[ \t]*(verified|falsified)\b",
        combined,
    )
    if summary:
        verdict = summary.group(1).lower()
        if verdict == "verified":
            return (
                ExecutabilityStatus.VERIFIED,
                True,
                f"exists-trace lemma {lemma!r} 已验证，模型存在可执行轨迹。",
            )
        return (
            ExecutabilityStatus.FALSIFIED,
            False,
            f"exists-trace lemma {lemma!r} 被否证，未找到满足该性质的轨迹。",
        )
    if return_code != 0:
        tail = "\n".join(line for line in combined.splitlines()[-8:] if line.strip())
        return (
            ExecutabilityStatus.TOOL_ERROR,
            None,
            tail or f"Tamarin 异常退出，return code={return_code}",
        )
    return (
        ExecutabilityStatus.UNKNOWN,
        None,
        f"Tamarin 正常退出，但输出中没有 {lemma!r} 的 exists-trace 结论。",
    )


def check_executability(
    path: str | Path,
    lemma: str,
    config: ExecutabilityConfig,
) -> ExecutabilityResult:
    source = Path(path).resolve()
    source_sha256 = _sha256_file(source)
    command = [
        config.tamarin,
        source.name,
        f"--prove={lemma}",
        "--quit-on-warning",
        *config.extra_args,
    ]
    contract_error = inspect_executability_lemma(
        source.read_text(encoding="utf-8"),
        lemma,
    )
    if contract_error is not None:
        description = (
            f"模型中不存在名为 {lemma!r} 的 lemma。"
            if contract_error == ExecutabilityStatus.MISSING_LEMMA
            else f"lemma {lemma!r} 存在，但未声明为 exists-trace。"
        )
        return ExecutabilityResult(
            path=str(source),
            source_sha256=source_sha256,
            lemma=lemma,
            status=contract_error.value,
            executable=False,
            return_code=None,
            duration_seconds=0.0,
            command=[],
            diagnostic=description,
            stdout="",
            stderr="",
        )

    start = time.perf_counter()
    try:
        completed = subprocess.run(
            command,
            cwd=source.parent,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=config.timeout_seconds,
            check=False,
        )
        duration = time.perf_counter() - start
        stdout = _clean_output(completed.stdout)
        stderr = _clean_output(completed.stderr)
        status, executable, diagnostic = classify_executability_output(
            lemma,
            completed.returncode,
            stdout,
            stderr,
        )
        return ExecutabilityResult(
            path=str(source),
            source_sha256=source_sha256,
            lemma=lemma,
            status=status.value,
            executable=executable,
            return_code=completed.returncode,
            duration_seconds=round(duration, 6),
            command=command,
            diagnostic=diagnostic,
            stdout=_tail(stdout, config.output_tail_lines),
            stderr=_tail(stderr, config.output_tail_lines),
        )
    except subprocess.TimeoutExpired as exc:
        duration = time.perf_counter() - start
        return ExecutabilityResult(
            path=str(source),
            source_sha256=source_sha256,
            lemma=lemma,
            status=ExecutabilityStatus.TIMEOUT.value,
            executable=None,
            return_code=None,
            duration_seconds=round(duration, 6),
            command=command,
            diagnostic=f"exists-trace 验证超过 {config.timeout_seconds:g} 秒。",
            stdout=_tail(_clean_output(exc.stdout), config.output_tail_lines),
            stderr=_tail(_clean_output(exc.stderr), config.output_tail_lines),
        )
    except OSError as exc:
        duration = time.perf_counter() - start
        return ExecutabilityResult(
            path=str(source),
            source_sha256=source_sha256,
            lemma=lemma,
            status=ExecutabilityStatus.TOOL_ERROR.value,
            executable=None,
            return_code=None,
            duration_seconds=round(duration, 6),
            command=command,
            diagnostic=f"无法启动 Tamarin：{type(exc).__name__}: {exc}",
            stdout="",
            stderr="",
        )
