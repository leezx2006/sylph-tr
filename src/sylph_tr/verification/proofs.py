"""Deterministic per-lemma Tamarin proof execution and verdict parsing."""

from __future__ import annotations

import os
import re
import signal
import subprocess
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path

from ..constraints import make_verifier_constraint


ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


class ProofStatus(str, Enum):
    VERIFIED = "verified"
    FALSIFIED = "falsified"
    TIMEOUT = "timeout"
    TOOL_ERROR = "tool_error"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class ProofConfig:
    tamarin: str
    timeout_seconds: float = 120.0
    extra_args: tuple[str, ...] = ()
    max_output_chars: int = 1_000_000


@dataclass
class ProofResult:
    lemma: str
    trace_quantifier: str
    status: str
    return_code: int | None
    duration_seconds: float
    steps: int | None
    command: list[str]
    diagnostic: str
    stdout: str
    stderr: str
    output_truncated: bool
    constraints: list[dict[str, object]] = field(default_factory=list)

    def __post_init__(self) -> None:
        if self.constraints or self.status == ProofStatus.VERIFIED.value:
            return
        code = {
            ProofStatus.FALSIFIED.value: "tamarin.proof_falsified",
            ProofStatus.TIMEOUT.value: "tamarin.proof_timeout",
            ProofStatus.TOOL_ERROR.value: "tamarin.proof_tool_error",
            ProofStatus.UNKNOWN.value: "tamarin.proof_unknown",
        }.get(self.status, "tamarin.proof_unknown")
        self.constraints = [
            make_verifier_constraint(
                code,
                self.diagnostic,
                category="proof_obligation",
                source="tamarin",
                phase="tamarin_verification",
                target=self.lemma,
                related_symbols=[self.lemma],
                related_obligations=[f"lemma:{self.lemma}"],
                facts={"return_code": self.return_code, "trace_quantifier": self.trace_quantifier},
            )
        ]


def _clean_output(text: str | bytes | None) -> str:
    if text is None:
        return ""
    if isinstance(text, bytes):
        text = text.decode("utf-8", errors="replace")
    return ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "\n")


def _clip_output(text: str, limit: int) -> tuple[str, bool]:
    if limit <= 0 or len(text) <= limit:
        return text, False
    half = max(1, limit // 2)
    marker = "\n... [output truncated by Sylph-TR] ...\n"
    return f"{text[:half]}{marker}{text[-half:]}", True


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


def classify_proof_output(
    lemma: str,
    trace_quantifier: str,
    return_code: int,
    stdout: str,
    stderr: str,
) -> tuple[ProofStatus, int | None, str]:
    combined = f"{stdout}\n{stderr}".strip()
    summary = re.search(
        rf"(?im)^[ \t]*{re.escape(lemma)}[ \t]+"
        rf"\({re.escape(trace_quantifier)}\)[ \t]*:[ \t]*"
        rf"(?P<verdict>verified|falsified)(?P<rest>[^\r\n]*)",
        combined,
    )
    if summary:
        status = ProofStatus(summary.group("verdict").lower())
        step_match = re.search(r"\(([0-9]+)[ \t]+steps?\)", summary.group("rest"))
        steps = int(step_match.group(1)) if step_match else None
        return status, steps, f"{lemma}: {status.value}"
    if return_code != 0:
        excerpt = "\n".join(line for line in combined.splitlines()[-12:] if line.strip())
        return (
            ProofStatus.TOOL_ERROR,
            None,
            excerpt or f"Tamarin 异常退出，return code={return_code}",
        )
    incomplete = re.search(
        rf"(?im)^[ \t]*{re.escape(lemma)}[ \t]+"
        rf"\({re.escape(trace_quantifier)}\)[ \t]*:[ \t]*analysis incomplete\b",
        combined,
    )
    if incomplete:
        return ProofStatus.UNKNOWN, None, f"{lemma}: analysis incomplete"
    return ProofStatus.UNKNOWN, None, f"输出中没有 {lemma!r} 的明确证明结论。"


def run_proof(
    path: str | Path,
    lemma: str,
    trace_quantifier: str,
    config: ProofConfig,
) -> ProofResult:
    source = Path(path).resolve()
    command = [
        config.tamarin,
        source.name,
        f"--prove={lemma}",
        "--quit-on-warning",
        *config.extra_args,
    ]
    popen_kwargs: dict[str, object] = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["start_new_session"] = True

    start = time.perf_counter()
    try:
        process = subprocess.Popen(
            command,
            cwd=source.parent,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            **popen_kwargs,
        )
    except OSError as exc:
        return ProofResult(
            lemma=lemma,
            trace_quantifier=trace_quantifier,
            status=ProofStatus.TOOL_ERROR.value,
            return_code=None,
            duration_seconds=round(time.perf_counter() - start, 6),
            steps=None,
            command=command,
            diagnostic=f"无法启动 Tamarin：{type(exc).__name__}: {exc}",
            stdout="",
            stderr="",
            output_truncated=False,
        )

    try:
        stdout_raw, stderr_raw = process.communicate(timeout=config.timeout_seconds)
        duration = time.perf_counter() - start
        stdout = _clean_output(stdout_raw)
        stderr = _clean_output(stderr_raw)
        status, steps, diagnostic = classify_proof_output(
            lemma,
            trace_quantifier,
            process.returncode,
            stdout,
            stderr,
        )
        stdout, stdout_truncated = _clip_output(stdout, config.max_output_chars)
        stderr, stderr_truncated = _clip_output(stderr, config.max_output_chars)
        return ProofResult(
            lemma=lemma,
            trace_quantifier=trace_quantifier,
            status=status.value,
            return_code=process.returncode,
            duration_seconds=round(duration, 6),
            steps=steps,
            command=command,
            diagnostic=diagnostic,
            stdout=stdout,
            stderr=stderr,
            output_truncated=stdout_truncated or stderr_truncated,
        )
    except subprocess.TimeoutExpired:
        _terminate_process_tree(process)
        stdout_raw, stderr_raw = process.communicate()
        stdout, stdout_truncated = _clip_output(
            _clean_output(stdout_raw),
            config.max_output_chars,
        )
        stderr, stderr_truncated = _clip_output(
            _clean_output(stderr_raw),
            config.max_output_chars,
        )
        return ProofResult(
            lemma=lemma,
            trace_quantifier=trace_quantifier,
            status=ProofStatus.TIMEOUT.value,
            return_code=None,
            duration_seconds=round(time.perf_counter() - start, 6),
            steps=None,
            command=command,
            diagnostic=f"{lemma}: 超过 {config.timeout_seconds:g} 秒，已终止进程树。",
            stdout=stdout,
            stderr=stderr,
            output_truncated=stdout_truncated or stderr_truncated,
        )
