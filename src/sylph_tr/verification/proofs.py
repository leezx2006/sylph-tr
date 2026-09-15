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
from typing import Any, Callable

from ..constraints import make_verifier_constraint
from .bounded_process import DEFAULT_MAX_MEMORY_BYTES, run_bounded


ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


class ProofStatus(str, Enum):
    VERIFIED = "verified"
    FALSIFIED = "falsified"
    TIMEOUT = "timeout"
    TOOL_ERROR = "tool_error"
    UNKNOWN = "unknown"
    CANCELLED = "cancelled"


@dataclass(frozen=True)
class ProofConfig:
    tamarin: str
    timeout_seconds: float = 120.0
    extra_args: tuple[str, ...] = ()
    max_output_chars: int = 1_000_000
    cancelled: Callable[[], bool] | None = field(default=None, repr=False, compare=False)
    max_memory_bytes: int = DEFAULT_MAX_MEMORY_BYTES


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
    attack_trace: dict[str, Any] | None = None
    execution_command: list[str] = field(default_factory=list)
    runtime_identity: dict[str, Any] | None = None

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
    # Tamarin echoes theories (including candidate comments) before its final
    # summary. Neither a fake verdict nor an example diagnostic in an echoed
    # comment is a verifier result. Keep streams separate while stripping so
    # a candidate's unfinished comment cannot hide a real stderr diagnostic.
    def verifier_text(text: str) -> str:
        return re.sub(r"/\*.*?(?:\*/|\Z)|//[^\n]*", "", text, flags=re.DOTALL)
    combined = f"{verifier_text(stdout)}\n{verifier_text(stderr)}".strip()
    if return_code != 0:
        excerpt = "\n".join(line for line in combined.splitlines()[-12:] if line.strip())
        return (
            ProofStatus.TOOL_ERROR,
            None,
            excerpt or f"Tamarin 异常退出，return code={return_code}",
        )
    fatal = re.search(
        r"(?im)^[ \t]*(?:fatal(?: error)?\b|error[ \t]*:|parse error\b|"
        r"wellformedness (?:check failed|error)\b|maude returned (?:an )?error\b)",
        combined,
    )
    if fatal:
        excerpt = "\n".join(line for line in combined.splitlines()[-12:] if line.strip())
        return ProofStatus.TOOL_ERROR, None, excerpt or fatal.group(0)
    # Count every summary for this target before interpreting any verdict.
    # A solved row must not hide an incomplete/error row or a conflicting
    # quantifier in the same process output (including stderr).
    target_rows = list(re.finditer(
        rf"(?im)^[ \t]*{re.escape(lemma)}[ \t]+"
        rf"\((?:exists-trace|all-traces)\)[ \t]*:[^\r\n]*",
        combined,
    ))
    if len(target_rows) > 1:
        return (
            ProofStatus.TOOL_ERROR,
            None,
            f"输出中出现 {len(target_rows)} 个 {lemma!r} 证明结论，拒绝歧义结果。",
        )
    summaries = list(re.finditer(
        rf"(?im)^[ \t]*{re.escape(lemma)}[ \t]+"
        rf"\({re.escape(trace_quantifier)}\)[ \t]*:[ \t]*"
        rf"(?P<verdict>verified|falsified)\b(?P<rest>[^\r\n]*)",
        combined,
    ))
    if summaries:
        summary = summaries[0]
        status = ProofStatus(summary.group("verdict").lower())
        step_match = re.search(r"\(([0-9]+)[ \t]+steps?\)", summary.group("rest"))
        steps = int(step_match.group(1)) if step_match else None
        return status, steps, f"{lemma}: {status.value}"
    incomplete = re.search(
        rf"(?im)^[ \t]*{re.escape(lemma)}[ \t]+"
        rf"\({re.escape(trace_quantifier)}\)[ \t]*:[ \t]*analysis incomplete\b",
        combined,
    )
    if incomplete:
        return ProofStatus.UNKNOWN, None, f"{lemma}: analysis incomplete"
    return ProofStatus.UNKNOWN, None, f"输出中没有 {lemma!r} 的明确证明结论。"


def extract_attack_trace(
    lemma: str,
    stdout: str,
    stderr: str = "",
) -> dict[str, Any] | None:
    """Extract stable counterexample evidence from Tamarin's textual proof.

    Tamarin 1.12 emits a guarded counterexample formula and a proof script with
    ``case``/``SOLVED`` markers rather than a versioned JSON trace.  We retain
    those machine-relevant components and a bounded excerpt without pretending
    that they are a fully reconstructed multiset-rewriting execution.
    """

    combined = _clean_output(f"{stdout}\n{stderr}")
    summary = re.search(
        rf"(?im)^[ \t]*{re.escape(lemma)}[ \t]+\([^\r\n]+\)[ \t]*:[ \t]*"
        rf"falsified(?P<rest>[^\r\n]*)",
        combined,
    )
    if summary is None:
        return None
    block_match = re.search(
        rf"(?ims)^[ \t]*lemma[ \t]+{re.escape(lemma)}\b(?P<block>.*?)"
        rf"(?=^[ \t]*(?:lemma\s+[A-Za-z]|end\s*$)|\Z)",
        combined,
    )
    proof_block = block_match.group("block") if block_match else combined
    formula_match = re.search(
        r'(?is)guarded formula characterizing all counter-examples:\s*"(?P<formula>.*?)"',
        proof_block,
    )
    witness_match = re.search(
        r'(?is)guarded formula characterizing all satisfying traces:\s*"(?P<formula>.*?)"',
        proof_block,
    )
    rule_case_sequence = [
        match.group(1)
        for match in re.finditer(
            r"(?im)^[ \t]*case[ \t]+([A-Za-z][A-Za-z0-9_]*)\b",
            proof_block,
        )
    ]
    # Keep the original unique sequence for schema compatibility while also
    # retaining repeated rule cases for conservative causal analysis.
    rule_sequence = list(dict.fromkeys(rule_case_sequence))
    solved_lines = [
        line.strip()
        for line in proof_block.splitlines()
        if re.search(r"\b(?:SOLVED|trace found)\b", line, re.IGNORECASE)
    ]
    step_match = re.search(r"\(([0-9]+)[ \t]+steps?\)", summary.group("rest"))
    evidence_lines = [
        line.rstrip()
        for line in proof_block.splitlines()
        if re.match(r"^[ \t]*(?:solve\(|case\s+|SOLVED\b)", line)
    ]
    excerpt, truncated = _clip_output("\n".join(evidence_lines), 20_000)
    return {
        "schema_version": "sylph-tr.tamarin-attack-evidence/1.0",
        "lemma": lemma,
        "verdict": "falsified",
        "evidence_kind": (
            "unreachable_witness"
            if "no trace found" in summary.group("rest").lower()
            else "counterexample"
        ),
        "steps": int(step_match.group(1)) if step_match else None,
        "counterexample_formula": (
            formula_match.group("formula").strip() if formula_match else None
        ),
        "witness_formula": (
            witness_match.group("formula").strip() if witness_match else None
        ),
        "rule_sequence": rule_sequence,
        "rule_case_sequence": rule_case_sequence,
        "solved_markers": solved_lines,
        "proof_excerpt": excerpt,
        "excerpt_truncated": truncated,
        "interpretation_boundary": (
            "structured evidence extracted from Tamarin text; not a reconstructed "
            "timestamped execution graph"
        ),
    }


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
    start = time.perf_counter()
    try:
        execution = run_bounded(command, cwd=source.parent, timeout_seconds=config.timeout_seconds,
                                max_output_bytes=config.max_output_chars, cancelled=config.cancelled,
                                max_memory_bytes=config.max_memory_bytes)
    except (OSError, ValueError) as exc:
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

    stdout, stderr = _clean_output(execution.stdout), _clean_output(execution.stderr)
    if execution.stop_reason:
        status = {"timeout": ProofStatus.TIMEOUT, "cancelled": ProofStatus.CANCELLED}.get(
            execution.stop_reason, ProofStatus.TOOL_ERROR)
        steps = None
        diagnostic = f"{lemma}: {execution.stop_reason}; invocation stopped without conclusive evidence."
    else:
        # Share the static diagnostic classifier: zero exit cannot conceal
        # parser, fatal, derivation-timeout or wellformedness failures.
        from .checker import CheckStatus, classify_result
        static = classify_result(execution.return_code, stdout, stderr)
        if static[0] != CheckStatus.PASSED:
            status = ProofStatus.TIMEOUT if static[0] == CheckStatus.TIMEOUT else ProofStatus.TOOL_ERROR
            steps, diagnostic = None, static[3]
        else:
            status, steps, diagnostic = classify_proof_output(lemma, trace_quantifier,
                execution.return_code, stdout, stderr)
    return ProofResult(
        lemma=lemma, trace_quantifier=trace_quantifier, status=status.value,
        return_code=execution.return_code, duration_seconds=execution.duration_seconds,
        steps=steps, command=command, diagnostic=diagnostic, stdout=stdout, stderr=stderr,
        output_truncated=execution.stop_reason in {"output_limit", "output_read_error", "termination_failed"},
        attack_trace=extract_attack_trace(lemma, stdout, stderr) if status is ProofStatus.FALSIFIED else None,
        execution_command=list(execution.execution_command), runtime_identity=execution.runtime_identity,
    )
