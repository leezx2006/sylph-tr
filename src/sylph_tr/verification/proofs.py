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
from .source_snapshot import bound_source_snapshot, validate_bound_arguments
from ..evaluation.execution_budget import check_execution_deadline, reserve_execution_call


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
    source_sha256: str = ""
    execution_snapshot_path: str = ""
    execution_timeout_seconds: float | None = None
    source_bundle_sha256: str = ""
    source_bundle_manifest: dict[str, str] = field(default_factory=dict)
    attack_evidence_status: str | None = None

    def __post_init__(self) -> None:
        if self.status == ProofStatus.FALSIFIED.value and self.attack_evidence_status is None:
            self.attack_evidence_status = ('extracted' if self.attack_trace is not None
                else 'unavailable_ambiguous_or_incomplete')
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
    from .output_lexing import verifier_views
    combined = f"{verifier_views(stdout)[1]}\n{verifier_views(stderr)[1]}".strip()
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
    *, output_truncated: bool = False,
) -> dict[str, Any] | None:
    """Extract stable counterexample evidence from Tamarin's textual proof.

    Tamarin 1.12 emits a guarded counterexample formula and a proof script with
    ``case``/``SOLVED`` markers rather than a versioned JSON trace.  We retain
    those machine-relevant components and a bounded excerpt without pretending
    that they are a fully reconstructed multiset-rewriting execution.
    """

    from .output_lexing import verifier_views
    streams = [verifier_views(_clean_output(stream)) for stream in (stdout, stderr)]
    combined = '\n'.join(row[0] for row in streams)
    structure = '\n'.join(row[1] for row in streams)
    if output_truncated or classify_proof_output(lemma, 'all-traces', 0, stdout, stderr)[0] != ProofStatus.FALSIFIED:
        return None
    summaries = list(re.finditer(
        rf"(?im)^[ \t]*{re.escape(lemma)}[ \t]+\(all-traces\)[ \t]*:[ \t]*falsified(?P<rest>[^\r\n]*)",
        structure))
    blocks = list(re.finditer(
        rf"(?ims)^[ \t]*lemma[ \t]+{re.escape(lemma)}\b(?P<block>.*?)"
        rf"(?=^[ \t]*(?:lemma\s+[A-Za-z]|end\s*$)|\Z)",
        structure))
    if len(summaries) != 1 or len(blocks) != 1 or blocks[0].start() > summaries[0].start():
        return None
    summary, block_match = summaries[0], blocks[0]
    # A lemma body cannot be assembled across output streams.
    boundary = len(streams[0][0])
    end = min(block_match.end('block'), summary.start())
    if block_match.start() < boundary < end:
        return None
    proof_block = combined[block_match.start('block'):end]
    proof_structure = structure[block_match.start('block'):end]
    def guarded_formula(label):
        labels = list(re.finditer(r'(?im)^[ \t]*guarded formula characterizing all '+label+r':', proof_structure))
        if len(labels) != 1: return None
        return re.match(r'\s*"(?P<formula>(?:\\.|[^"\\])*)"', proof_block[labels[0].end():], re.DOTALL)
    formula_match = guarded_formula('counter-examples')
    witness_match = guarded_formula('satisfying traces')
    rule_case_sequence = [
        match.group(1)
        for match in re.finditer(
            r"(?im)^[ \t]*case[ \t]+([A-Za-z][A-Za-z0-9_]*)\b",
            proof_structure,
        )
    ]
    # Keep the original unique sequence for schema compatibility while also
    # retaining repeated rule cases for conservative causal analysis.
    rule_sequence = list(dict.fromkeys(rule_case_sequence))
    solved_lines = [
        line.strip()
        for line in proof_structure.splitlines()
        if re.search(r"\b(?:SOLVED|trace found)\b", line, re.IGNORECASE)
    ]
    step_match = re.search(r"\(([0-9]+)[ \t]+steps?\)", summary.group("rest"))
    evidence_lines = [
        line.rstrip()
        for line in proof_structure.splitlines()
        if re.match(r"^[ \t]*(?:solve\(|case\s+|SOLVED\b)", line)
    ]
    if not evidence_lines and formula_match is None and witness_match is None:
        return None
    excerpt, truncated = _clip_output("\n".join(evidence_lines), 20_000)
    return {
        "schema_version": "sylph-tr.tamarin-attack-evidence/1.0",
        "evidence_status": "extracted",
        "formula_scope": "uncommented tool text only; comment-only guarded formulas are omitted",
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
    source_hash = ""
    execution_snapshot_path = ""
    timeout = None
    bundle_hash, bundle_manifest = "", {}
    try:
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", lemma) or trace_quantifier not in {"exists-trace", "all-traces"}:
            raise ValueError("unsupported proof target or trace quantifier")
        validate_bound_arguments(config.extra_args, proof=True)
        with bound_source_snapshot(source) as snapshot:
            source_hash = snapshot.sha256
            execution_snapshot_path = str(snapshot.path)
            bundle_hash, bundle_manifest = snapshot.bundle_sha256, snapshot.manifest
            timeout = reserve_execution_call("tamarin", config.timeout_seconds)
            execution = run_bounded(command, cwd=snapshot.path.parent, timeout_seconds=timeout,
                                max_output_bytes=config.max_output_chars, cancelled=config.cancelled,
                                max_memory_bytes=config.max_memory_bytes)
            check_execution_deadline()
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
            source_sha256=source_hash,
            execution_snapshot_path=execution_snapshot_path,
            execution_timeout_seconds=timeout,
            source_bundle_sha256=bundle_hash, source_bundle_manifest=bundle_manifest,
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
        attack_trace=extract_attack_trace(lemma, stdout, stderr,
            output_truncated=execution.stop_reason in {"output_limit", "output_read_error", "termination_failed"})
            if status is ProofStatus.FALSIFIED else None,
        execution_command=list(execution.execution_command), runtime_identity=execution.runtime_identity,
        source_sha256=source_hash,
        execution_snapshot_path=execution_snapshot_path,
        execution_timeout_seconds=timeout,
        source_bundle_sha256=bundle_hash, source_bundle_manifest=bundle_manifest,
    )
