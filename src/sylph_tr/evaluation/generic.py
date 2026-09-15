"""Generic Tamarin validation for uploaded models outside benchmark oracles."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from sylph_tr import __version__
from sylph_tr.verification.checker import CheckConfig, CheckStatus, check_file
from sylph_tr.verification.proofs import (
    ProofConfig,
    ProofResult,
    ProofStatus,
    run_proof,
)

from sylph_tr.evaluation.pipeline import StageOutcome
from sylph_tr.evaluation.pipeline import StageResult
from sylph_tr.evaluation.preparation import CandidateSource
from sylph_tr.evaluation.preparation import PreparedCandidate
from sylph_tr.evaluation.preparation import prepare_candidate


MAX_GENERIC_LEMMAS = 12
LEMMA_DECLARATION_RE = re.compile(
    r"(?im)^[ \t]*lemma[ \t]+"
    r"(?P<name>[A-Za-z][A-Za-z0-9_]*)\b"
    r"(?:[ \t]*\[[^\]\r\n]*\])?[ \t]*:"
    r"(?P<body>[ \t\r\n]*(?:exists-trace\b)?)"
)
UNKNOWN_PROOF_STATUSES = {
    ProofStatus.TIMEOUT.value,
    ProofStatus.TOOL_ERROR.value,
    ProofStatus.UNKNOWN.value,
    ProofStatus.CANCELLED.value,
}


@dataclass(frozen=True)
class DeclaredLemma:
    name: str
    trace_quantifier: str


@dataclass(frozen=True)
class GenericCheckReport:
    summary_payload: dict[str, object]
    results: list[dict[str, object]]
    return_code: int
    message: str | None
    stdout: str
    stderr: str


def _strip_comments(source: str) -> str:
    without_blocks = re.sub(r"/\*.*?\*/", "", source, flags=re.DOTALL)
    return re.sub(r"(?m)//.*$", "", without_blocks)


def discover_declared_lemmas(prepared: PreparedCandidate) -> list[DeclaredLemma]:
    paths = [prepared.entry_path]
    paths.extend(prepared.workdir / relative for relative in prepared.included_files)
    found: dict[str, DeclaredLemma] = {}
    for path in paths:
        text = _strip_comments(path.read_text(encoding="utf-8"))
        for match in LEMMA_DECLARATION_RE.finditer(text):
            name = match.group("name")
            body = match.group("body")
            found.setdefault(
                name,
                DeclaredLemma(
                    name=name,
                    trace_quantifier=(
                        "exists-trace" if "exists-trace" in body else "all-traces"
                    ),
                ),
            )
    return list(found.values())


def _preparation_details(prepared: PreparedCandidate) -> dict[str, object]:
    return {
        "source_sha256": prepared.source_sha256,
        "project_sha256": prepared.project_sha256,
        "prepared_sha256": prepared.prepared_sha256,
        "included_files": list(prepared.included_files),
        "action_arities": {
            name: list(arities) for name, arities in prepared.action_arities.items()
        },
    }


def _syntax_stage(
    prepared: PreparedCandidate,
    *,
    tamarin: str,
    timeout_seconds: float,
    extra_args: Sequence[str],
) -> StageResult:
    check = check_file(
        prepared.entry_path,
        CheckConfig(
            tamarin=tamarin,
            timeout_seconds=timeout_seconds,
            extra_args=tuple(extra_args),
            output_tail_lines=0,
        ),
    )
    if check.status == CheckStatus.PASSED.value:
        outcome = StageOutcome.PASSED
    elif check.status in {CheckStatus.TIMEOUT.value, CheckStatus.TOOL_ERROR.value}:
        outcome = StageOutcome.UNKNOWN
    else:
        outcome = StageOutcome.FAILED
    details = _preparation_details(prepared)
    details.update(
        {
            "syntax_ok": check.syntax_ok,
            "wellformed_ok": check.wellformed_ok,
            "output_truncated": check.output_truncated,
        }
    )
    return StageResult(
        name="syntax_wellformed",
        outcome=outcome.value,
        observed_status=check.status,
        expected_status=CheckStatus.PASSED.value,
        duration_seconds=check.duration_seconds,
        diagnostic=check.diagnostic,
        command=check.command,
        return_code=check.return_code,
        stdout=check.stdout,
        stderr=check.stderr,
        details=details,
    )


def _proof_details(result: ProofResult, category: str) -> dict[str, object]:
    return {
        "id": result.lemma,
        "lemma": result.lemma,
        "category": category,
        "mandatory": True,
        "expected": ProofStatus.VERIFIED.value,
        "observed": result.status,
        "matched": result.status == ProofStatus.VERIFIED.value,
        "duration_seconds": result.duration_seconds,
        "steps": result.steps,
        "return_code": result.return_code,
        "diagnostic": result.diagnostic,
        "output_truncated": result.output_truncated,
    }


def _proof_stage(
    name: str,
    lemmas: Sequence[DeclaredLemma],
    prepared: PreparedCandidate,
    *,
    tamarin: str,
    timeout_seconds: float,
    extra_args: Sequence[str],
) -> StageResult:
    if not lemmas:
        label = "exists-trace" if name == "executability" else "all-traces"
        return StageResult(
            name=name,
            outcome=StageOutcome.UNKNOWN.value,
            observed_status="not_declared",
            expected_status="requires_frozen_task_decision",
            duration_seconds=0.0,
            diagnostic=f"候选代码未声明 {label} lemma，本模式不作该类性质结论。",
            command=[],
            return_code=None,
            stdout="",
            stderr="",
            details={"obligations": []},
        )

    config = ProofConfig(
        tamarin=tamarin,
        timeout_seconds=timeout_seconds,
        extra_args=tuple(extra_args),
    )
    proof_results = [
        run_proof(
            prepared.entry_path,
            lemma.name,
            lemma.trace_quantifier,
            config,
        )
        for lemma in lemmas
    ]
    if any(result.status in UNKNOWN_PROOF_STATUSES for result in proof_results):
        outcome = StageOutcome.UNKNOWN
        observed_status = "unknown"
    elif any(result.status != ProofStatus.VERIFIED.value for result in proof_results):
        outcome = StageOutcome.FAILED
        observed_status = "proof_failed"
    else:
        outcome = StageOutcome.PASSED
        observed_status = "verified"
    failures = [
        f"{result.lemma}: {result.status}"
        for result in proof_results
        if result.status != ProofStatus.VERIFIED.value
    ]
    diagnostic = (
        f"{len(proof_results)} 个候选自带 lemma 全部证明成功。"
        if not failures
        else "；".join(failures)
    )
    category = "executability" if name == "executability" else "declared_property"
    return StageResult(
        name=name,
        outcome=outcome.value,
        observed_status=observed_status,
        expected_status="all_declared_verified",
        duration_seconds=round(
            sum(result.duration_seconds for result in proof_results),
            6,
        ),
        diagnostic=diagnostic,
        command=proof_results[0].command,
        return_code=next(
            (
                result.return_code
                for result in proof_results
                if result.return_code not in {None, 0}
            ),
            0 if all(result.return_code is not None for result in proof_results) else None,
        ),
        stdout="\n\n".join(result.stdout for result in proof_results),
        stderr="\n\n".join(result.stderr for result in proof_results),
        details={
            **_preparation_details(prepared),
            "obligations": [
                _proof_details(result, category) for result in proof_results
            ],
        },
    )


def _skipped_stage(name: str, previous: StageResult) -> StageResult:
    return StageResult(
        name=name,
        outcome=StageOutcome.SKIPPED.value,
        observed_status="not_run",
        expected_status="optional",
        duration_seconds=0.0,
        diagnostic=f"上游阶段 {previous.name} 未通过，本阶段未运行。",
        command=[],
        return_code=None,
        stdout="",
        stderr="",
        details={"blocked_by": previous.name, "obligations": []},
    )


def _rate(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


def run_generic_check(
    *,
    candidate: CandidateSource,
    display_name: str,
    tamarin: str,
    timeout_seconds: float,
    extra_args: Sequence[str],
    lemma_names: Sequence[str] | None = None,
) -> GenericCheckReport:
    with prepare_candidate(candidate, reserved_prefix=None) as prepared:
        declared_lemmas = discover_declared_lemmas(prepared)
        lemmas = declared_lemmas
        if len(declared_lemmas) > MAX_GENERIC_LEMMAS:
            raise ValueError(
                f"通用检查最多运行 {MAX_GENERIC_LEMMAS} 个候选自带 lemma，"
                f"当前检测到 {len(lemmas)} 个"
            )
        selected_names = set(lemma_names or ())
        missing_names = selected_names - {lemma.name for lemma in declared_lemmas}
        if missing_names:
            raise ValueError(
                "targeted verification requested undeclared lemmas: "
                + ", ".join(sorted(missing_names))
            )
        if lemma_names is not None:
            lemmas = [
                lemma for lemma in declared_lemmas if lemma.name in selected_names
            ]
        stages = [
            _syntax_stage(
                prepared,
                tamarin=tamarin,
                timeout_seconds=timeout_seconds,
                extra_args=extra_args,
            )
        ]
        exists_lemmas = [
            lemma for lemma in lemmas if lemma.trace_quantifier == "exists-trace"
        ]
        property_lemmas = [
            lemma for lemma in lemmas if lemma.trace_quantifier == "all-traces"
        ]
        if stages[-1].outcome == StageOutcome.PASSED.value:
            stages.append(
                _proof_stage(
                    "executability",
                    exists_lemmas,
                    prepared,
                    tamarin=tamarin,
                    timeout_seconds=timeout_seconds,
                    extra_args=extra_args,
                )
            )
        else:
            stages.append(_skipped_stage("executability", stages[-1]))
        if stages[-1].outcome == StageOutcome.PASSED.value or stages[-1].observed_status == "not_declared":
            stages.append(
                _proof_stage(
                    "property_verification",
                    property_lemmas,
                    prepared,
                    tamarin=tamarin,
                    timeout_seconds=timeout_seconds,
                    extra_args=extra_args,
                )
            )
        else:
            stages.append(_skipped_stage("property_verification", stages[-1]))

        outcomes = {stage.outcome for stage in stages}
        if StageOutcome.FAILED.value in outcomes:
            overall = StageOutcome.FAILED.value
            return_code = 1
        elif StageOutcome.UNKNOWN.value in outcomes:
            overall = StageOutcome.UNKNOWN.value
            return_code = 2
        elif all(stage.outcome == StageOutcome.PASSED.value for stage in stages):
            overall = StageOutcome.PASSED.value
            return_code = 0
        else:
            overall = StageOutcome.SKIPPED.value
            return_code = 1

        obligations = [
            item
            for stage in stages
            for item in stage.details.get("obligations", [])
        ]
        reachability = [
            item
            for item in obligations
            if item.get("category") == "executability"
        ]
        properties = [
            item
            for item in obligations
            if item.get("category") == "declared_property"
        ]
        syntax = stages[0]
        summary = {
            "total_cases": 1,
            "passed_cases": int(overall == StageOutcome.PASSED.value),
            "failed_cases": int(overall == StageOutcome.FAILED.value),
            "unknown_cases": int(overall == StageOutcome.UNKNOWN.value),
            "reference_cases": 1,
            "reference_passed": int(overall == StageOutcome.PASSED.value),
            "variant_cases": 0,
            "variant_passed": 0,
            "syntax_passed": int(bool(syntax.details.get("syntax_ok"))),
            "wellformed_passed": int(bool(syntax.details.get("wellformed_ok"))),
            "reachability_total": len(reachability),
            "reachability_verified": sum(
                item.get("observed") == ProofStatus.VERIFIED.value
                for item in reachability
            ),
            "executable_cases": int(
                bool(reachability)
                and all(
                    item.get("observed") == ProofStatus.VERIFIED.value
                    for item in reachability
                )
            ),
            "executability_skipped": int(
                stages[1].outcome == StageOutcome.SKIPPED.value
            ),
            "property_total": len(properties),
            "property_evaluated": sum(
                item.get("observed")
                in {ProofStatus.VERIFIED.value, ProofStatus.FALSIFIED.value}
                for item in properties
            ),
            "property_correct": sum(
                item.get("observed") == ProofStatus.VERIFIED.value
                for item in properties
            ),
            "verified_expected": len(properties),
            "verified_correct": sum(
                item.get("observed") == ProofStatus.VERIFIED.value
                for item in properties
            ),
            "falsified_expected": 0,
            "falsified_correct": 0,
            "pr": 1.0 if syntax.details.get("syntax_ok") else 0.0,
            "wfr": 1.0 if syntax.details.get("wellformed_ok") else 0.0,
            "er": _rate(
                sum(
                    item.get("observed") == ProofStatus.VERIFIED.value
                    for item in reachability
                ),
                len(reachability),
            ),
            "vra": _rate(
                sum(
                    item.get("observed") == ProofStatus.VERIFIED.value
                    for item in properties
                ),
                len(properties),
            ),
            "psr": _rate(
                sum(
                    item.get("observed") == ProofStatus.VERIFIED.value
                    for item in properties
                ),
                len(properties),
            ),
            "adr": None,
            "pipeline_pass_rate": 1.0 if overall == StageOutcome.PASSED.value else 0.0,
        }
        result = {
            "case_id": Path(display_name).stem or "generic_candidate",
            "variant_id": None,
            "case_root": None,
            "model_path": None,
            "source_sha256": prepared.source_sha256,
            "project_sha256": prepared.project_sha256,
            "oracle_sha256": None,
            "overall_outcome": overall,
            "stages": [asdict(stage) for stage in stages],
        }
        message = (
            None
            if return_code == 0
            else (
                "通用检查发现候选协议未通过。"
                if return_code == 1
                else "通用检查存在超时或无法判定的结果。"
            )
        )
        return GenericCheckReport(
            summary_payload={
                "metadata": {
                    "schema_version": "2.0",
                    "mode": "generic",
                    "sylph_tr_version": __version__,
                    "generated_at": datetime.now(timezone.utc).isoformat(),
                    "tamarin_binary": tamarin,
                    "timeout_seconds": timeout_seconds,
                    "extra_args": list(extra_args),
                    "pipeline_stages": [stage.name for stage in stages],
                    "candidate_filename": display_name,
                    "declared_lemmas": [
                        asdict(lemma) for lemma in declared_lemmas
                    ],
                    "targeted_lemmas": (
                        [lemma.name for lemma in lemmas]
                        if lemma_names is not None
                        else None
                    ),
                },
                "summary": summary,
            },
            results=[result],
            return_code=return_code,
            message=message,
            stdout="\n\n".join(stage.stdout for stage in stages if stage.stdout),
            stderr="\n\n".join(stage.stderr for stage in stages if stage.stderr),
        )
