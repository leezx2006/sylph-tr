"""Concrete validation stages for the Sylph-TR benchmark."""

from __future__ import annotations

from dataclasses import replace
from typing import Sequence

from sylph_tr.verification.checker import CheckConfig
from sylph_tr.verification.checker import CheckStatus
from sylph_tr.verification.checker import check_file
from sylph_tr.verification.proofs import ProofConfig
from sylph_tr.verification.proofs import ProofResult
from sylph_tr.verification.proofs import ProofStatus
from sylph_tr.verification.proofs import run_proof
from sylph_tr.evaluation.pipeline import StageContext
from sylph_tr.evaluation.pipeline import StageOutcome
from sylph_tr.evaluation.pipeline import StageResult
from sylph_tr.evaluation.preparation import CandidatePreparationError
from sylph_tr.evaluation.preparation import PreparedCandidate
from sylph_tr.evaluation.preparation import prepare_candidate
from sylph_tr.evaluation.schema import ProofObligation


UNKNOWN_PROOF_STATUSES = {
    ProofStatus.TIMEOUT.value,
    ProofStatus.TOOL_ERROR.value,
    ProofStatus.UNKNOWN.value,
}


def _preparation_details(prepared: PreparedCandidate) -> dict[str, object]:
    return {
        "source_sha256": prepared.source_sha256,
        "project_sha256": prepared.project_sha256,
        "prepared_sha256": prepared.prepared_sha256,
        "included_files": list(prepared.included_files),
        "hidden_fragment_sha256": prepared.hidden_fragment_sha256,
        "action_arities": {
            name: list(arities) for name, arities in prepared.action_arities.items()
        },
    }


def _preparation_failure(
    stage_name: str,
    expected_status: str,
    exc: CandidatePreparationError,
) -> StageResult:
    return StageResult(
        name=stage_name,
        outcome=StageOutcome.FAILED.value,
        observed_status=exc.code,
        expected_status=expected_status,
        duration_seconds=0.0,
        diagnostic=str(exc),
        command=[],
        return_code=None,
        stdout="",
        stderr="",
        details={},
    )


def _interface_errors(context: StageContext, prepared: PreparedCandidate) -> list[str]:
    errors: list[str] = []
    for action in context.case.required_actions:
        observed = prepared.action_arities.get(action.name, ())
        if action.arity not in observed:
            rendered = ", ".join(str(value) for value in observed) or "missing"
            errors.append(
                f"{action.name}/{action.arity} 未满足，候选观察到的元数为 {rendered}"
            )
    return errors


def _proof_details(
    obligation: ProofObligation,
    result: ProofResult,
) -> dict[str, object]:
    return {
        "id": obligation.obligation_id,
        "lemma": obligation.lemma,
        "category": obligation.category,
        "mandatory": obligation.mandatory,
        "expected": obligation.expected,
        "observed": result.status,
        "matched": result.status == obligation.expected,
        "duration_seconds": result.duration_seconds,
        "steps": result.steps,
        "return_code": result.return_code,
        "command": result.command,
        "diagnostic": result.diagnostic,
        "output_truncated": result.output_truncated,
    }


def _combined_output(
    obligations: Sequence[ProofObligation],
    results: Sequence[ProofResult],
    stream: str,
) -> str:
    sections: list[str] = []
    for obligation, result in zip(obligations, results):
        text = result.stdout if stream == "stdout" else result.stderr
        sections.append(f"===== {obligation.obligation_id} / {result.lemma} =====\n{text}")
    return "\n\n".join(sections)


def _proof_stage_result(
    *,
    stage_name: str,
    prepared: PreparedCandidate,
    obligations: Sequence[ProofObligation],
    results: Sequence[ProofResult],
    success_status: str,
) -> StageResult:
    details = [_proof_details(obligation, result) for obligation, result in zip(obligations, results)]
    mandatory = [
        (obligation, result)
        for obligation, result in zip(obligations, results)
        if obligation.mandatory
    ]
    known_mismatch = any(
        result.status in {ProofStatus.VERIFIED.value, ProofStatus.FALSIFIED.value}
        and result.status != obligation.expected
        for obligation, result in mandatory
    )
    unknown = any(result.status in UNKNOWN_PROOF_STATUSES for _, result in mandatory)
    if known_mismatch:
        outcome = StageOutcome.FAILED
        observed = "oracle_mismatch"
    elif unknown:
        outcome = StageOutcome.UNKNOWN
        observed = "unknown"
    elif all(result.status == obligation.expected for obligation, result in mandatory):
        outcome = StageOutcome.PASSED
        observed = success_status
    else:
        outcome = StageOutcome.FAILED
        observed = "failed"

    mismatches = [
        f"{obligation.obligation_id}: expected={obligation.expected}, observed={result.status}"
        for obligation, result in mandatory
        if result.status != obligation.expected
    ]
    diagnostic = (
        f"{len(mandatory)} 个 mandatory obligations 全部符合 oracle。"
        if not mismatches
        else "；".join(mismatches)
    )
    return_codes = [result.return_code for result in results if result.return_code is not None]
    if any(result.return_code is None for result in results):
        stage_return_code = None
    else:
        stage_return_code = next((code for code in return_codes if code != 0), 0)
    stage_details = _preparation_details(prepared)
    stage_details["obligations"] = details
    return StageResult(
        name=stage_name,
        outcome=outcome.value,
        observed_status=observed,
        expected_status="all_mandatory_match",
        duration_seconds=round(sum(result.duration_seconds for result in results), 6),
        diagnostic=diagnostic,
        command=results[0].command if results else [],
        return_code=stage_return_code,
        stdout=_combined_output(obligations, results, "stdout"),
        stderr=_combined_output(obligations, results, "stderr"),
        details=stage_details,
    )


class SyntaxWellformedStage:
    name = "syntax_wellformed"

    def __init__(self, config: CheckConfig):
        self.config = replace(config, output_tail_lines=0)

    def run(self, context: StageContext) -> StageResult:
        try:
            with prepare_candidate(
                context.candidate,
                reserved_prefix=context.case.reserved_prefix,
            ) as prepared:
                result = check_file(prepared.entry_path, self.config)
                details = _preparation_details(prepared)
        except CandidatePreparationError as exc:
            return _preparation_failure(self.name, CheckStatus.PASSED.value, exc)

        if result.status == CheckStatus.PASSED.value:
            outcome = StageOutcome.PASSED
        elif result.status in {
            CheckStatus.TIMEOUT.value,
            CheckStatus.TOOL_ERROR.value,
        }:
            outcome = StageOutcome.UNKNOWN
        else:
            outcome = StageOutcome.FAILED
        details.update(
            {
                "syntax_ok": result.syntax_ok,
                "wellformed_ok": result.wellformed_ok,
                "output_truncated": result.output_truncated,
                "output_path": result.path,
            }
        )
        return StageResult(
            name=self.name,
            outcome=outcome.value,
            observed_status=result.status,
            expected_status=CheckStatus.PASSED.value,
            duration_seconds=result.duration_seconds,
            diagnostic=result.diagnostic,
            command=result.command,
            return_code=result.return_code,
            stdout=result.stdout,
            stderr=result.stderr,
            details=details,
        )


class ExecutabilityStage:
    name = "executability"

    def __init__(self, config: ProofConfig):
        self.config = config

    def run(self, context: StageContext) -> StageResult:
        try:
            with prepare_candidate(
                context.candidate,
                hidden_fragments=[context.case.reachability_lemmas_path],
                reserved_prefix=context.case.reserved_prefix,
            ) as prepared:
                interface_errors = _interface_errors(context, prepared)
                if interface_errors:
                    details = _preparation_details(prepared)
                    details["interface_errors"] = interface_errors
                    details["obligations"] = [
                        {
                            "id": obligation.obligation_id,
                            "lemma": obligation.lemma,
                            "category": obligation.category,
                            "mandatory": obligation.mandatory,
                            "expected": obligation.expected,
                            "observed": "not_run",
                            "matched": False,
                        }
                        for obligation in context.case.reachability_obligations
                    ]
                    return StageResult(
                        name=self.name,
                        outcome=StageOutcome.FAILED.value,
                        observed_status="interface_error",
                        expected_status="all_mandatory_match",
                        duration_seconds=0.0,
                        diagnostic="；".join(interface_errors),
                        command=[],
                        return_code=None,
                        stdout="",
                        stderr="",
                        details=details,
                    )
                results = [
                    run_proof(
                        prepared.entry_path,
                        obligation.lemma,
                        "exists-trace",
                        self.config,
                    )
                    for obligation in context.case.reachability_obligations
                ]
                return _proof_stage_result(
                    stage_name=self.name,
                    prepared=prepared,
                    obligations=context.case.reachability_obligations,
                    results=results,
                    success_status="verified",
                )
        except CandidatePreparationError as exc:
            return _preparation_failure(self.name, "all_mandatory_match", exc)


class PropertyVerificationStage:
    name = "property_verification"

    def __init__(self, config: ProofConfig):
        self.config = config

    def run(self, context: StageContext) -> StageResult:
        try:
            with prepare_candidate(
                context.candidate,
                hidden_fragments=[context.case.property_lemmas_path],
                reserved_prefix=context.case.reserved_prefix,
            ) as prepared:
                results = [
                    run_proof(
                        prepared.entry_path,
                        obligation.lemma,
                        "all-traces",
                        self.config,
                    )
                    for obligation in context.case.property_obligations
                ]
                return _proof_stage_result(
                    stage_name=self.name,
                    prepared=prepared,
                    obligations=context.case.property_obligations,
                    results=results,
                    success_status="matched",
                )
        except CandidatePreparationError as exc:
            return _preparation_failure(self.name, "all_mandatory_match", exc)
