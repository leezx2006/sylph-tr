"""Paper-A certification projection for Paper-B/Sylph-TR generation workflows."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import re
from typing import Any, Mapping

from .certificate import assess_semantic_adequacy


WORKFLOW_BRIDGE_SCHEMA_VERSION = "sylph-tr.paper-a-workflow-bridge/2.0"
SEMANTIC_FEEDBACK_CONDITIONS = (
    "prover_only",
    "adequacy_detect",
    "adequacy_feedback",
)


def _canonical(value: Any) -> str:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    )


def _hash(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _text_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


_TAMARIN_EVIDENCE_KEYS = (
    "model_sha256",
    "tamarin_version",
    "tamarin_binary_sha256",
    "return_code",
    "summary",
    "results",
    "stdout",
    "stderr",
    "checker",
)


def _raw_tamarin_evidence(workflow: Mapping[str, Any]) -> dict[str, Any]:
    """Validate raw prover evidence instead of trusting a summary bit."""

    violations: list[str] = []
    verification = workflow.get("verification")
    source = workflow.get("model_spthy")
    if not isinstance(verification, Mapping) or not isinstance(source, str):
        return {
            "passed": False,
            "violations": ["tamarin.evidence.missing"],
            "evidence_sha256": None,
            "tamarin_version": None,
            "tamarin_binary_sha256": None,
        }
    source_hash = _text_hash(source)
    if verification.get("model_sha256") != source_hash:
        violations.append("tamarin.model_hash")
    evidence_projection = {
        key: verification.get(key) for key in _TAMARIN_EVIDENCE_KEYS
    }
    evidence_hash = _hash(evidence_projection)
    if verification.get("tamarin_evidence_sha256") != evidence_hash:
        violations.append("tamarin.evidence_hash")
    binary_hash = verification.get("tamarin_binary_sha256")
    if not isinstance(binary_hash, str) or re.fullmatch(r"[0-9a-f]{64}", binary_hash) is None:
        violations.append("tamarin.binary_hash")
    version = verification.get("tamarin_version")
    if not isinstance(version, str) or "tamarin-prover" not in version.lower():
        violations.append("tamarin.version")
    checker = verification.get("checker")
    checker_command = ""
    if not isinstance(checker, Mapping):
        violations.append("tamarin.checker")
    else:
        if checker.get("name") != "tamarin-prover":
            violations.append("tamarin.checker_name")
        if checker.get("version") != version:
            violations.append("tamarin.checker_version")
        if checker.get("binary_sha256") != binary_hash:
            violations.append("tamarin.checker_binary_hash")
        checker_command = str(checker.get("command", ""))
        if "candidate.spthy" not in checker_command:
            violations.append("tamarin.checker_command")
    if verification.get("return_code") != 0:
        violations.append("tamarin.return_code")

    summary_outer = verification.get("summary")
    metadata = (
        summary_outer.get("metadata")
        if isinstance(summary_outer, Mapping)
        and isinstance(summary_outer.get("metadata"), Mapping)
        else {}
    )
    declared = metadata.get("declared_lemmas")
    declared_by_name: dict[str, str] = {}
    if isinstance(declared, list):
        for row in declared:
            if not isinstance(row, Mapping):
                violations.append("tamarin.declared_lemma")
                continue
            name, quantifier = row.get("name"), row.get("trace_quantifier")
            if (
                not isinstance(name, str)
                or quantifier not in {"exists-trace", "all-traces"}
                or name in declared_by_name
            ):
                violations.append("tamarin.declared_lemma")
            else:
                declared_by_name[name] = str(quantifier)
    else:
        violations.append("tamarin.declared_lemmas")

    results = verification.get("results")
    obligation_names: set[str] = set()
    stage_names: set[str] = set()
    if not isinstance(results, list) or len(results) != 1:
        violations.append("tamarin.results")
        results = []
    for result in results:
        if not isinstance(result, Mapping):
            violations.append("tamarin.result")
            continue
        if result.get("source_sha256") != source_hash:
            violations.append("tamarin.result_source_hash")
        if result.get("overall_outcome") != "passed":
            violations.append("tamarin.result_outcome")
        stages = result.get("stages")
        if not isinstance(stages, list):
            violations.append("tamarin.stages")
            continue
        for stage in stages:
            if not isinstance(stage, Mapping):
                violations.append("tamarin.stage")
                continue
            name = stage.get("name")
            if isinstance(name, str):
                stage_names.add(name)
            if stage.get("outcome") != "passed" or stage.get("return_code") != 0:
                violations.append(f"tamarin.stage_outcome.{name}")
            command = stage.get("command")
            if (
                not isinstance(command, list)
                or len(command) < 2
                or command[1] != "candidate.spthy"
                or not isinstance(command[0], str)
                or command[0] not in checker_command
            ):
                violations.append(f"tamarin.stage_command.{name}")
            stdout = stage.get("stdout")
            if not isinstance(stdout, str) or not stdout.strip():
                violations.append(f"tamarin.stage_stdout.{name}")
                stdout = ""
            details = stage.get("details")
            if not isinstance(details, Mapping):
                violations.append(f"tamarin.stage_details.{name}")
                continue
            if details.get("source_sha256") != source_hash:
                violations.append(f"tamarin.stage_source_hash.{name}")
            if details.get("output_truncated") is True:
                violations.append(f"tamarin.stage_truncated.{name}")
            obligations = details.get("obligations", [])
            if not isinstance(obligations, list):
                violations.append(f"tamarin.stage_obligations.{name}")
                continue
            for obligation in obligations:
                if not isinstance(obligation, Mapping):
                    violations.append("tamarin.obligation")
                    continue
                lemma = obligation.get("lemma")
                if not isinstance(lemma, str) or lemma in obligation_names:
                    violations.append("tamarin.obligation_name")
                    continue
                obligation_names.add(lemma)
                if (
                    obligation.get("expected") != "verified"
                    or obligation.get("observed") != "verified"
                    or obligation.get("matched") is not True
                    or obligation.get("return_code") != 0
                    or obligation.get("output_truncated") is True
                ):
                    violations.append(f"tamarin.obligation_result.{lemma}")
                quantifier = declared_by_name.get(lemma)
                if quantifier is None or re.search(
                    rf"(?m)^\s*{re.escape(lemma)}\s+\({re.escape(quantifier)}\):\s+verified\b",
                    stdout,
                ) is None:
                    violations.append(f"tamarin.transcript_verdict.{lemma}")
    required_stages = {"syntax_wellformed", "executability", "property_verification"}
    if stage_names != required_stages:
        violations.append("tamarin.stage_coverage")
    if obligation_names != set(declared_by_name):
        violations.append("tamarin.lemma_coverage")
    return {
        "passed": not violations,
        "violations": sorted(set(violations)),
        "evidence_sha256": evidence_hash,
        "tamarin_version": version,
        "tamarin_binary_sha256": binary_hash,
    }


def _upstream_prover_passed(workflow: Mapping[str, Any]) -> bool:
    verification = workflow.get("verification")
    if not isinstance(verification, Mapping):
        return False
    summary_outer = verification.get("summary")
    summary = (
        summary_outer.get("summary")
        if isinstance(summary_outer, Mapping)
        and isinstance(summary_outer.get("summary"), Mapping)
        else summary_outer
    )
    if not isinstance(summary, Mapping):
        return verification.get("passed") is True
    pipeline_rate = summary.get("pipeline_pass_rate")
    if isinstance(pipeline_rate, (int, float)) and not isinstance(
        pipeline_rate, bool
    ):
        return float(pipeline_rate) == 1.0
    total = summary.get("total_cases")
    passed = summary.get("passed_cases")
    return (
        isinstance(total, int)
        and not isinstance(total, bool)
        and total > 0
        and passed == total
    )


def certify_generation_workflow(
    workflow: Mapping[str, Any],
    *,
    input_packet: Mapping[str, Any],
    contract: Mapping[str, Any],
    condition: str,
    initial_candidate_sha256: str,
    oracle_evidence: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Recompute Paper-A strict success without trusting an online verdict.

    The projection consumes a completed Sylph-TR workflow produced by any
    Paper-B generation/search condition.  It never uses the condition's own
    semantic verdict as ground truth.
    """

    if condition not in SEMANTIC_FEEDBACK_CONDITIONS:
        raise ValueError("unknown semantic-feedback condition")
    if not isinstance(initial_candidate_sha256, str) or len(
        initial_candidate_sha256
    ) != 64:
        raise ValueError("initial_candidate_sha256 must be a SHA-256 string")
    requirement = input_packet.get("natural_language")
    protocol_dsl = workflow.get("protocol_dsl")
    source = workflow.get("model_spthy")
    requirement_bound = bool(
        isinstance(requirement, str)
        and contract.get("requirement_text") == requirement
        and contract.get("requirement_sha256") == _text_hash(requirement)
    )
    if isinstance(protocol_dsl, Mapping) and requirement_bound:
        adequacy = assess_semantic_adequacy(
            protocol_dsl,
            contract,
            oracle_evidence=oracle_evidence,
        )
    else:
        adequacy = {
            "schema_version": "workflow-bridge-missing-candidate/1.0",
            "adequacy_passed": False,
            "publication_eligible": False,
            "failed_obligation_ids": [],
            "failure": (
                "requirement binding failed"
                if not requirement_bound
                else "workflow has no typed protocol_dsl"
            ),
        }
    raw_tamarin = _raw_tamarin_evidence(workflow)
    prover_passed = (
        _upstream_prover_passed(workflow) and raw_tamarin["passed"] is True
    )
    adequacy_passed = adequacy.get("adequacy_passed") is True
    strict_success = prover_passed and adequacy_passed
    accepted_by_condition = (
        prover_passed if condition == "prover_only" else strict_success
    )
    usage = (
        workflow.get("model_usage_summary")
        if isinstance(workflow.get("model_usage_summary"), Mapping)
        else {}
    )
    final_source = source if isinstance(source, str) else ""
    result = {
        "schema_version": WORKFLOW_BRIDGE_SCHEMA_VERSION,
        "condition": condition,
        "workflow_id": workflow.get("workflow_id"),
        "backend_state": workflow.get("state"),
        "backend_accepted": workflow.get("accepted") is True,
        "requirement_bound": requirement_bound,
        "initial_candidate_sha256": initial_candidate_sha256.lower(),
        "final_candidate_sha256": _text_hash(final_source),
        "posthoc_prover_passed": prover_passed,
        "raw_tamarin_evidence_verified": raw_tamarin["passed"],
        "raw_tamarin_evidence_violations": raw_tamarin["violations"],
        "posthoc_adequacy_passed": adequacy_passed,
        "strict_success": strict_success,
        "accepted_by_condition": accepted_by_condition,
        "publication_eligible": adequacy.get("publication_eligible") is True,
        "model_calls": int(usage.get("call_count", 0) or 0),
        "tamarin_calls": int(workflow.get("tamarin_call_usage", 0) or 0),
        "rounds": int(workflow.get("round_index", 0) or 0),
        "tokens": {
            name: int(usage.get(name, 0) or 0)
            for name in (
                "prompt_tokens",
                "completion_tokens",
                "total_tokens",
                "cached_tokens",
            )
        },
        "adequacy_certificate_sha256": adequacy.get("certificate_sha256"),
        "failed_obligation_ids": list(
            adequacy.get("failed_obligation_ids", [])
        ),
        "adequacy": deepcopy(adequacy),
        "workflow_evidence": {
            "model_call_evidence_root_sha256": workflow.get(
                "model_call_evidence_root_sha256"
            ),
            "certificate_evidence_chain_sha256": workflow.get(
                "certificate_evidence_chain_sha256"
            ),
            "verification_model_sha256": (
                workflow.get("verification", {}).get("model_sha256")
                if isinstance(workflow.get("verification"), Mapping)
                else None
            ),
            "tamarin_evidence_sha256": raw_tamarin["evidence_sha256"],
            "tamarin_version": raw_tamarin["tamarin_version"],
            "tamarin_binary_sha256": raw_tamarin["tamarin_binary_sha256"],
        },
    }
    result["bridge_sha256"] = _hash(result)
    return result


def verify_generation_workflow_bridge(raw: Mapping[str, Any]) -> dict[str, Any]:
    """Verify bridge self-binding and the exact Paper-A acceptance rule."""

    violations: list[str] = []
    if raw.get("schema_version") != WORKFLOW_BRIDGE_SCHEMA_VERSION:
        violations.append("bridge.schema_version")
    payload = dict(raw)
    supplied = payload.pop("bridge_sha256", None)
    if supplied != _hash(payload):
        violations.append("bridge.hash")
    strict = bool(
        raw.get("posthoc_prover_passed") is True
        and raw.get("posthoc_adequacy_passed") is True
    )
    if raw.get("strict_success") is not strict:
        violations.append("bridge.strict_success")
    if raw.get("posthoc_prover_passed") is True and raw.get(
        "raw_tamarin_evidence_verified"
    ) is not True:
        violations.append("bridge.raw_tamarin_evidence")
    expected_acceptance = (
        raw.get("posthoc_prover_passed") is True
        if raw.get("condition") == "prover_only"
        else strict
    )
    if raw.get("accepted_by_condition") is not expected_acceptance:
        violations.append("bridge.acceptance")
    return {"passed": not violations, "violations": violations}


__all__ = [
    "SEMANTIC_FEEDBACK_CONDITIONS",
    "WORKFLOW_BRIDGE_SCHEMA_VERSION",
    "certify_generation_workflow",
    "verify_generation_workflow_bridge",
]
