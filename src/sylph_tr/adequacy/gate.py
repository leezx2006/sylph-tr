"""Fail-closed acceptance guard for workflows that supply a requirement contract."""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Mapping

from .certificate import assess_semantic_adequacy
from .source_certificate import assess_tamarin_source_adequacy
from .native_obligations import assess_native_fragment_adequacy


def build_semantic_adequacy_gate(
    candidate: Mapping[str, Any], contract: Mapping[str, Any]
) -> dict[str, Any]:
    protocol_dsl = candidate.get("protocol_dsl")
    if not isinstance(protocol_dsl, Mapping):
        source = candidate.get("model_spthy", candidate.get("source"))
        if isinstance(source, str) and source.strip():
            return build_tamarin_source_adequacy_gate(
                source=source,
                contract=contract,
                verifier_results=(
                    candidate.get("verifier_results")
                    if isinstance(candidate.get("verifier_results"), Mapping)
                    else candidate.get("verification")
                    if isinstance(candidate.get("verification"), Mapping)
                    else None
                ),
                formal_evidence=(
                    candidate.get("formal_evidence")
                    if isinstance(candidate.get("formal_evidence"), Mapping)
                    else None
                ),
                oracle_evidence=(
                    candidate.get("oracle_evidence")
                    if isinstance(candidate.get("oracle_evidence"), Mapping)
                    else None
                ),
                candidate_label=str(candidate.get("candidate_label", "candidate.spthy")),
            )
        return {
            "schema_version": "sylph-tr.semantic-adequacy-gate/1.0",
            "gate_id": "semantic_adequacy",
            "passed": False,
            "failure_codes": ["adequacy.protocol_dsl_missing"],
            "certificate": None,
        }
    certificate = assess_semantic_adequacy(
        protocol_dsl,
        contract,
        oracle_evidence=(
            candidate.get("oracle_evidence")
            if isinstance(candidate.get("oracle_evidence"), Mapping)
            else None
        ),
    )
    failure_codes: list[str] = []
    if not certificate["dsl_validation_passed"]:
        failure_codes.append("adequacy.dsl_invalid")
    if not certificate["contract_validation_passed"]:
        failure_codes.append("adequacy.contract_invalid")
    failure_codes.extend(
        f"adequacy.obligation.{obligation_id}"
        for obligation_id in certificate["failed_obligation_ids"]
    )
    return {
        "schema_version": "sylph-tr.semantic-adequacy-gate/1.0",
        "gate_id": "semantic_adequacy",
        "passed": bool(certificate["adequacy_passed"]),
        "failure_codes": failure_codes,
        "certificate": deepcopy(certificate),
    }


def build_tamarin_source_adequacy_gate(
    *,
    source: str,
    contract: Mapping[str, Any],
    verifier_results: Mapping[str, Any] | None = None,
    formal_evidence: Mapping[str, Any] | None = None,
    oracle_evidence: Mapping[str, Any] | None = None,
    reference_source: str | None = None,
    candidate_label: str = "candidate.spthy",
    reference_label: str = "reference.spthy",
) -> dict[str, Any]:
    """Fail-closed gate for raw ``.spthy`` candidates and formal evidence."""

    certificate = assess_tamarin_source_adequacy(
        source,
        contract,
        verifier_results=verifier_results,
        reference_source=reference_source,
        candidate_label=candidate_label,
        reference_label=reference_label,
        formal_evidence=formal_evidence,
        oracle_evidence=oracle_evidence,
    )
    failure_codes: list[str] = []
    if not certificate["contract_validation_passed"]:
        failure_codes.append("adequacy.contract_invalid")
    failure_codes.extend(
        f"adequacy.obligation.{obligation_id}"
        for obligation_id in certificate["failed_obligation_ids"]
    )
    for report in certificate.get("formal_bridge_reports", []):
        if not isinstance(report, Mapping):
            continue
        failure_codes.extend(
            str(row.get("code"))
            for row in report.get("diagnostics", [])
            if isinstance(row, Mapping) and isinstance(row.get("code"), str)
        )
    failure_codes = list(dict.fromkeys(failure_codes))
    return {
        "schema_version": "sylph-tr.semantic-adequacy-gate/1.0",
        "gate_id": "semantic_adequacy",
        "candidate_kind": "raw_tamarin_source",
        "passed": bool(certificate["adequacy_passed"]),
        "failure_codes": failure_codes,
        "certificate": deepcopy(certificate),
    }


def build_native_fragment_adequacy_gate(
    *,
    source: str,
    contract: Mapping[str, Any],
    verifier_results: Mapping[str, Any] | None = None,
    source_path: str | None = None,
    allowed_root: str | None = None,
    expected_source_sha256: str | None = None,
    tamarin_attestation: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Fail-closed gate backed by the frozen NativeFragment-v1 observer."""

    certificate = assess_native_fragment_adequacy(
        source,
        contract,
        source_path=source_path,
        allowed_root=allowed_root,
        verifier_results=verifier_results,
        expected_source_sha256=expected_source_sha256,
        tamarin_attestation=tamarin_attestation,
    )
    failure_codes = list(
        dict.fromkeys(
            [
                str(row.get("code"))
                for row in certificate.get("diagnostics", [])
                if isinstance(row, Mapping) and isinstance(row.get("code"), str)
            ]
            + [
                f"adequacy.obligation.{item}"
                for item in certificate.get("failed_obligation_ids", [])
            ]
        )
    )
    if certificate["verdict"] in {"unknown", "provenance_error"} and not failure_codes:
        failure_codes.append(f"adequacy.{certificate['verdict']}")
    return {
        "schema_version": "sylph-tr.semantic-adequacy-gate/1.0",
        "gate_id": "native_fragment_v1_adequacy",
        "candidate_kind": "raw_tamarin_source",
        "passed": bool(certificate["accepted"]),
        "verdict": certificate["verdict"],
        "failure_codes": failure_codes,
        "certificate": deepcopy(certificate),
    }


def guarded_acceptance(
    *,
    original_accepted: bool,
    candidate: Mapping[str, Any],
    contract: Mapping[str, Any],
) -> dict[str, Any]:
    """Conjoin the existing verifier decision with semantic adequacy."""

    gate = build_semantic_adequacy_gate(candidate, contract)
    accepted = bool(original_accepted and gate["passed"])
    return {
        "schema_version": "sylph-tr.guarded-acceptance/1.0",
        "accepted": accepted,
        "original_accepted": bool(original_accepted),
        "semantic_adequacy_passed": bool(gate["passed"]),
        "rejection_reasons": [] if accepted else (
            list(gate["failure_codes"])
            if original_accepted
            else ["upstream_acceptance_failed", *gate["failure_codes"]]
        ),
        "semantic_adequacy_gate": gate,
    }
