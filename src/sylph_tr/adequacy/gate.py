"""Fail-closed acceptance guard for workflows that supply a requirement contract."""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Mapping

from .certificate import assess_semantic_adequacy


def build_semantic_adequacy_gate(
    candidate: Mapping[str, Any],
    contract: Mapping[str, Any],
    *,
    require_publication_eligible: bool = False,
) -> dict[str, Any]:
    protocol_dsl = candidate.get("protocol_dsl")
    if not isinstance(protocol_dsl, Mapping):
        return {
            "schema_version": "sylph-tr.semantic-adequacy-gate/1.0",
            "gate_id": "semantic_adequacy",
            "passed": False,
            "failure_codes": ["adequacy.protocol_dsl_missing"],
            "certificate": None,
        }
    certificate = assess_semantic_adequacy(protocol_dsl, contract)
    failure_codes: list[str] = []
    if not certificate["dsl_validation_passed"]:
        failure_codes.append("adequacy.dsl_invalid")
    if not certificate["contract_validation_passed"]:
        failure_codes.append("adequacy.contract_invalid")
    failure_codes.extend(
        f"adequacy.obligation.{obligation_id}"
        for obligation_id in certificate["failed_obligation_ids"]
    )
    if require_publication_eligible and not certificate["publication_eligible"]:
        failure_codes.append("adequacy.oracle_not_publication_eligible")
    passed = bool(
        certificate["adequacy_passed"]
        and (
            certificate["publication_eligible"]
            or not require_publication_eligible
        )
    )
    return {
        "schema_version": "sylph-tr.semantic-adequacy-gate/1.0",
        "gate_id": "semantic_adequacy",
        "passed": passed,
        "require_publication_eligible": bool(require_publication_eligible),
        "failure_codes": failure_codes,
        "certificate": deepcopy(certificate),
    }


def guarded_acceptance(
    *,
    original_accepted: bool,
    candidate: Mapping[str, Any],
    contract: Mapping[str, Any],
    require_publication_eligible: bool = False,
) -> dict[str, Any]:
    """Conjoin the existing verifier decision with semantic adequacy."""

    gate = build_semantic_adequacy_gate(
        candidate,
        contract,
        require_publication_eligible=require_publication_eligible,
    )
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
