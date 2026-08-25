"""The single production decision path for Paper-A certification."""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256, text_sha256

from ..annotation import validate_oracle_evidence
from ..contracts import contract_sha256, validate_requirement_contract
from ..native_ir import diagnostic
from ..native_obligations import evaluate_native_obligation
from .canonical_ir import build_canonical_observation, validate_canonical_observation
from .status import CertificationVerdict, all_required_pass, combine_verdicts


PRODUCTION_CERTIFICATE_SCHEMA_VERSION = "sylph-tr.paper-a-production-certificate/1.0"

_SOURCE_DEPENDENT_OBLIGATIONS = {
    "tamarin_action_producer_coverage", "tamarin_positive_trace", "action_signature",
    "property_present", "state_linearity", "compromise_scope", "native_action_argument",
    "native_formula_action", "native_formula_action_absent",
}


def _finish(record: dict[str, Any]) -> dict[str, Any]:
    payload = deepcopy(record)
    payload.pop("certification_sha256", None)
    payload["certification_sha256"] = canonical_sha256(payload)
    return payload


def _obligation_witnesses(
    canonical: Mapping[str, Any], obligation: Mapping[str, Any], result: Mapping[str, Any]
) -> list[dict[str, Any]]:
    selectors: set[str] = set()
    for field in ("action", "required_action", "lemma", "property_id", "fact", "state_id"):
        value = obligation.get(field)
        if isinstance(value, str) and value:
            selectors.add(value)
    actions = obligation.get("actions")
    if isinstance(actions, list):
        selectors.update(str(item) for item in actions if str(item))
    expected = obligation.get("expected")
    if isinstance(expected, list):
        selectors.update(
            str(row.get("action")) for row in expected
            if isinstance(row, Mapping) and isinstance(row.get("action"), str)
        )
    evidence = result.get("evidence")
    if isinstance(evidence, Mapping):
        eligible = evidence.get("eligible")
        if isinstance(eligible, list):
            selectors.update(str(item) for item in eligible if str(item))
        for field in ("lemma", "action", "fact"):
            value = evidence.get(field)
            if isinstance(value, str) and value:
                selectors.add(value)

    references: list[dict[str, Any]] = []
    for witness_id, row in canonical.get("witness_index", {}).items():
        if not isinstance(row, Mapping) or row.get("valid") is not True:
            continue
        witness = row.get("witness")
        if not isinstance(witness, Mapping):
            continue
        text = str(witness.get("source_text", ""))
        if selectors and not any(selector in text for selector in selectors):
            continue
        references.append({
            "witness_id": str(witness_id), "path": row.get("path"),
            "witness_sha256": witness.get("witness_sha256"),
            "source_sha256": witness.get("source_sha256"),
            "span": deepcopy(witness.get("span")),
        })
    return references


def certify_production_candidate(
    *, requirement_text: str, contract: Mapping[str, Any], source: str,
    tamarin_attestation: Mapping[str, Any] | None,
    verifier_results: Mapping[str, Any] | None = None,
    oracle_evidence: Mapping[str, Any] | None = None,
    source_path: str | None = None, allowed_root: str | None = None,
    expected_source_sha256: str | None = None,
    require_candidate_blind: bool = True,
) -> dict[str, Any]:
    requirement_hash = text_sha256(requirement_text)
    source_hash = text_sha256(source)
    contract_validation = validate_requirement_contract(contract)
    requirement_bound = bool(
        contract.get("requirement_text") == requirement_text
        and contract.get("requirement_sha256") == requirement_hash
    )
    source_bound = expected_source_sha256 is None or expected_source_sha256 == source_hash
    canonical = build_canonical_observation(
        source=source, tamarin_attestation=tamarin_attestation,
        source_path=source_path, allowed_root=allowed_root,
    )
    canonical_validation = validate_canonical_observation(canonical)
    oracle_validation = (
        validate_oracle_evidence(contract, oracle_evidence)
        if require_candidate_blind else
        {"passed": True, "violations": [], "mode": "development_override"}
    )
    oracle_independence = (
        bool(contract_validation.get("oracle_independence_verified") is True
             and oracle_validation.get("passed") is True)
        if require_candidate_blind else True
    )

    evidence_components = {
        "requirement_contract_binding": "pass" if requirement_bound else "provenance_error",
        "frozen_candidate_binding": "pass" if source_bound else "provenance_error",
        "contract_schema": "pass" if contract_validation.get("passed") else "provenance_error",
        "canonical_observation_integrity": "pass" if canonical_validation.get("valid") else "provenance_error",
        "tamarin_frontend_attestation": canonical.get("component_verdicts", {}).get("tamarin_frontend_attestation", "unknown"),
        "candidate_independent_oracle": "pass" if oracle_independence else "unknown",
    }
    valid_evidence = all_required_pass(evidence_components.values())
    supported_f = bool(canonical.get("supported_f") and canonical_validation.get("valid"))
    obligations: list[dict[str, Any]] = []
    diagnostics = deepcopy(list(canonical.get("diagnostics", [])))

    if not requirement_bound:
        diagnostics.append(diagnostic(
            "certification.requirement_contract_mismatch", "contract.requirement_sha256",
            contract.get("requirement_sha256"), requirement_hash,
            "The contract is not bound to the supplied external requirement.",
            category="provenance_error",
        ))
    if not source_bound:
        diagnostics.append(diagnostic(
            "certification.frozen_source_mismatch", "candidate_source_sha256", source_hash,
            expected_source_sha256, "The evaluated candidate is not the frozen source artifact.",
            category="provenance_error",
        ))
    if not contract_validation.get("passed"):
        diagnostics.append(diagnostic(
            "certification.contract_invalid", "contract", contract_validation.get("violations"),
            "a valid requirement contract", "No bounded adequacy judgment exists for an invalid contract.",
            category="provenance_error",
        ))
    if require_candidate_blind and not oracle_independence:
        diagnostics.append(diagnostic(
            "certification.candidate_independence_unverified", "contract.oracle_provenance",
            oracle_validation.get("violations"), "replayable dual-annotation and adjudication evidence",
            "Candidate blindness is not established; error independence is never inferred from blindness.",
            category="unknown",
        ))

    if supported_f and valid_evidence:
        structural = canonical["structural_observation"]
        for obligation in contract.get("obligations", []):
            result = evaluate_native_obligation(structural, obligation, verifier_results=verifier_results)
            witnesses = _obligation_witnesses(canonical, obligation, result)
            result["source_witnesses"] = witnesses
            source_dependent = str(obligation.get("kind")) in _SOURCE_DEPENDENT_OBLIGATIONS
            result["source_witness_status"] = (
                "pass" if witnesses else
                "provenance_error" if source_dependent else
                "not_applicable_contract_only"
            )
            if source_dependent and not witnesses:
                row = diagnostic(
                    "certification.obligation_source_witness_missing",
                    f"obligations.{obligation.get('id')}", [],
                    "at least one hash-valid source witness",
                    "A passing evaluator without a source path is not auditable and cannot certify adequacy.",
                    category="provenance_error",
                )
                result["diagnostics"].append(row)
                result["passed"] = False
                result["verdict"] = "provenance_error"
            obligations.append(result)
            diagnostics.extend(deepcopy(result.get("diagnostics", [])))

    component_verdicts = [str(row.get("verdict", "unknown")) for row in obligations]
    accept_cert = all_required_pass(component_verdicts)
    accepted = bool(supported_f and valid_evidence and accept_cert)
    overall = combine_verdicts([
        *evidence_components.values(), canonical.get("verdict", "unknown"),
        *(component_verdicts or ["unknown"]),
    ])
    if accepted:
        overall = CertificationVerdict.PASS

    return _finish({
        "schema_version": PRODUCTION_CERTIFICATE_SCHEMA_VERSION,
        "decision": overall.value, "accepted": accepted,
        "guarantee": {
            "formula": "Supported_F(A) /\\ ValidEvidence(A) /\\ Accept(Cert) -> Adeq_bounded_CR(A)",
            "supported_f": supported_f, "valid_evidence": valid_evidence,
            "accept_cert": accept_cert,
            "adequacy_conclusion": "Adeq_bounded_CR" if accepted else None,
            "not_claimed": [
                "natural-language requirement completeness",
                "semantic correctness of unrestricted Tamarin",
                "implementation security or computational cryptography",
            ],
        },
        "evidence_components": evidence_components,
        "requirement_sha256": requirement_hash, "candidate_source_sha256": source_hash,
        "contract_sha256": contract_sha256(contract),
        "canonical_observation_sha256": canonical.get("canonical_observation_sha256"),
        "structural_observation_sha256": canonical.get("structural_observation_sha256"),
        "equational_profile": deepcopy(canonical.get("equational_profile")),
        "tcb": deepcopy(canonical.get("tcb")),
        "candidate_independence_required": bool(require_candidate_blind),
        "candidate_independence_verified": oracle_independence,
        "error_independence_claimed": False,
        "obligations": obligations, "diagnostics": diagnostics,
        "canonical_component_verdicts": deepcopy(canonical.get("component_verdicts")),
    })


def verify_production_certificate(
    certificate: Mapping[str, Any], *, requirement_text: str,
    contract: Mapping[str, Any], source: str,
) -> dict[str, Any]:
    errors: list[str] = []
    if certificate.get("schema_version") != PRODUCTION_CERTIFICATE_SCHEMA_VERSION:
        errors.append("certification.schema_version")
    supplied = certificate.get("certification_sha256")
    payload = deepcopy(dict(certificate))
    payload.pop("certification_sha256", None)
    if supplied != canonical_sha256(payload):
        errors.append("certification.sha256")
    expected = {
        "requirement_sha256": text_sha256(requirement_text),
        "candidate_source_sha256": text_sha256(source),
        "contract_sha256": contract_sha256(contract),
    }
    for field, value in expected.items():
        if certificate.get(field) != value:
            errors.append(f"certification.{field}")
    guarantee = certificate.get("guarantee")
    if not isinstance(guarantee, Mapping):
        errors.append("certification.guarantee")
    else:
        expected_accept = bool(
            guarantee.get("supported_f") is True
            and guarantee.get("valid_evidence") is True
            and guarantee.get("accept_cert") is True
        )
        if certificate.get("accepted") is not expected_accept:
            errors.append("certification.acceptance_conjunction")
    return {"valid": not errors, "errors": errors, "expected_bindings": expected}


__all__ = ["PRODUCTION_CERTIFICATE_SCHEMA_VERSION", "certify_production_candidate", "verify_production_certificate"]
