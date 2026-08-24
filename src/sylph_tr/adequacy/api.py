"""Stable production boundary for Paper-A native Tamarin certification.

New production callers should import from this module.  The package root
remains a compatibility aggregator for the development artifact, while
``legacy`` and ``research`` make non-production dependencies explicit.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256, text_sha256

from .annotation import validate_oracle_evidence
from .contracts import (
    CONTRACT_SCHEMA_VERSION,
    contract_sha256,
    requirement_contract,
    validate_requirement_contract,
)
from .gate import build_native_fragment_adequacy_gate
from .native_frontend import NATIVE_FRAGMENT_OBSERVATION_VERSION, observe_native_fragment
from .native_obligations import (
    NATIVE_OBLIGATION_CERTIFICATE_VERSION,
    SUPPORTED_OBLIGATIONS,
    assess_native_fragment_adequacy,
)
from .tamarin_attestation import (
    TAMARIN_ATTESTATION_SCHEMA_VERSION,
    build_tamarin_frontend_attestation,
    validate_tamarin_frontend_attestation,
)


NATIVE_CERTIFICATION_API_VERSION = "sylph-tr.paper-a-native-certification/1.0"


def _finish(record: dict[str, Any]) -> dict[str, Any]:
    payload = deepcopy(record)
    payload.pop("certification_sha256", None)
    payload["certification_sha256"] = canonical_sha256(payload)
    return payload


def certify_native_candidate(
    *,
    requirement_text: str,
    contract: Mapping[str, Any],
    source: str,
    tamarin_attestation: Mapping[str, Any] | None,
    verifier_results: Mapping[str, Any] | None = None,
    source_path: str | None = None,
    allowed_root: str | None = None,
    expected_source_sha256: str | None = None,
    require_candidate_blind: bool = True,
) -> dict[str, Any]:
    """Run the fail-closed Paper-A production path for one native candidate.

    The external requirement is supplied separately so a contract cannot be
    replayed for different requirement bytes.  Missing Tamarin attestation,
    unsupported syntax, unknown evidence, and unverified oracle independence
    are never accepted.
    """

    requirement_hash = text_sha256(requirement_text)
    source_hash = text_sha256(source)
    contract_validation = validate_requirement_contract(contract)
    requirement_bound = bool(
        contract.get("requirement_text") == requirement_text
        and contract.get("requirement_sha256") == requirement_hash
    )
    independent = bool(contract_validation.get("oracle_independence_verified") is True)

    if not requirement_bound:
        return _finish(
            {
                "schema_version": NATIVE_CERTIFICATION_API_VERSION,
                "decision": "provenance_error",
                "accepted": False,
                "requirement_sha256": requirement_hash,
                "candidate_source_sha256": source_hash,
                "contract_sha256": contract_sha256(contract),
                "gate": None,
                "diagnostics": [
                    {
                        "code": "certification.requirement_contract_mismatch",
                        "path": "contract.requirement_sha256",
                        "actual": contract.get("requirement_sha256"),
                        "expected": requirement_hash,
                        "semantic_impact": "The independent contract is not bound to the supplied external requirement.",
                        "category": "provenance_error",
                    }
                ],
            }
        )

    gate = build_native_fragment_adequacy_gate(
        source=source,
        contract=contract,
        verifier_results=verifier_results,
        source_path=source_path,
        allowed_root=allowed_root,
        expected_source_sha256=expected_source_sha256,
        tamarin_attestation=tamarin_attestation,
    )
    decision = str(gate.get("verdict", "unknown"))
    diagnostics: list[dict[str, Any]] = []
    if require_candidate_blind and not independent:
        decision = "unknown"
        diagnostics.append(
            {
                "code": "certification.candidate_independence_unverified",
                "path": "contract.oracle_provenance",
                "actual": contract.get("oracle_provenance"),
                "expected": "hash-bound candidate-blind dual annotation and adjudication",
                "semantic_impact": "A candidate-visible oracle may reproduce correlated model-property drift.",
                "category": "unknown",
            }
        )

    return _finish(
        {
            "schema_version": NATIVE_CERTIFICATION_API_VERSION,
            "decision": decision,
            "accepted": bool(decision == "pass" and gate.get("passed") is True),
            "requirement_sha256": requirement_hash,
            "candidate_source_sha256": source_hash,
            "contract_sha256": contract_sha256(contract),
            "candidate_independence_required": bool(require_candidate_blind),
            "candidate_independence_verified": independent,
            "gate": deepcopy(gate),
            "diagnostics": diagnostics,
        }
    )


def verify_native_certification(
    certification: Mapping[str, Any],
    *,
    requirement_text: str,
    contract: Mapping[str, Any],
    source: str,
) -> dict[str, Any]:
    """Verify the wrapper hash and the three external artifact bindings."""

    errors: list[str] = []
    if certification.get("schema_version") != NATIVE_CERTIFICATION_API_VERSION:
        errors.append("certification.schema_version")
    reported_hash = certification.get("certification_sha256")
    payload = dict(certification)
    payload.pop("certification_sha256", None)
    if reported_hash != canonical_sha256(payload):
        errors.append("certification.sha256")
    expected = {
        "requirement_sha256": text_sha256(requirement_text),
        "candidate_source_sha256": text_sha256(source),
        "contract_sha256": contract_sha256(contract),
    }
    for field, value in expected.items():
        if certification.get(field) != value:
            errors.append(f"certification.{field}")
    return {"valid": not errors, "errors": errors, "expected_bindings": expected}


__all__ = [
    "CONTRACT_SCHEMA_VERSION",
    "NATIVE_CERTIFICATION_API_VERSION",
    "NATIVE_FRAGMENT_OBSERVATION_VERSION",
    "NATIVE_OBLIGATION_CERTIFICATE_VERSION",
    "SUPPORTED_OBLIGATIONS",
    "TAMARIN_ATTESTATION_SCHEMA_VERSION",
    "assess_native_fragment_adequacy",
    "build_native_fragment_adequacy_gate",
    "build_tamarin_frontend_attestation",
    "certify_native_candidate",
    "contract_sha256",
    "observe_native_fragment",
    "requirement_contract",
    "validate_oracle_evidence",
    "validate_requirement_contract",
    "validate_tamarin_frontend_attestation",
    "verify_native_certification",
]
