"""Stable public API backed only by the canonical production pipeline."""

from __future__ import annotations

from typing import Any, Mapping

from ..annotation import validate_oracle_evidence
from ..contracts import CONTRACT_SCHEMA_VERSION, contract_sha256, requirement_contract, validate_requirement_contract
from ..core.canonical_ir import CANONICAL_OBSERVATION_SCHEMA_VERSION, build_canonical_observation, validate_canonical_observation
from ..core.pipeline import PRODUCTION_CERTIFICATE_SCHEMA_VERSION, certify_production_candidate, verify_production_certificate
from ..native_obligations import SUPPORTED_OBLIGATIONS
from ..tamarin_attestation import TAMARIN_ATTESTATION_SCHEMA_VERSION, build_tamarin_frontend_attestation, validate_tamarin_frontend_attestation

NATIVE_CERTIFICATION_API_VERSION = PRODUCTION_CERTIFICATE_SCHEMA_VERSION


def certify_native_candidate(
    *, requirement_text: str, contract: Mapping[str, Any], source: str,
    tamarin_attestation: Mapping[str, Any] | None,
    verifier_results: Mapping[str, Any] | None = None,
    oracle_evidence: Mapping[str, Any] | None = None,
    source_path: str | None = None, allowed_root: str | None = None,
    expected_source_sha256: str | None = None,
    require_candidate_blind: bool = True,
) -> dict[str, Any]:
    return certify_production_candidate(
        requirement_text=requirement_text, contract=contract, source=source,
        tamarin_attestation=tamarin_attestation, verifier_results=verifier_results,
        oracle_evidence=oracle_evidence, source_path=source_path, allowed_root=allowed_root,
        expected_source_sha256=expected_source_sha256,
        require_candidate_blind=require_candidate_blind,
    )


def verify_native_certification(
    certification: Mapping[str, Any], *, requirement_text: str,
    contract: Mapping[str, Any], source: str,
) -> dict[str, Any]:
    return verify_production_certificate(
        certification, requirement_text=requirement_text, contract=contract, source=source,
    )


__all__ = [
    "CANONICAL_OBSERVATION_SCHEMA_VERSION", "CONTRACT_SCHEMA_VERSION",
    "NATIVE_CERTIFICATION_API_VERSION", "PRODUCTION_CERTIFICATE_SCHEMA_VERSION",
    "SUPPORTED_OBLIGATIONS", "TAMARIN_ATTESTATION_SCHEMA_VERSION",
    "build_canonical_observation", "build_tamarin_frontend_attestation",
    "certify_native_candidate", "contract_sha256", "requirement_contract",
    "validate_canonical_observation", "validate_oracle_evidence",
    "validate_requirement_contract", "validate_tamarin_frontend_attestation",
    "verify_native_certification",
]
