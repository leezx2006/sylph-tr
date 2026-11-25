"""Independent candidate-bound fidelity credentials; reviewer judgment remains trusted."""
from __future__ import annotations
import base64
import hashlib
import json
from typing import Any, Mapping
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from sylph_tr.hashing import canonical_sha256

SEMANTIC_FIDELITY_REPORT_VERSION = "sylph-tr.semantic-action-fidelity-evidence/1.0"

SEMANTIC_FIDELITY_SIGNATURE_ALGORITHM = "ed25519"

REQUIRED_SEMANTIC_FIDELITY_CHECKS = (
    "roles_and_trust_preserved",
    "message_flow_preserved",
    "cryptographic_bindings_preserved",
    "state_lifecycle_preserved",
    "security_intent_preserved",
    "threat_model_and_abstractions_recorded",
)

def _canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")

def _load_private_key(value: str | bytes) -> Ed25519PrivateKey:
    raw = value.encode("utf-8") if isinstance(value, str) else value
    key = serialization.load_pem_private_key(raw, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("semantic-action fidelity signing key must be Ed25519")
    return key

def _load_public_key(value: str | bytes) -> Ed25519PublicKey:
    raw = value.encode("utf-8") if isinstance(value, str) else value
    key = serialization.load_pem_public_key(raw)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("semantic-action fidelity trust key must be Ed25519")
    return key

def _key_id(public_key: Ed25519PublicKey) -> str:
    raw = public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return "ed25519:" + hashlib.sha256(raw).hexdigest()

def semantic_action_fidelity_binding(projection: Mapping[str, Any]) -> dict[str, str]:
    typed_ir = projection["typed_action_ir"]
    compiled = projection["compiled_protocol"]
    return {
        "requirement_sha256": str(typed_ir["requirement_sha256"]),
        "semantic_action_plan_sha256": str(typed_ir["semantic_action_plan_sha256"]),
        "typed_action_ir_sha256": str(typed_ir["typed_action_ir_sha256"]),
        "model_sha256": str(compiled["model_sha256"]),
    }

def make_semantic_action_fidelity_evidence(
    binding: Mapping[str, str],
    *,
    checks: Mapping[str, bool],
    evaluator: str,
    signing_private_key: str | bytes,
    evaluation_report_sha256: str,
) -> dict[str, Any]:
    if not evaluator.strip():
        raise ValueError("evaluator must be non-empty")
    if len(evaluation_report_sha256) != 64 or any(ch not in "0123456789abcdef" for ch in evaluation_report_sha256):
        raise ValueError("evaluation_report_sha256 must be a lowercase SHA-256 digest")
    private_key = _load_private_key(signing_private_key)
    body = {
        "schema_version": SEMANTIC_FIDELITY_REPORT_VERSION,
        "signature_algorithm": SEMANTIC_FIDELITY_SIGNATURE_ALGORITHM,
        **{name: str(binding.get(name, "")) for name in (
            "requirement_sha256",
            "semantic_action_plan_sha256",
            "typed_action_ir_sha256",
            "model_sha256",
        )},
        **{name: str(binding[name]) for name in ("document_contract_sha256", "source_sha256") if name in binding},
        "evaluator": evaluator,
        "evaluator_key_id": _key_id(private_key.public_key()),
        "evaluation_report_sha256": evaluation_report_sha256,
        "checks": {str(name): value is True for name, value in checks.items()},
    }
    return {
        **body,
        "signature": base64.b64encode(private_key.sign(_canonical_bytes(body))).decode("ascii"),
        "evidence_sha256": canonical_sha256(body),
    }

def validate_semantic_action_fidelity_evidence(
    evidence: Mapping[str, Any] | None,
    *,
    binding: Mapping[str, str],
    trusted_evaluators: Mapping[str, str | bytes] | None,
) -> dict[str, Any]:
    violations: list[dict[str, Any]] = []
    if not isinstance(evidence, Mapping):
        return {
            "passed": False,
            "status": "missing",
            "violations": [{"code": "fidelity.missing", "message": "signed semantic-fidelity evidence is required"}],
        }
    body = {key: value for key, value in evidence.items() if key not in {"signature", "evidence_sha256"}}
    if evidence.get("schema_version") != SEMANTIC_FIDELITY_REPORT_VERSION:
        violations.append({"code": "fidelity.schema"})
    if evidence.get("signature_algorithm") != SEMANTIC_FIDELITY_SIGNATURE_ALGORITHM:
        violations.append({"code": "fidelity.signature_algorithm"})
    for field, expected in binding.items():
        if evidence.get(field) != expected:
            violations.append({"code": "fidelity.binding", "field": field, "expected": expected, "actual": evidence.get(field)})
    if evidence.get("evidence_sha256") != canonical_sha256(body):
        violations.append({"code": "fidelity.digest"})
    evaluator = evidence.get("evaluator")
    public_key_value = trusted_evaluators.get(evaluator) if isinstance(evaluator, str) and trusted_evaluators else None
    if public_key_value is None:
        violations.append({"code": "fidelity.untrusted_evaluator", "evaluator": evaluator})
    else:
        try:
            public_key = _load_public_key(public_key_value)
            if evidence.get("evaluator_key_id") != _key_id(public_key):
                violations.append({"code": "fidelity.evaluator_key_binding"})
            signature = base64.b64decode(str(evidence.get("signature", "")), validate=True)
            public_key.verify(signature, _canonical_bytes(body))
        except (InvalidSignature, ValueError, TypeError):
            violations.append({"code": "fidelity.signature"})
    report_hash = evidence.get("evaluation_report_sha256")
    if not isinstance(report_hash, str) or len(report_hash) != 64:
        violations.append({"code": "fidelity.report_hash", "message": "evaluation report hash is required"})
    checks = evidence.get("checks")
    if not isinstance(checks, Mapping):
        checks = {}
        violations.append({"code": "fidelity.checks"})
    missing = sorted(set(REQUIRED_SEMANTIC_FIDELITY_CHECKS) - set(checks))
    failed = sorted(name for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS if checks.get(name) is not True)
    extras = sorted(set(checks) - set(REQUIRED_SEMANTIC_FIDELITY_CHECKS))
    if missing:
        violations.append({"code": "fidelity.missing_checks", "checks": missing})
    if failed:
        violations.append({"code": "fidelity.failed_checks", "checks": failed})
    if extras:
        violations.append({"code": "fidelity.extra_checks", "checks": extras})
    return {
        "passed": not violations,
        "status": "passed" if not violations else "failed",
        "violations": violations,
        "evidence": dict(evidence),
        "trust_boundary": "the allowlisted evaluator and its report remain in the semantic-fidelity TCB",
    }
