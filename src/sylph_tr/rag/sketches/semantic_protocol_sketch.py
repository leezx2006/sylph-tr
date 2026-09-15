"""Composable typed semantic decisions over every signed v2 protocol family.

The LLM may choose only declared semantic values and variation operators.  It
never supplies Tamarin, rules, lemmas, file paths, or patches.  The host maps
an admitted decision to a reviewed model variant, derives obligations, and
requires fresh Rule-Seal and Tamarin evidence.  Known insecure profiles are
admitted only in an explicitly isolated benchmark mode.
"""

from __future__ import annotations

import copy
import base64
import hashlib
import json
import re
from pathlib import Path
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.repair_patch import replay_exact_replacements


CATALOG_VERSION = "sylph-tr.semantic-sketch-catalog/3.1"
DECISION_VERSION = "sylph-tr.semantic-decision-ast/3.1"
SELECTION_VERSION = "sylph-tr.semantic-decision-selection/3.1"
VALIDATION_VERSION = "sylph-tr.semantic-decision-validation/3.1"
ELABORATION_VERSION = "sylph-tr.semantic-decision-elaboration/3.1"
TYPED_IR_VERSION = "sylph-tr.semantic-imported-tamarin-ir/3.1"
PROOF_AUTHORITY = "none_until_real_rule_seal_and_tamarin_reverification"

_ROOT = Path(__file__).resolve().parents[4]
_CATALOG_PATH = _ROOT / "knowledge_base" / "semantic_sketches-v3" / "catalog.json"
_RAG_GOVERNANCE_PATH = _ROOT / "knowledge_base" / "semantic_sketches-v3" / "rag-governance.json"
_MIGRATION_CERTIFICATE_PATH = _ROOT / "knowledge_base" / "semantic_sketches-v3" / "migration-certificate.json"
_TRUSTED_RELEASE_KEYS_PATH = _ROOT / "knowledge_base" / "verified_sketches-v2" / "trusted-release-keys.json"
_V2_FAMILIES = _ROOT / "knowledge_base" / "verified_sketches-v2" / "families"
_THEORY_RE = re.compile(r"(?m)^\s*theory\s+([A-Za-z0-9_]+)\b")
_IDENTIFIER_RE = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,79}\Z")

_TOP_LEVEL_FIELDS = {
    "schema_version",
    "pilot_id",
    "artifact_id",
    "intent",
    "message_fields",
    "authenticated_bindings",
    "transcript_components",
    "key_confirmation",
    "state_lifecycle",
    "compromise_policy",
    "security_contract",
    "semantic_choices",
    "active_diagnostic_id",
    "variation_operators",
}
_SELECTION_FIELDS = {
    "schema_version",
    "pilot_id",
    "artifact_id",
    "intent",
    "semantic_choices",
    "active_diagnostic_id",
    "variation_operators",
}
_FORBIDDEN_KEY_FRAGMENTS = (
    "tamarin",
    "spthy",
    "lemma",
    "rule_source",
    "raw_code",
    "model_path",
    "patch_text",
)


class SemanticSketchError(ValueError):
    """Raised when a semantic decision or evidence binding fails closed."""


def _read_json(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SemanticSketchError(f"cannot load semantic sketch evidence {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise SemanticSketchError(f"semantic sketch evidence is not an object: {path}")
    return value


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _sha256_path(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError as exc:
        raise SemanticSketchError(f"cannot hash semantic v3 evidence {path}") from exc


def _canonical_bytes(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _repair_patch_set_sha256() -> tuple[str, int]:
    patch_root = _CATALOG_PATH.parent / "repair-patches"
    rows = [
        {
            "path": str(path.relative_to(_ROOT)).replace("\\", "/"),
            "sha256": _sha256_path(path),
        }
        for path in sorted(patch_root.rglob("*.json"))
    ]
    return hashlib.sha256(_canonical_bytes({"patches": rows})).hexdigest(), len(rows)


def _verify_migration_certificate() -> None:
    certificate = _read_json(_MIGRATION_CERTIFICATE_PATH)
    if (
        certificate.get("schema_version") != "sylph-tr.semantic-v3-migration-certificate/1.0"
        or certificate.get("status") != "signed_template_migration"
    ):
        raise SemanticSketchError("semantic v3 migration certificate has invalid status")
    signature = certificate.get("signature")
    if not isinstance(signature, Mapping) or signature.get("algorithm") != "ed25519":
        raise SemanticSketchError("semantic v3 migration certificate has no Ed25519 signature")
    trusted = _read_json(_TRUSTED_RELEASE_KEYS_PATH).get("keys")
    if not isinstance(trusted, Mapping):
        raise SemanticSketchError("trusted release key registry is malformed")
    public_b64 = trusted.get(str(signature.get("key_id", "")))
    if not isinstance(public_b64, str):
        raise SemanticSketchError("semantic v3 migration signer is not trusted")
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_b64, validate=True))
        unsigned = {name: value for name, value in certificate.items() if name != "signature"}
        key.verify(
            base64.b64decode(str(signature.get("value", "")), validate=True),
            _canonical_bytes(unsigned),
        )
    except Exception as exc:
        raise SemanticSketchError("semantic v3 migration signature verification failed") from exc
    bindings = certificate.get("bindings")
    if not isinstance(bindings, Mapping):
        raise SemanticSketchError("semantic v3 migration certificate has no bindings")
    paths = {
        "catalog_sha256": _CATALOG_PATH,
        "profiles_sha256": _CATALOG_PATH.parent / "profiles.json",
        "audit_sha256": _CATALOG_PATH.parent / "AUDIT.json",
        "blind_splits_sha256": _CATALOG_PATH.parent / "blind-splits.json",
        "blind_oracle_sha256": _CATALOG_PATH.parent / "blind-oracle.json",
        "rag_governance_sha256": _RAG_GOVERNANCE_PATH,
        "semantic_compiler_sha256": Path(__file__).resolve(),
        "repair_replayer_sha256": _ROOT / "src" / "sylph_tr" / "verification" / "repair_patch.py",
        "catalog_builder_sha256": _ROOT / "tools" / "generation" / "build_semantic_sketch_v3_catalog.py",
        "audit_tool_sha256": _ROOT / "tools" / "generation" / "audit_semantic_sketches_v3.py",
    }
    for name, path in paths.items():
        if bindings.get(name) != _sha256_path(path):
            raise SemanticSketchError(f"semantic v3 migration binding mismatch: {name}")
    patch_set_sha, patch_count = _repair_patch_set_sha256()
    if bindings.get("repair_patch_set_sha256") != patch_set_sha:
        raise SemanticSketchError("semantic v3 repair patch set binding mismatch")
    coverage = certificate.get("coverage")
    if not isinstance(coverage, Mapping) or coverage.get("repair_patch_count") != patch_count:
        raise SemanticSketchError("semantic v3 migration coverage is malformed")


def _catalog() -> dict[str, Any]:
    _verify_migration_certificate()
    value = _read_json(_CATALOG_PATH)
    if value.get("schema_version") != CATALOG_VERSION:
        raise SemanticSketchError("unsupported semantic sketch catalog")
    if value.get("authority") != "semantic_design_evidence_only_fresh_tamarin_required":
        raise SemanticSketchError("semantic catalog overstates its proof authority")
    pilots = value.get("pilots")
    if not isinstance(pilots, list) or len(pilots) != 15:
        raise SemanticSketchError("v3 catalog must cover exactly fifteen signed families")
    from sylph_tr.rag.sketches.certified_protocol_sketch import list_certified_protocol_sketches

    signed = {str(row["source_family_id"]) for row in list_certified_protocol_sketches()}
    semantic = {str(row.get("family_id")) for row in pilots if isinstance(row, Mapping)}
    if signed != semantic:
        raise SemanticSketchError("v3 catalog does not exactly cover the signed v2 LLM catalog")
    for row in pilots:
        if not isinstance(row, Mapping):
            raise SemanticSketchError("malformed semantic profile")
        family_dir = _V2_FAMILIES / str(row["family_id"])
        bindings = row.get("evidence_bindings")
        if not isinstance(bindings, Mapping):
            raise SemanticSketchError("semantic profile has no evidence bindings")
        evidence = {
            "certificate_sha256": family_dir / "certificate.json",
            "requirement_ast_sha256": family_dir / "requirement-ast.json",
            "threat_model_sha256": family_dir / "threat-model.json",
            "property_ast_sha256": family_dir / "property-ast.json",
            "correct_model_sha256": family_dir / "correct" / "model.spthy",
            "correct_ir_sha256": family_dir / "correct" / "protocol-ir.json",
        }
        for name, path in evidence.items():
            try:
                actual = hashlib.sha256(path.read_bytes()).hexdigest()
            except OSError as exc:
                raise SemanticSketchError(f"cannot hash bound v3 evidence: {path}") from exc
            if bindings.get(name) != actual:
                raise SemanticSketchError(f"v3 evidence binding mismatch: {row['family_id']}/{name}")
    return value


def _rag_governance() -> dict[str, Any]:
    value = _read_json(_RAG_GOVERNANCE_PATH)
    if (
        value.get("schema_version") != "sylph-tr.semantic-v3-rag-governance/1.0"
        or value.get("default_policy") != "deny_unless_public_projection"
        or value.get("fail_closed") is not True
        or value.get("required_isolation_unit") != "protocol_family"
    ):
        raise SemanticSketchError("semantic v3 RAG governance is not fail-closed")
    return value


def list_semantic_protocol_sketches(*, public_only: bool = True) -> list[dict[str, Any]]:
    """Return all v3 profiles, excluding benchmark oracle data by default."""

    catalog = _catalog()
    rows: list[dict[str, Any]] = []
    private = set(catalog["rag_views"]["benchmark_private"])
    for raw in catalog["pilots"]:
        if not isinstance(raw, Mapping):
            raise SemanticSketchError("malformed semantic pilot")
        row = copy.deepcopy(dict(raw))
        if public_only:
            for key in private:
                row.pop(key, None)
            row["retrieval_scope"] = "public_generation"
            row["benchmark_private_fields_removed"] = sorted(private)
        else:
            row["retrieval_scope"] = "host_benchmark_private"
        row["sketch_sha256"] = canonical_sha256(row)
        rows.append(row)
    return sorted(rows, key=lambda item: str(item["pilot_id"]))


def get_semantic_protocol_sketch(pilot_id: str, *, public_only: bool = True) -> dict[str, Any]:
    for row in list_semantic_protocol_sketches(public_only=public_only):
        if row["pilot_id"] == pilot_id:
            return row
    raise SemanticSketchError(f"unknown semantic protocol pilot: {pilot_id}")


def semantic_decision_contract(pilot_id: str) -> dict[str, Any]:
    pilot = get_semantic_protocol_sketch(pilot_id, public_only=True)
    holes = pilot["decision_holes"]
    known_fields = sorted(pilot["field_producers"])
    message_properties = {
        name: {
            "type": "array",
            "items": {"type": "string", "enum": known_fields},
        }
        for name in pilot["message_fields"]
    }
    binding_properties = {
        name: {
            "type": "array",
            "items": {"type": "string", "enum": known_fields},
        }
        for name in pilot["authenticated_bindings"]
    }
    state = pilot["state_lifecycle"]
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": f"Semantic Decision AST for {pilot_id}",
        "type": "object",
        "additionalProperties": False,
        "required": sorted(_TOP_LEVEL_FIELDS),
        "properties": {
            "schema_version": {"const": DECISION_VERSION},
            "pilot_id": {"const": pilot_id},
            "artifact_id": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_]{0,79}$"},
            "intent": {"enum": ["generation", "attack_evaluation", "repair"]},
            "message_fields": {
                "type": "object",
                "additionalProperties": False,
                "required": sorted(message_properties),
                "properties": message_properties,
            },
            "authenticated_bindings": {
                "type": "object",
                "additionalProperties": False,
                "required": sorted(binding_properties),
                "properties": binding_properties,
            },
            "transcript_components": {"type": "array", "items": {"type": "string"}},
            "key_confirmation": {"type": "string"},
            "state_lifecycle": {
                "type": "object",
                "additionalProperties": False,
                "required": ["owner_fields", "session_fields", "epoch_fields", "linear", "terminal_state"],
                "properties": {
                    "owner_fields": {"type": "array", "items": {"type": "string", "enum": known_fields}},
                    "session_fields": {"type": "array", "items": {"type": "string", "enum": known_fields}},
                    "epoch_fields": {"type": "array", "items": {"type": "string", "enum": known_fields}},
                    "linear": {"type": "boolean"},
                    "terminal_state": {"type": "string", "enum": [state["terminal_state"]]},
                },
            },
            "compromise_policy": {"type": "string"},
            "security_contract": {"type": "array", "items": {"type": "string"}},
            "semantic_choices": {
                "type": "object",
                "additionalProperties": False,
                "required": sorted(str(hole["id"]) for hole in holes),
                "properties": {
                    str(hole["id"]): {"enum": list(hole["values"])}
                    for hole in holes
                },
            },
            "active_diagnostic_id": {"type": ["string", "null"]},
            "variation_operators": {"type": "array", "items": {"type": "string"}, "maxItems": 1},
        },
    }


def semantic_selection_contract(pilot_id: str) -> dict[str, Any]:
    """Return the only schema an LLM needs to fill; the host owns frozen semantics."""

    pilot = get_semantic_protocol_sketch(pilot_id, public_only=True)
    holes = pilot["decision_holes"]
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": f"Semantic Decision Selection for {pilot_id}",
        "type": "object",
        "additionalProperties": False,
        "required": sorted(_SELECTION_FIELDS),
        "properties": {
            "schema_version": {"const": SELECTION_VERSION},
            "pilot_id": {"const": pilot_id},
            "artifact_id": {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_]{0,79}$"},
            "intent": {"const": "generation"},
            "semantic_choices": {
                "type": "object",
                "additionalProperties": False,
                "required": sorted(str(hole["id"]) for hole in holes),
                "properties": {
                    str(hole["id"]): {"enum": list(hole["values"])}
                    for hole in holes
                },
            },
            "active_diagnostic_id": {"const": None},
            "variation_operators": {
                "type": "array",
                "items": {"const": "select_reviewed_secure_profile"},
                "maxItems": 1,
            },
        },
    }


def elaborate_semantic_selection(selection: Mapping[str, Any]) -> dict[str, Any]:
    """Fill host-owned skeleton fields around an untrusted LLM decision vector."""

    if not isinstance(selection, Mapping):
        raise SemanticSketchError("semantic selection must be an object")
    extras = sorted(set(selection) - _SELECTION_FIELDS)
    missing = sorted(_SELECTION_FIELDS - set(selection))
    if extras or missing:
        raise SemanticSketchError(f"semantic selection fields mismatch; missing={missing}, extra={extras}")
    forbidden = _find_forbidden_key(selection)
    if forbidden:
        raise SemanticSketchError(f"LLM-owned raw verifier/code authority is forbidden at {forbidden}")
    if selection.get("schema_version") != SELECTION_VERSION:
        raise SemanticSketchError("unsupported semantic selection schema")
    pilot_id = selection.get("pilot_id")
    artifact_id = selection.get("artifact_id")
    if not isinstance(pilot_id, str):
        raise SemanticSketchError("semantic selection pilot_id must be a string")
    if not isinstance(artifact_id, str) or _IDENTIFIER_RE.fullmatch(artifact_id) is None:
        raise SemanticSketchError("semantic selection artifact_id is invalid")
    if selection.get("intent") != "generation" or selection.get("active_diagnostic_id") is not None:
        raise SemanticSketchError("LLM semantic selections are generation-only and cannot activate diagnostics")
    decision = default_semantic_decision(pilot_id, artifact_id=artifact_id)
    decision["semantic_choices"] = copy.deepcopy(selection.get("semantic_choices"))
    decision["variation_operators"] = copy.deepcopy(selection.get("variation_operators"))
    validate_semantic_decision(decision)
    return decision


def default_semantic_selection(
    pilot_id: str,
    *,
    artifact_id: str | None = None,
) -> dict[str, Any]:
    """Build the secure host reference selection used by tests and deterministic baselines."""

    decision = default_semantic_decision(pilot_id, artifact_id=artifact_id)
    return {
        "schema_version": SELECTION_VERSION,
        "pilot_id": pilot_id,
        "artifact_id": decision["artifact_id"],
        "intent": "generation",
        "semantic_choices": copy.deepcopy(decision["semantic_choices"]),
        "active_diagnostic_id": None,
        "variation_operators": ["select_reviewed_secure_profile"],
    }


def default_semantic_decision(
    pilot_id: str,
    *,
    intent: str = "generation",
    artifact_id: str | None = None,
    diagnostic_id: str | None = None,
) -> dict[str, Any]:
    """Construct an explicit decision AST for a secure, attack, or repaired profile."""

    pilot = get_semantic_protocol_sketch(pilot_id, public_only=False)
    if intent not in {"generation", "attack_evaluation", "repair"}:
        raise SemanticSketchError(f"unsupported semantic intent: {intent}")
    holes = pilot["decision_holes"]
    diagnostics = pilot.get("diagnostic_profiles", [])
    if not isinstance(diagnostics, list) or not diagnostics:
        raise SemanticSketchError(f"semantic profile has no evidence-backed diagnostic: {pilot_id}")
    active = None
    if intent in {"attack_evaluation", "repair"}:
        wanted = diagnostic_id or str(diagnostics[0]["diagnostic_id"])
        active = next((row for row in diagnostics if row.get("diagnostic_id") == wanted), None)
        if active is None:
            raise SemanticSketchError(f"unknown evidence-backed diagnostic: {pilot_id}/{wanted}")
    elif diagnostic_id is not None:
        raise SemanticSketchError("generation intent cannot select a diagnostic profile")
    choices = {str(hole["id"]): hole["secure_value"] for hole in holes}
    if intent == "attack_evaluation" and active is not None:
        choices[str(active["decision_id"])] = active["fault_value"]
    fields = copy.deepcopy(pilot["message_fields"])
    bindings = copy.deepcopy(pilot["authenticated_bindings"])
    if intent == "attack_evaluation" and pilot["family_id"] == "needham-schroeder-lowe":
        fields["m2"].remove("responder_identity")
        bindings["m2_encryption"].remove("responder_identity")
    if intent == "attack_evaluation" and pilot["family_id"] == "mls-group-rekey" and active and active["decision_id"] == "removed_member_update_policy":
        fields["removed_member_update"] = ["encrypted_update_removed"]
    operator: list[str] = []
    if intent == "attack_evaluation" and active is not None:
        operator = [str(active["mutation_operator"])]
    elif intent == "repair" and active is not None:
        operator = [str(active["repair_operator"])]
    decision = {
        "schema_version": DECISION_VERSION,
        "pilot_id": pilot_id,
        "artifact_id": artifact_id or ("Semantic_" + pilot_id.split("/", 1)[0].replace("-", "_") + "_v3"),
        "intent": intent,
        "message_fields": fields,
        "authenticated_bindings": bindings,
        "transcript_components": copy.deepcopy(pilot["transcript_components"]),
        "key_confirmation": pilot["key_confirmation"],
        "state_lifecycle": copy.deepcopy(pilot["state_lifecycle"]),
        "compromise_policy": pilot["compromise_policy"],
        "security_contract": copy.deepcopy(pilot["security_contract"]),
        "semantic_choices": choices,
        "active_diagnostic_id": active["diagnostic_id"] if active is not None else None,
        "variation_operators": operator,
    }
    decision["decision_sha256"] = canonical_sha256(decision)
    decision.pop("decision_sha256")
    return decision


def _find_forbidden_key(value: Any, path: tuple[str, ...] = ()) -> str | None:
    if isinstance(value, Mapping):
        for key, nested in value.items():
            lowered = str(key).lower()
            if any(fragment in lowered for fragment in _FORBIDDEN_KEY_FRAGMENTS):
                return ".".join((*path, str(key)))
            found = _find_forbidden_key(nested, (*path, str(key)))
            if found:
                return found
    elif isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        for index, nested in enumerate(value):
            found = _find_forbidden_key(nested, (*path, str(index)))
            if found:
                return found
    return None


def _same(actual: Any, expected: Any, constraint_id: str, violations: list[dict[str, Any]]) -> None:
    if actual != expected:
        violations.append({
            "constraint_id": constraint_id,
            "class": "security_contract",
            "expected": expected,
            "actual": actual,
        })


def validate_semantic_decision(
    decision: Mapping[str, Any],
    *,
    benchmark_mode: bool = False,
) -> dict[str, Any]:
    """Validate structure, provenance, contracts, and isolated attack admission."""

    if not isinstance(decision, Mapping):
        raise SemanticSketchError("semantic decision must be an object")
    extras = sorted(set(decision) - _TOP_LEVEL_FIELDS)
    missing = sorted(_TOP_LEVEL_FIELDS - set(decision))
    if extras or missing:
        raise SemanticSketchError(f"semantic decision fields mismatch; missing={missing}, extra={extras}")
    forbidden = _find_forbidden_key(decision)
    if forbidden:
        raise SemanticSketchError(f"LLM-owned raw verifier/code authority is forbidden at {forbidden}")
    if decision.get("schema_version") != DECISION_VERSION:
        raise SemanticSketchError("unsupported semantic decision schema")
    pilot_id = decision.get("pilot_id")
    if not isinstance(pilot_id, str):
        raise SemanticSketchError("pilot_id must be a string")
    pilot = get_semantic_protocol_sketch(pilot_id, public_only=False)
    artifact_id = decision.get("artifact_id")
    if not isinstance(artifact_id, str) or _IDENTIFIER_RE.fullmatch(artifact_id) is None:
        raise SemanticSketchError("artifact_id is not a bounded Tamarin identifier")
    intent = decision.get("intent")
    if intent not in {"generation", "attack_evaluation", "repair"}:
        raise SemanticSketchError("invalid semantic decision intent")
    choices = decision.get("semantic_choices")
    holes = pilot.get("decision_holes")
    if not isinstance(choices, Mapping) or not isinstance(holes, list):
        raise SemanticSketchError("semantic_choices must be an object over declared decision holes")
    hole_by_id = {str(hole["id"]): hole for hole in holes if isinstance(hole, Mapping)}
    if set(choices) != set(hole_by_id):
        raise SemanticSketchError("semantic_choices must cover every declared decision exactly once")
    for decision_id, value in choices.items():
        if value not in hole_by_id[str(decision_id)].get("values", []):
            raise SemanticSketchError(f"semantic choice is outside the declared typed hole: {decision_id}")
    diagnostics = pilot.get("diagnostic_profiles")
    if not isinstance(diagnostics, list):
        raise SemanticSketchError("semantic profile diagnostics are malformed")
    diagnostic_by_id = {str(row["diagnostic_id"]): row for row in diagnostics if isinstance(row, Mapping)}
    active_diagnostic_id = decision.get("active_diagnostic_id")
    if active_diagnostic_id is not None and (
        not isinstance(active_diagnostic_id, str) or active_diagnostic_id not in diagnostic_by_id
    ):
        raise SemanticSketchError("active_diagnostic_id is not evidence-backed for this family")
    active = diagnostic_by_id.get(str(active_diagnostic_id)) if active_diagnostic_id is not None else None
    operators = decision.get("variation_operators")
    if not isinstance(operators, list) or len(operators) > 1 or len(operators) != len(set(operators)):
        raise SemanticSketchError("variation_operators must be a unique list of at most one operator")

    violations: list[dict[str, Any]] = []
    for key in (
        "message_fields",
        "authenticated_bindings",
        "transcript_components",
        "key_confirmation",
        "state_lifecycle",
        "compromise_policy",
        "security_contract",
    ):
        _same(decision.get(key), pilot[key], f"{pilot_id}.{key}.frozen_semantics", violations)

    message_fields = decision.get("message_fields")
    bindings = decision.get("authenticated_bindings")
    transcript = decision.get("transcript_components")
    if not isinstance(message_fields, Mapping) or not all(isinstance(v, list) for v in message_fields.values()):
        raise SemanticSketchError("message_fields must map message ids to field lists")
    if not isinstance(bindings, Mapping) or not all(isinstance(v, list) for v in bindings.values()):
        raise SemanticSketchError("authenticated_bindings must map evidence ids to field lists")
    if not isinstance(transcript, list):
        raise SemanticSketchError("transcript_components must be a list")
    known = set(pilot["field_producers"])
    present = {field for values in message_fields.values() for field in values if isinstance(field, str)}
    referenced = {field for values in bindings.values() for field in values if isinstance(field, str)} | {
        field for field in transcript if isinstance(field, str)
    }
    unknown = sorted((present | referenced) - known)
    if unknown:
        raise SemanticSketchError("semantic decision references unknown fields: " + ", ".join(unknown))
    unavailable = sorted(referenced - present)
    if unavailable:
        violations.append({
            "constraint_id": "semantic.field_reference_requires_message_provenance",
            "class": "security_contract",
            "fields": unavailable,
        })
    lifecycle = decision.get("state_lifecycle")
    if not isinstance(lifecycle, Mapping) or lifecycle.get("linear") is not True:
        violations.append({
            "constraint_id": "state.linear_lifecycle_required",
            "class": "security_contract",
        })

    for decision_id, hole in hole_by_id.items():
        if choices[decision_id] != hole["secure_value"]:
            matching = next(
                (row for row in diagnostics if row.get("decision_id") == decision_id and row.get("fault_value") == choices[decision_id]),
                None,
            )
            violations.append({
                "constraint_id": str(hole["constraint_id"]),
                "class": str(hole.get("category", "security_contract")),
                "decision_id": decision_id,
                "actual": choices[decision_id],
                "expected": hole["secure_value"],
                "related_fields": copy.deepcopy(hole.get("related_fields", [])),
                "evidence_backed_diagnostic_id": matching.get("diagnostic_id") if matching else None,
                "conservative_related_path": copy.deepcopy(matching.get("mutation_typed_path", [])) if matching else [],
            })
    expected_operator: list[str] = []
    variant = "correct"
    if intent == "attack_evaluation":
        if active is None:
            raise SemanticSketchError("attack evaluation requires an evidence-backed diagnostic id")
        expected_operator = [active["mutation_operator"]]
        variant = "mutant"
    elif intent == "repair":
        if active is None:
            raise SemanticSketchError("repair requires an evidence-backed diagnostic id")
        expected_operator = [active["repair_operator"]]
        variant = "repair"
    elif active is not None:
        raise SemanticSketchError("normal generation cannot select benchmark diagnostic evidence")
    operator_allowed = operators == expected_operator
    if intent == "generation":
        operator_allowed = operators in (
            [],
            ["select_reviewed_secure_value"],
            ["select_reviewed_secure_profile"],
        )
    if not operator_allowed:
        violations.append({
            "constraint_id": "variation.operator_must_match_intent",
            "class": "security_contract",
            "expected": expected_operator,
            "actual": operators,
        })

    attack_admitted = (
        intent == "attack_evaluation"
        and benchmark_mode
        and active is not None
        and choices.get(str(active["decision_id"])) == active["fault_value"]
        and sum(
            choices[decision_id] != hole["secure_value"]
            for decision_id, hole in hole_by_id.items()
        ) == 1
        and operators == [active["mutation_operator"]]
    )
    if intent == "repair" and any(
        choices[decision_id] != hole["secure_value"] for decision_id, hole in hole_by_id.items()
    ):
        violations.append({
            "constraint_id": "repair.must_restore_all_declared_semantic_invariants",
            "class": "repair",
        })
    if violations and not attack_admitted:
        ids = sorted({str(row["constraint_id"]) for row in violations})
        raise SemanticSketchError("semantic decision rejected by online constraints: " + ", ".join(ids))
    report = {
        "schema_version": VALIDATION_VERSION,
        "pilot_id": pilot_id,
        "intent": intent,
        "variant": variant,
        "accepted": True,
        "benchmark_mode": benchmark_mode,
        "attack_profile_admitted": attack_admitted,
        "admitted_violations": violations if attack_admitted else [],
        "normal_generation_would_reject": bool(attack_admitted),
        "active_diagnostic_id": active_diagnostic_id,
        "decision_diagnostics": copy.deepcopy(violations),
        "composition": {
            "decision_count": len(hole_by_id),
            "secure_decision_count": sum(
                choices[decision_id] == hole["secure_value"]
                for decision_id, hole in hole_by_id.items()
            ),
            "fault_decision_count": sum(
                choices[decision_id] != hole["secure_value"]
                for decision_id, hole in hole_by_id.items()
            ),
        },
        "raw_tamarin_authority": False,
        "security_contract_frozen": True,
        "decision_sha256": canonical_sha256(decision),
    }
    report["validation_sha256"] = canonical_sha256(report)
    return report


def _replace_theory(model: str, theory_name: str) -> str:
    match = _THEORY_RE.search(model)
    if match is None:
        raise SemanticSketchError("reviewed model lost its theory declaration")
    return model[: match.start(1)] + theory_name + model[match.end(1) :]


def _nsl_local_repair(mutant: str) -> tuple[str, dict[str, Any]]:
    operations = (
        ("m2 = aenc{'2', ni, ~nr}pkI", "m2 = aenc{'2', ni, ~nr, $R}pkI"),
        ("m2 = aenc{'2', ni, nr}pk(ltkI)", "m2 = aenc{'2', ni, nr, R}pk(ltkI)"),
        ("2. I <- R: {'2',ni,nr}pk(I)", "2. I <- R: {'2',ni,nr,R}pk(I)"),
    )
    current = mutant
    evidence: list[dict[str, Any]] = []
    for index, (before, after) in enumerate(operations):
        count = current.count(before)
        if count != 1:
            raise SemanticSketchError(f"NSL repair preimage {index} expected once, found {count}")
        before_sha = _sha256_text(current)
        current = current.replace(before, after)
        evidence.append({
            "index": index,
            "operation": "replace_exact",
            "before_fragment_sha256": _sha256_text(before),
            "after_fragment_sha256": _sha256_text(after),
            "source_before_sha256": before_sha,
            "source_after_sha256": _sha256_text(current),
        })
    return current, {
        "schema_version": "sylph-tr.semantic-repair-replay/3.0",
        "typed_path": ["messages", 1, "encrypted_payload", 3],
        "operation_count": len(evidence),
        "operations": evidence,
        "reference_correct_model_used_as_input": False,
        "passed": True,
    }


def _reviewed_rule_semantics(model: str) -> dict[str, tuple[str, ...]]:
    """Compare rule bodies while ignoring theory names and non-semantic comments."""

    without_blocks = re.sub(r"/\*.*?\*/", " ", model, flags=re.DOTALL)
    without_comments = re.sub(r"//[^\r\n]*", " ", without_blocks)
    pattern = re.compile(
        r"(?ms)^\s*rule\s+([A-Za-z][A-Za-z0-9_]*)(?:\s*\[[^\]]*\])?\s*:\s*(.*?)"
        r"(?=^\s*(?:rule|lemma|restriction)\s+|^\s*end\s*$)"
    )
    collected: dict[str, list[str]] = {}
    for match in pattern.finditer(without_comments):
        name = match.group(1)
        collected.setdefault(name, []).append(" ".join(match.group(2).split()))
    if not collected:
        raise SemanticSketchError("no rules found while binding repair IR")
    return {name: tuple(bodies) for name, bodies in collected.items()}


def _load_variant_source(
    pilot: Mapping[str, Any],
    variant: str,
    diagnostic: Mapping[str, Any] | None,
) -> tuple[str, dict[str, Any], dict[str, Any] | None, Path]:
    family_dir = _V2_FAMILIES / str(pilot["family_id"])
    construction: dict[str, Any] | None = None
    if variant == "correct":
        source_dir = family_dir / "correct"
    else:
        if diagnostic is None:
            raise SemanticSketchError("mutant or repair elaboration lost its diagnostic profile")
        source_dir = family_dir / str(diagnostic["mutant_path"])
    model_path = source_dir / "model.spthy"
    ir_path = source_dir / "protocol-ir.json"
    model_bytes = model_path.read_bytes()
    model = model_bytes.decode("utf-8")
    ir = _read_json(ir_path)
    if hashlib.sha256(model_bytes).hexdigest() != ir.get("source_model_sha256"):
        raise SemanticSketchError("variant IR is not hash-bound to its reviewed model")
    if variant == "repair":
        assert diagnostic is not None
        repair_dir = family_dir / str(diagnostic["repair_path"])
        patch_path = _ROOT / str(diagnostic["repair_patch_path"])
        try:
            patch_sha = hashlib.sha256(patch_path.read_bytes()).hexdigest()
        except OSError as exc:
            raise SemanticSketchError("cannot read deterministic semantic repair patch") from exc
        if patch_sha != diagnostic.get("repair_patch_sha256"):
            raise SemanticSketchError("deterministic semantic repair patch hash mismatch")
        patch = _read_json(patch_path)
        if patch.get("schema_version") in {
            "sylph-tr.deterministic-repair-patch/1.0",
            "sylph-tr.deterministic-repair-patch/2.0",
        }:
            model, construction = replay_exact_replacements(model, patch)
        elif pilot["family_id"] == "needham-schroeder-lowe" and diagnostic.get("diagnostic_id") == "lowe-responder-identity-binding":
            model, construction = _nsl_local_repair(model)
        else:
            raise SemanticSketchError("repair has no deterministic replay evidence")
        reviewed_repair_path = repair_dir / "model.spthy"
        reviewed_repair_bytes = reviewed_repair_path.read_bytes()
        reviewed_repair = reviewed_repair_bytes.decode("utf-8")
        repair_ir = _read_json(repair_dir / "protocol-ir.json")
        if hashlib.sha256(reviewed_repair_bytes).hexdigest() != repair_ir.get("source_model_sha256"):
            raise SemanticSketchError("reviewed repair IR is not hash-bound to its model")
        if _reviewed_rule_semantics(model) != _reviewed_rule_semantics(reviewed_repair):
            raise SemanticSketchError("replayed repair rules do not match the reviewed repair IR semantics")
        ir = repair_ir
        if construction is None:
            raise SemanticSketchError("repair construction evidence disappeared")
        construction = {
            **construction,
            "reviewed_repair_ir_sha256": repair_ir.get("ir_sha256"),
            "reviewed_repair_model_sha256": hashlib.sha256(reviewed_repair_bytes).hexdigest(),
            "rule_semantics_equal_to_reviewed_repair_ir_model": True,
            "whole_model_exactly_equals_reviewed_repair": model == reviewed_repair,
        }
    return model, ir, construction, source_dir


def compile_semantic_protocol_sketch(
    decision: Mapping[str, Any],
    *,
    benchmark_mode: bool = False,
) -> dict[str, Any]:
    """Deterministically elaborate an admitted semantic decision to typed imported IR."""

    validation = validate_semantic_decision(decision, benchmark_mode=benchmark_mode)
    pilot = get_semantic_protocol_sketch(str(decision["pilot_id"]), public_only=False)
    variant = str(validation["variant"])
    active_diagnostic_id = validation.get("active_diagnostic_id")
    diagnostic = next(
        (
            row for row in pilot.get("diagnostic_profiles", [])
            if row.get("diagnostic_id") == active_diagnostic_id
        ),
        None,
    )
    model, source_ir, construction, source_dir = _load_variant_source(pilot, variant, diagnostic)
    family_dir = _V2_FAMILIES / str(pilot["family_id"])
    if variant == "correct":
        reviewed_variant_dir = family_dir / "correct"
    elif variant == "mutant":
        assert diagnostic is not None
        reviewed_variant_dir = family_dir / str(diagnostic["mutant_path"])
    else:
        assert diagnostic is not None
        reviewed_variant_dir = family_dir / str(diagnostic["repair_path"])
    reviewed_model_bytes = (reviewed_variant_dir / "model.spthy").read_bytes()
    reviewed_model = reviewed_model_bytes.decode("utf-8")
    normalized_model = _replace_theory(model, "SemanticTemplateAlpha")
    normalized_reviewed = _replace_theory(reviewed_model, "SemanticTemplateAlpha")
    template_refinement = {
        "schema_version": "sylph-tr.semantic-template-refinement/3.1",
        "relation": "exact_source_equality_modulo_theory_identifier",
        "passed": normalized_model == normalized_reviewed,
        "reviewed_variant": variant,
        "reviewed_model_sha256": hashlib.sha256(reviewed_model_bytes).hexdigest(),
        "normalized_model_sha256": _sha256_text(normalized_model),
        "normalized_reviewed_model_sha256": _sha256_text(normalized_reviewed),
        "claim_boundary": (
            "Establishes exact symbolic source equality modulo the theory identifier; "
            "does not establish prose-to-model, computational, or implementation refinement."
        ),
    }
    template_refinement["report_sha256"] = canonical_sha256(template_refinement)
    if template_refinement["passed"] is not True:
        raise SemanticSketchError("semantic decision elaboration is not alpha-equivalent to reviewed variant")
    artifact_id = str(decision["artifact_id"])
    model = _replace_theory(model, artifact_id)
    model_sha = _sha256_text(model)
    rules: list[dict[str, Any]] = []
    for raw in source_ir.get("segments", {}).get("rules", []):
        if not isinstance(raw, Mapping):
            raise SemanticSketchError("reviewed imported IR contains a malformed rule")
        row = copy.deepcopy(dict(raw))
        source = str(row.get("source", ""))
        row["source"] = source
        row["source_sha256"] = _sha256_text(source)
        row["kind"] = "imported_rule"
        rules.append(row)
    preamble = str(source_ir.get("segments", {}).get("preamble", ""))
    preamble = _replace_theory(preamble, artifact_id)
    properties = _read_json(_V2_FAMILIES / str(pilot["family_id"]) / "property-ast.json")
    mutation = (
        _read_json(source_dir / "mutation.json")
        if variant in {"mutant", "repair"}
        else {}
    )
    obligations = [
        {"obligation_id": "semantic_fidelity", "kind": "host_validation", "status": "satisfied"},
        {"obligation_id": "local_derivability", "kind": "conservative_static_check", "status": "satisfied" if source_ir.get("derivability", {}).get("passed") else "pending"},
        {"obligation_id": "rule_seal", "kind": "real_tamarin", "status": "pending"},
        {"obligation_id": "tamarin_wellformedness", "kind": "real_tamarin", "status": "pending"},
    ]
    for property_row in properties.get("properties", []):
        if isinstance(property_row, Mapping) and property_row.get("tamarin_lemma"):
            obligations.append({
                "obligation_id": str(property_row["tamarin_lemma"]),
                "kind": "real_tamarin_property",
                "status": "pending",
                "expected": property_row.get(f"expected_{variant}"),
            })
    typed_ir = {
        "schema_version": TYPED_IR_VERSION,
        "pilot_id": pilot["pilot_id"],
        "variant": variant,
        "semantic_decision_sha256": validation["decision_sha256"],
        "semantic_choices": copy.deepcopy(decision["semantic_choices"]),
        "message_fields": copy.deepcopy(decision["message_fields"]),
        "field_producers": copy.deepcopy(pilot["field_producers"]),
        "authenticated_bindings": copy.deepcopy(decision["authenticated_bindings"]),
        "transcript_components": copy.deepcopy(decision["transcript_components"]),
        "state_lifecycle": copy.deepcopy(decision["state_lifecycle"]),
        "compromise_policy": decision["compromise_policy"],
        "frozen_rule_ir": rules,
        "derivability": copy.deepcopy(source_ir.get("derivability", {})),
        "local_derivability": copy.deepcopy(source_ir.get("derivability", {})),
        "dynamic_obligations": obligations,
        "active_diagnostic_id": active_diagnostic_id,
        "mutation_typed_path": copy.deepcopy(diagnostic.get("mutation_typed_path", [])) if diagnostic else [],
        "evidence_bindings": copy.deepcopy(pilot["evidence_bindings"]),
        "repair_construction": construction,
        "claim_boundary": "Composable host-validated decisions linked to signed reviewed symbolic variants; no general prose-to-model or implementation refinement theorem is claimed.",
    }
    typed_ir["ir_sha256"] = canonical_sha256(typed_ir)
    typed_ir["scoped_ir_sha256"] = typed_ir["ir_sha256"]
    result = {
        "schema_version": ELABORATION_VERSION,
        "pilot_id": pilot["pilot_id"],
        "source_family_id": pilot["family_id"],
        "variant": variant,
        "semantic_decision": copy.deepcopy(dict(decision)),
        "semantic_validation": validation,
        "protocol_dsl": None,
        "dsl_validation": {
            "passed": True,
            "mode": "typed_semantic_decision_to_reviewed_imported_ir",
            "raw_llm_code_accepted": False,
        },
        "scoped_ir": typed_ir,
        "rule_ast": {"schema_version": TYPED_IR_VERSION, "source": "reviewed_variant_import", "units": rules},
        "local_derivability": typed_ir["local_derivability"],
        "property_ast": properties,
        "model_spthy": model,
        "model_sha256": model_sha,
        "compiler_report": {
            "passed": True,
            "deterministic": True,
            "elaborator": "semantic_profile_to_hash_bound_reviewed_model/v3",
            "repair_replayed_from_mutant": bool(variant == "repair" and construction and construction.get("passed")),
            "reference_correct_model_used_as_repair_input": False if variant == "repair" else None,
            "template_refinement": template_refinement,
        },
        "tamarin_plan": {
            "theory_name": artifact_id,
            "imported_preamble": preamble,
            "fresh_reverification_required": True,
            "proof_obligations": obligations,
        },
        "benchmark_isolation": {
            "public_generation_view_contains_mutant_or_repair": False,
            "attack_admission_requires_explicit_benchmark_mode": True,
            "attack_profile_admitted": validation["attack_profile_admitted"],
            "active_diagnostic_id": active_diagnostic_id,
        },
        "mutation_expectation": mutation.get("expected_properties"),
        "proof_authority": PROOF_AUTHORITY,
    }
    result["instance_sha256"] = canonical_sha256({
        "decision": validation["decision_sha256"],
        "ir": typed_ir["ir_sha256"],
        "model": model_sha,
        "evidence": pilot["evidence_bindings"],
    })
    return result


def semantic_rag_unit(pilot_id: str, *, hide_labels: bool = False) -> dict[str, Any]:
    """Build a three-layer RAG unit; blind targets omit secure/fault labels."""

    pilot = get_semantic_protocol_sketch(pilot_id, public_only=True)
    decisions = copy.deepcopy(pilot["decision_holes"])
    if hide_labels:
        for hole in decisions:
            for key in ("secure_value", "fault_value", "constraint_id", "diagnostic_fault_classes"):
                hole.pop(key, None)
    operators = [] if hide_labels else [
        {
            "operator_id": "select_reviewed_secure_profile",
            "decision_ids": [str(hole["id"]) for hole in pilot["decision_holes"]],
            "preconditions": ["normal generation intent", "host validates every decision"],
            "effect": {
                str(hole["id"]): hole["secure_value"]
                for hole in pilot["decision_holes"]
            },
            "proof_obligations": ["online semantic constraints", "Rule Seal", *pilot["security_contract"]],
            "authority": "proposal_only_cannot_bypass_validator",
        }
    ]
    return {
        "schema_version": "sylph-tr.semantic-rag-unit/3.0",
        "pilot_id": pilot_id,
        "retrieval_scope": "public_generation",
        "protocol_skeleton_layer": {
            "title": pilot["title"],
            "message_fields": pilot["message_fields"],
            "state_lifecycle": pilot["state_lifecycle"],
        },
        "semantic_decision_layer": {
            "decision_holes": decisions,
            "authenticated_bindings": pilot["authenticated_bindings"],
            "transcript_components": pilot["transcript_components"],
            "key_confirmation": pilot["key_confirmation"],
            "compromise_policy": pilot["compromise_policy"],
        },
        "verified_operator_layer": operators,
        "security_contract": pilot["security_contract"],
        "proof_authority": "retrieval_guidance_only",
        "forbidden_oracle_material_present": False,
    }


def semantic_rag_catalog(*, excluded_family_ids: Sequence[str] = ()) -> list[dict[str, Any]]:
    """Return public RAG units after mandatory benchmark family exclusion."""

    _rag_governance()
    excluded = {str(value) for value in excluded_family_ids}
    return [
        semantic_rag_unit(str(row["pilot_id"]))
        for row in list_semantic_protocol_sketches(public_only=True)
        if str(row["family_id"]) not in excluded
    ]


def build_semantic_decision_request(
    pilot_id: str,
    *,
    excluded_family_ids: Sequence[str] = (),
    blind_benchmark: bool = False,
) -> dict[str, Any]:
    """Build the only LLM-facing v3 request, enforcing benchmark exclusion."""

    pilot = get_semantic_protocol_sketch(pilot_id, public_only=True)
    governance = _rag_governance()
    excluded = {str(value) for value in excluded_family_ids}
    if blind_benchmark:
        excluded.add(str(pilot["family_id"]))
    elif str(pilot["family_id"]) in excluded:
        raise SemanticSketchError("same-family semantic RAG is excluded for this non-blind request")
    family_dir = _V2_FAMILIES / str(pilot["family_id"])
    requirements = _read_json(family_dir / "requirement-ast.json")
    threat = _read_json(family_dir / "threat-model.json")
    retrieved = (
        semantic_rag_catalog(excluded_family_ids=sorted(excluded))
        if blind_benchmark
        else [semantic_rag_unit(pilot_id)]
    )
    request = {
        "schema_version": "sylph-tr.semantic-decision-request/3.0",
        "pilot_id": pilot_id,
        "system_instruction": (
            "Return exactly one Semantic Decision Selection matching response_schema. "
            "Do not emit Tamarin, rules, lemmas, source code, file paths, or proof verdicts. "
            "Retrieved material can propose a choice but cannot bypass host validation."
        ),
        "response_schema": semantic_selection_contract(pilot_id),
        "target_requirement_ast": requirements,
        "target_threat_model": threat,
        "target_unlabeled_semantic_space": semantic_rag_unit(pilot_id, hide_labels=blind_benchmark),
        "retrieved_knowledge": retrieved,
        "proof_authority": "none",
        "benchmark_excluded_family_ids": sorted(excluded),
        "blind_benchmark": blind_benchmark,
        "evidence_bindings": copy.deepcopy(
            get_semantic_protocol_sketch(pilot_id, public_only=False)["evidence_bindings"]
        ),
        "rag_governance": {
            "schema_version": governance["schema_version"],
            "default_policy": governance["default_policy"],
            "required_isolation_unit": governance["required_isolation_unit"],
            "fail_closed": governance["fail_closed"],
        },
    }
    request["request_sha256"] = canonical_sha256(request)
    return request


__all__ = [
    "CATALOG_VERSION",
    "DECISION_VERSION",
    "SELECTION_VERSION",
    "ELABORATION_VERSION",
    "PROOF_AUTHORITY",
    "SemanticSketchError",
    "compile_semantic_protocol_sketch",
    "default_semantic_decision",
    "default_semantic_selection",
    "elaborate_semantic_selection",
    "get_semantic_protocol_sketch",
    "list_semantic_protocol_sketches",
    "semantic_decision_contract",
    "semantic_selection_contract",
    "semantic_rag_unit",
    "semantic_rag_catalog",
    "build_semantic_decision_request",
    "validate_semantic_decision",
]
