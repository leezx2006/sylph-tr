"""Source-bound structural obligations checked against real compiler artifacts.

This layer does not infer that obligations exhaust natural-language meaning.
An independent reviewer remains responsible for coverage and assumptions. JSON
pointers describe exact artifact locations, not executable code or filesystem
paths. Categories organize review; they do not themselves establish semantics.
"""

from __future__ import annotations

from copy import deepcopy
import json
import re
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.generation.planning.signature_source_admission import validate_task_mode


DOCUMENT_CONTRACT_VERSION = "sylph-tr.protocol-document-contract/1.0"
ARTIFACTS = frozenset({"requirement_environment", "semantic_action_plan", "protocol_dsl", "typed_action_ir"})
CATEGORIES = frozenset({
    "roles_and_identity", "keys_and_trust", "message_flow", "cryptographic_structure",
    "signature_coverage", "transcript_binding", "freshness", "state_lifecycle",
    "security_goal", "compromise_conditions",
})
_MISSING = object()


def _object(value: Any, fields: set[str], path: str) -> None:
    if not isinstance(value, dict) or set(value) != fields:
        raise ValueError(f"document_contract.{path}: expected exactly {sorted(fields)}")


def _string(value: Any, path: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"document_contract.{path}: expected nonempty string")


def _pointer(value: Any) -> tuple[str, ...]:
    if not isinstance(value, str) or (value != "" and not value.startswith("/")) or re.search(r"~(?![01])", value):
        raise ValueError("document_contract.target.pointer: invalid JSON pointer")
    return tuple(part.replace("~1", "/").replace("~0", "~") for part in value[1:].split("/")) if value else ()


def _target(value: Any) -> tuple[str, tuple[str, ...]]:
    _object(value, {"artifact", "pointer"}, "target")
    if not isinstance(value["artifact"], str) or value["artifact"] not in ARTIFACTS:
        raise ValueError("document_contract.target.artifact: unsupported artifact")
    return value["artifact"], _pointer(value["pointer"])


def _spans(value: Any, source: str, *, may_be_empty: bool = False) -> None:
    if not isinstance(value, list) or (not value and not may_be_empty):
        raise ValueError("document_contract.source_spans: nonempty source evidence required")
    for span in value:
        _object(span, {"start", "end", "quote"}, "source_spans")
        start, end = span["start"], span["end"]
        if type(start) is not int or type(end) is not int or not 0 <= start < end <= len(source):
            raise ValueError("document_contract.source_spans: invalid character range")
        if source[start:end] != span["quote"]:
            raise ValueError("document_contract.source_spans: quote does not match original source")


def _json(value: Any, depth: int = 0) -> None:
    if depth > 64:
        raise ValueError("document_contract: JSON nesting limit exceeded")
    if value is None or type(value) in (str, bool, int):
        return
    if type(value) is float:
        json.dumps(value, allow_nan=False)
    elif isinstance(value, list):
        for item in value:
            _json(item, depth + 1)
    elif isinstance(value, dict) and all(isinstance(key, str) for key in value):
        for item in value.values():
            _json(item, depth + 1)
    else:
        raise ValueError("document_contract: only finite JSON values and string keys are allowed")


def validate_document_contract(raw: Mapping[str, Any], *, source_text: str) -> dict[str, Any]:
    """Validate and copy a contract without silently dropping any caller fields."""
    _json(raw)
    _object(raw, {"schema_version", "protocol_id", "task_mode", "source", "obligations",
                  "holes", "ambiguities", "unsupported_requirements", "assumptions"}, "root")
    if raw["schema_version"] != DOCUMENT_CONTRACT_VERSION:
        raise ValueError("document_contract.schema_version: unsupported version")
    if not isinstance(raw["protocol_id"], str) or re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", raw["protocol_id"]) is None:
        raise ValueError("document_contract.protocol_id: expected ASCII identifier")
    validate_task_mode(raw["task_mode"])
    _string(source_text, "source_text")
    _object(raw["source"], {"id", "revision", "sha256"}, "source")
    for field in ("id", "revision"):
        _string(raw["source"][field], "source." + field)
    if raw["source"]["sha256"] != text_sha256(source_text):
        raise ValueError("document_contract.source: digest does not bind exact input text")
    seen = set()
    fixed = []
    holes = []
    for collection in ("obligations", "holes", "ambiguities", "unsupported_requirements", "assumptions"):
        rows = raw[collection]
        if not isinstance(rows, list) or len(rows) > 1024 or (collection == "obligations" and not rows):
            raise ValueError(f"document_contract.{collection}: bounded array required; obligations cannot be empty")
        for row in rows:
            fields = {"id", "source_spans"}
            if collection == "obligations":
                fields |= {"category", "target", "expected"}
            elif collection == "holes":
                fields |= {"target", "allowed_values"}
            else:
                fields.add("description")
                if collection == "assumptions":
                    fields.add("origin")
            _object(row, fields, collection)
            _string(row["id"], collection + ".id")
            if row["id"] in seen:
                raise ValueError("document_contract: obligation and review item IDs must be unique")
            seen.add(row["id"])
            _spans(row["source_spans"], source_text,
                   may_be_empty=collection == "assumptions" and row.get("origin") == "modeling")
            if collection == "obligations":
                if not isinstance(row["category"], str) or row["category"] not in CATEGORIES:
                    raise ValueError("document_contract.obligations.category: unsupported category")
                fixed.append(_target(row["target"]))
            elif collection == "holes":
                if raw["task_mode"] == "model_existing":
                    raise ValueError("document_contract.holes: existing models cannot have design holes")
                values = row["allowed_values"]
                if not isinstance(values, list) or not values or len(values) > 128:
                    raise ValueError("document_contract.holes: bounded nonempty allowed_values required")
                if len({canonical_sha256(value) for value in values}) != len(values):
                    raise ValueError("document_contract.holes: duplicate allowed value")
                holes.append(_target(row["target"]))
            else:
                _string(row["description"], collection + ".description")
                if collection == "assumptions" and row["origin"] not in ("source", "modeling"):
                    raise ValueError("document_contract.assumptions.origin: source or modeling required")
    for index, (artifact, path) in enumerate(holes):
        for other_artifact, other_path in fixed + holes[:index]:
            common = min(len(path), len(other_path))
            if artifact == other_artifact and path[:common] == other_path[:common]:
                raise ValueError("document_contract.holes: overlapping fixed or hole targets")
    return deepcopy(dict(raw))


def _lookup(artifacts: Mapping[str, Any], target: Mapping[str, Any]) -> Any:
    artifact, path = _target(target)
    value = artifacts.get(artifact, _MISSING)
    for part in path:
        if isinstance(value, dict):
            value = value.get(part, _MISSING)
        elif isinstance(value, list) and re.fullmatch(r"0|[1-9][0-9]*", part):
            index = int(part)
            value = value[index] if index < len(value) else _MISSING
        else:
            return _MISSING
    return value


def check_document_obligations(raw: Mapping[str, Any], *, source_text: str,
                               artifacts: Mapping[str, Any]) -> dict[str, Any]:
    """Compare independently supplied obligations with actual host artifacts.

    Only declared locations are covered. Undeclared locations are unreviewed,
    not implicitly authorized repair sites or additional synthesis holes.
    """
    contract = validate_document_contract(raw, source_text=source_text)
    rows = []
    for collection in ("obligations", "holes"):
        for requirement in contract[collection]:
            value = _lookup(artifacts, requirement["target"])
            expected = [requirement["expected"]] if collection == "obligations" else requirement["allowed_values"]
            matches = value is not _MISSING and any(canonical_sha256(value) == canonical_sha256(item) for item in expected)
            rows.append({"id": requirement["id"], "kind": collection,
                "target": requirement["target"], "source_spans": requirement["source_spans"],
                "status": "matched" if matches else "missing" if value is _MISSING else "mismatch",
                "expected_values": expected, **({"actual": deepcopy(value)} if value is not _MISSING else {})})
    return {
        "schema_version": "sylph-tr.document-obligation-check/1.0",
        "document_contract_sha256": canonical_sha256(contract),
        "source_sha256": contract["source"]["sha256"],
        "constraints_satisfied": all(row["status"] == "matched" for row in rows)
            and not contract["ambiguities"] and not contract["unsupported_requirements"],
        "obligations": rows,
        "ambiguities": contract["ambiguities"], "unsupported_requirements": contract["unsupported_requirements"],
        "assumptions": contract["assumptions"],
        "semantic_fidelity_passed": False,
        "source_coverage": "requires_independent_review",
        "unmentioned_locations": "unreviewed_not_authorized_for_modification",
        "authority": "structural_obligation_check_not_natural_language_refinement",
    }


def frozen_document_model_admission(*, source_text: str, task_mode: str,
                                    document_contract: Mapping[str, Any] | None,
                                    requirement_environment: Mapping[str, Any],
                                    semantic_action_plan: Mapping[str, Any]) -> dict[str, Any]:
    """Admit analysis of an exact frozen model, never design or fidelity.

    Whole input artifacts must be pinned, not just a convenient subset. This
    does not assert that the user's frozen interpretation exhausts the source.
    Additional IR/DSL obligations are still checked by the canonical pipeline.
    """
    if task_mode != "model_existing" or document_contract is None:
        raise ValueError("frozen_model.contract_required: model_existing and a document contract are required")
    contract = validate_document_contract(document_contract, source_text=source_text)
    if contract["task_mode"] != "model_existing" or contract["holes"] or contract["ambiguities"] or contract["unsupported_requirements"]:
        raise ValueError("frozen_model.unresolved_contract: resolve unsupported requirements, holes and ambiguities before modeling")
    artifacts = {"requirement_environment": requirement_environment, "semantic_action_plan": semantic_action_plan}
    for artifact, actual in artifacts.items():
        _json(actual)
        if not isinstance(actual, Mapping) or actual.get("protocol_id") != contract["protocol_id"]:
            raise ValueError("frozen_model.identity: artifact must match the document protocol")
        roots = [row for row in contract["obligations"] if row["target"] == {"artifact": artifact, "pointer": ""}]
        if not roots or any(canonical_sha256(row["expected"]) != canonical_sha256(actual) for row in roots):
            raise ValueError(f"frozen_model.input_not_frozen: {artifact} requires a matching whole-artifact obligation")
    return {
        "schema_version": "sylph-tr.frozen-document-model-admission/1.0",
        "task_mode": task_mode, "scope": "exact_frozen_model_analysis",
        "source_sha256": contract["source"]["sha256"],
        "document_contract_sha256": canonical_sha256(contract),
        "frozen_artifact_sha256": {name: canonical_sha256(value) for name, value in artifacts.items()},
        "allowed_to_model": True, "allowed_to_search": False,
        "review_required": True, "semantic_fidelity_passed": False,
        "authority": "frozen_input_preservation_not_natural_language_refinement",
        "diagnostic": None,
    }
