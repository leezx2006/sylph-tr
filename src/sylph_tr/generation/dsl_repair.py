"""Finite, backend-owned CEGIS repair actions for the typed protocol DSL."""

from __future__ import annotations

import re
from copy import deepcopy
from typing import Any, Mapping, Sequence

from .json_schema import validate_json_schema
from .protocol_dsl import (
    compile_protocol_dsl,
    normalize_protocol_dsl_representation,
    protocol_dsl_contract,
    validate_protocol_dsl,
)
from sylph_tr.hashing import canonical_sha256


FAILURE_TAXONOMY = frozenset(
    {
        "unknown_variable_origin",
        "missing_receive_binding",
        "missing_fresh_declaration",
        "missing_persistent_key_fact",
        "dropped_state_variable",
        "invalid_key_ownership",
        "invalid_crypto_operand_type",
        "unvalidated_ciphertext",
        "missing_action_emission",
        "unreachable_honest_trace",
        "inconsistent_fact_arity",
        "invalid_compromise_mapping",
        "tamarin_message_derivation",
        "property_falsification",
        "semantic_contract_regression",
    }
)

REPAIR_REGISTRY = {
    "state_payload.append_unique_v1": {
        "failure_code": "dropped_state_variable", "typed_slots": ["transition_id:str", "variable:str", "type:TermType"],
        "property_freeze_policy": "all_security_properties_frozen",
    },
    "state_arity.align_declared_v1": {
        "failure_code": "inconsistent_fact_arity", "typed_slots": ["transition_id:str", "arguments:TypedTerm[]"],
        "property_freeze_policy": "all_security_properties_frozen",
    },
    "receive_binding.insert_unique_v1": {
        "failure_code": "missing_receive_binding", "typed_slots": ["transition_id:str", "receive:TypedTerm"],
        "property_freeze_policy": "all_security_properties_frozen",
    },
    "receive_ciphertext.validate_constructor_v1": {
        "failure_code": "unvalidated_ciphertext",
        "typed_slots": ["transition_id:str", "binding_index:int", "receive:TypedTerm"],
        "property_freeze_policy": "all_security_properties_frozen",
    },
    "action_coverage.emit_unique_v1": {
        "failure_code": "missing_action_emission", "typed_slots": ["transition_id:str", "action:ActionEmission"],
        "property_freeze_policy": "all_security_properties_frozen",
    },
    "honest_trace.coverage_v1": {
        "failure_code": "unreachable_honest_trace", "typed_slots": ["property_id:str"],
        "property_freeze_policy": "only_backend_derived_exists_trace_witness_events_may_change",
    },
}

MODEL_PATCH_OPERATIONS = frozenset(
    {
        "replace_transition",
        "insert_transition",
        "replace_state",
        "insert_state",
        "replace_long_term_key",
        "insert_long_term_key",
        "replace_shared_key",
        "insert_shared_key",
        "set_honest_trace",
    }
)

PATCH_PRECONDITION_KINDS = frozenset(
    {
        "rule_must_exist",
        "rule_must_not_exist",
        "fact_must_be_consumed",
        "entity_must_exist",
        "entity_must_not_exist",
        "honest_trace_sha256_must_equal",
    }
)


class ProtocolDslPatchError(ValueError):
    """A locally classified Patch rejection that is safe to expose to search."""

    def __init__(
        self,
        message: str,
        *,
        failure_code: str,
        category: str,
        details: Mapping[str, Any] | None = None,
    ) -> None:
        super().__init__(message)
        self.failure_code = failure_code
        self.category = category
        self.details = deepcopy(dict(details or {}))


def _hash(value: Any) -> str:
    return canonical_sha256(value)


def _precondition_schema() -> dict[str, Any]:
    identifier = {"type": "string", "pattern": "^[A-Za-z][A-Za-z0-9_]*$"}
    return {
        "oneOf": [
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "kind": {"const": "rule_must_exist"},
                    "rule_id": deepcopy(identifier),
                },
                "required": ["kind", "rule_id"],
            },
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "kind": {"const": "rule_must_not_exist"},
                    "rule_id": deepcopy(identifier),
                },
                "required": ["kind", "rule_id"],
            },
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "kind": {"const": "fact_must_be_consumed"},
                    "fact_id": deepcopy(identifier),
                    "consumer_rule_id": deepcopy(identifier),
                },
                "required": ["kind", "fact_id"],
            },
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "kind": {"const": "entity_must_exist"},
                    "collection": {
                        "enum": ["states", "long_term_keys", "shared_keys"]
                    },
                    "entity_id": deepcopy(identifier),
                },
                "required": ["kind", "collection", "entity_id"],
            },
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "kind": {"const": "entity_must_not_exist"},
                    "collection": {
                        "enum": ["states", "long_term_keys", "shared_keys"]
                    },
                    "entity_id": deepcopy(identifier),
                },
                "required": ["kind", "collection", "entity_id"],
            },
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "kind": {"const": "honest_trace_sha256_must_equal"},
                    "sha256": {
                        "type": "string",
                        "pattern": "^[0-9a-f]{64}$",
                    },
                },
                "required": ["kind", "sha256"],
            },
        ]
    }


def protocol_dsl_patch_contract() -> dict[str, Any]:
    """Return the strict provider/local schema for model-authored DSL patches."""

    dsl = protocol_dsl_contract()
    properties = dsl["properties"]

    def replace_or_insert(
        collection: str,
        *,
        replace_name: str,
        insert_name: str,
    ) -> list[dict[str, Any]]:
        value_schema = deepcopy(properties[collection]["items"])
        return [
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "op": {"const": replace_name},
                    "target_id": {
                        "type": "string",
                        "pattern": "^[A-Za-z][A-Za-z0-9_]*$",
                    },
                    "value": value_schema,
                    "preconditions": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 6,
                        "uniqueItems": True,
                        "items": {"$ref": "#/$defs/patch_precondition"},
                    },
                },
                "required": ["op", "target_id", "value", "preconditions"],
            },
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "op": {"const": insert_name},
                    "value": deepcopy(properties[collection]["items"]),
                    "preconditions": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 6,
                        "uniqueItems": True,
                        "items": {"$ref": "#/$defs/patch_precondition"},
                    },
                },
                "required": ["op", "value", "preconditions"],
            },
        ]

    operation_schemas: list[dict[str, Any]] = []
    operation_schemas.extend(
        replace_or_insert(
            "transitions",
            replace_name="replace_transition",
            insert_name="insert_transition",
        )
    )
    operation_schemas.extend(
        replace_or_insert(
            "states",
            replace_name="replace_state",
            insert_name="insert_state",
        )
    )
    operation_schemas.extend(
        replace_or_insert(
            "long_term_keys",
            replace_name="replace_long_term_key",
            insert_name="insert_long_term_key",
        )
    )
    operation_schemas.extend(
        replace_or_insert(
            "shared_keys",
            replace_name="replace_shared_key",
            insert_name="insert_shared_key",
        )
    )
    operation_schemas.append(
        {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "op": {"const": "set_honest_trace"},
                "value": deepcopy(properties["honest_trace"]),
                "preconditions": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 6,
                    "uniqueItems": True,
                    "items": {"$ref": "#/$defs/patch_precondition"},
                },
            },
            "required": ["op", "value", "preconditions"],
        }
    )
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://sylph-tr.local/schemas/protocol-dsl-patch-1.1.json",
        "title": "Sylph-TR Protocol DSL Patch",
        "type": "object",
        "additionalProperties": False,
        "$defs": {
            **deepcopy(dsl.get("$defs", {})),
            "patch_precondition": _precondition_schema(),
        },
        "properties": {
            "schema_version": {"const": "1.1"},
            "base_dsl_sha256": {
                "type": "string",
                "pattern": "^[0-9a-f]{64}$",
            },
            "repair_template": {
                "type": "string",
                "pattern": "^[A-Za-z][A-Za-z0-9_.-]*$",
            },
            "operations": {
                "type": "array",
                "minItems": 1,
                "maxItems": 4,
                "items": {"oneOf": operation_schemas},
            },
            "expected_failure_codes": {
                "type": "array",
                "maxItems": 16,
                "items": {"type": "string", "minLength": 1, "maxLength": 160},
                "uniqueItems": True,
            },
            "rationale": {"type": "string", "minLength": 1, "maxLength": 1000},
        },
        "required": [
            "schema_version",
            "base_dsl_sha256",
            "repair_template",
            "operations",
            "expected_failure_codes",
            "rationale",
        ],
    }


def protocol_dsl_ast_signature(protocol_dsl: Mapping[str, Any]) -> str:
    """Hash the normalized, semantic DSL representation used for deduplication."""

    normalized, _ = normalize_protocol_dsl_representation(
        deepcopy(dict(protocol_dsl))
    )
    return _hash(
        {
            "schema_version": "protocol-dsl-normalized-ast/1.0",
            "protocol_dsl": normalized,
        }
    )


def normalized_protocol_dsl_ast_diff(
    before: Mapping[str, Any],
    after: Mapping[str, Any],
) -> dict[str, Any]:
    """Return a value-redacted normalized AST diff and a stable diff signature."""

    before_normalized, _ = normalize_protocol_dsl_representation(
        deepcopy(dict(before))
    )
    after_normalized, _ = normalize_protocol_dsl_representation(
        deepcopy(dict(after))
    )
    missing = object()
    changes: list[dict[str, Any]] = []

    def visit(left: Any, right: Any, path: str) -> None:
        if isinstance(left, Mapping) and isinstance(right, Mapping):
            for key in sorted(set(left) | set(right), key=str):
                visit(left.get(key, missing), right.get(key, missing), f"{path}.{key}")
            return
        if isinstance(left, list) and isinstance(right, list):
            for index in range(max(len(left), len(right))):
                left_item = left[index] if index < len(left) else missing
                right_item = right[index] if index < len(right) else missing
                visit(left_item, right_item, f"{path}[{index}]")
            return
        if left is missing:
            changes.append(
                {
                    "path": path,
                    "change": "added",
                    "before_sha256": None,
                    "after_sha256": _hash(right),
                }
            )
            return
        if right is missing:
            changes.append(
                {
                    "path": path,
                    "change": "removed",
                    "before_sha256": _hash(left),
                    "after_sha256": None,
                }
            )
            return
        if left != right:
            changes.append(
                {
                    "path": path,
                    "change": "replaced",
                    "before_sha256": _hash(left),
                    "after_sha256": _hash(right),
                }
            )

    visit(before_normalized, after_normalized, "protocol_dsl")
    before_signature = protocol_dsl_ast_signature(before)
    after_signature = protocol_dsl_ast_signature(after)
    return {
        "schema_version": "protocol-dsl-normalized-ast-diff/1.0",
        "changed": before_signature != after_signature,
        "before_ast_sha256": before_signature,
        "after_ast_sha256": after_signature,
        "changed_path_count": len(changes),
        "changed_paths": changes[:128],
        "changed_paths_truncated": len(changes) > 128,
        "ast_diff_signature": _hash(
            {
                "schema_version": "protocol-dsl-normalized-ast-diff-signature/1.0",
                "before_ast_sha256": before_signature,
                "after_ast_sha256": after_signature,
                "changes": changes,
            }
        ),
    }


def protocol_dsl_patch_operation_signature(patch: Mapping[str, Any]) -> str:
    """Identify an operation independently of rationale or repair prose."""

    normalized_operations: list[Any] = []
    raw_operations = patch.get("operations", [])
    if isinstance(raw_operations, list):
        for raw in raw_operations:
            if not isinstance(raw, Mapping):
                normalized_operations.append(raw)
                continue
            operation = deepcopy(dict(raw))
            preconditions = operation.get("preconditions")
            if isinstance(preconditions, list):
                operation["preconditions"] = sorted(
                    (deepcopy(row) for row in preconditions),
                    key=_hash,
                )
            normalized_operations.append(operation)
    return _hash(
        {
            "schema_version": "protocol-dsl-operation-signature/1.0",
            "base_dsl_sha256": patch.get("base_dsl_sha256"),
            "operations": normalized_operations,
        }
    )


def verification_error_signature(
    failures: Sequence[Mapping[str, Any]],
) -> str:
    """Collapse verifier output to an order-independent repair-state signature."""

    rows: list[dict[str, Any]] = []
    for raw in failures:
        if not isinstance(raw, Mapping):
            continue
        facts = raw.get("facts") if isinstance(raw.get("facts"), Mapping) else {}
        rows.append(
            {
                "code": str(raw.get("code", "unknown")),
                "failure_type": str(raw.get("failure_type", "")),
                "obligation_id": str(
                    raw.get("obligation_id") or raw.get("target_obligation") or ""
                ),
                "path": str(raw.get("path", "")),
                "facts_sha256": _hash(facts),
                "related_symbols": sorted(
                    str(item)
                    for item in raw.get("related_symbols", [])
                    if isinstance(item, (str, int, float))
                )
                if isinstance(raw.get("related_symbols"), list)
                else [],
            }
        )
    rows.sort(key=_hash)
    return _hash(
        {
            "schema_version": "verification-error-signature/1.0",
            "failures": rows,
        }
    )


def _compact_failure_facts(value: Any, *, depth: int = 0) -> Any:
    if depth >= 2:
        return {"sha256": _hash(value)}
    if isinstance(value, Mapping):
        selected: dict[str, Any] = {}
        for key in sorted(value, key=str)[:12]:
            normalized_key = str(key)
            if normalized_key.lower() in {
                "stdout",
                "stderr",
                "raw_output",
                "raw_source",
                "model_spthy",
            }:
                selected[normalized_key] = {"redacted_sha256": _hash(value[key])}
                continue
            selected[normalized_key] = _compact_failure_facts(
                value[key], depth=depth + 1
            )
        return selected
    if isinstance(value, list):
        return [_compact_failure_facts(item, depth=depth + 1) for item in value[:8]]
    if isinstance(value, str):
        return value[:240]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return str(value)[:240]


def localize_protocol_dsl_patch_error(
    protocol_dsl: Mapping[str, Any],
    failures: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Produce a bounded, deterministic error-localization packet before Patch."""

    transition_rows = [
        row for row in protocol_dsl.get("transitions", []) if isinstance(row, Mapping)
    ]
    state_rows = [
        row for row in protocol_dsl.get("states", []) if isinstance(row, Mapping)
    ]
    transition_ids = {
        str(row.get("id")) for row in transition_rows if isinstance(row.get("id"), str)
    }
    state_ids = {
        str(row.get("id")) for row in state_rows if isinstance(row.get("id"), str)
    }
    property_ids = {
        str(row.get("id"))
        for row in protocol_dsl.get("security_properties", [])
        if isinstance(row, Mapping) and isinstance(row.get("id"), str)
    }
    target_rules: set[str] = set()
    target_facts: set[str] = set()
    target_properties: set[str] = set()

    def inspect(value: Any, key_hint: str = "") -> None:
        lowered = key_hint.lower()
        if isinstance(value, Mapping):
            for key, child in value.items():
                inspect(child, str(key))
            return
        if isinstance(value, list):
            for child in value[:64]:
                inspect(child, key_hint)
            return
        if not isinstance(value, str):
            return
        if value in transition_ids and any(
            token in lowered for token in ("transition", "rule", "producer", "consumer")
        ):
            target_rules.add(value)
        if value in state_ids and any(token in lowered for token in ("state", "fact")):
            target_facts.add(value)
        if value in property_ids and any(
            token in lowered for token in ("property", "lemma", "goal")
        ):
            target_properties.add(value)
        for match in re.finditer(r"transitions\[(\d+)\]", value):
            index = int(match.group(1))
            if index < len(transition_rows) and isinstance(
                transition_rows[index].get("id"), str
            ):
                target_rules.add(str(transition_rows[index]["id"]))
        for match in re.finditer(r"states\[(\d+)\]", value):
            index = int(match.group(1))
            if index < len(state_rows) and isinstance(state_rows[index].get("id"), str):
                target_facts.add(str(state_rows[index]["id"]))

    compact_failures: list[dict[str, Any]] = []
    all_failures = [dict(row) for row in failures if isinstance(row, Mapping)]
    for row in all_failures:
        inspect(row)
        compact_failures.append(
            {
                "code": str(row.get("code", "unknown")),
                "failure_type": str(row.get("failure_type", "")),
                "obligation_id": str(
                    row.get("obligation_id") or row.get("target_obligation") or ""
                ),
                "path": str(row.get("path", ""))[:240],
                "message": " ".join(str(row.get("message", "")).split())[:320],
                "facts": _compact_failure_facts(
                    row.get("facts") if isinstance(row.get("facts"), Mapping) else {}
                ),
            }
        )
    failure_codes = sorted({row["code"] for row in compact_failures})
    unconsumed = any("unconsumed" in code.lower() for code in failure_codes)
    suggested_preconditions = [
        {"kind": "rule_must_exist", "rule_id": rule_id}
        for rule_id in sorted(target_rules)
    ]
    if unconsumed:
        suggested_preconditions.extend(
            {"kind": "fact_must_be_consumed", "fact_id": fact_id}
            for fact_id in sorted(target_facts)
        )
    return {
        "schema_version": "protocol-dsl-patch-error-localization/1.0",
        "status": (
            "targeted"
            if target_rules or target_facts or target_properties
            else "bounded_general"
        ),
        "base_dsl_sha256": _hash(protocol_dsl),
        "base_ast_sha256": protocol_dsl_ast_signature(protocol_dsl),
        "verification_error_signature": verification_error_signature(all_failures),
        "failure_codes": failure_codes,
        "target_rule_ids": sorted(target_rules)[:8],
        "target_fact_ids": sorted(target_facts)[:8],
        "target_property_ids": sorted(target_properties)[:8],
        "suggested_preconditions": suggested_preconditions[:12],
        "failures": compact_failures[:8],
        "failure_count": len(compact_failures),
        "failures_truncated": len(compact_failures) > 8,
        "disposition": "ready_for_bounded_patch",
    }


def _required_operation_guard(
    operation: Mapping[str, Any],
) -> tuple[str, dict[str, Any]] | None:
    op = str(operation.get("op", ""))
    value = operation.get("value") if isinstance(operation.get("value"), Mapping) else {}
    value_id = value.get("id") if isinstance(value.get("id"), str) else None
    target_id = operation.get("target_id")
    if op == "replace_transition" and isinstance(target_id, str):
        return "rule_must_exist", {"rule_id": target_id}
    if op == "insert_transition" and isinstance(value_id, str):
        return "rule_must_not_exist", {"rule_id": value_id}
    collection_by_operation = {
        "replace_state": "states",
        "insert_state": "states",
        "replace_long_term_key": "long_term_keys",
        "insert_long_term_key": "long_term_keys",
        "replace_shared_key": "shared_keys",
        "insert_shared_key": "shared_keys",
    }
    collection = collection_by_operation.get(op)
    if collection and op.startswith("replace_") and isinstance(target_id, str):
        return "entity_must_exist", {
            "collection": collection,
            "entity_id": target_id,
        }
    if collection and op.startswith("insert_") and isinstance(value_id, str):
        return "entity_must_not_exist", {
            "collection": collection,
            "entity_id": value_id,
        }
    if op == "set_honest_trace":
        return "honest_trace_sha256_must_equal", {}
    return None


def validate_protocol_dsl_patch(
    patch: Any,
    protocol_dsl: Mapping[str, Any],
    *,
    required_template: str | None = None,
) -> dict[str, Any]:
    schema_report = validate_json_schema(patch, protocol_dsl_patch_contract())
    violations = [dict(row) for row in schema_report.get("violations", [])]
    if not isinstance(patch, Mapping):
        return {
            "schema_version": "1.1",
            "passed": False,
            "violations": violations,
            "patch": {},
        }
    if patch.get("base_dsl_sha256") != _hash(protocol_dsl):
        violations.append(
            {
                "code": "patch.base_dsl_sha256",
                "path": "base_dsl_sha256",
                "message": "patch base DSL hash does not match the current candidate",
            }
        )
    if required_template and patch.get("repair_template") != required_template:
        violations.append(
            {
                "code": "patch.repair_template",
                "path": "repair_template",
                "message": "patch did not use the selected diversification strategy",
                "expected": required_template,
                "actual": patch.get("repair_template"),
            }
        )
    seen_targets: set[tuple[str, str]] = set()
    all_preconditions: list[Mapping[str, Any]] = []
    for index, raw in enumerate(patch.get("operations", [])):
        if not isinstance(raw, Mapping):
            continue
        operation = str(raw.get("op", ""))
        if operation not in MODEL_PATCH_OPERATIONS:
            violations.append(
                {
                    "code": "patch.operation",
                    "path": f"operations[{index}].op",
                    "message": "unsupported model patch operation",
                }
            )
        target = raw.get("target_id")
        if isinstance(target, str):
            key = (operation, target)
            if key in seen_targets:
                violations.append(
                    {
                        "code": "patch.duplicate_target",
                        "path": f"operations[{index}].target_id",
                        "message": "the same patch target may only be changed once",
                    }
                )
            seen_targets.add(key)
        preconditions = [
            row for row in raw.get("preconditions", []) if isinstance(row, Mapping)
        ]
        all_preconditions.extend(preconditions)
        required_guard = _required_operation_guard(raw)
        if required_guard is not None:
            required_kind, required_fields = required_guard
            guard_found = any(
                row.get("kind") == required_kind
                and all(row.get(key) == value for key, value in required_fields.items())
                for row in preconditions
            )
            if required_kind == "honest_trace_sha256_must_equal":
                guard_found = any(
                    row.get("kind") == required_kind
                    and row.get("sha256") == _hash(protocol_dsl.get("honest_trace", []))
                    for row in preconditions
                )
            if not guard_found:
                violations.append(
                    {
                        "code": "patch.precondition.required",
                        "path": f"operations[{index}].preconditions",
                        "message": "operation is missing its target-specific precondition",
                        "expected_kind": required_kind,
                        **required_fields,
                    }
                )
        for precondition_index, precondition in enumerate(preconditions):
            kind = str(precondition.get("kind", ""))
            if kind not in PATCH_PRECONDITION_KINDS:
                violations.append(
                    {
                        "code": "patch.precondition.kind",
                        "path": (
                            f"operations[{index}].preconditions[{precondition_index}].kind"
                        ),
                        "message": "unsupported Patch precondition",
                    }
                )
    expected_codes = [
        str(item).lower()
        for item in patch.get("expected_failure_codes", [])
        if isinstance(item, str)
    ]
    if any("unconsumed" in code for code in expected_codes) and not any(
        row.get("kind") == "fact_must_be_consumed" for row in all_preconditions
    ):
        violations.append(
            {
                "code": "patch.precondition.fact_consumption_required",
                "path": "operations",
                "message": (
                    "an unconsumed-state repair must declare fact_must_be_consumed"
                ),
            }
        )
    return {
        "schema_version": "1.1",
        "passed": not violations,
        "violations": violations,
        "patch": deepcopy(dict(patch)),
        "patch_sha256": _hash(patch),
    }


def _dry_run_failure(
    *,
    validation: Mapping[str, Any],
    operation_signature: str,
    failure_code: str,
    category: str,
    message: str,
    violations: Sequence[Mapping[str, Any]] = (),
    details: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": "protocol-dsl-patch-dry-run/1.0",
        "passed": False,
        "classification_status": "classified",
        "outcome": "rejected",
        "category": category,
        "failure_code": failure_code,
        "termination_reason": failure_code,
        "message": message,
        "tamarin_invoked": False,
        "operation_signature": operation_signature,
        "ast_diff_signature": None,
        "patch_validation": deepcopy(dict(validation)),
        "violations": [deepcopy(dict(row)) for row in violations],
        "details": deepcopy(dict(details or {})),
    }


def _precondition_failure(
    protocol_dsl: Mapping[str, Any],
    precondition: Mapping[str, Any],
) -> tuple[str, str, str] | None:
    kind = str(precondition.get("kind", ""))
    transition_ids = {
        str(row.get("id"))
        for row in protocol_dsl.get("transitions", [])
        if isinstance(row, Mapping) and isinstance(row.get("id"), str)
    }
    if kind in {"rule_must_exist", "rule_must_not_exist"}:
        rule_id = str(precondition.get("rule_id", ""))
        exists = rule_id in transition_ids
        if kind == "rule_must_exist" and not exists:
            return (
                "protocol_dsl_patch.precondition_failed",
                "patch_precondition_failure",
                f"required rule does not exist: {rule_id}",
            )
        if kind == "rule_must_not_exist" and exists:
            return (
                "protocol_dsl_patch.duplicate_insertion",
                "patch_duplicate_insertion",
                f"rule insertion would duplicate an existing rule: {rule_id}",
            )
        return None
    if kind in {"entity_must_exist", "entity_must_not_exist"}:
        collection_name = str(precondition.get("collection", ""))
        entity_id = str(precondition.get("entity_id", ""))
        entity_ids = {
            str(row.get("id"))
            for row in protocol_dsl.get(collection_name, [])
            if isinstance(row, Mapping) and isinstance(row.get("id"), str)
        }
        exists = entity_id in entity_ids
        if kind == "entity_must_exist" and not exists:
            return (
                "protocol_dsl_patch.precondition_failed",
                "patch_precondition_failure",
                f"required {collection_name} entity does not exist: {entity_id}",
            )
        if kind == "entity_must_not_exist" and exists:
            return (
                "protocol_dsl_patch.duplicate_insertion",
                "patch_duplicate_insertion",
                f"{collection_name} insertion would duplicate an existing id: {entity_id}",
            )
        return None
    if kind == "honest_trace_sha256_must_equal":
        if precondition.get("sha256") != _hash(protocol_dsl.get("honest_trace", [])):
            return (
                "protocol_dsl_patch.precondition_failed",
                "patch_precondition_failure",
                "honest trace changed after the Patch was proposed",
            )
    return None


def dry_run_protocol_dsl_patch(
    protocol_dsl: Mapping[str, Any],
    patch: Mapping[str, Any],
    *,
    required_template: str | None = None,
) -> dict[str, Any]:
    """Simulate a Patch, enforce guards, and classify it without invoking Tamarin."""

    validation = validate_protocol_dsl_patch(
        patch,
        protocol_dsl,
        required_template=required_template,
    )
    operation_signature = protocol_dsl_patch_operation_signature(patch)
    if validation["passed"] is not True:
        codes = [
            str(row.get("code", "patch.schema"))
            for row in validation.get("violations", [])
            if isinstance(row, Mapping)
        ]
        return _dry_run_failure(
            validation=validation,
            operation_signature=operation_signature,
            failure_code="protocol_dsl_patch.schema_validation_failed",
            category="patch_schema_validation_failure",
            message="protocol DSL patch validation failed: " + ",".join(codes),
            violations=[
                row
                for row in validation.get("violations", [])
                if isinstance(row, Mapping)
            ],
        )

    repaired = deepcopy(dict(protocol_dsl))
    before_hash = _hash(protocol_dsl)
    before_properties_hash = _hash(protocol_dsl.get("security_properties", []))
    try:
        before_compiled = compile_protocol_dsl(protocol_dsl)
    except (TypeError, ValueError, KeyError) as exc:
        return _dry_run_failure(
            validation=validation,
            operation_signature=operation_signature,
            failure_code="protocol_dsl_patch.invalid_base",
            category="patch_invalid_base",
            message=f"protocol DSL Patch base cannot be compiled: {exc}",
        )
    before_property_ast_hash = _hash(before_compiled["property_ast"])
    collection_by_operation = {
        "replace_transition": "transitions",
        "insert_transition": "transitions",
        "replace_state": "states",
        "insert_state": "states",
        "replace_long_term_key": "long_term_keys",
        "insert_long_term_key": "long_term_keys",
        "replace_shared_key": "shared_keys",
        "insert_shared_key": "shared_keys",
    }
    deferred_fact_preconditions: list[Mapping[str, Any]] = []
    try:
        for operation_index, raw in enumerate(patch["operations"]):
            for precondition in raw.get("preconditions", []):
                if precondition.get("kind") == "fact_must_be_consumed":
                    deferred_fact_preconditions.append(precondition)
                    continue
                failure = _precondition_failure(protocol_dsl, precondition)
                if failure is not None:
                    failure_code, category, message = failure
                    return _dry_run_failure(
                        validation=validation,
                        operation_signature=operation_signature,
                        failure_code=failure_code,
                        category=category,
                        message=message,
                        details={
                            "operation_index": operation_index,
                            "precondition": dict(precondition),
                        },
                    )
            operation = str(raw["op"])
            if operation == "set_honest_trace":
                repaired["honest_trace"] = deepcopy(raw["value"])
                continue
            collection_name = collection_by_operation[operation]
            collection = repaired.setdefault(collection_name, [])
            value = deepcopy(raw["value"])
            value_id = value.get("id") if isinstance(value, Mapping) else None
            if operation.startswith("replace_"):
                target_id = str(raw["target_id"])
                target_index = next(
                    (
                        index
                        for index, row in enumerate(collection)
                        if isinstance(row, Mapping) and row.get("id") == target_id
                    ),
                    None,
                )
                if target_index is None:
                    raise ValueError(f"protocol DSL patch target does not exist: {target_id}")
                if value_id != target_id:
                    raise ValueError("replacement value id must equal target_id")
                collection[target_index] = value
            else:
                if not isinstance(value_id, str):
                    raise ValueError("inserted DSL object must have an id")
                if any(
                    isinstance(row, Mapping) and row.get("id") == value_id
                    for row in collection
                ):
                    return _dry_run_failure(
                        validation=validation,
                        operation_signature=operation_signature,
                        failure_code="protocol_dsl_patch.duplicate_insertion",
                        category="patch_duplicate_insertion",
                        message=(
                            "protocol DSL patch insert id already exists: " + value_id
                        ),
                        details={"operation_index": operation_index, "id": value_id},
                    )
                collection.append(value)
    except (TypeError, ValueError, KeyError) as exc:
        return _dry_run_failure(
            validation=validation,
            operation_signature=operation_signature,
            failure_code="protocol_dsl_patch.application_failed",
            category="patch_application_failure",
            message=str(exc),
        )

    repaired_transition_by_id = {
        str(row.get("id")): row
        for row in repaired.get("transitions", [])
        if isinstance(row, Mapping) and isinstance(row.get("id"), str)
    }
    repaired_state_ids = {
        str(row.get("id"))
        for row in repaired.get("states", [])
        if isinstance(row, Mapping) and isinstance(row.get("id"), str)
    }
    for precondition in deferred_fact_preconditions:
        fact_id = str(precondition.get("fact_id", ""))
        consumer_rule_id = precondition.get("consumer_rule_id")
        consumers = [
            rule_id
            for rule_id, transition in repaired_transition_by_id.items()
            if isinstance(transition.get("pre_state"), Mapping)
            and transition["pre_state"].get("state") == fact_id
        ]
        if (
            fact_id not in repaired_state_ids
            or not consumers
            or (
                isinstance(consumer_rule_id, str)
                and consumer_rule_id not in consumers
            )
        ):
            return _dry_run_failure(
                validation=validation,
                operation_signature=operation_signature,
                failure_code="protocol_dsl_patch.fact_not_consumed",
                category="patch_precondition_failure",
                message=f"required state fact is not consumed after Patch: {fact_id}",
                details={
                    "precondition": dict(precondition),
                    "observed_consumers": sorted(consumers),
                },
            )

    ast_diff = normalized_protocol_dsl_ast_diff(protocol_dsl, repaired)
    if ast_diff["changed"] is not True:
        return {
            **_dry_run_failure(
                validation=validation,
                operation_signature=operation_signature,
                failure_code="protocol_dsl_patch.no_op",
                category="patch_no_op",
                message="protocol DSL patch produced no structural change",
            ),
            "ast_diff_signature": ast_diff["ast_diff_signature"],
            "normalized_ast_diff": ast_diff,
        }
    if _hash(repaired.get("security_properties", [])) != before_properties_hash:
        return {
            **_dry_run_failure(
                validation=validation,
                operation_signature=operation_signature,
                failure_code="protocol_dsl_patch.property_freeze_failed",
                category="patch_property_freeze_failure",
                message="protocol DSL patch violated the property freeze policy",
            ),
            "ast_diff_signature": ast_diff["ast_diff_signature"],
            "normalized_ast_diff": ast_diff,
        }
    dsl_validation = validate_protocol_dsl(repaired)
    if dsl_validation.get("passed") is not True:
        codes = [
            str(row.get("code", "dsl.invalid"))
            for row in dsl_validation.get("violations", [])
            if isinstance(row, Mapping)
        ]
        return {
            **_dry_run_failure(
                validation=validation,
                operation_signature=operation_signature,
                failure_code="protocol_dsl_patch.invalid_result",
                category="patch_invalid_dsl",
                message="protocol DSL patch produced an invalid DSL: " + ",".join(codes),
                violations=[
                    row
                    for row in dsl_validation.get("violations", [])
                    if isinstance(row, Mapping)
                ],
            ),
            "ast_diff_signature": ast_diff["ast_diff_signature"],
            "normalized_ast_diff": ast_diff,
        }
    try:
        compiled = compile_protocol_dsl(repaired)
    except (TypeError, ValueError, KeyError) as exc:
        return {
            **_dry_run_failure(
                validation=validation,
                operation_signature=operation_signature,
                failure_code="protocol_dsl_patch.compile_failed",
                category="patch_compile_failure",
                message=f"protocol DSL patch failed deterministic compilation: {exc}",
            ),
            "ast_diff_signature": ast_diff["ast_diff_signature"],
            "normalized_ast_diff": ast_diff,
        }
    if _hash(compiled["property_ast"]) != before_property_ast_hash:
        return {
            **_dry_run_failure(
                validation=validation,
                operation_signature=operation_signature,
                failure_code="protocol_dsl_patch.property_ast_changed",
                category="patch_property_freeze_failure",
                message="protocol DSL patch changed the compiled Property AST",
            ),
            "ast_diff_signature": ast_diff["ast_diff_signature"],
            "normalized_ast_diff": ast_diff,
        }
    return {
        "schema_version": "protocol-dsl-patch-dry-run/1.0",
        "passed": True,
        "classification_status": "classified",
        "outcome": "accepted",
        "category": "patch_dry_run_passed",
        "failure_code": None,
        "termination_reason": "dry_run_passed",
        "message": "Patch passed local dry-run without invoking Tamarin",
        "tamarin_invoked": False,
        "operation_signature": operation_signature,
        "ast_diff_signature": ast_diff["ast_diff_signature"],
        "normalized_ast_diff": ast_diff,
        "patch_validation": validation,
        "protocol_dsl": repaired,
        "dsl_validation": dsl_validation,
        "compiled": compiled,
        "base_dsl_sha256": before_hash,
        "result_dsl_sha256": _hash(repaired),
        "property_declarations_sha256": before_properties_hash,
        "property_ast_sha256": before_property_ast_hash,
    }


def apply_protocol_dsl_patch(
    protocol_dsl: Mapping[str, Any],
    patch: Mapping[str, Any],
    *,
    required_template: str | None = None,
) -> dict[str, Any]:
    """Apply a model Patch only after its backend-owned dry-run passes."""

    dry_run = dry_run_protocol_dsl_patch(
        protocol_dsl,
        patch,
        required_template=required_template,
    )
    if dry_run.get("passed") is not True:
        raise ProtocolDslPatchError(
            str(dry_run.get("message", "protocol DSL patch dry-run failed")),
            failure_code=str(
                dry_run.get("failure_code", "protocol_dsl_patch.application_failed")
            ),
            category=str(dry_run.get("category", "patch_application_failure")),
            details=dry_run,
        )
    repaired = deepcopy(dict(dry_run["protocol_dsl"]))
    compiled = deepcopy(dict(dry_run["compiled"]))
    patch_signature = _hash(
        {
            "schema_version": "protocol-dsl-patch-signature/2.0",
            "base_dsl_sha256": dry_run["base_dsl_sha256"],
            "repair_template": patch["repair_template"],
            "operation_signature": dry_run["operation_signature"],
            "ast_diff_signature": dry_run["ast_diff_signature"],
            "result_dsl_sha256": dry_run["result_dsl_sha256"],
        }
    )
    dry_run_report = {
        key: deepcopy(value)
        for key, value in dry_run.items()
        if key not in {"protocol_dsl", "compiled"}
    }
    return {
        "schema_version": "1.1",
        "protocol_dsl": repaired,
        "dsl_validation": deepcopy(dict(dry_run["dsl_validation"])),
        "compiled": compiled,
        "typed_patch": deepcopy(dict(patch)),
        "patch_validation": deepcopy(dict(dry_run["patch_validation"])),
        "dry_run_report": dry_run_report,
        "patch_signature": patch_signature,
        "operation_signature": dry_run["operation_signature"],
        "ast_diff_signature": dry_run["ast_diff_signature"],
        "normalized_ast_diff": deepcopy(dict(dry_run["normalized_ast_diff"])),
        "base_dsl_sha256": dry_run["base_dsl_sha256"],
        "result_dsl_sha256": dry_run["result_dsl_sha256"],
        "property_ast_frozen": True,
        "property_declarations_sha256": dry_run["property_declarations_sha256"],
        "property_ast_sha256": dry_run["property_ast_sha256"],
    }


def normalize_failure(code: str) -> str:
    lowered = code.lower()
    mapping = (
        (("unknown_term", "unknown_variable", "variable_binding"), "unknown_variable_origin"),
        (("receive", "network"), "missing_receive_binding"),
        (("fresh",), "missing_fresh_declaration"),
        (("persistent", "key_fact"), "missing_persistent_key_fact"),
        (("dropped_future_variable", "state_payload"), "dropped_state_variable"),
        (("key_ownership", "key.owner"), "invalid_key_ownership"),
        (("crypto_operand", "field_type"), "invalid_crypto_operand_type"),
        (("unvalidated_ciphertext",), "unvalidated_ciphertext"),
        (("action_missing", "action_emission"), "missing_action_emission"),
        (("honest_trace", "witness"), "unreachable_honest_trace"),
        (("arity",), "inconsistent_fact_arity"),
        (("compromise",), "invalid_compromise_mapping"),
        (("deriv",), "tamarin_message_derivation"),
        (("falsified", "property_verification"), "property_falsification"),
        (("semantic",), "semantic_contract_regression"),
    )
    for needles, normalized in mapping:
        if any(needle in lowered for needle in needles):
            return normalized
    return "semantic_contract_regression"


def enumerate_dsl_repairs(
    protocol_dsl: Mapping[str, Any],
    failures: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Enumerate only repairs whose payload can be proven by local structure."""

    report = validate_protocol_dsl(protocol_dsl)
    rows = [
        dict(row)
        for row in [*report.get("violations", []), *failures]
        if isinstance(row, Mapping)
    ]
    options: list[dict[str, Any]] = []
    base_hash = _hash(protocol_dsl)

    def register(template_id: str, summary: str, patch: Mapping[str, Any], preconditions: list[str]) -> None:
        metadata = REPAIR_REGISTRY[template_id]
        options.append({
            "option_id": template_id + ":" + _hash(patch)[:16],
            "template_id": template_id,
            "failure_code": metadata["failure_code"],
            "level": 1,
            "machine_unique": True,
            "summary": summary,
            "typed_input_slots": list(metadata["typed_slots"]),
            "dynamic_slot_constraints": preconditions,
            "base_dsl_sha256": base_hash,
            "property_freeze_policy": metadata["property_freeze_policy"],
            "knowledge_lifecycle_precondition": "current local structure uniquely determines every slot",
            "expected_invariant_delta": "target failure removed and no new validation code introduced",
            "no_regression_checks": ["dsl_validation", "knowledge_flow", "state_lifecycle", "deterministic_compile", "property_freeze"],
            "preconditions": preconditions,
            "internal_patch": dict(patch),
        })

    for row in rows:
        code = str(row.get("code", ""))
        normalized = normalize_failure(code)
        facts = row.get("facts") if isinstance(row.get("facts"), Mapping) else {}
        if normalized == "unvalidated_ciphertext":
            transition_id = facts.get("transition")
            ciphertext = facts.get("ciphertext")
            transition_index = next(
                (
                    index
                    for index, transition in enumerate(
                        protocol_dsl.get("transitions", [])
                    )
                    if isinstance(transition, Mapping)
                    and transition.get("id") == transition_id
                ),
                None,
            )
            if transition_index is None or not isinstance(ciphertext, str):
                continue
            transition = protocol_dsl["transitions"][transition_index]
            receive = transition.get("receive")
            if not (
                isinstance(receive, Mapping)
                and receive.get("kind") == "variable"
                and receive.get("name") == ciphertext
            ):
                continue
            matching_bindings = []
            for binding_index, binding in enumerate(
                transition.get("let_bindings", [])
            ):
                term = binding.get("term") if isinstance(binding, Mapping) else None
                message = term.get("message") if isinstance(term, Mapping) else None
                if (
                    isinstance(binding, Mapping)
                    and isinstance(binding.get("name"), str)
                    and isinstance(term, Mapping)
                    and term.get("kind")
                    in {"symmetric_decrypt", "asymmetric_decrypt"}
                    and isinstance(message, Mapping)
                    and message.get("kind") == "variable"
                    and message.get("name") == ciphertext
                    and isinstance(term.get("key"), Mapping)
                ):
                    matching_bindings.append((binding_index, binding, term))
            if len(matching_bindings) != 1:
                continue

            def variable_reference_count(value: Any, name: str) -> int:
                if isinstance(value, list):
                    return sum(variable_reference_count(item, name) for item in value)
                if not isinstance(value, Mapping):
                    return 0
                own = int(value.get("kind") == "variable" and value.get("name") == name)
                return own + sum(
                    variable_reference_count(item, name) for item in value.values()
                )

            # The raw ciphertext may occur only as the receive binder and the
            # operand of this one destructor.  Otherwise removing the local
            # name could alter unrelated protocol semantics.
            if variable_reference_count(transition, ciphertext) != 2:
                continue
            binding_index, binding, decrypt_term = matching_bindings[0]
            plaintext_name = str(binding["name"])
            claims: set[str] = set()

            def collect_claims(value: Any) -> None:
                if isinstance(value, list):
                    for item in value:
                        collect_claims(item)
                elif isinstance(value, Mapping):
                    if (
                        value.get("kind") == "variable"
                        and value.get("name") == plaintext_name
                        and isinstance(value.get("type"), str)
                    ):
                        claims.add(str(value["type"]))
                    for item in value.values():
                        collect_claims(item)

            collect_claims(transition)
            if len(claims) != 1:
                continue
            constructor = (
                "symmetric_encrypt"
                if decrypt_term.get("kind") == "symmetric_decrypt"
                else "asymmetric_encrypt"
            )
            validated_receive = {
                "kind": constructor,
                "message": {
                    "kind": "variable",
                    "name": plaintext_name,
                    "type": next(iter(claims)),
                },
                "key": deepcopy(decrypt_term["key"]),
            }
            register(
                "receive_ciphertext.validate_constructor_v1",
                f"replace raw ciphertext destruction with a validated constructor pattern at {transition_id}",
                {
                    "operation": "validate_ciphertext_receive",
                    "transition_index": transition_index,
                    "transition_id": transition_id,
                    "binding_index": binding_index,
                    "ciphertext": ciphertext,
                    "receive": validated_receive,
                },
                [
                    "exactly one destructor consumes the raw received ciphertext",
                    "the raw ciphertext has no other references",
                    "the plaintext binding has exactly one declared use type",
                ],
            )
            continue
        if normalized in {"missing_receive_binding", "missing_action_emission", "inconsistent_fact_arity"}:
            transition_id = facts.get("transition")
            transition_index = next((index for index, transition in enumerate(protocol_dsl.get("transitions", [])) if isinstance(transition, Mapping) and transition.get("id") == transition_id), None)
            if transition_index is None:
                continue
            if normalized == "missing_receive_binding" and isinstance(facts.get("receive"), Mapping):
                register("receive_binding.insert_unique_v1", f"insert uniquely supplied receive binding at {transition_id}", {"operation": "set_receive", "transition_index": transition_index, "transition_id": transition_id, "receive": dict(facts["receive"])}, ["failure evidence supplies exactly one fully typed receive term", "transition currently has no receive term"])
            elif normalized == "missing_action_emission" and isinstance(facts.get("action"), Mapping):
                register("action_coverage.emit_unique_v1", f"emit uniquely supplied action at {transition_id}", {"operation": "append_action", "transition_index": transition_index, "transition_id": transition_id, "action": dict(facts["action"])}, ["failure evidence supplies exactly one fully typed action", "action name is not already emitted"])
            elif normalized == "inconsistent_fact_arity" and isinstance(facts.get("arguments"), list):
                register("state_arity.align_declared_v1", f"align post-state payload at {transition_id}", {"operation": "set_state_arguments", "transition_index": transition_index, "transition_id": transition_id, "arguments": deepcopy(facts["arguments"])}, ["arguments are fully typed", "argument count equals the declared state signature"])
            continue
        if normalized == "unreachable_honest_trace" and "witness_order" in code:
            # Reordering a focused reachability goal changes its meaning.  The
            # verifier therefore reports it, but no machine repair is offered.
            continue
        if normalized == "unreachable_honest_trace" and "witness_coverage" in code:
            witness_ids = [
                prop.get("id") for prop in protocol_dsl.get("security_properties", [])
                if isinstance(prop, Mapping) and prop.get("kind") == "exists_trace"
            ]
            if len(witness_ids) == 1:
                register("honest_trace.coverage_v1", "synchronize the sole canonical witness candidate with observable honest-trace actions", {"operation": "sync_honest_witness", "property_id": witness_ids[0]}, ["exactly one exists-trace witness exists", "events are copied from declared transition emissions in honest-trace order", "actionless transitions contribute no synthetic event"])
            continue
        if normalized != "dropped_state_variable":
            continue
        transition_id = facts.get("transition")
        variables = facts.get("variables")
        if not isinstance(transition_id, str) or not isinstance(variables, list) or len(variables) != 1:
            continue
        variable = variables[0]
        transition_index = next(
            (
                index
                for index, transition in enumerate(protocol_dsl.get("transitions", []))
                if isinstance(transition, Mapping) and transition.get("id") == transition_id
            ),
            None,
        )
        if transition_index is None:
            continue
        transition = protocol_dsl["transitions"][transition_index]
        post = transition.get("post_state") if isinstance(transition, Mapping) else None
        if not isinstance(post, Mapping) or not isinstance(post.get("state"), str):
            continue
        state = next(
            (
                item
                for item in protocol_dsl.get("states", [])
                if isinstance(item, Mapping) and item.get("id") == post["state"]
            ),
            None,
        )
        if not isinstance(state, Mapping):
            continue
        field = next(
            (
                item
                for item in state.get("fields", [])
                if isinstance(item, Mapping) and item.get("name") == variable
            ),
            None,
        )
        if not isinstance(field, Mapping):
            continue
        patch = {
            "operation": "append_state_payload",
            "transition_index": transition_index,
            "transition_id": transition_id,
            "state": post["state"],
            "variable": variable,
            "type": field.get("type"),
        }
        register("state_payload.append_unique_v1", f"carry {variable} in {post['state']} after {transition_id}", patch, ["state declaration already contains the same typed field", "the value is produced locally and required by the next role transition"])
    unique = {row["option_id"]: row for row in options}
    normalized_codes = sorted({normalize_failure(str(row.get("code", ""))) for row in rows})
    if unique:
        terminal = None
    elif any(code in {"invalid_key_ownership", "invalid_crypto_operand_type", "unreachable_honest_trace"} for code in normalized_codes):
        terminal = "upstream_ambiguity"
    elif rows:
        terminal = "no_semantics_preserving_repair"
    else:
        terminal = "template_coverage_missing"
    return {
        "schema_version": "1.0",
        "failure_codes": normalized_codes,
        "options": [unique[key] for key in sorted(unique)],
        "repair_registry": REPAIR_REGISTRY,
        "terminal_reason": terminal,
        "enumeration_sha256": _hash({"failures": normalized_codes, "options": [unique[key] for key in sorted(unique)]}),
    }


def apply_dsl_repair(
    protocol_dsl: Mapping[str, Any],
    option: Mapping[str, Any],
) -> dict[str, Any]:
    if option.get("machine_unique") is not True or option.get("level") != 1:
        raise ValueError("only a unique level-1 machine repair may be applied directly")
    if option.get("base_dsl_sha256") != _hash(protocol_dsl):
        raise ValueError("repair base DSL drifted")
    patch = option.get("internal_patch")
    if not isinstance(patch, Mapping) or patch.get("operation") not in {
        "append_state_payload", "set_state_arguments", "set_receive",
        "append_action", "sync_honest_witness", "validate_ciphertext_receive",
    }:
        raise ValueError("unsupported DSL repair operation")
    repaired = deepcopy(dict(protocol_dsl))
    operation = str(patch["operation"])
    before_properties = _hash(protocol_dsl.get("security_properties", []))
    if operation == "sync_honest_witness":
        transitions = {row.get("id"): row for row in repaired.get("transitions", []) if isinstance(row, Mapping)}
        events = [
            {
                "action": action.get("name"),
                "arguments": deepcopy(action.get("arguments", [])),
            }
            for transition_id in repaired.get("honest_trace", [])
            for action in transitions.get(transition_id, {}).get("emitted_actions", [])
            if isinstance(action, Mapping) and isinstance(action.get("name"), str)
        ]
        target = next((row for row in repaired.get("security_properties", []) if isinstance(row, Mapping) and row.get("id") == patch.get("property_id") and row.get("kind") == "exists_trace"), None)
        if not isinstance(target, dict) or not events:
            raise ValueError("honest witness target is no longer unique")
        target["events"] = events
    else:
        index = patch.get("transition_index")
        if isinstance(index, bool) or not isinstance(index, int):
            raise ValueError("repair transition index is invalid")
        transition = repaired["transitions"][index]
        if transition.get("id") != patch.get("transition_id"):
            raise ValueError("repair target drifted")
        if operation == "append_state_payload":
            arguments = transition["post_state"].setdefault("arguments", [])
            variable = str(patch["variable"])
            if any(isinstance(term, Mapping) and term.get("kind") == "variable" and term.get("name") == variable for term in arguments):
                raise ValueError("repair no longer shrinks the failure set")
            arguments.append({"kind": "variable", "name": variable, "type": patch.get("type")})
        elif operation == "set_state_arguments":
            transition["post_state"]["arguments"] = deepcopy(patch["arguments"])
        elif operation == "set_receive":
            if transition.get("receive") is not None:
                raise ValueError("receive target is not empty")
            transition["receive"] = deepcopy(patch["receive"])
        elif operation == "append_action":
            action = deepcopy(patch["action"])
            if any(row.get("name") == action.get("name") for row in transition.get("emitted_actions", []) if isinstance(row, Mapping)):
                raise ValueError("action target already exists")
            transition.setdefault("emitted_actions", []).append(action)
        elif operation == "validate_ciphertext_receive":
            receive = transition.get("receive")
            if not (
                isinstance(receive, Mapping)
                and receive.get("kind") == "variable"
                and receive.get("name") == patch.get("ciphertext")
            ):
                raise ValueError("ciphertext receive repair target drifted")
            binding_index = patch.get("binding_index")
            bindings = transition.get("let_bindings")
            if (
                isinstance(binding_index, bool)
                or not isinstance(binding_index, int)
                or not isinstance(bindings, list)
                or not 0 <= binding_index < len(bindings)
            ):
                raise ValueError("ciphertext destructor binding target drifted")
            transition["receive"] = deepcopy(patch["receive"])
            del bindings[binding_index]
    before_codes = {row["code"] for row in validate_protocol_dsl(protocol_dsl)["violations"]}
    if operation != "sync_honest_witness" and _hash(repaired.get("security_properties", [])) != before_properties:
        raise ValueError("repair violated the property freeze policy")
    after = validate_protocol_dsl(repaired)
    after_codes = {row["code"] for row in after["violations"]}
    if operation == "append_state_payload" and "lifecycle.dropped_future_variable" in after_codes:
        raise ValueError("repair did not close the targeted lifecycle constraint")
    if after_codes - before_codes:
        raise ValueError("repair introduced a new static failure")
    compiled = compile_protocol_dsl(repaired) if after["passed"] else None
    return {
        "schema_version": "1.0",
        "option_id": option["option_id"],
        "protocol_dsl": repaired,
        "dsl_validation": after,
        "compiled": compiled,
        "before_failure_codes": sorted(before_codes),
        "after_failure_codes": sorted(after_codes),
        "strictly_shrunk": len(after_codes) < len(before_codes),
        "property_freeze_preserved": (
            operation == "sync_honest_witness"
            or _hash(repaired.get("security_properties", [])) == before_properties
        ),
        "repair_sha256": _hash({"option": option["option_id"], "dsl": repaired}),
    }


__all__ = [
    "FAILURE_TAXONOMY",
    "MODEL_PATCH_OPERATIONS",
    "PATCH_PRECONDITION_KINDS",
    "ProtocolDslPatchError",
    "REPAIR_REGISTRY",
    "apply_dsl_repair",
    "apply_protocol_dsl_patch",
    "dry_run_protocol_dsl_patch",
    "enumerate_dsl_repairs",
    "localize_protocol_dsl_patch_error",
    "normalize_failure",
    "normalized_protocol_dsl_ast_diff",
    "protocol_dsl_ast_signature",
    "protocol_dsl_patch_contract",
    "protocol_dsl_patch_operation_signature",
    "validate_protocol_dsl_patch",
    "verification_error_signature",
]
