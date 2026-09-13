"""Finite, backend-owned CEGIS repair actions for the typed protocol DSL."""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Mapping, Sequence

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.compiler.protocol_dsl import compile_protocol_dsl
from sylph_tr.compiler.protocol_dsl import protocol_dsl_contract
from sylph_tr.compiler.protocol_dsl import validate_protocol_dsl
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


def _hash(value: Any) -> str:
    return canonical_sha256(value)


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
                },
                "required": ["op", "target_id", "value"],
            },
            {
                "type": "object",
                "additionalProperties": False,
                "properties": {
                    "op": {"const": insert_name},
                    "value": deepcopy(properties[collection]["items"]),
                },
                "required": ["op", "value"],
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
            },
            "required": ["op", "value"],
        }
    )
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": "https://sylph-tr.local/schemas/protocol-dsl-patch-1.0.json",
        "title": "Sylph-TR Protocol DSL Patch",
        "type": "object",
        "additionalProperties": False,
        "$defs": deepcopy(dsl.get("$defs", {})),
        "properties": {
            "schema_version": {"const": "1.0"},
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
            "schema_version": "1.0",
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
    return {
        "schema_version": "1.0",
        "passed": not violations,
        "violations": violations,
        "patch": deepcopy(dict(patch)),
        "patch_sha256": _hash(patch),
    }


def apply_protocol_dsl_patch(
    protocol_dsl: Mapping[str, Any],
    patch: Mapping[str, Any],
    *,
    required_template: str | None = None,
) -> dict[str, Any]:
    """Validate and deterministically apply a model-authored, property-frozen patch."""

    validation = validate_protocol_dsl_patch(
        patch,
        protocol_dsl,
        required_template=required_template,
    )
    if validation["passed"] is not True:
        codes = ",".join(str(row.get("code")) for row in validation["violations"])
        raise ValueError("protocol DSL patch validation failed: " + codes)
    repaired = deepcopy(dict(protocol_dsl))
    before_hash = _hash(protocol_dsl)
    before_properties_hash = _hash(protocol_dsl.get("security_properties", []))
    before_compiled = compile_protocol_dsl(protocol_dsl)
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
    for raw in patch["operations"]:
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
                raise ValueError(f"protocol DSL patch insert id already exists: {value_id}")
            collection.append(value)

    after_hash = _hash(repaired)
    if after_hash == before_hash:
        raise ValueError("protocol DSL patch produced no structural change")
    if _hash(repaired.get("security_properties", [])) != before_properties_hash:
        raise ValueError("protocol DSL patch violated the property freeze policy")
    dsl_validation = validate_protocol_dsl(repaired)
    if dsl_validation.get("passed") is not True:
        codes = ",".join(
            str(row.get("code")) for row in dsl_validation.get("violations", [])
        )
        raise ValueError("protocol DSL patch produced an invalid DSL: " + codes)
    compiled = compile_protocol_dsl(repaired)
    if _hash(compiled["property_ast"]) != before_property_ast_hash:
        raise ValueError("protocol DSL patch changed the compiled Property AST")
    patch_signature = _hash(
        {
            "schema_version": "protocol-dsl-patch-signature/1.0",
            "base_dsl_sha256": before_hash,
            "repair_template": patch["repair_template"],
            "operations": patch["operations"],
            "result_dsl_sha256": _hash(repaired),
        }
    )
    return {
        "schema_version": "1.0",
        "protocol_dsl": repaired,
        "dsl_validation": dsl_validation,
        "compiled": compiled,
        "typed_patch": deepcopy(dict(patch)),
        "patch_validation": validation,
        "patch_signature": patch_signature,
        "base_dsl_sha256": before_hash,
        "result_dsl_sha256": _hash(repaired),
        "property_ast_frozen": True,
        "property_declarations_sha256": before_properties_hash,
        "property_ast_sha256": before_property_ast_hash,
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
        if normalized == "unreachable_honest_trace" and "witness_coverage" in code:
            witness_ids = [
                prop.get("id") for prop in protocol_dsl.get("security_properties", [])
                if isinstance(prop, Mapping) and prop.get("kind") == "exists_trace"
            ]
            if len(witness_ids) == 1:
                register("honest_trace.coverage_v1", "synchronize the backend-derived witness with honest-trace actions", {"operation": "sync_honest_witness", "property_id": witness_ids[0]}, ["exactly one exists-trace witness exists", "events are copied from declared transition emissions in honest-trace order"])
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
        "append_action", "sync_honest_witness",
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
    "REPAIR_REGISTRY",
    "apply_dsl_repair",
    "apply_protocol_dsl_patch",
    "enumerate_dsl_repairs",
    "normalize_failure",
    "protocol_dsl_patch_contract",
    "validate_protocol_dsl_patch",
]
