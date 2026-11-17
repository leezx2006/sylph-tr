"""Protocol-specific semantic mutation algebra.

Operators target correlated drift: the model event vocabulary and its generated
properties may change together, so ordinary type checks still see a consistent
artifact even though a requirement-relevant observation disappeared.
"""

from __future__ import annotations

import json
from typing import Any, Mapping, Sequence

from sylph_tr.generation.protocol_dsl import canonical_hash


MUTATION_OPERATORS = frozenset(
    {
        "joint_drop_action_binding",
        "joint_substitute_action_binding",
        "drop_model_action_binding",
        "drop_property_event_binding",
        "drop_security_property",
        "weaken_property_kind",
        "remove_transition_operator",
        "broaden_compromise_exception",
        "joint_swap_agent_roles",
        "joint_remove_check_and_goal",
        "joint_persist_state_and_weaken_property",
        "replace_symmetric_io_with_signature",
    }
)


class SemanticMutationError(ValueError):
    """Raised when a mutation precondition does not match the candidate."""


def _contains_kind(value: Any, kind: str) -> bool:
    if isinstance(value, Mapping):
        return value.get("kind") == kind or any(_contains_kind(item, kind) for item in value.values())
    if isinstance(value, list):
        return any(_contains_kind(item, kind) for item in value)
    return False


def _is_named_variable(term: Any, name: str) -> bool:
    return isinstance(term, Mapping) and term.get("kind") == "variable" and term.get("name") == name


def apply_semantic_mutation(
    dsl: Mapping[str, Any], specification: Mapping[str, Any]
) -> dict[str, Any]:
    operator = specification.get("operator")
    if operator not in MUTATION_OPERATORS:
        raise SemanticMutationError(f"unsupported semantic mutation operator: {operator!r}")

    # Round-trip through JSON so an in-memory fixture with shared dict objects
    # behaves exactly like a materialized benchmark artifact.
    mutated = json.loads(json.dumps(dict(dsl), ensure_ascii=False))
    changed_paths: list[str] = []

    if operator in {
        "joint_drop_action_binding",
        "drop_model_action_binding",
        "drop_property_event_binding",
    }:
        variable = str(specification.get("variable", ""))
        actions = {str(row) for row in specification.get("actions", [])}
        properties = {str(row) for row in specification.get("properties", [])}
        if not variable or not actions:
            raise SemanticMutationError(f"{operator} requires variable and actions")
        if operator != "drop_property_event_binding":
            for tindex, transition in enumerate(mutated.get("transitions", [])):
                for aindex, action in enumerate(transition.get("emitted_actions", [])):
                    if action.get("name") not in actions:
                        continue
                    before = list(action.get("arguments", []))
                    action["arguments"] = [term for term in before if not _is_named_variable(term, variable)]
                    if action["arguments"] != before:
                        changed_paths.append(f"transitions[{tindex}].emitted_actions[{aindex}].arguments")
        if operator != "drop_model_action_binding":
            for pindex, prop in enumerate(mutated.get("security_properties", [])):
                if properties and prop.get("id") not in properties:
                    continue
                for eindex, event in enumerate(prop.get("events", [])):
                    if event.get("action") not in actions:
                        continue
                    before = list(event.get("arguments", []))
                    event["arguments"] = [term for term in before if not _is_named_variable(term, variable)]
                    if event["arguments"] != before:
                        changed_paths.append(f"security_properties[{pindex}].events[{eindex}].arguments")

    elif operator == "joint_substitute_action_binding":
        source = str(specification.get("source_variable", ""))
        target = str(specification.get("target_variable", ""))
        actions = {str(row) for row in specification.get("actions", [])}
        properties = {str(row) for row in specification.get("properties", [])}
        declared_types = {
            str(row.get("id")): str(row.get("type"))
            for row in mutated.get("terms", [])
            if isinstance(row, Mapping)
        }
        if (
            not source
            or not target
            or source == target
            or not actions
            or source not in declared_types
            or target not in declared_types
            or declared_types[source] != declared_types[target]
        ):
            raise SemanticMutationError(
                "joint_substitute_action_binding requires distinct declared same-typed variables and actions"
            )
        model_changes = 0
        property_changes = 0
        for tindex, transition in enumerate(mutated.get("transitions", [])):
            for aindex, action in enumerate(transition.get("emitted_actions", [])):
                if action.get("name") not in actions:
                    continue
                changed = False
                for argument in action.get("arguments", []):
                    if _is_named_variable(argument, source):
                        argument["name"] = target
                        changed = True
                if changed:
                    model_changes += 1
                    changed_paths.append(
                        f"transitions[{tindex}].emitted_actions[{aindex}].arguments"
                    )
        for pindex, prop in enumerate(mutated.get("security_properties", [])):
            if properties and prop.get("id") not in properties:
                continue
            for eindex, event in enumerate(prop.get("events", [])):
                if event.get("action") not in actions:
                    continue
                changed = False
                for argument in event.get("arguments", []):
                    if _is_named_variable(argument, source):
                        argument["name"] = target
                        changed = True
                if changed:
                    property_changes += 1
                    changed_paths.append(
                        f"security_properties[{pindex}].events[{eindex}].arguments"
                    )
        if not model_changes or not property_changes:
            raise SemanticMutationError(
                "joint_substitute_action_binding must change both model and property sides"
            )

    elif operator == "drop_security_property":
        property_id = str(specification.get("property_id", ""))
        before = list(mutated.get("security_properties", []))
        mutated["security_properties"] = [row for row in before if row.get("id") != property_id]
        if mutated["security_properties"] != before:
            changed_paths.append("security_properties")

    elif operator == "weaken_property_kind":
        property_id = str(specification.get("property_id", ""))
        target_kind = str(specification.get("target_kind", ""))
        decouple_variable = str(specification.get("decouple_variable", ""))
        alias_name = str(specification.get("alias_name", ""))
        alias_type = str(specification.get("alias_type", "message"))
        for index, prop in enumerate(mutated.get("security_properties", [])):
            if prop.get("id") == property_id and prop.get("kind") != target_kind:
                prop["kind"] = target_kind
                changed_paths.append(f"security_properties[{index}].kind")
                if decouple_variable and alias_name:
                    events = prop.get("events", [])
                    if events:
                        witness = events[0]
                        before = list(witness.get("arguments", []))
                        witness["arguments"] = [
                            {"kind": "variable", "name": alias_name, "type": alias_type}
                            if _is_named_variable(term, decouple_variable)
                            else term
                            for term in before
                        ]
                        if witness["arguments"] != before:
                            changed_paths.append(
                                f"security_properties[{index}].events[0].arguments"
                            )
                            if not any(
                                row.get("id") == alias_name
                                for row in mutated.get("terms", [])
                                if isinstance(row, Mapping)
                            ):
                                mutated.setdefault("terms", []).append(
                                    {"id": alias_name, "type": alias_type, "owner": None}
                                )
                                changed_paths.append("terms")

    elif operator == "remove_transition_operator":
        transition_id = str(specification.get("transition_id", ""))
        term_kind = str(specification.get("term_kind", ""))
        for tindex, transition in enumerate(mutated.get("transitions", [])):
            if transition.get("id") != transition_id:
                continue
            before = list(transition.get("let_bindings", []))
            transition["let_bindings"] = [row for row in before if not _contains_kind(row, term_kind)]
            if transition["let_bindings"] != before:
                changed_paths.append(f"transitions[{tindex}].let_bindings")

    elif operator == "broaden_compromise_exception":
        property_id = str(specification.get("property_id", ""))
        capability_id = str(specification.get("capability_id", ""))
        known = {str(row.get("id")) for row in mutated.get("compromise_capabilities", [])}
        if capability_id not in known:
            raise SemanticMutationError(f"unknown compromise capability: {capability_id}")
        for pindex, prop in enumerate(mutated.get("security_properties", [])):
            if prop.get("id") != property_id:
                continue
            exceptions = prop.setdefault("compromise_exceptions", [])
            if capability_id not in exceptions:
                exceptions.append(capability_id)
                changed_paths.append(f"security_properties[{pindex}].compromise_exceptions")

    elif operator == "joint_swap_agent_roles":
        role_a = str(specification.get("role_a", ""))
        role_b = str(specification.get("role_b", ""))
        actions = {str(row) for row in specification.get("actions", [])}
        properties = {str(row) for row in specification.get("properties", [])}
        if not role_a or not role_b or role_a == role_b or not actions:
            raise SemanticMutationError("joint_swap_agent_roles requires two distinct roles and actions")

        def swap(term: Any) -> bool:
            if not isinstance(term, Mapping) or term.get("kind") != "agent":
                return False
            if term.get("role") == role_a:
                term["role"] = role_b
                return True
            if term.get("role") == role_b:
                term["role"] = role_a
                return True
            return False

        for tindex, transition in enumerate(mutated.get("transitions", [])):
            for aindex, action in enumerate(transition.get("emitted_actions", [])):
                action_changed = False
                if action.get("name") in actions:
                    for term in action.get("arguments", []):
                        action_changed = swap(term) or action_changed
                if action_changed:
                    changed_paths.append(f"transitions[{tindex}].emitted_actions[{aindex}].arguments")
        for pindex, prop in enumerate(mutated.get("security_properties", [])):
            if properties and prop.get("id") not in properties:
                continue
            for eindex, event in enumerate(prop.get("events", [])):
                event_changed = False
                if event.get("action") in actions:
                    for term in event.get("arguments", []):
                        event_changed = swap(term) or event_changed
                if event_changed:
                    changed_paths.append(f"security_properties[{pindex}].events[{eindex}].arguments")

    elif operator == "joint_remove_check_and_goal":
        transition_id = str(specification.get("transition_id", ""))
        term_kind = str(specification.get("term_kind", ""))
        property_id = str(specification.get("property_id", ""))
        for tindex, transition in enumerate(mutated.get("transitions", [])):
            if transition.get("id") != transition_id:
                continue
            before = list(transition.get("let_bindings", []))
            transition["let_bindings"] = [row for row in before if not _contains_kind(row, term_kind)]
            if transition["let_bindings"] != before:
                changed_paths.append(f"transitions[{tindex}].let_bindings")
        before_properties = list(mutated.get("security_properties", []))
        mutated["security_properties"] = [row for row in before_properties if row.get("id") != property_id]
        if mutated["security_properties"] != before_properties:
            changed_paths.append("security_properties")

    elif operator == "joint_persist_state_and_weaken_property":
        state_id = str(specification.get("state_id", ""))
        property_id = str(specification.get("property_id", ""))
        target_kind = str(specification.get("target_kind", "noninjective_agreement"))
        for sindex, state in enumerate(mutated.get("states", [])):
            if state.get("id") == state_id and state.get("persistent") is not True:
                state["persistent"] = True
                changed_paths.append(f"states[{sindex}].persistent")
        for pindex, prop in enumerate(mutated.get("security_properties", [])):
            if prop.get("id") == property_id and prop.get("kind") != target_kind:
                prop["kind"] = target_kind
                changed_paths.append(f"security_properties[{pindex}].kind")

    elif operator == "replace_symmetric_io_with_signature":
        variable = str(specification.get("variable", ""))
        sender_role = str(specification.get("sender_role", ""))
        receiver_role = str(specification.get("receiver_role", ""))
        shared_key_id = str(specification.get("shared_key_id", ""))
        signing_key_id = str(specification.get("signing_key_id", "io_signing_key"))
        signature_name = str(specification.get("signature_name", "IoSignature"))
        term_row = next(
            (
                row
                for row in mutated.get("terms", [])
                if isinstance(row, Mapping) and row.get("id") == variable
            ),
            None,
        )
        if (
            not variable
            or not sender_role
            or not receiver_role
            or term_row is None
            or not shared_key_id
        ):
            raise SemanticMutationError(
                "replace_symmetric_io_with_signature requires roles, payload, and shared key"
            )
        payload = {
            "kind": "variable",
            "name": variable,
            "type": str(term_row.get("type", "message")),
        }
        if not any(
            isinstance(row, Mapping) and row.get("id") == signing_key_id
            for row in mutated.get("long_term_keys", [])
        ):
            mutated.setdefault("long_term_keys", []).append(
                {
                    "id": signing_key_id,
                    "owner": sender_role,
                    "public": f"pk_{signing_key_id}",
                }
            )
            changed_paths.append("long_term_keys")
        if not any(
            isinstance(row, Mapping) and row.get("id") == signature_name
            for row in mutated.get("terms", [])
        ):
            mutated.setdefault("terms", []).append(
                {"id": signature_name, "type": "signature", "owner": None}
            )
            changed_paths.append("terms")
        sender_hits = receiver_hits = 0
        for tindex, transition in enumerate(mutated.get("transitions", [])):
            if (
                transition.get("role") == sender_role
                and _contains_kind(transition.get("send"), "symmetric_encrypt")
            ):
                transition["send"] = {
                    "kind": "tuple",
                    "items": [
                        payload,
                        {
                            "kind": "signature",
                            "message": payload,
                            "key": {
                                "kind": "long_term_private_key",
                                "key_id": signing_key_id,
                            },
                        },
                    ],
                }
                transition["requires_knowledge"] = [
                    value
                    for value in transition.get("requires_knowledge", [])
                    if value != shared_key_id
                ]
                if signing_key_id not in transition["requires_knowledge"]:
                    transition["requires_knowledge"].append(signing_key_id)
                changed_paths.extend(
                    [
                        f"transitions[{tindex}].send",
                        f"transitions[{tindex}].requires_knowledge",
                    ]
                )
                sender_hits += 1
            if (
                transition.get("role") == receiver_role
                and _contains_kind(transition.get("receive"), "symmetric_encrypt")
            ):
                signature = {
                    "kind": "variable",
                    "name": signature_name,
                    "type": "signature",
                }
                transition["receive"] = {
                    "kind": "tuple",
                    "items": [payload, signature],
                }
                transition["requires_knowledge"] = [
                    value
                    for value in transition.get("requires_knowledge", [])
                    if value != shared_key_id
                ]
                transition.setdefault("let_bindings", []).append(
                    {
                        "name": "IoSignatureValid",
                        "term": {
                            "kind": "signature_verify",
                            "signature": signature,
                            "message": payload,
                            "key": {
                                "kind": "public_key",
                                "key_id": signing_key_id,
                            },
                        },
                    }
                )
                changed_paths.extend(
                    [
                        f"transitions[{tindex}].receive",
                        f"transitions[{tindex}].requires_knowledge",
                        f"transitions[{tindex}].let_bindings",
                    ]
                )
                receiver_hits += 1
        if sender_hits != 1 or receiver_hits != 1:
            raise SemanticMutationError(
                "replace_symmetric_io_with_signature requires one matching send and receive"
            )

    if not changed_paths:
        raise SemanticMutationError(f"mutation precondition did not match: {operator}")

    return {
        "schema_version": "1.0",
        "mutation_id": str(specification.get("id") or operator),
        "operator": operator,
        "semantic_target": specification.get("semantic_target"),
        "changed_paths": changed_paths,
        "source_dsl_sha256": canonical_hash(dsl),
        "mutant_dsl_sha256": canonical_hash(mutated),
        "protocol_dsl": mutated,
    }


def generate_semantic_mutants(
    dsl: Mapping[str, Any], specifications: Sequence[Mapping[str, Any]]
) -> list[dict[str, Any]]:
    return [apply_semantic_mutation(dsl, row) for row in specifications]
