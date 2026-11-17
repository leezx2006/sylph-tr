"""High-level, closed semantic actions with deterministic typed elaboration.

The model-facing plan deliberately contains no variable declarations, type
strings, recursive terms, state argument vectors, knowledge sets, Tamarin
facts, or proof claims.  All such representation details belong to the host
and are derived from a trusted requirement environment.


Compatibility facade and DSL projection. For the individual responsibilities,
see semantic_action_types/environment/schema/scheduling/elaboration/repairs.
"""
from __future__ import annotations

from collections import Counter
from copy import deepcopy
import json
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256

from sylph_tr.generation.planning.semantic_action_types import REQUIREMENT_ENVIRONMENT_VERSION as REQUIREMENT_ENVIRONMENT_VERSION
from sylph_tr.generation.planning.semantic_action_types import SEMANTIC_ACTION_PLAN_VERSION as SEMANTIC_ACTION_PLAN_VERSION
from sylph_tr.generation.planning.semantic_action_types import SEMANTIC_ACTION_PLAN_PATCH_VERSION as SEMANTIC_ACTION_PLAN_PATCH_VERSION
from sylph_tr.generation.planning.semantic_action_types import TYPED_ACTION_IR_VERSION as TYPED_ACTION_IR_VERSION
from sylph_tr.generation.planning.semantic_action_types import IDENTIFIER as IDENTIFIER
from sylph_tr.generation.planning.semantic_action_types import ATOMIC_TYPES as ATOMIC_TYPES
from sylph_tr.generation.planning.semantic_action_types import PARAMETRIC_TYPES as PARAMETRIC_TYPES
from sylph_tr.generation.planning.semantic_action_types import EVENT_KINDS as EVENT_KINDS
from sylph_tr.generation.planning.semantic_action_types import GOAL_KINDS as GOAL_KINDS
from sylph_tr.generation.planning.semantic_action_types import KEY_KINDS as KEY_KINDS
from sylph_tr.generation.planning.semantic_action_types import TRUST_SOURCES as TRUST_SOURCES
from sylph_tr.generation.planning.semantic_action_types import TRANSCRIPT_CONSTRUCTION_KINDS as TRANSCRIPT_CONSTRUCTION_KINDS
from sylph_tr.generation.planning.semantic_action_types import _transcript_input_refs as _transcript_input_refs
from sylph_tr.generation.planning.semantic_action_types import SemanticActionError as SemanticActionError
from sylph_tr.generation.planning.semantic_action_types import _identifier as _identifier
from sylph_tr.generation.planning.semantic_action_types import _object as _object
from sylph_tr.generation.planning.semantic_action_types import _list as _list
from sylph_tr.generation.planning.semantic_action_types import _exact_keys as _exact_keys
from sylph_tr.generation.planning.semantic_action_types import SemanticType as SemanticType
from sylph_tr.generation.planning.semantic_action_types import parse_semantic_type as parse_semantic_type
from sylph_tr.generation.planning.semantic_action_types import _require_scope as _require_scope
from sylph_tr.generation.planning.semantic_action_types import _verification_private_pair as _verification_private_pair
from sylph_tr.generation.planning.semantic_action_types import _require_signature_key as _require_signature_key
from sylph_tr.generation.planning.semantic_action_types import _require_type as _require_type
from sylph_tr.generation.planning.semantic_action_types import _dsl_type as _dsl_type

from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment as RequirementEnvironment
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment as validate_requirement_environment

from sylph_tr.generation.planning.semantic_action_schema import _closed_object as _closed_object
from sylph_tr.generation.planning.semantic_action_schema import _static_operation_domains as _static_operation_domains
from sylph_tr.generation.planning.semantic_action_schema import semantic_action_plan_contract as semantic_action_plan_contract
from sylph_tr.generation.planning.semantic_action_schema import semantic_action_plan_patch_contract as semantic_action_plan_patch_contract

from sylph_tr.compiler.semantic_action_scheduling import _split_leading_sends_before_receive as _split_leading_sends_before_receive
from sylph_tr.compiler.semantic_action_scheduling import _canonicalize_state_input_order as _canonicalize_state_input_order
from sylph_tr.compiler.semantic_action_scheduling import _continuation_requirement_preflight as _continuation_requirement_preflight
from sylph_tr.compiler.semantic_action_scheduling import _schedule_semantic_steps as _schedule_semantic_steps

from sylph_tr.compiler.semantic_action_elaboration import elaborate_semantic_action_plan as elaborate_semantic_action_plan

from sylph_tr.generation.repair.semantic_action_repairs import apply_semantic_action_plan_patch as apply_semantic_action_plan_patch
from sylph_tr.generation.repair.semantic_action_repairs import enforce_requirement_transcript_components_repair as enforce_requirement_transcript_components_repair
from sylph_tr.generation.repair.semantic_action_repairs import reorder_local_value_producers_repair as reorder_local_value_producers_repair
from sylph_tr.generation.repair.semantic_action_repairs import apply_terminal_state_output_repair as apply_terminal_state_output_repair
from sylph_tr.generation.repair.semantic_action_repairs import split_same_transition_linear_state_repair as split_same_transition_linear_state_repair
from sylph_tr.generation.repair.semantic_action_repairs import relocate_secret_events_after_confirmation_repair as relocate_secret_events_after_confirmation_repair


def project_semantic_action_plan_to_protocol_dsl(
    raw_plan: Any,
    environment: RequirementEnvironment | Mapping[str, Any],
) -> dict[str, Any]:
    """Deterministically project an accepted plan into the legacy compiler IR.

    This is a host-only compatibility projection.  The model never sees or
    supplies the returned variables, key dependencies, state arguments,
    let-bindings, recursive terms, event arguments, or property formulas.
    """

    env = environment if isinstance(environment, RequirementEnvironment) else validate_requirement_environment(environment)
    typed_ir = elaborate_semantic_action_plan(raw_plan, env)
    plan = _object(raw_plan, path="semantic_action_plan")
    scheduled_steps = [
        {
            "step_id": row["step_id"],
            "role": row["role"],
            "operations": row["operations"],
        }
        for row in typed_ir["transitions"]
    ]

    def value_term(ref: str) -> dict[str, Any]:
        semantic_type = env.values[ref]
        if ref in env.public_values:
            return {"kind": "public_constant", "value": ref, "type": _dsl_type(semantic_type)}
        return {"kind": "variable", "name": ref, "type": _dsl_type(semantic_type)}

    def message_term(message_id: str) -> dict[str, Any]:
        fields = list(env.messages[message_id]["fields"])
        if not fields:
            raise SemanticActionError("projection.empty_message", f"messages.{message_id}", "empty messages are unsupported")
        if len(fields) == 1:
            return value_term(fields[0])
        return {"kind": "tuple", "items": [value_term(ref) for ref in fields]}

    verification_to_private = {
        key_id: _verification_private_pair(env.keys, key_id)
        for key_id, row in env.keys.items() if row["kind"] == "verification_public"
    }
    encryption_to_private = {
        key_id: str(row["paired_with"])
        for key_id, row in env.keys.items()
        if row["kind"] == "encryption_public"
    }

    transitions: list[dict[str, Any]] = []
    emitted: dict[str, dict[str, Any]] = {}
    emitted_producers: dict[str, str] = {}
    for step_index, step_raw in enumerate(scheduled_steps):
        step = _object(step_raw, path=f"steps[{step_index}]")
        role = str(step["role"])
        fresh: list[dict[str, Any]] = []
        receives: list[str] = []
        sends: list[str] = []
        consumes: list[str] = []
        produces: list[str] = []
        let_bindings: list[dict[str, Any]] = []
        required_keys: set[str] = set()
        knowledge_effects: dict[str, str] = {}
        actions: list[dict[str, Any]] = []

        operations = _list(
            step["operations"], path=f"steps[{step_index}].operations"
        )
        # A rule-local value may be observed again on the network even though
        # it already enters the rule through initial knowledge or a state fact.
        # Match the scoped elaborator's source priority rather than allowing
        # textual operation order to overwrite that canonical provenance.
        entry_origins = {
            ref: "initial" for ref in env.initial_values[role]
        }
        for entry_op_raw in operations:
            entry_op = _object(
                entry_op_raw, path=f"steps[{step_index}].operations"
            )
            entry_kind = str(entry_op["kind"])
            if entry_kind not in {"consume_state", "read_persistent_state"}:
                continue
            state_id = str(entry_op["state_id"])
            state_origin = (
                "persistent_fact"
                if entry_kind == "read_persistent_state"
                else "linear_state"
            )
            for ref in env.states[state_id]["fields"]:
                entry_origins.setdefault(ref, state_origin)

        def record_knowledge_effect(ref: str, origin: str) -> None:
            if ref in env.public_values:
                return
            entry_origin = entry_origins.get(ref)
            if entry_origin is not None and entry_origin != origin:
                return
            knowledge_effects.setdefault(ref, origin)

        for op_index, op_raw in enumerate(operations):
            op = _object(op_raw, path=f"steps[{step_index}].operations[{op_index}]")
            kind = str(op["kind"])
            if kind == "fresh_value":
                ref = str(op["value_ref"])
                fresh.append({"name": ref, "type": _dsl_type(env.values[ref]), "owner": role})
                record_knowledge_effect(ref, "fresh")
            elif kind == "receive_message":
                receives.append(str(op["message_id"]))
                for ref in env.messages[str(op["message_id"])]["fields"]:
                    record_knowledge_effect(ref, "received")
            elif kind == "send_message":
                sends.append(str(op["message_id"]))
            elif kind == "create_state":
                produces.append(str(op["state_id"]))
            elif kind in {"consume_state", "read_persistent_state"}:
                consumes.append(str(op["state_id"]))
                origin = "persistent_fact" if kind == "read_persistent_state" else "linear_state"
                for ref in env.states[str(op["state_id"])]["fields"]:
                    record_knowledge_effect(ref, origin)
            elif kind in TRANSCRIPT_CONSTRUCTION_KINDS:
                components = _transcript_input_refs(op)
                if len(components) < 2:
                    raise SemanticActionError("projection.transcript_arity", f"steps[{step_index}].operations[{op_index}]", "a transcript requires at least two components")
                output = str(op["output_ref"])
                let_bindings.append({"name": output, "term": {"kind": "tuple", "items": [value_term(str(ref)) for ref in components]}, "result_type": "tuple"})
                record_knowledge_effect(output, "derived")
            elif kind == "build_pair":
                output = str(op["output_ref"])
                let_bindings.append({"name": output, "term": {"kind": "tuple", "items": [value_term(str(op["left_ref"])), value_term(str(op["right_ref"]))]}, "result_type": "tuple"})
                record_knowledge_effect(output, "derived")
            elif kind == "project_pair":
                output, source = str(op["output_ref"]), str(op["pair_ref"])
                term = {"kind": "checked_pair_projection", "term": value_term(source), "index": op["index"], "item_types": [_dsl_type(item) for item in env.values[source].items]}
                let_bindings.append({"name": output, "term": term, "result_type": _dsl_type(env.values[output])})
                record_knowledge_effect(output, "derived")
            elif kind == "derive_public_key":
                output, key_id = str(op["output_ref"]), str(op["key_ref"])
                required_keys.add(key_id)
                let_bindings.append({"name": output, "term": {"kind": "public_key", "key_id": key_id}, "result_type": "public_key"})
                record_knowledge_effect(output, "derived")
            elif kind in {"encrypt_registered", "decrypt_owned"}:
                output, key_id = str(op["output_ref"]), str(op["key_ref"])
                if kind == "encrypt_registered":
                    private_id = encryption_to_private[key_id]
                    term = {"kind": "asymmetric_encrypt", "message": value_term(str(op["message_ref"])), "key": {"kind": "public_key", "key_id": private_id}}
                else:
                    required_keys.add(key_id)
                    ciphertext = value_term(str(op["ciphertext_ref"]))
                    term = {"kind": "asymmetric_decrypt", "message": ciphertext, "key": {"kind": "long_term_private_key", "key_id": key_id}}
                    # A total destructor expression alone is not successful
                    # decryption. The Eq restriction admits only ciphertexts
                    # in the image of aenc(_, pk(this exact private key)).
                    actions.append({"name": "Eq", "arguments": [ciphertext, {"kind": "asymmetric_encrypt", "message": value_term(output), "key": {"kind": "public_key", "key_id": key_id}}]})
                let_bindings.append({"name": output, "term": term, "result_type": _dsl_type(env.values[output])})
                record_knowledge_effect(output, "derived")
            elif kind == "sign_registered":
                output = str(op["output_ref"])
                key_id = str(op["key_ref"])
                required_keys.add(key_id)
                let_bindings.append({
                    "name": output,
                    "term": {"kind": "signature", "message": value_term(str(op["message_ref"])), "key": {"kind": "long_term_private_key", "key_id": key_id}},
                    "result_type": "signature",
                })
                record_knowledge_effect(output, "derived")
            elif kind == "verify_received_signature":
                output = str(op["output_ref"])
                let_bindings.append({
                    "name": output,
                    "term": {
                        "kind": "signature_verify",
                        "message": value_term(str(op["message_ref"])),
                        "signature": value_term(str(op["signature_ref"])),
                        "key": value_term(str(op["public_key_ref"])),
                    },
                    "result_type": "boolean",
                })
                record_knowledge_effect(output, "derived")
            elif kind == "verify_registered_signature":
                output = str(op["output_ref"])
                private_id = verification_to_private[str(op["key_ref"])]
                verification_key = {"kind": "public_key", "key_id": private_id}
                if "public_key_ref" in op:
                    # Network possession is not a trust source. Load the
                    # registered key separately and enforce equality, while
                    # using the actually supplied key in the verify operation.
                    registered_name = "registered_key_" + output
                    let_bindings.append({"name": registered_name, "term": verification_key, "result_type": "public_key"})
                    verification_key = value_term(str(op["public_key_ref"]))
                    actions.append({"name": "Eq", "arguments": [verification_key, {"kind": "variable", "name": registered_name, "type": "public_key"}]})
                let_bindings.append({
                    "name": output,
                    "term": {
                        "kind": "signature_verify",
                        "message": value_term(str(op["message_ref"])),
                        "signature": value_term(str(op["signature_ref"])),
                        "key": verification_key,
                    },
                    "result_type": "boolean",
                })
                record_knowledge_effect(output, "derived")
            elif kind == "compute_mac":
                output = str(op["output_ref"])
                key_id = str(op["key_ref"])
                required_keys.add(key_id)
                let_bindings.append({
                    "name": output,
                    "term": {"kind": "mac", "message": value_term(str(op["message_ref"])), "key": {"kind": "shared_key", "key_id": key_id}},
                    "result_type": "mac",
                })
                record_knowledge_effect(output, "derived")
            elif kind == "verify_mac":
                key_id = str(op["key_ref"])
                required_keys.add(key_id)
                output = str(op["output_ref"])
                calculated = "calculated_" + str(op["output_ref"])
                let_bindings.append({
                    "name": calculated,
                    "term": {"kind": "mac", "message": value_term(str(op["message_ref"])), "key": {"kind": "shared_key", "key_id": key_id}},
                    "result_type": "mac",
                })
                # The equality action gates the rule.  A deterministic marker
                # can therefore carry the Verified<T> capability through an
                # internal state boundary without treating network data as
                # verified evidence.
                let_bindings.append({
                    "name": output,
                    "term": {
                        "kind": "public_constant",
                        "value": "verified",
                        "type": "boolean",
                    },
                    "result_type": "boolean",
                })
                actions.append({"name": "Eq", "arguments": [value_term(str(op["mac_ref"])), {"kind": "variable", "name": calculated, "type": "mac"}]})
                record_knowledge_effect(output, "derived")
            elif kind == "contribute_dh_share":
                output = str(op["output_ref"])
                let_bindings.append({"name": output, "term": {"kind": "dh_share", "term": value_term(str(op["exponent_ref"]))}, "result_type": "dh_share"})
                record_knowledge_effect(output, "derived")
            elif kind == "derive_session_key":
                output = str(op["output_ref"])
                let_bindings.append({
                    "name": output,
                    "term": {"kind": "dh_shared", "share": value_term(str(op["peer_share_ref"])), "exponent": value_term(str(op["exponent_ref"]))},
                    "result_type": "session_key",
                })
                record_knowledge_effect(output, "derived")
            elif kind == "hash_value":
                output = str(op["output_ref"])
                let_bindings.append({"name": output, "term": {"kind": "hash", "term": value_term(str(op["input_ref"]))}, "result_type": "hash"})
                record_knowledge_effect(output, "derived")
            elif kind == "compare_bound_field":
                actions.append({"name": "Eq", "arguments": [value_term(str(op["left_ref"])), value_term(str(op["right_ref"]))]})
            elif kind in {"emit_running", "emit_commit", "emit_secret"}:
                event_id = str(op["event_id"])
                event = env.events[event_id]
                action = {"name": event_id, "arguments": [value_term(ref) for ref in event["arguments"]]}
                actions.append(action)
                emitted[event_id] = action
                emitted_producers[event_id] = str(step["step_id"])
            elif kind in {"confirm_session_key", "terminate"}:
                pass
            else:
                raise SemanticActionError("projection.unsupported_operator", f"steps[{step_index}].operations[{op_index}]", kind)

        if len(receives) > 1 or len(sends) > 1 or len(consumes) > 1 or len(produces) > 1:
            raise SemanticActionError(
                "projection.transition_cardinality",
                f"steps[{step_index}]",
                "legacy Rule Seal projection supports at most one receive, send, pre-state, and post-state per transition",
            )
        pre_state = None
        if consumes:
            state = env.states[consumes[0]]
            pre_state = {"state": consumes[0], "arguments": [value_term(ref) for ref in state["fields"]]}
        post_state = None
        if produces:
            state = env.states[produces[0]]
            post_state = {"state": produces[0], "arguments": [value_term(ref) for ref in state["fields"]]}
        transitions.append(
            {
                "id": str(step["step_id"]),
                "role": role,
                "pre_state": pre_state,
                "receive": message_term(receives[0]) if receives else None,
                "fresh": fresh,
                "requires_knowledge": sorted(required_keys),
                "let_bindings": let_bindings,
                "send": message_term(sends[0]) if sends else None,
                "post_state": post_state,
                "knowledge_effects": [
                    {"term": ref, "origin": origin}
                    for ref, origin in sorted(knowledge_effects.items())
                ],
                "emitted_actions": actions,
            }
        )

    def property_event(
        action: Mapping[str, Any], *, producer_transition: str | None = None
    ) -> dict[str, Any]:
        row = {"action": action["name"], "arguments": action["arguments"]}
        if producer_transition is not None:
            row["producer_transition"] = producer_transition
        return row

    # A dedicated marker proves that the complete transition fired.  Requiring
    # every semantic action from the same rule in the exists-trace lemma is
    # logically redundant and can make Tamarin's reachability search explode.
    # Marker arguments retain every cross-transition interface variable, so a
    # witness cannot assemble unrelated rule occurrences by dropping the data
    # equalities that connect the declared honest execution.
    def interface_variables(transition: Mapping[str, Any]) -> set[str]:
        names: set[str] = set()

        def collect(value: Any) -> None:
            if isinstance(value, Mapping):
                if value.get("kind") == "variable" and isinstance(value.get("name"), str):
                    names.add(str(value["name"]))
                for child in value.values():
                    collect(child)
            elif isinstance(value, list):
                for child in value:
                    collect(child)

        for field in ("pre_state", "receive", "send", "post_state"):
            collect(transition.get(field))
        return names

    interface_by_transition = {
        str(transition["id"]): interface_variables(transition)
        for transition in transitions
    }
    interface_occurrences = Counter(
        ref
        for refs in interface_by_transition.values()
        for ref in refs
    )
    event_sequence: list[dict[str, Any]] = []
    for transition in transitions:
        transition_id = str(transition["id"])
        shared_interface_refs = sorted(
            ref
            for ref in interface_by_transition[transition_id]
            if interface_occurrences[ref] > 1
        )
        marker = {
            "name": f"HostStepReached_{transition_id}",
            "arguments": [value_term(ref) for ref in shared_interface_refs],
            "witness_marker": True,
        }
        transition["emitted_actions"].append(marker)
        event_sequence.append(
            property_event(marker, producer_transition=transition_id)
        )
    properties: list[dict[str, Any]] = []
    if event_sequence:
        properties.append({"id": "HostDerivedExecutability", "kind": "exists_trace", "events": event_sequence, "compromise_exceptions": []})
    for goal in env.security_goals:
        kind = str(goal["kind"])
        if kind == "exists_trace":
            if "execution_witness" in goal:
                properties.append({"id": str(goal["id"]), "kind": "exists_trace",
                    "events": deepcopy(event_sequence), "compromise_exceptions": [],
                    "execution_witness": deepcopy(goal["execution_witness"])})
            continue
        if kind == "authentication_evidence":
            properties.append({"id": str(goal["id"]), "kind": kind, "evidence": deepcopy(goal["evidence"])})
            continue
        if kind in {"injective_agreement", "noninjective_agreement", "session_key_consistency"}:
            running_event = str(goal["running_event"])
            commit_event = str(goal["commit_event"])
            events = [
                property_event(
                    emitted[running_event],
                    producer_transition=emitted_producers[running_event],
                ),
                property_event(
                    emitted[commit_event],
                    producer_transition=emitted_producers[commit_event],
                ),
            ]
            if "argument_correspondence" in goal:
                # Property variables are logical binders, NOT aliases in the
                # generated rules or assertions that observations are equal.
                # Keep all emitted arguments and data origins unchanged.
                names = {side: {str(pair[side]): {"kind": "variable", "name": f"agreement_value_{index}",
                    "type": _dsl_type(env.values[str(pair[side])])}
                    for index, pair in enumerate(goal["argument_correspondence"])}
                    for side in ("running_ref", "commit_ref")}
                events[0]["arguments"] = [names["running_ref"][ref] for ref in env.events[running_event]["arguments"]]
                events[1]["arguments"] = [names["commit_ref"][ref] for ref in env.events[commit_event]["arguments"]]
            properties.append({"id": str(goal["id"]), "kind": kind, "events": events, "compromise_exceptions": []})
        elif kind == "secrecy":
            secret_ref = str(goal["secret_ref"])
            secret_event_ids = [
                event_id
                for event_id in emitted
                if env.events[event_id]["kind"] == "secret"
                and secret_ref in env.events[event_id]["arguments"]
            ]
            if len(secret_event_ids) != 1:
                raise SemanticActionError("projection.missing_secret_event", f"security_goals.{goal['id']}", "secrecy requires an emitted secret event")
            secret_event_id = secret_event_ids[0]
            secret_action = emitted[secret_event_id]
            properties.append({
                "id": str(goal["id"]),
                "kind": "secrecy",
                "events": [
                    property_event(
                        secret_action,
                        producer_transition=emitted_producers[secret_event_id],
                    )
                ],
                "secret": value_term(secret_ref),
                "compromise_exceptions": [],
            })

    if "translation_profile" in env.normalized:
        from sylph_tr.generation.bounded_signature import append_trigger_reachability
        append_trigger_reachability(properties)

    long_term_keys = [
        {"id": key_id, "owner": str(row["owner"]), "public": next((public_id for public_id, private_id in verification_to_private.items() if private_id == key_id), "pk_" + key_id),
         **({"initialization": row["initialization"]} if "initialization" in row else {})}
        for key_id, row in sorted(env.keys.items())
        if row["kind"] in {"signing_private", "decryption_private"}
    ]
    shared_keys = [
        {"id": key_id, "owners": list(row["owners"])}
        for key_id, row in sorted(env.keys.items())
        if row["kind"] == "shared"
    ]
    dsl = {
        "schema_version": "1.0",
        "protocol_id": env.protocol_id,
        "roles": [{"id": role, "initial_knowledge": list(env.initial_values[role])} for role in env.roles],
        "terms": [
            {"id": ref, "type": _dsl_type(semantic_type), "owner": env.value_creators[ref]}
            for ref, semantic_type in sorted(env.values.items())
            if ref not in env.public_values
        ],
        "long_term_keys": long_term_keys,
        "shared_keys": shared_keys,
        "states": [
            {
                "id": state_id,
                "owner": str(row["owner"]),
                "access_roles": list(row["access_roles"]),
                "persistent": bool(row["persistent"]),
                "initial": bool(row["initial"]),
                "terminal": False,
                "fields": [{"name": ref, "type": _dsl_type(env.values[ref])} for ref in row["fields"]],
            }
            for state_id, row in sorted(env.states.items())
        ],
        "transitions": transitions,
        "compromise_capabilities": [],
        "honest_trace": [str(step["step_id"]) for step in scheduled_steps],
        "security_properties": properties,
        "ambiguities": [],
    }
    from sylph_tr.compiler.execution_witness import validate_dsl_execution_witness
    for prop in properties:
        if "execution_witness" in prop:
            try:
                validate_dsl_execution_witness(prop, dsl)
            except (ValueError, TypeError, KeyError) as exc:
                raise SemanticActionError("projection.execution_witness", f"security_goals.{prop['id']}", str(exc)) from exc
    return {
        "schema_version": "sylph-tr.semantic-action-dsl-projection/1.0",
        "typed_action_ir": typed_ir,
        "protocol_dsl": dsl,
        "projection_sha256": canonical_sha256({"typed_action_ir": typed_ir, "protocol_dsl": dsl}),
    }


def compile_semantic_action_plan(
    raw_plan: Any,
    environment: RequirementEnvironment | Mapping[str, Any],
) -> dict[str, Any]:
    """Run the high-level kernel and existing deterministic Tamarin compiler."""

    from sylph_tr.compiler.protocol_dsl import compile_protocol_dsl

    environment = environment if isinstance(environment, RequirementEnvironment) else validate_requirement_environment(environment)
    projection = project_semantic_action_plan_to_protocol_dsl(raw_plan, environment)
    # The typed pipeline marks Pair constructs uncertified. Legacy direct DSL
    # callers cannot silently inherit this new, not-yet-refined destructor.
    compiled = compile_protocol_dsl(projection["protocol_dsl"], allow_experimental_pair_fields=True, allow_experimental_key_initialization=True)
    return {**projection, "compiled_protocol": compiled}


__all__ = [
    "ATOMIC_TYPES",
    "PARAMETRIC_TYPES",
    "REQUIREMENT_ENVIRONMENT_VERSION",
    "SEMANTIC_ACTION_PLAN_VERSION",
    "SEMANTIC_ACTION_PLAN_PATCH_VERSION",
    "TYPED_ACTION_IR_VERSION",
    "RequirementEnvironment",
    "SemanticActionError",
    "SemanticType",
    "apply_semantic_action_plan_patch",
    "apply_terminal_state_output_repair",
    "split_same_transition_linear_state_repair",
    "relocate_secret_events_after_confirmation_repair",
    "elaborate_semantic_action_plan",
    "parse_semantic_type",
    "compile_semantic_action_plan",
    "project_semantic_action_plan_to_protocol_dsl",
    "semantic_action_plan_contract",
    "semantic_action_plan_patch_contract",
    "validate_requirement_environment",
]
