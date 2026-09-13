"""Versioned signature primitive interfaces, not a second protocol compiler.

Static port/type/role checks execute here. Scope, producer/consumer ordering,
state availability, equality relations and event evidence require the complete
plan and remain enforced by compile_semantic_action_plan. A standalone accepted
application is deliberately NOT permission to execute or a security proof.
"""
from copy import deepcopy
from typing import Any, Mapping

from sylph_tr.generation.planning.semantic_action_plan import RequirementEnvironment
from sylph_tr.generation.planning.semantic_action_plan import SemanticActionError
from sylph_tr.generation.planning.semantic_action_plan import validate_requirement_environment

SIGNATURE_TYPED_CONTRACT_VERSION = "sylph-tr.signature-atomic-operator/4.0"
SOURCES = ["initial_knowledge", "freshly_generated", "received_from_network", "loaded_from_state",
           "deterministically_derived", "cryptographically_derived"]


def _port(domain="values", *, direction="input", types=None, optional=False, many=False):
    return {"domain": domain, "direction": direction, "types": types or {},
            "optional": optional, "many": many}


def typed_atomic_contract(operator: str) -> dict[str, Any]:
    """Return a closed interface expressed in real Semantic Action field names."""
    ports, owners, constraints = {}, [], []
    state_effect, network_effect, knowledge_effect = "none", "none", "none"
    preconditions = ["all value inputs have scope and provenance in the current rule"]
    failures = ["atomic.ports", "atomic.reference", "atomic.type", "atomic.owner", "atomic.mode",
                "contextual compiler rejects scope, lifecycle, relation or event evidence"]
    ir = {"fresh": "fresh_value", "send": "send_message", "receive": "receive_message",
          "construct_transcript": "build_transcript", "reconstruct_transcript": "build_transcript",
          "sign": "sign_registered", "verify_signature": "verify_registered_signature",
          "load_state": "read_persistent_state", "check_equality": "compare_bound_field"}.get(operator, operator)
    if operator == "fresh":
        ports = {"value_ref": _port(direction="output", types={"kind": ["SessionId", "Nonce", "Challenge", "DhExponent"]})}
        owners = [{"port": "value_ref", "field": "creator", "relation": "equals_role"}]
        knowledge_effect = "bind_output:freshly_generated"
        preconditions += ["output unbound; fresh value creator is the executing role"]
    elif operator in {"send", "receive"}:
        ports = {"message_id": _port("messages", direction="declaration")}
        owners = [{"port": "message_id", "field": "sender" if operator == "send" else "receiver", "relation": "equals_role"}]
        network_effect = "send_declared_fields" if operator == "send" else "receive_declared_fields"
        knowledge_effect = "none" if operator == "send" else "bind_message_fields:received_from_network"
        preconditions = (["all declared message fields locally available"] if operator == "send" else
                         ["declared message previously sent", "received fields do not collide with local fresh outputs",
                          "receiving a Verified-shaped field does not create verified evidence"])
    elif operator in {"construct_transcript", "reconstruct_transcript"}:
        ports = {"components": _port(many=True), "output_ref": _port(direction="output", types={"kind": ["Transcript"]})}
        constraints = [{"predicate": "minimum_items", "port": "components", "value": 2}]
        knowledge_effect = "bind_output:deterministically_derived"
        preconditions += ["ordered components equal host transcript relation if declared", "output unbound",
                          "encoding is the canonical nested tuple; no model-supplied encoding"]
    elif operator in {"bind_identity", "bind_context"}:
        field = "identity_ref" if operator == "bind_identity" else "context_ref"
        ports = {"transcript_ref": _port(types={"kind": ["Transcript"]}),
                 field: _port(types={"kind": ["Agent"] if operator == "bind_identity" else ["Request", "Payload", "SessionId"]}),
                 "output_ref": _port(direction="output", types={"kind": ["Transcript"]})}
        knowledge_effect = "bind_output:deterministically_derived"
        preconditions += ["output unbound", "host transcript relation equals ordered input pair"]
    elif operator in {"sign", "derive_public_key"}:
        ports = {"key_ref": _port("keys", types={"kind": ["signing_private"]})}
        owners = [{"port": "key_ref", "field": "owner", "relation": "equals_role"}]
        if operator == "sign":
            ports.update({"message_ref": _port(), "output_ref": _port(direction="output", types={
                "kind": ["Signature"], "signer": "$role", "message_type": "$type:message_ref"})})
            preconditions += ["host authentication producer/message relation matches if declared", "ordinary signing has no message recovery rule"]
        else:
            ports["output_ref"] = _port(direction="output", types={"kind": ["VerificationKey"], "owner": "$role"})
        preconditions += ["output unbound", "private key available only to its owner"]
        knowledge_effect = "bind_output:cryptographically_derived"
    elif operator == "verify_signature":
        ports = {"key_ref": _port("keys", types={"kind": ["verification_public"]}), "message_ref": _port(),
                 "signature_ref": _port(types={"kind": ["Signature"], "signer": "$key_owner:key_ref", "message_type": "$type:message_ref"}),
                 "output_ref": _port(direction="output", types={"kind": ["Verified"], "message_type": "$type:message_ref"}),
                 "public_key_ref": _port(optional=True, types={"kind": ["VerificationKey"], "owner": "$key_owner:key_ref"})}
        constraints = [{"predicate": "field_in", "port": "key_ref", "field": "trust_source", "values": ["registered", "certificate", "initial"]}]
        knowledge_effect = "bind_verified_output:cryptographically_derived"
        preconditions += ["host authentication relation and equality representatives match", "signature verification succeeds",
                          "when public_key_ref is supplied: advertised key equals trusted registered key"]
    elif operator in {"create_state", "load_state", "consume_state"}:
        ports = {"state_id": _port("states", direction="declaration")}
        owners = [{"port": "state_id", "field": "access_roles", "relation": "contains_role"}]
        if operator != "create_state":
            constraints = [{"predicate": "field_is", "port": "state_id", "field": "persistent", "value": operator == "load_state"}]
        state_effect = {"create_state": "create_declared_linear_or_persistent_state",
                        "load_state": "read_persistent_preserve_fact", "consume_state": "consume_linear_once"}[operator]
        knowledge_effect = "none" if operator == "create_state" else "restore_state_fields:loaded_from_state"
        preconditions = (["state is neither initial nor active", "all state fields locally available"] if operator == "create_state" else
                         ["state is active", "consume cannot target a state created in the same transition"])
        preconditions += ["retain declared owner and stored session fields, never substitute accessor for owner",
                          "state identity binds declared fields; no implicit fresh session"]
    elif operator in {"emit_running", "emit_commit", "emit_secret"}:
        event_kind = operator.removeprefix("emit_")
        ports = {"event_id": _port("events", direction="declaration", types={"kind": [event_kind]})}
        owners = [{"port": "event_id", "field": "emitter_roles", "relation": "contains_role"}]
        network_effect = "emit_declared_" + event_kind
        preconditions = ["all declared event arguments locally available", "frozen event/goal arguments unchanged"]
        if event_kind == "commit":
            preconditions += ["required authentication evidence has been verified", "frozen agreement binding and freshness conditions satisfied"]
        if event_kind == "secret":
            preconditions += ["SessionKey arguments confirmed and required peer DH evidence authenticated"]
    elif operator == "check_equality":
        ports = {"left_ref": _port(), "right_ref": _port(types={"same_type_as": "left_ref"})}
        preconditions += ["guard is emitted as an equality restriction, not an assumption of successful comparison"]
    elif operator == "terminate":
        preconditions = ["terminal operation ends the current transition; complete plan obligations still checked"]
    else:
        raise SemanticActionError("atomic.unknown_operator", "operator_id", operator)
    return {"inputs": [p for p, d in ports.items() if d["direction"] != "output"],
            "outputs": [p for p, d in ports.items() if d["direction"] == "output"], "ports": ports,
            "type_constraints": {p: deepcopy(d["types"]) for p, d in ports.items()},
            "owner_constraints": owners, "static_constraints": constraints,
            "allowed_sources": list(SOURCES), "preconditions": preconditions,
            "state_effect": state_effect, "knowledge_effect": knowledge_effect,
            "failure_conditions": failures, "ir_operation": ir, "network_or_event_effect": network_effect,
            "contextual_enforcer": "compile_semantic_action_plan", "standalone_acceptance_is_executable": False}


def validate_signature_atomic_application(operator: str, operation: Mapping[str, Any], role: str,
                                          environment: RequirementEnvironment | Mapping[str, Any]) -> dict[str, Any]:
    """Execute static interface predicates; full-plan compilation is mandatory next."""
    contract = typed_atomic_contract(operator)
    env = environment if isinstance(environment, RequirementEnvironment) else validate_requirement_environment(environment)
    def fail(code, detail):
        raise SemanticActionError("atomic." + code, operator, detail)
    if role not in env.roles:
        fail("owner", "unknown executing role")
    ports = contract["ports"]
    required = {p for p, d in ports.items() if not d["optional"]} | {"kind"}
    if (not isinstance(operation, Mapping) or not required <= set(operation) or
            set(operation) - (set(ports) | {"kind"}) or operation.get("kind") != contract["ir_operation"]):
        fail("ports", "wrong operation, missing required port or extra field")
    resolved = {}
    for name, descriptor in ports.items():
        if name not in operation:
            continue
        refs = operation[name] if descriptor["many"] else [operation[name]]
        if not isinstance(refs, list) or not refs or any(not isinstance(ref, str) for ref in refs):
            fail("ports", name)
        domain = getattr(env, descriptor["domain"])
        if any(ref not in domain for ref in refs):
            fail("reference", name)
        resolved[name] = [domain[ref].to_data() if descriptor["domain"] == "values" else domain[ref] for ref in refs]
    def expected(value):
        if value == "$role":
            return role
        if isinstance(value, str) and value.startswith("$type:"):
            return env.values[operation[value[6:]]].to_data()
        if isinstance(value, str) and value.startswith("$key_owner:"):
            return env.keys[operation[value[11:]]]["owner"]
        return value
    for name, rows in resolved.items():
        for row in rows:
            for field, constraint in ports[name]["types"].items():
                if field == "same_type_as":
                    valid = row == resolved[constraint][0]
                elif isinstance(constraint, list):
                    valid = row.get(field) in constraint
                else:
                    valid = row.get(field) == expected(constraint)
                if not valid:
                    fail("type", name + "." + field)
    for rule in contract["owner_constraints"]:
        name, field = rule["port"], rule["field"]
        actual = env.value_creators[operation[name]] if field == "creator" else resolved[name][0].get(field)
        valid = actual == role if rule["relation"] == "equals_role" else role in actual
        if not valid:
            fail("owner", name + "." + field)
    for rule in contract["static_constraints"]:
        name, predicate = rule["port"], rule["predicate"]
        if predicate == "minimum_items":
            valid = len(resolved[name]) >= rule["value"]
        elif predicate == "field_in":
            valid = resolved[name][0].get(rule["field"]) in rule["values"]
        else:
            valid = resolved[name][0].get(rule["field"]) is rule["value"]
        if not valid:
            fail("mode", name)
    return {"operator_id": operator, "operator_version": SIGNATURE_TYPED_CONTRACT_VERSION,
            "static_ports_passed": True, "requires_contextual_validation": True, "proof_authority": "none"}
