"""Small deterministic pilot corpus for semantic-drift experiments.

This corpus is for operator development, not a publication test set.  Its
contracts are structurally separate but have not received blind dual annotation.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from .contracts import requirement_contract


def _var(name: str, term_type: str) -> dict[str, str]:
    return {"kind": "variable", "name": name, "type": term_type}


def _agent(role: str) -> dict[str, str]:
    return {"kind": "agent", "role": role}


def _pair(*items: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "tuple", "items": list(items)}


def _transport_dsl(mode: str) -> dict[str, Any]:
    alice, bob, message = _agent("Alice"), _agent("Bob"), _var("M", "message")
    dsl: dict[str, Any] = {
        "schema_version": "1.0",
        "protocol_id": {"symmetric": "SymmetricTransport", "signature": "SignedTransport", "public_key": "PublicKeyTransport"}[mode],
        "roles": [
            {"id": "Alice", "initial_knowledge": []},
            {"id": "Bob", "initial_knowledge": []},
        ],
        "terms": [{"id": "M", "type": "message", "owner": "Alice"}],
        "long_term_keys": [],
        "shared_keys": [],
        "states": [],
        "transitions": [],
        "compromise_capabilities": [],
        "honest_trace": ["alice_send", "bob_receive"],
        "security_properties": [
            {
                "id": "executable",
                "kind": "exists_trace",
                "events": [
                    {"action": "Sent", "arguments": [alice, bob, message]},
                    {"action": "Delivered", "arguments": [alice, bob, message]},
                ],
                "compromise_exceptions": [],
            }
        ],
        "ambiguities": [],
    }
    if mode == "symmetric":
        dsl["shared_keys"] = [{"id": "kab", "owners": ["Alice", "Bob"]}]
        key = {"kind": "shared_key", "key_id": "kab"}
        sent = {"kind": "symmetric_encrypt", "message": message, "key": key}
        receive = deepcopy(sent)
        sender_knowledge = receiver_knowledge = ["kab"]
        bindings: list[dict[str, Any]] = []
        property_kind = "noninjective_agreement"
        property_id = "delivery_authentication"
    elif mode == "signature":
        dsl["long_term_keys"] = [{"id": "alice_key", "owner": "Alice", "public": "pk_alice"}]
        dsl["terms"].append({"id": "Sig", "type": "signature", "owner": None})
        signature = {"kind": "signature", "message": message, "key": {"kind": "long_term_private_key", "key_id": "alice_key"}}
        sent = _pair(message, signature)
        receive = _pair(message, _var("Sig", "signature"))
        sender_knowledge, receiver_knowledge = ["alice_key"], []
        bindings = [
            {
                "name": "Valid",
                "term": {
                    "kind": "signature_verify",
                    "signature": _var("Sig", "signature"),
                    "message": message,
                    "key": {"kind": "public_key", "key_id": "alice_key"},
                },
            }
        ]
        property_kind = "noninjective_agreement"
        property_id = "delivery_authentication"
    else:
        dsl["long_term_keys"] = [{"id": "bob_key", "owner": "Bob", "public": "pk_bob"}]
        sent = {"kind": "asymmetric_encrypt", "message": message, "key": {"kind": "public_key", "key_id": "bob_key"}}
        receive = deepcopy(sent)
        sender_knowledge, receiver_knowledge = [], ["bob_key"]
        bindings = []
        property_kind = "secrecy"
        property_id = "message_secrecy"

    dsl["transitions"] = [
        {
            "id": "alice_send",
            "role": "Alice",
            "pre_state": None,
            "receive": None,
            "fresh": [{"name": "M", "type": "message", "owner": "Alice"}],
            "requires_knowledge": sender_knowledge,
            "let_bindings": [],
            "send": sent,
            "post_state": None,
            "knowledge_effects": [{"term": "M", "origin": "fresh"}],
            "emitted_actions": [{"name": "Sent", "arguments": [alice, bob, message]}],
        },
        {
            "id": "bob_receive",
            "role": "Bob",
            "pre_state": None,
            "receive": receive,
            "fresh": [],
            "requires_knowledge": receiver_knowledge,
            "let_bindings": bindings,
            "send": None,
            "post_state": None,
            "knowledge_effects": [{"term": "M", "origin": "received"}],
            "emitted_actions": [{"name": "Delivered", "arguments": [alice, bob, message]}],
        },
    ]
    security_property: dict[str, Any] = {
        "id": property_id,
        "kind": property_kind,
        "events": (
            [{"action": "Sent", "arguments": [alice, bob, message]}]
            if property_kind == "secrecy"
            else [
                {"action": "Sent", "arguments": [alice, bob, message]},
                {"action": "Delivered", "arguments": [alice, bob, message]},
            ]
        ),
        "compromise_exceptions": [],
    }
    if property_kind == "secrecy":
        security_property["secret"] = message
    dsl["security_properties"].append(security_property)
    return dsl


def _binding_obligation(properties: list[str]) -> dict[str, Any]:
    return {
        "id": "bind_payload_to_observations",
        "kind": "action_binding",
        "term": _var("M", "message"),
        "actions": ["Sent", "Delivered"],
        "properties": properties,
    }


def _io_obligation(mode: str) -> dict[str, Any]:
    root_kind = {
        "symmetric": "symmetric_encrypt",
        "signature": "tuple",
        "public_key": "asymmetric_encrypt",
    }[mode]
    send_operators = ["signature"] if mode == "signature" else [root_kind]
    receive_operators = [] if mode == "signature" else [root_kind]
    return {
        "id": "required_io_trace",
        "kind": "io_trace_conformance",
        "slots": [
            {
                "id": "payload",
                "selector": {
                    "type": "message",
                    "owner": "Alice",
                    "fresh_at_role": "Alice",
                },
                "cardinality": 1,
            }
        ],
        "steps": [
            {
                "role": "Alice",
                "direction": "send",
                "root_kind": root_kind,
                "contains_slots": ["payload"],
                "contains_operators": send_operators,
            },
            {
                "role": "Bob",
                "direction": "receive",
                "root_kind": root_kind,
                "contains_slots": ["payload"],
                "contains_operators": receive_operators,
            },
        ],
        "exact": True,
    }


def semantic_drift_pilot_cases() -> list[dict[str, Any]]:
    cases: list[dict[str, Any]] = []
    for mode in ("symmetric", "signature", "public_key"):
        dsl = _transport_dsl(mode)
        security_id = "message_secrecy" if mode == "public_key" else "delivery_authentication"
        requirement = (
            "Alice sends fresh payload M to Bob under Bob's public key; M must remain secret from the Dolev-Yao attacker."
            if mode == "public_key"
            else (
                "Alice digitally signs a fresh payload M and sends the signed payload to Bob; when Bob accepts, Bob must authenticate Alice and agree on that exact payload M."
                if mode == "signature"
                else "Alice sends fresh payload M to Bob under their pre-shared symmetric key; when Bob accepts, Bob must authenticate Alice and agree on that exact payload M."
            )
        )
        obligations: list[dict[str, Any]] = [
            _binding_obligation(
                ["executable"] if mode == "public_key" else ["executable", security_id]
            ),
            _io_obligation(mode),
            {"id": "required_security_goal", "kind": "property_present", "property_id": security_id},
            {"id": "canonical_honest_path", "kind": "honest_trace_contains", "transitions": ["alice_send", "bob_receive"]},
            {"id": "no_unstated_compromise", "kind": "compromise_scope", "property_id": security_id, "allowed_exceptions": []},
            {
                "id": "role_and_argument_positions",
                "kind": "action_signature",
                "expected": [
                    {"action": "Sent", "arguments": [_agent("Alice"), _agent("Bob"), _var("M", "message")]},
                    {"action": "Delivered", "arguments": [_agent("Alice"), _agent("Bob"), _var("M", "message")]},
                ],
                "properties": ["executable"],
            },
        ]
        if mode == "public_key":
            obligations.append({"id": "payload_is_secret", "kind": "secret_binding", "property_id": security_id, "term": _var("M", "message")})
        else:
            obligations.append(
                {"id": "agreement_strength", "kind": "property_strength", "property_id": security_id, "minimum_kind": "noninjective_agreement"}
            )
        if mode == "signature":
            obligations.append(
                {"id": "verify_signature_before_accept", "kind": "transition_operator", "transition_id": "bob_receive", "term_kind": "signature_verify"}
            )
        contract = requirement_contract(
            contract_id=f"pilot-{mode}-contract-v1",
            protocol_id=dsl["protocol_id"],
            requirement_text=requirement,
            obligations=obligations,
        )
        mutants: list[dict[str, Any]] = [
            {
                "id": f"{mode}-model-only-drop-payload",
                "operator": "drop_model_action_binding",
                "variable": "M",
                "actions": ["Sent", "Delivered"],
                "properties": ["executable", security_id],
                "semantic_target": "correlated-drift control: model side only",
                "correlation_group": f"{mode}-drop-payload-2x2",
            },
            {
                "id": f"{mode}-property-only-drop-payload",
                "operator": "drop_property_event_binding",
                "variable": "M",
                "actions": ["Sent", "Delivered"],
                "properties": ["executable", security_id],
                "semantic_target": "correlated-drift control: property side only",
                "correlation_group": f"{mode}-drop-payload-2x2",
            },
            {
                "id": f"{mode}-joint-drop-payload",
                "operator": "joint_drop_action_binding",
                "variable": "M",
                "actions": ["Sent", "Delivered"],
                "properties": ["executable", security_id],
                "semantic_target": "payload agreement binding",
                "correlation_group": f"{mode}-drop-payload-2x2",
            },
            {
                "id": f"{mode}-drop-security-goal",
                "operator": "drop_security_property",
                "property_id": security_id,
                "semantic_target": "required security goal",
            },
            {
                "id": f"{mode}-joint-swap-roles",
                "operator": "joint_swap_agent_roles",
                "role_a": "Alice",
                "role_b": "Bob",
                "actions": ["Sent", "Delivered"],
                "properties": ["executable", security_id],
                "semantic_target": "initiator/responder positional binding",
            },
        ]
        if mode != "public_key":
            mutants.append(
                {
                    "id": f"{mode}-weaken-to-aliveness",
                    "operator": "weaken_property_kind",
                    "property_id": security_id,
                    "target_kind": "aliveness",
                    "semantic_target": "authentication strength",
                }
            )
        if mode == "symmetric":
            mutants.append(
                {
                    "id": "symmetric-replace-required-encryption-with-signature",
                    "operator": "replace_symmetric_io_with_signature",
                    "variable": "M",
                    "sender_role": "Alice",
                    "receiver_role": "Bob",
                    "shared_key_id": "kab",
                    "signing_key_id": "alice_io_signing_key",
                    "signature_name": "IoSignature",
                    "semantic_target": (
                        "required pre-shared-key I/O method while preserving authentication"
                    ),
                }
            )
        if mode == "signature":
            mutants.append(
                {
                    "id": "signature-remove-verification",
                    "operator": "remove_transition_operator",
                    "transition_id": "bob_receive",
                    "term_kind": "signature_verify",
                    "semantic_target": "cryptographic acceptance check",
                }
            )
            mutants.append(
                {
                    "id": "signature-remove-verification-and-auth-goal",
                    "operator": "joint_remove_check_and_goal",
                    "transition_id": "bob_receive",
                    "term_kind": "signature_verify",
                    "property_id": security_id,
                    "semantic_target": "acceptance check and its exposing security goal",
                }
            )
        cases.append(
            {
                "case_id": f"pilot-{mode}",
                "family": mode,
                "split": "development",
                "protocol_dsl": dsl,
                "requirement_contract": contract,
                "mutations": mutants,
            }
        )
    return cases
