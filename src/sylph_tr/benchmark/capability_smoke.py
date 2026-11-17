"""Deterministic typed-DSL fixtures for online capability acceptance.

These fixtures are not benchmark or model-quality evidence.  They exercise the
production gates, search scheduler, finite repair registry, real Tamarin
runner, and obligation closure without spending model tokens.
"""

from __future__ import annotations

from copy import deepcopy
from typing import Any


GOAL = (
    "Whenever Complete(Alice, Bob, Na, Nb) occurs, Alice previously sent "
    "the matching challenge containing Na to Bob."
)


def _agent(role: str) -> dict[str, Any]:
    return {"kind": "agent", "role": role}


def _var(name: str, semantic_type: str) -> dict[str, Any]:
    return {"kind": "variable", "name": name, "type": semantic_type}


def _pair(*items: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "tuple", "items": list(items)}


def capability_smoke_input() -> dict[str, Any]:
    return {
        "natural_language": (
            "Alice creates fresh Na and sends <Alice, Bob, Na>. Bob creates "
            "fresh Nb and returns <Na, Nb>. Alice completes while retaining Na."
        ),
        "threat_model": "Dolev-Yao active network attacker; no compromise.",
        "security_goals": [GOAL],
        "modeling_notes": "Three ordered transitions and an honest trace.",
    }


def capability_smoke_analysis() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "roles": ["Alice", "Bob"],
        "ordered_steps": [
            {"step": 1, "sender": "Alice", "receiver": "Bob", "summary": "Alice sends Na.", "security_bindings": ["freshness"]},
            {"step": 2, "sender": "Bob", "receiver": "Alice", "summary": "Bob returns Na and Nb.", "security_bindings": ["challenge_binding"]},
            {"step": 3, "sender": "Alice", "receiver": "Alice", "summary": "Alice completes locally.", "security_bindings": ["authentication"]},
        ],
        "fresh_values": [
            {"name": "Na", "creator": "Alice"},
            {"name": "Nb", "creator": "Bob"},
        ],
        "security_goals": [{"goal": GOAL, "kind": "authentication"}],
        "threat_assumptions": ["Dolev-Yao", "no compromise"],
        "ambiguities": [],
        "modeling_decisions": ["Use an AliceWaiting linear state"],
        "retrieval_plan": [
            {"purpose": "protocol_structure", "query": "Tamarin challenge response state payload", "obligation_ids": ["O_sim"]},
            {"purpose": "security_property", "query": "Tamarin noninjective agreement correspondence", "obligation_ids": ["O_pres_snd"]},
        ],
    }


def capability_smoke_intent() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "protocol_family": "challenge_response",
        "roles": ["Alice", "Bob"],
        "message_topology": [
            {
                "step": 1,
                "sender": "Alice",
                "receiver": "Bob",
                "purpose": "Send the fresh challenge Na.",
            },
            {
                "step": 2,
                "sender": "Bob",
                "receiver": "Alice",
                "purpose": "Return the bound response containing Na and fresh Nb.",
            },
            {
                "step": 3,
                "sender": "Alice",
                "receiver": "Alice",
                "purpose": "Complete locally after receiving the matching response.",
            },
        ],
        "primitives": ["fresh_nonce", "tuple"],
        "threat_model": ["dolev_yao"],
        "security_goals": [GOAL],
        "ambiguities": [],
    }


def capability_smoke_dsl() -> dict[str, Any]:
    na = _var("Na", "nonce")
    nb = _var("Nb", "nonce")
    alice, bob = _agent("Alice"), _agent("Bob")
    return {
        "schema_version": "1.0",
        "protocol_id": "CapabilitySmokeChallenge",
        "roles": [
            {"id": "Alice", "initial_knowledge": []},
            {"id": "Bob", "initial_knowledge": []},
        ],
        "terms": [
            {"id": "Na", "type": "nonce", "owner": "Alice"},
            {"id": "Nb", "type": "nonce", "owner": "Bob"},
        ],
        "long_term_keys": [],
        "shared_keys": [],
        "states": [
            {"id": "AliceWaiting", "owner": "Alice", "persistent": False, "initial": False, "fields": [{"name": "Na", "type": "nonce"}]}
        ],
        "transitions": [
            {
                "id": "alice_challenge", "role": "Alice", "pre_state": None,
                "receive": None, "fresh": [{"name": "Na", "type": "nonce", "owner": "Alice"}],
                "requires_knowledge": [], "let_bindings": [],
                "send": _pair(alice, bob, na),
                "post_state": {"state": "AliceWaiting", "arguments": [na]},
                "knowledge_effects": [{"term": "Na", "origin": "fresh"}],
                "emitted_actions": [{"name": "SendChallenge", "arguments": [alice, bob, na]}],
            },
            {
                "id": "bob_response", "role": "Bob", "pre_state": None,
                "receive": _pair(alice, bob, na),
                "fresh": [{"name": "Nb", "type": "nonce", "owner": "Bob"}],
                "requires_knowledge": [], "let_bindings": [], "send": _pair(na, nb),
                "post_state": None,
                "knowledge_effects": [{"term": "Na", "origin": "received"}, {"term": "Nb", "origin": "fresh"}],
                "emitted_actions": [{"name": "SendResponse", "arguments": [bob, alice, na, nb]}],
            },
            {
                "id": "alice_complete", "role": "Alice",
                "pre_state": {"state": "AliceWaiting", "arguments": [na]},
                "receive": _pair(na, nb), "fresh": [], "requires_knowledge": [],
                "let_bindings": [], "send": None, "post_state": None,
                "knowledge_effects": [{"term": "Nb", "origin": "received"}],
                "emitted_actions": [{"name": "Complete", "arguments": [alice, bob, na, nb]}],
            },
        ],
        "compromise_capabilities": [],
        "honest_trace": ["alice_challenge", "bob_response", "alice_complete"],
        "security_properties": [
            {
                "id": "executable", "kind": "exists_trace",
                "events": [
                    {"action": "SendChallenge", "arguments": [alice, bob, na]},
                    {"action": "SendResponse", "arguments": [bob, alice, na, nb]},
                    {"action": "Complete", "arguments": [alice, bob, na, nb]},
                ],
                "compromise_exceptions": [],
            },
            {
                "id": "alice_authenticates_challenge", "kind": "noninjective_agreement", "goal": GOAL,
                "events": [
                    {"action": "SendChallenge", "arguments": [alice, bob, na]},
                    {"action": "Complete", "arguments": [alice, bob, na, nb]},
                ],
                "compromise_exceptions": [],
            },
        ],
        "ambiguities": [],
    }


def broken_state_payload_dsl() -> dict[str, Any]:
    dsl = deepcopy(capability_smoke_dsl())
    dsl["transitions"][0]["post_state"]["arguments"] = []
    return dsl


def falsified_property_dsl() -> dict[str, Any]:
    dsl = deepcopy(capability_smoke_dsl())
    # Keep the counterfactual inside the typed DSL.  Reversing the event list is
    # now (correctly) rejected by the static event-order gate and therefore can
    # no longer exercise the real verifier.  This witness asks for the opposite
    # role ordering, which is well typed and ordered but absent from the honest
    # execution, so Tamarin must decide the falsification.
    dsl["security_properties"][1]["events"][0]["arguments"][0] = _agent("Bob")
    dsl["security_properties"][1]["events"][0]["arguments"][1] = _agent("Alice")
    return dsl


__all__ = [
    "GOAL",
    "broken_state_payload_dsl",
    "capability_smoke_analysis",
    "capability_smoke_dsl",
    "capability_smoke_input",
    "capability_smoke_intent",
    "falsified_property_dsl",
]
