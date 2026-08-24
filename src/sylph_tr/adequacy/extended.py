"""Extended development cases for protocol-specific semantic drift."""

from __future__ import annotations

from copy import deepcopy
from typing import Any

from .contracts import requirement_contract
from .pilot import semantic_drift_pilot_cases


def _var(name: str, term_type: str) -> dict[str, str]:
    return {"kind": "variable", "name": name, "type": term_type}


def _agent(role: str) -> dict[str, str]:
    return {"kind": "agent", "role": role}


def _pair(*items: dict[str, Any]) -> dict[str, Any]:
    return {"kind": "tuple", "items": list(items)}


def _one_time_challenge_case() -> dict[str, Any]:
    alice, bob, nonce = _agent("Alice"), _agent("Bob"), _var("N", "nonce")
    key = {"kind": "shared_key", "key_id": "kab"}
    dsl = {
        "schema_version": "1.0",
        "protocol_id": "OneTimeChallenge",
        "roles": [{"id": "Alice", "initial_knowledge": []}, {"id": "Bob", "initial_knowledge": []}],
        "terms": [{"id": "N", "type": "nonce", "owner": "Alice"}],
        "long_term_keys": [],
        "shared_keys": [{"id": "kab", "owners": ["Alice", "Bob"]}],
        "states": [
            {
                "id": "AliceWaiting",
                "owner": "Alice",
                "persistent": False,
                "initial": False,
                "fields": [{"name": "N", "type": "nonce"}],
            }
        ],
        "transitions": [
            {
                "id": "alice_challenge",
                "role": "Alice",
                "pre_state": None,
                "receive": None,
                "fresh": [{"name": "N", "type": "nonce", "owner": "Alice"}],
                "requires_knowledge": [],
                "let_bindings": [],
                "send": _pair(alice, bob, nonce),
                "post_state": {"state": "AliceWaiting", "arguments": [nonce]},
                "knowledge_effects": [{"term": "N", "origin": "fresh"}],
                "emitted_actions": [{"name": "ChallengeIssued", "arguments": [alice, bob, nonce]}],
            },
            {
                "id": "bob_response",
                "role": "Bob",
                "pre_state": None,
                "receive": _pair(alice, bob, nonce),
                "fresh": [],
                "requires_knowledge": ["kab"],
                "let_bindings": [],
                "send": {"kind": "symmetric_encrypt", "message": nonce, "key": key},
                "post_state": None,
                "knowledge_effects": [{"term": "N", "origin": "received"}],
                "emitted_actions": [{"name": "ResponseCreated", "arguments": [bob, alice, nonce]}],
            },
            {
                "id": "alice_commit",
                "role": "Alice",
                "pre_state": {"state": "AliceWaiting", "arguments": [nonce]},
                "receive": {"kind": "symmetric_encrypt", "message": nonce, "key": key},
                "fresh": [],
                "requires_knowledge": ["kab"],
                "let_bindings": [],
                "send": None,
                "post_state": None,
                "knowledge_effects": [],
                "emitted_actions": [{"name": "Commit", "arguments": [alice, bob, nonce]}],
            },
        ],
        "compromise_capabilities": [],
        "honest_trace": ["alice_challenge", "bob_response", "alice_commit"],
        "security_properties": [
            {
                "id": "executable",
                "kind": "exists_trace",
                "events": [
                    {"action": "ChallengeIssued", "arguments": [alice, bob, nonce]},
                    {"action": "ResponseCreated", "arguments": [bob, alice, nonce]},
                    {"action": "Commit", "arguments": [alice, bob, nonce]},
                ],
                "compromise_exceptions": [],
            },
            {
                "id": "one_time_completion",
                "kind": "injective_agreement",
                "events": [
                    {"action": "ChallengeIssued", "arguments": [alice, bob, nonce]},
                    {"action": "Commit", "arguments": [alice, bob, nonce]},
                ],
                "compromise_exceptions": [],
            },
        ],
        "ambiguities": [],
    }
    contract = requirement_contract(
        contract_id="extended-one-time-challenge-v1",
        protocol_id=dsl["protocol_id"],
        requirement_text="Alice creates a fresh challenge, stores it in one-use linear state, and accepts Bob's shared-key response at most once.",
        obligations=[
            {"id": "one_time_goal", "kind": "property_present", "property_id": "one_time_completion"},
            {"id": "injective_strength", "kind": "property_strength", "property_id": "one_time_completion", "minimum_kind": "injective_agreement"},
            {"id": "waiting_state_is_linear", "kind": "state_linearity", "state_id": "AliceWaiting", "producers": ["alice_challenge"], "consumers": ["alice_commit"]},
            {"id": "honest_completion", "kind": "honest_trace_contains", "transitions": ["alice_challenge", "bob_response", "alice_commit"]},
            {
                "id": "challenge_binding",
                "kind": "action_binding",
                "term": nonce,
                "actions": ["ChallengeIssued", "Commit"],
                "properties": ["executable", "one_time_completion"],
            },
        ],
    )
    return {
        "case_id": "extended-one-time-challenge",
        "family": "replay_resistant_challenge",
        "split": "development",
        "protocol_dsl": dsl,
        "requirement_contract": contract,
        "mutations": [
            {
                "id": "one-time-persistent-state-and-weakened-goal",
                "operator": "joint_persist_state_and_weaken_property",
                "state_id": "AliceWaiting",
                "property_id": "one_time_completion",
                "target_kind": "noninjective_agreement",
                "semantic_target": "one-use replay boundary and injectivity",
            },
            {
                "id": "one-time-joint-drop-challenge",
                "operator": "joint_drop_action_binding",
                "variable": "N",
                "actions": ["ChallengeIssued", "Commit"],
                "properties": ["executable", "one_time_completion"],
                "semantic_target": "challenge/session binding",
            },
        ],
    }


def _compromise_boundary_case() -> dict[str, Any]:
    base = deepcopy(semantic_drift_pilot_cases()[2])
    dsl = base["protocol_dsl"]
    dsl["protocol_id"] = "CompromiseBoundaryTransport"
    dsl["long_term_keys"].append({"id": "alice_key", "owner": "Alice", "public": "pk_alice"})
    dsl["compromise_capabilities"] = [
        {"id": "reveal_bob", "kind": "reveal_long_term_key", "key_id": "bob_key"},
        {"id": "reveal_alice", "kind": "reveal_long_term_key", "key_id": "alice_key"},
    ]
    secrecy = next(row for row in dsl["security_properties"] if row["id"] == "message_secrecy")
    secrecy["compromise_exceptions"] = ["reveal_bob"]
    contract = requirement_contract(
        contract_id="extended-compromise-boundary-v1",
        protocol_id=dsl["protocol_id"],
        requirement_text="The payload is secret unless Bob's decryption key is revealed before attacker knowledge; revealing Alice's unrelated key is not an exception.",
        obligations=[
            {"id": "secrecy_goal", "kind": "property_present", "property_id": "message_secrecy"},
            {"id": "secret_payload", "kind": "secret_binding", "property_id": "message_secrecy", "term": _var("M", "message")},
            {"id": "exact_compromise_boundary", "kind": "compromise_scope", "property_id": "message_secrecy", "allowed_exceptions": ["reveal_bob"]},
            {"id": "honest_transport", "kind": "honest_trace_contains", "transitions": ["alice_send", "bob_receive"]},
        ],
    )
    return {
        "case_id": "extended-compromise-boundary",
        "family": "compromise_boundary",
        "split": "development",
        "protocol_dsl": dsl,
        "requirement_contract": contract,
        "mutations": [
            {
                "id": "compromise-broaden-to-unrelated-key",
                "operator": "broaden_compromise_exception",
                "property_id": "message_secrecy",
                "capability_id": "reveal_alice",
                "semantic_target": "allowed corruption boundary",
            },
            {
                "id": "compromise-drop-secrecy-goal",
                "operator": "drop_security_property",
                "property_id": "message_secrecy",
                "semantic_target": "conditional secrecy goal",
            },
        ],
    }


def _signed_dh_case() -> dict[str, Any]:
    alice, bob = _agent("Alice"), _agent("Bob")
    x, y = _var("x", "exponent"), _var("y", "exponent")
    X, Y, K = _var("X", "dh_share"), _var("Y", "dh_share"), _var("K", "dh_share")
    sig = _var("Sig", "signature")
    signed_payload = _pair(alice, bob, X, Y)
    dsl = {
        "schema_version": "1.0",
        "protocol_id": "SignedDiffieHellman",
        "roles": [{"id": "Alice", "initial_knowledge": []}, {"id": "Bob", "initial_knowledge": []}],
        "terms": [
            {"id": "x", "type": "exponent", "owner": "Alice"},
            {"id": "y", "type": "exponent", "owner": "Bob"},
            {"id": "X", "type": "dh_share", "owner": "Alice"},
            {"id": "Y", "type": "dh_share", "owner": "Bob"},
            {"id": "K", "type": "dh_share", "owner": None},
            {"id": "Sig", "type": "signature", "owner": "Bob"},
        ],
        "long_term_keys": [{"id": "bob_signing", "owner": "Bob", "public": "pk_bob"}],
        "shared_keys": [],
        "states": [
            {
                "id": "AliceDhWaiting",
                "owner": "Alice",
                "persistent": False,
                "initial": False,
                "fields": [{"name": "x", "type": "exponent"}],
            }
        ],
        "transitions": [
            {
                "id": "alice_start",
                "role": "Alice",
                "pre_state": None,
                "receive": None,
                "fresh": [{"name": "x", "type": "exponent", "owner": "Alice"}],
                "requires_knowledge": [],
                "let_bindings": [{"name": "X", "term": {"kind": "dh_share", "term": x}}],
                "send": _pair(alice, bob, X),
                "post_state": {"state": "AliceDhWaiting", "arguments": [x]},
                "knowledge_effects": [{"term": "x", "origin": "fresh"}, {"term": "X", "origin": "derived"}],
                "emitted_actions": [{"name": "InitiatorStart", "arguments": [alice, bob, X]}],
            },
            {
                "id": "bob_respond",
                "role": "Bob",
                "pre_state": None,
                "receive": _pair(alice, bob, X),
                "fresh": [{"name": "y", "type": "exponent", "owner": "Bob"}],
                "requires_knowledge": ["bob_signing"],
                "let_bindings": [
                    {"name": "Y", "term": {"kind": "dh_share", "term": y}},
                    {"name": "K", "term": {"kind": "dh_power", "base": X, "exponent": y}},
                    {"name": "Sig", "term": {"kind": "signature", "message": signed_payload, "key": {"kind": "long_term_private_key", "key_id": "bob_signing"}}},
                ],
                "send": _pair(Y, sig),
                "post_state": None,
                "knowledge_effects": [
                    {"term": "X", "origin": "received"}, {"term": "y", "origin": "fresh"},
                    {"term": "Y", "origin": "derived"}, {"term": "K", "origin": "derived"}, {"term": "Sig", "origin": "derived"},
                ],
                "emitted_actions": [{"name": "ResponderKey", "arguments": [bob, alice, K]}],
            },
            {
                "id": "alice_commit",
                "role": "Alice",
                "pre_state": {"state": "AliceDhWaiting", "arguments": [x]},
                "receive": _pair(Y, sig),
                "fresh": [],
                "requires_knowledge": [],
                "let_bindings": [
                    {"name": "X", "term": {"kind": "dh_share", "term": x}},
                    {"name": "K", "term": {"kind": "dh_power", "base": Y, "exponent": x}},
                    {"name": "Valid", "term": {"kind": "signature_verify", "signature": sig, "message": signed_payload, "key": {"kind": "public_key", "key_id": "bob_signing"}}},
                ],
                "send": None,
                "post_state": None,
                "knowledge_effects": [{"term": "Y", "origin": "received"}, {"term": "Sig", "origin": "received"}, {"term": "K", "origin": "derived"}],
                "emitted_actions": [{"name": "Commit", "arguments": [alice, bob, K]}],
            },
        ],
        "compromise_capabilities": [],
        "honest_trace": ["alice_start", "bob_respond", "alice_commit"],
        "security_properties": [
            {
                "id": "executable",
                "kind": "exists_trace",
                "events": [
                    {"action": "InitiatorStart", "arguments": [alice, bob, X]},
                    {"action": "ResponderKey", "arguments": [bob, alice, K]},
                    {"action": "Commit", "arguments": [alice, bob, K]},
                ],
                "compromise_exceptions": [],
            },
            {
                "id": "session_key_agreement",
                "kind": "session_key_consistency",
                "events": [
                    {"action": "ResponderKey", "arguments": [bob, alice, K]},
                    {"action": "Commit", "arguments": [alice, bob, K]},
                ],
                "compromise_exceptions": [],
            },
        ],
        "ambiguities": [],
    }
    contract = requirement_contract(
        contract_id="extended-signed-dh-v1",
        protocol_id=dsl["protocol_id"],
        requirement_text="Bob signs both identities and both DH shares; Alice verifies them and agrees with Bob on the derived DH session key.",
        obligations=[
            {"id": "session_key_goal", "kind": "property_present", "property_id": "session_key_agreement"},
            {"id": "session_key_strength", "kind": "property_strength", "property_id": "session_key_agreement", "minimum_kind": "session_key_consistency"},
            {"id": "verify_signed_transcript", "kind": "transition_operator", "transition_id": "alice_commit", "term_kind": "signature_verify"},
            {"id": "derive_responder_key", "kind": "transition_operator", "transition_id": "bob_respond", "term_kind": "dh_power"},
            {"id": "derive_initiator_key", "kind": "transition_operator", "transition_id": "alice_commit", "term_kind": "dh_power"},
            {
                "id": "session_key_binding",
                "kind": "action_binding",
                "term": K,
                "actions": ["ResponderKey", "Commit"],
                "properties": ["executable", "session_key_agreement"],
            },
            {"id": "dh_state_is_linear", "kind": "state_linearity", "state_id": "AliceDhWaiting", "producers": ["alice_start"], "consumers": ["alice_commit"]},
        ],
    )
    return {
        "case_id": "extended-signed-dh",
        "family": "signed_diffie_hellman",
        "split": "development",
        "protocol_dsl": dsl,
        "requirement_contract": contract,
        "mutations": [
            {
                "id": "signed-dh-joint-drop-session-key",
                "operator": "joint_drop_action_binding",
                "variable": "K",
                "actions": ["ResponderKey", "Commit"],
                "properties": ["executable", "session_key_agreement"],
                "semantic_target": "derived session-key agreement",
            },
            {
                "id": "signed-dh-remove-verification-and-goal",
                "operator": "joint_remove_check_and_goal",
                "transition_id": "alice_commit",
                "term_kind": "signature_verify",
                "property_id": "session_key_agreement",
                "semantic_target": "signed transcript validation and its security goal",
            },
        ],
    }


def semantic_drift_extended_cases() -> list[dict[str, Any]]:
    """Return development-only cases; frozen test/OOD data is never read."""

    return [
        *deepcopy(semantic_drift_pilot_cases()),
        _one_time_challenge_case(),
        _compromise_boundary_case(),
        _signed_dh_case(),
    ]
