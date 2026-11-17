"""Public hand-written fixtures for role-bound structured action choices.

These are schema boundary tests, not security proofs or LLM experiments.
"""

from copy import deepcopy

import pytest

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.generation.requirement_semantic_plan import requirement_semantic_plan_contract
from sylph_tr.generation.semantic_action_plan import (
    SEMANTIC_ACTION_PLAN_PATCH_VERSION,
    SEMANTIC_ACTION_PLAN_VERSION,
    semantic_action_plan_contract,
    semantic_action_plan_patch_contract,
)
from unit.test_semantic_action_plan import base_environment, base_plan


def _single_step(role, operation):
    return {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": "SignedChallenge",
        "steps": [{"step_id": "Step", "role": role, "operations": [operation]}],
    }


@pytest.mark.parametrize(
    "role, operation, allowed",
    [
        ("Alice", {"kind": "sign_registered", "key_ref": "alice_sk", "message_ref": "auth_transcript", "output_ref": "alice_signature"}, True),
        ("Alice", {"kind": "sign_registered", "key_ref": "alice_pk", "message_ref": "auth_transcript", "output_ref": "alice_signature"}, False),
        ("Bob", {"kind": "sign_registered", "key_ref": "alice_sk", "message_ref": "auth_transcript", "output_ref": "alice_signature"}, False),
        ("Bob", {"kind": "verify_registered_signature", "key_ref": "alice_pk", "message_ref": "auth_transcript", "signature_ref": "alice_signature", "output_ref": "verified_auth"}, True),
        ("Alice", {"kind": "fresh_value", "value_ref": "challenge"}, False),
        ("Bob", {"kind": "fresh_value", "value_ref": "challenge"}, True),
        ("Alice", {"kind": "send_message", "message_id": "ChallengeMessage"}, False),
        ("Bob", {"kind": "send_message", "message_id": "ChallengeMessage"}, True),
        ("Alice", {"kind": "receive_message", "message_id": "ChallengeMessage"}, True),
        ("Bob", {"kind": "receive_message", "message_id": "ChallengeMessage"}, False),
        ("Alice", {"kind": "consume_state", "state_id": "PendingChallenge"}, False),
        ("Bob", {"kind": "consume_state", "state_id": "PendingChallenge"}, True),
        ("Mallory", {"kind": "terminate"}, False),
        ("Alice", {"kind": "unknown"}, False),
        ("Alice", {"kind": "terminate", "extra": 1}, False),
        ("Alice", {"kind": "send_message", "message_id": "undeclared"}, False),
    ],
)
def test_host_schema_enforces_role_capabilities_without_conditionals(role, operation, allowed):
    schema = semantic_action_plan_contract(base_environment())
    result = validate_json_schema(_single_step(role, operation), schema)
    assert result["passed"] is allowed


def test_role_branches_preserve_legal_complete_plan_and_scheduler_freedom():
    schema = semantic_action_plan_contract(base_environment())
    plan = base_plan()
    assert validate_json_schema(plan, schema)["passed"]
    plan["steps"] = list(reversed(plan["steps"]))
    # Static schemas must not decide that a legal later producer is impossible.
    assert validate_json_schema(plan, schema)["passed"]


@pytest.mark.parametrize("components", [["alice_id", "challenge"], ["bob_id", "challenge"], ["alice_id", "bob_id", "challenge"]])
def test_role_branches_do_not_fix_message_composition(components):
    schema = semantic_action_plan_contract(base_environment())
    plan = _single_step("Alice", {"kind": "build_transcript", "output_ref": "auth_transcript", "components": components})
    assert validate_json_schema(plan, schema)["passed"]


def test_unknown_role_patch_keeps_union_of_static_choices_but_known_role_is_bound():
    patch = {
        "schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION,
        "protocol_id": "SignedChallenge",
        "step_id": "Repair",
        "operations": [{"kind": "sign_registered", "key_ref": "alice_sk", "message_ref": "auth_transcript", "output_ref": "alice_signature"}],
    }
    unknown = semantic_action_plan_patch_contract(base_environment(), failed_step_id="Repair")
    alice = semantic_action_plan_patch_contract(base_environment(), failed_step_id="Repair", role="Alice")
    bob = semantic_action_plan_patch_contract(base_environment(), failed_step_id="Repair", role="Bob")
    assert validate_json_schema(patch, unknown)["passed"]
    assert validate_json_schema(patch, alice)["passed"]
    assert not validate_json_schema(patch, bob)["passed"]


@pytest.mark.parametrize("field", ["step_id", "role", "operations"])
def test_each_branch_is_closed_and_requires_complete_step(field):
    schema = semantic_action_plan_contract(base_environment())
    plan = _single_step("Alice", {"kind": "terminate"})
    del plan["steps"][0][field]
    assert not validate_json_schema(plan, schema)["passed"]
    plan = _single_step("Alice", {"kind": "terminate"})
    plan["steps"][0]["extra"] = "not permitted"
    assert not validate_json_schema(plan, schema)["passed"]


def test_requirement_optional_presence_is_not_rewritten_in_host_contract():
    schema = requirement_semantic_plan_contract("SignedChallenge")
    assert {"pairs", "pair_projections", "encryptions"}.isdisjoint(schema["required"])
    authentication = schema["properties"]["authentications"]["items"]
    for selected in ([], ["key_pair_id"], ["key_initialization"], ["key_pair_id", "key_initialization"]):
        value = {"key_initialization": "repeatable", "authentication_id": "Auth", "kind": "signature", "producer_role": "Alice", "verifier_role": "Bob", "message_ref": "t", "evidence_ref": "s", "verified_ref": "v", "verification_trust_source": "registered"}
        for field in selected:
            value[field] = "AlicePair" if field == "key_pair_id" else "repeatable"
        assert validate_json_schema(value, authentication)["passed"]
        for field in selected:
            invalid = deepcopy(value)
            invalid[field] = None
            assert not validate_json_schema(invalid, authentication)["passed"]


def test_role_schema_compilation_is_deterministic():
    environment = base_environment()
    first = semantic_action_plan_contract(environment)
    environment["roles"].reverse()
    second = semantic_action_plan_contract(environment)
    assert first == second
