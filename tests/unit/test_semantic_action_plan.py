from __future__ import annotations

from copy import deepcopy
import json

import pytest

from sylph_tr.generation.semantic_action_plan import (
    REQUIREMENT_ENVIRONMENT_VERSION,
    SEMANTIC_ACTION_PLAN_VERSION,
    SEMANTIC_ACTION_PLAN_PATCH_VERSION,
    SemanticActionError,
    apply_semantic_action_plan_patch,
    enforce_requirement_transcript_components_repair,
    reorder_local_value_producers_repair,
    apply_terminal_state_output_repair,
    relocate_secret_events_after_confirmation_repair,
    split_same_transition_linear_state_repair,
    compile_semantic_action_plan,
    elaborate_semantic_action_plan,
    semantic_action_plan_contract,
    semantic_action_plan_patch_contract,
    validate_requirement_environment,
)
from sylph_tr.generation.protocol_dsl import validate_protocol_dsl


def test_deterministic_terminal_state_repair_changes_only_diagnosed_terminate() -> None:
    plan = {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": "Fixture",
        "steps": [
            {
                "step_id": "Continue",
                "role": "Alice",
                "operations": [
                    {"kind": "create_state", "state_id": "Continuation"},
                    {"kind": "terminate"},
                ],
            },
            {
                "step_id": "Immutable",
                "role": "Bob",
                "operations": [{"kind": "terminate"}],
            },
        ],
    }
    repaired = apply_terminal_state_output_repair(
        plan,
        {
            "code": "lifecycle.terminal_state_output",
            "path": "steps[0].operations[1]",
            "message": "Continuation",
        },
    )
    assert repaired["steps"][0]["operations"] == [
        {"kind": "create_state", "state_id": "Continuation"}
    ]
    assert repaired["steps"][1] == plan["steps"][1]
    assert plan["steps"][0]["operations"][-1]["kind"] == "terminate"


def test_deterministic_terminal_state_repair_rejects_unproved_target() -> None:
    plan = {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": "Fixture",
        "steps": [{"step_id": "S", "role": "Alice", "operations": [{"kind": "terminate"}]}],
    }
    with pytest.raises(SemanticActionError, match="create_state"):
        apply_terminal_state_output_repair(
            plan,
            {
                "code": "lifecycle.terminal_state_output",
                "path": "steps[0].operations[0]",
                "message": "invalid fixture",
            },
        )


def test_deterministic_linear_state_split_preserves_unrelated_steps() -> None:
    plan = {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": "Fixture",
        "steps": [
            {
                "step_id": "Accept",
                "role": "Bob",
                "operations": [
                    {"kind": "receive_message", "message_id": "Proof"},
                    {"kind": "create_state", "state_id": "Pending"},
                    {"kind": "confirm_session_key", "key_ref": "SessionKey"},
                    {"kind": "consume_state", "state_id": "Pending"},
                    {"kind": "emit_commit", "event_id": "Commit"},
                ],
            },
            {
                "step_id": "Immutable",
                "role": "Alice",
                "operations": [{"kind": "terminate"}],
            },
        ],
    }
    repaired = split_same_transition_linear_state_repair(
        plan,
        {
            "code": "lifecycle.same_transition_linear_state",
            "path": "steps[0].operations[3]",
            "message": "Pending cannot be created and consumed in one transition",
        },
    )
    assert [row["step_id"] for row in repaired["steps"]] == [
        "Accept_produce_Pending",
        "Accept",
        "Immutable",
    ]
    assert repaired["steps"][0]["operations"] == [
        {"kind": "receive_message", "message_id": "Proof"},
        {"kind": "confirm_session_key", "key_ref": "SessionKey"},
        {"kind": "create_state", "state_id": "Pending"},
    ]
    assert repaired["steps"][1]["operations"] == [
        {"kind": "consume_state", "state_id": "Pending"},
        {"kind": "emit_commit", "event_id": "Commit"},
    ]
    assert repaired["steps"][2] == plan["steps"][1]
    assert plan["steps"][0]["operations"][1] == {
        "kind": "create_state",
        "state_id": "Pending",
    }


def test_deterministic_linear_state_split_rejects_unproved_target() -> None:
    plan = {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": "Fixture",
        "steps": [
            {
                "step_id": "Accept",
                "role": "Bob",
                "operations": [
                    {"kind": "create_state", "state_id": "Pending"},
                    {"kind": "terminate"},
                ],
            }
        ],
    }
    with pytest.raises(SemanticActionError, match="consume_state"):
        split_same_transition_linear_state_repair(
            plan,
            {
                "code": "lifecycle.same_transition_linear_state",
                "path": "steps[0].operations[1]",
                "message": "invalid fixture",
            },
        )


def atomic(kind: str) -> dict:
    return {"kind": kind}


def base_environment() -> dict:
    transcript_type = atomic("Transcript")
    return {
        "schema_version": REQUIREMENT_ENVIRONMENT_VERSION,
        "protocol_id": "SignedChallenge",
        "roles": [
            {"id": "Alice", "initial_values": []},
            {"id": "Bob", "initial_values": []},
        ],
        "values": [
            {"id": "alice_id", "type": atomic("Agent"), "creator": None, "public": True},
            {"id": "bob_id", "type": atomic("Agent"), "creator": None, "public": True},
            {"id": "challenge", "type": atomic("Challenge"), "creator": "Bob", "public": False},
            {"id": "auth_transcript", "type": transcript_type, "creator": None, "public": False},
            {
                "id": "alice_signature",
                "type": {"kind": "Signature", "signer": "Alice", "message_type": transcript_type},
                "creator": None,
                "public": False,
            },
            {
                "id": "verified_auth",
                "type": {"kind": "Verified", "message_type": transcript_type},
                "creator": None,
                "public": False,
            },
        ],
        "keys": [
            {"id": "alice_sk", "kind": "signing_private", "owner": "Alice", "owners": [], "trust_source": "initial"},
            {"id": "alice_pk", "kind": "verification_public", "owner": "Alice", "owners": [], "trust_source": "registered"},
        ],
        "messages": [
            {"id": "ChallengeMessage", "sender": "Bob", "receiver": "Alice", "fields": ["challenge"]},
            {"id": "AuthenticationMessage", "sender": "Alice", "receiver": "Bob", "fields": ["alice_signature"]},
        ],
        "states": [
            {
                "id": "PendingChallenge",
                "owner": "Bob",
                "access_roles": ["Bob"],
                "persistent": False,
                "initial": False,
                "fields": ["challenge"],
            }
        ],
        "events": [
            {"id": "AliceRunning", "kind": "running", "arguments": ["alice_id", "bob_id", "challenge", "auth_transcript"], "guard_verified": []},
            {"id": "BobCommit", "kind": "commit", "arguments": ["alice_id", "bob_id", "challenge", "auth_transcript"], "guard_verified": ["verified_auth"]},
        ],
        "security_goals": [
            {"id": "InjectiveAgreement", "kind": "injective_agreement", "running_event": "AliceRunning", "commit_event": "BobCommit", "secret_ref": None}
        ],
    }


def base_plan() -> dict:
    return {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": "SignedChallenge",
        "steps": [
            {
                "step_id": "BobChallenge",
                "role": "Bob",
                "operations": [
                    {"kind": "fresh_value", "value_ref": "challenge"},
                    {"kind": "create_state", "state_id": "PendingChallenge"},
                    {"kind": "send_message", "message_id": "ChallengeMessage"},
                ],
            },
            {
                "step_id": "AliceResponse",
                "role": "Alice",
                "operations": [
                    {"kind": "receive_message", "message_id": "ChallengeMessage"},
                    {"kind": "build_transcript", "output_ref": "auth_transcript", "components": ["alice_id", "bob_id", "challenge"]},
                    {"kind": "sign_registered", "key_ref": "alice_sk", "message_ref": "auth_transcript", "output_ref": "alice_signature"},
                    {"kind": "emit_running", "event_id": "AliceRunning"},
                    {"kind": "send_message", "message_id": "AuthenticationMessage"},
                ],
            },
            {
                "step_id": "BobAccept",
                "role": "Bob",
                "operations": [
                    {"kind": "consume_state", "state_id": "PendingChallenge"},
                    {"kind": "receive_message", "message_id": "AuthenticationMessage"},
                    {"kind": "build_transcript", "output_ref": "auth_transcript", "components": ["alice_id", "bob_id", "challenge"]},
                    {"kind": "verify_registered_signature", "key_ref": "alice_pk", "message_ref": "auth_transcript", "signature_ref": "alice_signature", "output_ref": "verified_auth"},
                    {"kind": "emit_commit", "event_id": "BobCommit"},
                    {"kind": "terminate"},
                ],
            },
        ],
    }


def staged_binding_fixture(context_kind: str = "Request") -> tuple[dict, dict]:
    """A hand-written nested transcript, not a search-generated expectation."""
    environment, plan = base_environment(), base_plan()
    environment["values"].extend([
        {"id": "prefix", "type": atomic("Transcript"), "creator": None, "public": False},
        {"id": "identity_bound", "type": atomic("Transcript"), "creator": None, "public": False},
        {"id": "context", "type": atomic(context_kind), "creator": None, "public": True},
    ])
    environment["semantic_relations"] = {
        "transcripts": {
            "prefix": ["alice_id", "challenge"],
            "identity_bound": ["prefix", "bob_id"],
            "auth_transcript": ["identity_bound", "context"],
        },
        "hash_bindings": {}, "authentications": {}, "dh_exchanges": {},
    }
    for step in plan["steps"]:
        operations = []
        for operation in step["operations"]:
            if operation["kind"] != "build_transcript":
                operations.append(operation)
                continue
            operations.extend([
                {"kind": "build_transcript", "output_ref": "prefix", "components": ["alice_id", "challenge"]},
                {"kind": "bind_identity", "transcript_ref": "prefix", "identity_ref": "bob_id", "output_ref": "identity_bound"},
                {"kind": "bind_context", "transcript_ref": "identity_bound", "context_ref": "context", "output_ref": "auth_transcript"},
            ])
        step["operations"] = operations
    return environment, plan


@pytest.mark.parametrize("context_kind", ["Request", "Payload", "SessionId"])
def test_binding_operators_build_real_nested_tuples(context_kind: str) -> None:
    environment, plan = staged_binding_fixture(context_kind)
    compiled = compile_semantic_action_plan(plan, environment)
    assert compiled["compiled_protocol"]["local_derivability"]["passed"] is True
    for transition in compiled["protocol_dsl"]["transitions"]:
        if transition["id"] not in {"AliceResponse", "BobAccept"}:
            continue
        bindings = {row["name"]: row["term"] for row in transition["let_bindings"]}
        assert bindings["identity_bound"] == {
            "kind": "tuple", "items": [
                {"kind": "variable", "name": "prefix", "type": "tuple"},
                {"kind": "public_constant", "value": "bob_id", "type": "agent"},
            ],
        }
        assert bindings["auth_transcript"]["kind"] == "tuple"
        assert bindings["auth_transcript"]["items"][0] == {"kind": "variable", "name": "identity_bound", "type": "tuple"}
        assert bindings["auth_transcript"]["items"][1]["value"] == "context"


@pytest.mark.parametrize("operation_index,field,replacement", [
    (2, "identity_ref", "challenge"),
    (2, "transcript_ref", "alice_id"),
    (3, "context_ref", "bob_id"),
])
def test_binding_operators_reject_wrong_input_types(operation_index, field, replacement) -> None:
    environment, plan = staged_binding_fixture()
    plan["steps"][1]["operations"][operation_index][field] = replacement
    assert error_code(environment, plan) == "type.mismatch"


def test_binding_requires_declared_output_relation() -> None:
    environment, plan = staged_binding_fixture()
    del environment["semantic_relations"]["transcripts"]["identity_bound"]
    assert error_code(environment, plan) == "requirement.binding_relation_missing"


def test_binding_rejects_reversed_declared_pair() -> None:
    environment, plan = staged_binding_fixture()
    environment["semantic_relations"]["transcripts"]["identity_bound"] = ["bob_id", "prefix"]
    assert error_code(environment, plan) == "requirement.transcript_component_mismatch"


def test_binding_cannot_read_context_without_local_source() -> None:
    environment, plan = staged_binding_fixture()
    environment["values"][-1]["public"] = False
    assert error_code(environment, plan) == "scope.unbound_value"


def test_model_contract_accepts_binding_operations() -> None:
    environment, plan = staged_binding_fixture()
    variants = semantic_action_plan_contract(environment)["properties"]["steps"]["items"]["properties"]["operations"]["items"]["oneOf"]
    for operation in plan["steps"][1]["operations"][2:4]:
        matches = [variant for variant in variants if variant["properties"]["kind"]["enum"] == [operation["kind"]]]
        assert len(matches) == 1
        assert set(matches[0]["required"]) == set(operation)
        assert set(matches[0]["properties"]) == set(operation)
        assert matches[0]["additionalProperties"] is False


def test_binding_producers_can_be_reordered_without_changing_their_inputs() -> None:
    environment, plan = staged_binding_fixture()
    operations = plan["steps"][1]["operations"]
    operations[2], operations[3] = operations[3], operations[2]
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, environment)
    repaired = reorder_local_value_producers_repair(plan, caught.value.to_data(), environment)
    assert repaired["steps"][1]["operations"][2:4] == [
        {"kind": "bind_identity", "transcript_ref": "prefix", "identity_ref": "bob_id", "output_ref": "identity_bound"},
        {"kind": "bind_context", "transcript_ref": "identity_bound", "context_ref": "context", "output_ref": "auth_transcript"},
    ]
    assert compile_semantic_action_plan(repaired, environment)["compiled_protocol"]["local_derivability"]["passed"] is True


def test_binding_carry_preflight_tracks_derived_prefix_and_missing_context() -> None:
    environment, plan = staged_binding_fixture("SessionId")
    environment["values"][-1].update(public=False, creator="Alice")
    response = plan["steps"][1]
    rest = response["operations"][3:]
    response["operations"] = [{"kind": "fresh_value", "value_ref": "context"}, *response["operations"][:3]]
    # Both inputs cross an absent state boundary; the diagnostic must retain
    # both, not only the first unbound value encountered by the main checker.
    plan["steps"].insert(2, {"step_id": "AliceContinue", "role": "Alice", "operations": rest})
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, environment)
    assert caught.value.code == "lifecycle.missing_continuation_state"
    evidence = json.loads(caught.value.message)
    row = next(row for row in evidence["requirements"] if row["consumer_step_id"] == "AliceContinue")
    assert row["missing_value_refs"] == ["challenge", "context", "identity_bound"]
    assert row["producer_steps"]["identity_bound"] == "AliceResponse"


def test_binding_reconstruction_cannot_overwrite_received_transcript() -> None:
    environment, plan = staged_binding_fixture()
    environment["messages"][1]["fields"].append("auth_transcript")
    assert error_code(environment, plan) == "requirement.transcript_alias_collision"


def session_secret_fixture() -> tuple[dict, dict]:
    environment = base_environment()
    environment["values"].append(
        {
            "id": "session_key",
            "type": {"kind": "SessionKey", "owners": ["Alice", "Bob"]},
            "creator": None,
            "public": False,
        }
    )
    environment["states"].extend(
        [
            {
                "id": "AliceSession",
                "owner": "Alice",
                "access_roles": ["Alice"],
                "persistent": True,
                "initial": True,
                "fields": ["session_key"],
            },
            {
                "id": "BobSession",
                "owner": "Bob",
                "access_roles": ["Bob"],
                "persistent": True,
                "initial": True,
                "fields": ["session_key"],
            },
        ]
    )
    environment["events"].append(
        {
            "id": "SessionSecret",
            "kind": "secret",
            "arguments": ["session_key"],
            "guard_verified": [],
            "emitter_roles": ["Alice", "Bob"],
        }
    )
    environment["security_goals"].append(
        {
            "id": "SessionSecrecy",
            "kind": "secrecy",
            "running_event": None,
            "commit_event": None,
            "secret_ref": "session_key",
        }
    )
    plan = base_plan()
    plan["steps"][1]["operations"] = [
        {"kind": "read_persistent_state", "state_id": "AliceSession"},
        {"kind": "emit_secret", "event_id": "SessionSecret"},
        *plan["steps"][1]["operations"],
        {"kind": "confirm_session_key", "key_ref": "session_key"},
    ]
    plan["steps"][2]["operations"] = [
        {"kind": "read_persistent_state", "state_id": "BobSession"},
        {"kind": "emit_secret", "event_id": "SessionSecret"},
        *plan["steps"][2]["operations"][:-1],
        {"kind": "confirm_session_key", "key_ref": "session_key"},
        plan["steps"][2]["operations"][-1],
    ]
    return environment, plan


def test_session_secret_event_requires_explicit_key_confirmation() -> None:
    environment, plan = session_secret_fixture()

    assert error_code(environment, plan) == (
        "event.secret_before_key_confirmation"
    )


def dh_secret_fixture(*, authenticate_peer_share: bool) -> tuple[dict, dict]:
    transcript_type = {"kind": "Transcript"}
    environment = {
        "schema_version": REQUIREMENT_ENVIRONMENT_VERSION,
        "protocol_id": "AuthenticatedDhFixture",
        "roles": [
            {"id": "Alice", "initial_values": []},
            {"id": "Bob", "initial_values": []},
        ],
        "values": [
            {"id": "alice_id", "type": {"kind": "Agent"}, "creator": None, "public": True},
            {"id": "bob_id", "type": {"kind": "Agent"}, "creator": None, "public": True},
            {"id": "alice_exp", "type": {"kind": "DhExponent", "owner": "Alice"}, "creator": "Alice", "public": False},
            {"id": "bob_exp", "type": {"kind": "DhExponent", "owner": "Bob"}, "creator": "Bob", "public": False},
            {"id": "alice_share", "type": {"kind": "DhShare", "owner": "Alice"}, "creator": None, "public": False},
            {"id": "bob_share", "type": {"kind": "DhShare", "owner": "Bob"}, "creator": None, "public": False},
            {"id": "session_key", "type": {"kind": "SessionKey", "owners": ["Alice", "Bob"]}, "creator": None, "public": False},
            {"id": "bob_share_transcript", "type": transcript_type, "creator": None, "public": False},
            {"id": "bob_share_signature", "type": {"kind": "Signature", "signer": "Bob", "message_type": transcript_type}, "creator": None, "public": False},
            {"id": "verified_bob_share", "type": {"kind": "Verified", "message_type": transcript_type}, "creator": None, "public": False},
        ],
        "keys": [
            {"id": "bob_sk", "kind": "signing_private", "owner": "Bob", "owners": [], "trust_source": "initial"},
            {"id": "bob_pk", "kind": "verification_public", "owner": "Bob", "owners": [], "trust_source": "registered"},
        ],
        "messages": [
            {"id": "BobShare", "sender": "Bob", "receiver": "Alice", "fields": ["bob_share", "bob_share_signature"]},
        ],
        "states": [],
        "events": [
            {"id": "SessionSecret", "kind": "secret", "arguments": ["session_key"], "guard_verified": [], "emitter_roles": ["Alice"]},
        ],
        "security_goals": [
            {"id": "SessionSecrecy", "kind": "secrecy", "running_event": None, "commit_event": None, "secret_ref": "session_key"},
        ],
    }
    alice_operations = [
        {"kind": "receive_message", "message_id": "BobShare"},
        {"kind": "build_transcript", "output_ref": "bob_share_transcript", "components": ["alice_id", "bob_id", "bob_share"]},
    ]
    if authenticate_peer_share:
        alice_operations.append(
            {"kind": "verify_registered_signature", "key_ref": "bob_pk", "message_ref": "bob_share_transcript", "signature_ref": "bob_share_signature", "output_ref": "verified_bob_share"}
        )
    alice_operations.extend(
        [
            {"kind": "fresh_value", "value_ref": "alice_exp"},
            {"kind": "contribute_dh_share", "exponent_ref": "alice_exp", "output_ref": "alice_share"},
            {"kind": "derive_session_key", "exponent_ref": "alice_exp", "peer_share_ref": "bob_share", "output_ref": "session_key"},
            {"kind": "confirm_session_key", "key_ref": "session_key"},
            {"kind": "emit_secret", "event_id": "SessionSecret"},
            {"kind": "terminate"},
        ]
    )
    plan = {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": "AuthenticatedDhFixture",
        "steps": [
            {
                "step_id": "BobOffer",
                "role": "Bob",
                "operations": [
                    {"kind": "fresh_value", "value_ref": "bob_exp"},
                    {"kind": "contribute_dh_share", "exponent_ref": "bob_exp", "output_ref": "bob_share"},
                    {"kind": "build_transcript", "output_ref": "bob_share_transcript", "components": ["alice_id", "bob_id", "bob_share"]},
                    {"kind": "sign_registered", "key_ref": "bob_sk", "message_ref": "bob_share_transcript", "output_ref": "bob_share_signature"},
                    {"kind": "send_message", "message_id": "BobShare"},
                ],
            },
            {"step_id": "AliceAccept", "role": "Alice", "operations": alice_operations},
        ],
    }
    return environment, plan


def test_session_secret_rejects_unauthenticated_dh_peer_share_before_tamarin() -> None:
    environment, plan = dh_secret_fixture(authenticate_peer_share=False)

    assert error_code(environment, plan) == (
        "event.secret_without_authenticated_peer_share"
    )


def test_session_secret_accepts_registered_signature_binding_dh_peer_share() -> None:
    environment, plan = dh_secret_fixture(authenticate_peer_share=True)

    result = elaborate_semantic_action_plan(plan, environment)

    assert result["emitted_events"] == ["SessionSecret"]
    assert result["requirement_events"]["SessionSecret"]["arguments"] == [
        "session_key"
    ]


def test_secrecy_goal_rejects_unrelated_secret_event_definition() -> None:
    environment, _ = dh_secret_fixture(authenticate_peer_share=True)
    environment["values"].append(
        {
            "id": "unrelated_secret",
            "type": {"kind": "Nonce"},
            "creator": "Alice",
            "public": False,
        }
    )
    environment["events"][0]["arguments"] = ["unrelated_secret"]

    assert error_code(environment, {"schema_version": SEMANTIC_ACTION_PLAN_VERSION, "protocol_id": "AuthenticatedDhFixture", "steps": []}) == "requirement.secrecy_event"


def test_secrecy_goal_cannot_be_made_vacuous_by_deleting_secret_event() -> None:
    environment, plan = dh_secret_fixture(authenticate_peer_share=True)
    plan["steps"][1]["operations"] = [
        operation
        for operation in plan["steps"][1]["operations"]
        if operation["kind"] != "emit_secret"
    ]

    assert error_code(environment, plan) == "property.missing_secrecy_event"


def test_secret_event_relocation_preserves_unrelated_operations() -> None:
    environment, plan = session_secret_fixture()
    immutable_challenge = deepcopy(plan["steps"][0])

    repaired = relocate_secret_events_after_confirmation_repair(
        plan,
        {
            "code": "event.secret_before_key_confirmation",
            "path": "steps[1].operations[1]",
            "message": "session_key",
        },
        environment,
    )

    assert repaired["steps"][0] == immutable_challenge
    for step in repaired["steps"][1:]:
        operations = step["operations"]
        confirm_index = next(
            index
            for index, operation in enumerate(operations)
            if operation.get("kind") == "confirm_session_key"
        )
        secret_index = next(
            index
            for index, operation in enumerate(operations)
            if operation.get("kind") == "emit_secret"
        )
        assert secret_index == confirm_index + 1
    elaborate_semantic_action_plan(repaired, environment)


def error_code(environment: dict, plan: dict) -> str:
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, environment)
    return caught.value.code


def test_valid_plan_elaborates_deterministically() -> None:
    first = elaborate_semantic_action_plan(base_plan(), base_environment())
    second = elaborate_semantic_action_plan(deepcopy(base_plan()), deepcopy(base_environment()))
    assert first == second
    assert first["typed_action_ir_sha256"] == second["typed_action_ir_sha256"]
    assert first["deterministic"] is True
    assert first["llm_supplied_low_level_representation"] is False


def test_requirement_transcript_relation_rejects_model_selected_field_subset() -> None:
    environment = base_environment()
    environment["semantic_relations"] = {
        "transcripts": {
            "auth_transcript": ["alice_id", "bob_id", "challenge"],
        },
        "hash_bindings": {},
        "authentications": {
            "verified_auth": {
                "kind": "signature",
                "producer_role": "Alice",
                "verifier_role": "Bob",
                "message_ref": "auth_transcript",
                "evidence_ref": "alice_signature",
            }
        },
        "dh_exchanges": {},
    }
    plan = base_plan()
    plan["steps"][1]["operations"][1]["components"] = [
        "alice_id",
        "bob_id",
    ]

    assert error_code(environment, plan) == (
        "requirement.transcript_component_mismatch"
    )


def test_requirement_transcript_fields_are_repaired_by_host_relation() -> None:
    environment = base_environment()
    environment["semantic_relations"] = {
        "transcripts": {
            "auth_transcript": ["alice_id", "bob_id", "challenge"],
        },
        "hash_bindings": {},
        "authentications": {
            "verified_auth": {
                "kind": "signature",
                "producer_role": "Alice",
                "verifier_role": "Bob",
                "message_ref": "auth_transcript",
                "evidence_ref": "alice_signature",
            }
        },
        "dh_exchanges": {},
    }
    plan = base_plan()
    plan["steps"][1]["operations"][1]["components"] = [
        "alice_id",
        "bob_id",
    ]
    immutable = deepcopy(plan["steps"][2])
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, environment)

    repaired = enforce_requirement_transcript_components_repair(
        plan, caught.value.to_data(), environment
    )

    assert repaired["steps"][1]["operations"][1]["components"] == [
        "alice_id",
        "bob_id",
        "challenge",
    ]
    assert repaired["steps"][2] == immutable
    elaborate_semantic_action_plan(repaired, environment)


def test_authentication_relation_accepts_explicitly_compared_transcript_alias() -> None:
    environment = base_environment()
    environment["values"].append(
        {
            "id": "bob_auth_transcript",
            "type": {"kind": "Transcript"},
            "creator": None,
            "public": False,
        }
    )
    environment["messages"][1]["fields"] = [
        "auth_transcript",
        "alice_signature",
    ]
    environment["semantic_relations"] = {
        "transcripts": {
            "auth_transcript": ["alice_id", "bob_id", "challenge"],
            "bob_auth_transcript": ["alice_id", "bob_id", "challenge"],
        },
        "hash_bindings": {},
        "authentications": {
            "verified_auth": {
                "kind": "signature",
                "producer_role": "Alice",
                "verifier_role": "Bob",
                "message_ref": "auth_transcript",
                "evidence_ref": "alice_signature",
            }
        },
        "dh_exchanges": {},
    }
    plan = base_plan()
    bob_operations = plan["steps"][2]["operations"]
    bob_operations[2] = {
        "kind": "build_transcript",
        "output_ref": "bob_auth_transcript",
        "components": ["alice_id", "bob_id", "challenge"],
    }
    bob_operations.insert(
        3,
        {
            "kind": "compare_bound_field",
            "left_ref": "bob_auth_transcript",
            "right_ref": "auth_transcript",
        },
    )
    bob_operations[4]["message_ref"] = "bob_auth_transcript"

    result = elaborate_semantic_action_plan(plan, environment)

    assert result["deterministic"] is True


def test_scope_repair_moves_later_pure_dependency_closure_before_consumer() -> None:
    environment = base_environment()
    environment["values"].extend(
        [
            {
                "id": "alice_dh_exponent",
                "type": {"kind": "DhExponent", "owner": "Alice"},
                "creator": "Alice",
                "public": False,
            },
            {
                "id": "alice_dh_share",
                "type": {"kind": "DhShare", "owner": "Alice"},
                "creator": None,
                "public": False,
            },
        ]
    )
    plan = base_plan()
    operations = plan["steps"][1]["operations"]
    operations[1]["components"].append("alice_dh_share")
    operations[2:2] = [
        {"kind": "fresh_value", "value_ref": "alice_dh_exponent"},
        {
            "kind": "contribute_dh_share",
            "exponent_ref": "alice_dh_exponent",
            "output_ref": "alice_dh_share",
        },
    ]
    immutable = deepcopy(plan["steps"][2])

    repaired = reorder_local_value_producers_repair(
        plan,
        {
            "code": "scope.unbound_value",
            "path": "steps[1].operations[1]",
            "message": "alice_dh_share is not derivable in this transition",
        },
        environment,
    )

    assert [
        operation["kind"]
        for operation in repaired["steps"][1]["operations"][:4]
    ] == [
        "receive_message",
        "fresh_value",
        "contribute_dh_share",
        "build_transcript",
    ]
    assert repaired["steps"][2] == immutable


def test_host_projection_compiles_to_deterministic_tamarin() -> None:
    first = compile_semantic_action_plan(base_plan(), base_environment())
    second = compile_semantic_action_plan(deepcopy(base_plan()), deepcopy(base_environment()))
    assert first["projection_sha256"] == second["projection_sha256"]
    assert first["compiled_protocol"]["model_sha256"] == second["compiled_protocol"]["model_sha256"]
    assert first["compiled_protocol"]["dsl_validation"]["passed"] is True
    assert first["compiled_protocol"]["local_derivability"]["passed"] is True
    source = first["compiled_protocol"]["model_spthy"]
    assert "rule Step_BobChallenge" in source
    assert "rule Step_AliceResponse" in source
    assert "lemma InjectiveAgreement" in source


def test_persistent_pre_state_origin_survives_scoped_ir_refinement() -> None:
    environment = base_environment()
    environment["values"].append(
        {
            "id": "policy_token",
            "type": {"kind": "Payload"},
            "creator": None,
            "public": False,
        }
    )
    environment["states"].append(
        {
            "id": "Policy",
            "owner": "Alice",
            "access_roles": ["Alice"],
            "persistent": True,
            "initial": True,
            "fields": ["policy_token"],
        }
    )
    plan = base_plan()
    plan["steps"][1]["operations"].insert(
        0, {"kind": "read_persistent_state", "state_id": "Policy"}
    )

    compiled = compile_semantic_action_plan(plan, environment)

    assert compiled["compiled_protocol"]["local_derivability"]["passed"] is True


def test_initial_policy_state_keeps_public_and_initial_value_identity() -> None:
    environment = base_environment()
    environment["roles"][0]["initial_values"].append("policy_value")
    environment["values"].extend(
        [
            {
                "id": "public_domain",
                "type": {"kind": "Payload"},
                "creator": None,
                "public": True,
            },
            {
                "id": "policy_value",
                "type": {"kind": "Payload"},
                "creator": "Alice",
                "public": False,
            },
        ]
    )
    environment["states"].append(
        {
            "id": "Policy",
            "owner": "Bob",
            "access_roles": ["Bob"],
            "persistent": True,
            "initial": True,
            "fields": ["public_domain", "policy_value"],
        }
    )
    plan = base_plan()
    plan["steps"][0]["operations"].insert(
        0, {"kind": "read_persistent_state", "state_id": "Policy"}
    )

    compiled = compile_semantic_action_plan(plan, environment)
    source = compiled["compiled_protocol"]["model_spthy"]

    assert "!Initial_policy_value('Alice', policy_value)" in source
    assert "!State_Policy('Bob', 'public_domain', policy_value)" in source
    assert "Fr(~public_domain)" not in source
    assert "Fr(~policy_value)" not in source
    assert compiled["compiled_protocol"]["local_derivability"]["passed"] is True


def test_verified_mac_output_is_bound_when_persisted_after_verification() -> None:
    environment = base_environment()
    transcript_type = {"kind": "Transcript"}
    environment["values"].extend(
        [
            {
                "id": "alice_mac",
                "type": {
                    "kind": "Mac",
                    "owners": ["Alice", "Bob"],
                    "message_type": transcript_type,
                },
                "creator": None,
                "public": False,
            },
            {
                "id": "verified_mac",
                "type": {"kind": "Verified", "message_type": transcript_type},
                "creator": None,
                "public": False,
            },
        ]
    )
    environment["keys"].append(
        {
            "id": "auth_shared",
            "kind": "shared",
            "owner": None,
            "owners": ["Alice", "Bob"],
            "trust_source": "initial",
        }
    )
    environment["messages"][1]["fields"].append("alice_mac")
    environment["states"].append(
        {
            "id": "MacAccepted",
            "owner": "Bob",
            "access_roles": ["Bob"],
            "persistent": True,
            "initial": False,
            "fields": ["verified_mac"],
        }
    )
    plan = base_plan()
    plan["steps"][1]["operations"].insert(
        -1,
        {
            "kind": "compute_mac",
            "key_ref": "auth_shared",
            "message_ref": "auth_transcript",
            "output_ref": "alice_mac",
        },
    )
    plan["steps"][2]["operations"].insert(
        4,
        {
            "kind": "verify_mac",
            "key_ref": "auth_shared",
            "message_ref": "auth_transcript",
            "mac_ref": "alice_mac",
            "output_ref": "verified_mac",
        },
    )
    plan["steps"][2]["operations"].insert(
        -1, {"kind": "create_state", "state_id": "MacAccepted"}
    )

    compiled = compile_semantic_action_plan(plan, environment)

    assert compiled["compiled_protocol"]["local_derivability"]["passed"] is True


def test_reobserved_initial_value_does_not_forge_a_received_origin() -> None:
    environment = base_environment()
    environment["roles"][0]["initial_values"] = ["challenge"]

    compiled = compile_semantic_action_plan(base_plan(), environment)

    alice_response = next(
        row
        for row in compiled["protocol_dsl"]["transitions"]
        if row["id"] == "AliceResponse"
    )
    assert {row["term"] for row in alice_response["knowledge_effects"]} == {
        "auth_transcript",
        "alice_signature",
    }
    assert compiled["compiled_protocol"]["local_derivability"]["passed"] is True


def test_polymorphic_equality_actions_have_stable_builtin_signature_and_witness() -> None:
    plan = base_plan()
    plan["steps"][0]["operations"][1:1] = [
        {
            "kind": "compare_bound_field",
            "left_ref": "alice_id",
            "right_ref": "alice_id",
        },
        {
            "kind": "compare_bound_field",
            "left_ref": "challenge",
            "right_ref": "challenge",
        },
    ]

    compiled = compile_semantic_action_plan(plan, base_environment())
    validation = compiled["compiled_protocol"]["dsl_validation"]
    assert validation["passed"] is True
    assert validation["action_signatures"]["Eq"] == ["message", "message"]
    exists_trace = next(
        row
        for row in compiled["protocol_dsl"]["security_properties"]
        if row["id"] == "HostDerivedExecutability"
    )
    assert [row["action"] for row in exists_trace["events"]] == [
        "HostStepReached_BobChallenge",
        "HostStepReached_AliceResponse",
        "HostStepReached_BobAccept",
    ]
    assert sum(
        row["name"] == "Eq"
        for transition in compiled["protocol_dsl"]["transitions"]
        for row in transition["emitted_actions"]
    ) == 2

    invalid = deepcopy(compiled["protocol_dsl"])
    first_eq = next(
        action
        for transition in invalid["transitions"]
        for action in transition["emitted_actions"]
        if action["name"] == "Eq"
    )
    first_eq["arguments"][1] = {
        "kind": "variable",
        "name": "challenge",
        "type": "nonce",
    }
    invalid_report = validate_protocol_dsl(invalid)
    assert any(
        row["code"] == "dsl.action.equality_type_mismatch"
        for row in invalid_report["violations"]
    )


def test_host_executability_binds_repeated_actions_to_their_producer_steps() -> None:
    plan = base_plan()
    plan["steps"][0]["operations"].insert(
        1,
        {
            "kind": "compare_bound_field",
            "left_ref": "challenge",
            "right_ref": "challenge",
        },
    )
    plan["steps"][2]["operations"].insert(
        4,
        {
            "kind": "compare_bound_field",
            "left_ref": "challenge",
            "right_ref": "challenge",
        },
    )

    compiled = compile_semantic_action_plan(plan, base_environment())
    witness = next(
        row
        for row in compiled["protocol_dsl"]["security_properties"]
        if row["id"] == "HostDerivedExecutability"
    )
    formula = next(
        row["formula_ast"]
        for row in compiled["compiled_protocol"]["property_ast"]["properties"]
        if row["id"] == "HostDerivedExecutability"
    )

    assert {row["producer_transition"] for row in witness["events"]} == {
        "BobChallenge",
        "AliceResponse",
        "BobAccept",
    }
    assert [row["action"] for row in witness["events"]] == [
        "HostStepReached_BobChallenge",
        "HostStepReached_AliceResponse",
        "HostStepReached_BobAccept",
    ]
    assert sum(row["sort"] == "time" for row in formula["variables"]) == 3


def test_host_executability_markers_preserve_shared_interface_bindings() -> None:
    compiled = compile_semantic_action_plan(base_plan(), base_environment())
    dsl = compiled["protocol_dsl"]
    witness = next(
        row
        for row in dsl["security_properties"]
        if row["id"] == "HostDerivedExecutability"
    )

    markers = {
        transition["id"]: next(
            action
            for action in transition["emitted_actions"]
            if action.get("witness_marker") is True
        )
        for transition in dsl["transitions"]
    }
    assert [event["action"] for event in witness["events"]] == [
        markers[transition_id]["name"] for transition_id in dsl["honest_trace"]
    ]
    marker_variables = {
        transition_id: {
            argument["name"]
            for argument in marker["arguments"]
            if argument.get("kind") == "variable"
        }
        for transition_id, marker in markers.items()
    }
    assert marker_variables["BobChallenge"] & marker_variables["AliceResponse"]
    assert marker_variables["AliceResponse"] & marker_variables["BobAccept"]
    assert compiled["compiled_protocol"]["dsl_validation"]["passed"] is True

    missing = deepcopy(dsl)
    missing["transitions"][1]["emitted_actions"] = [
        action
        for action in missing["transitions"][1]["emitted_actions"]
        if action.get("witness_marker") is not True
    ]
    missing_codes = {
        row["code"] for row in validate_protocol_dsl(missing)["violations"]
    }
    assert "dsl.honest_trace.marker_cardinality" in missing_codes
    assert "dsl.honest_trace.witness_coverage" in missing_codes

    forged = deepcopy(dsl)
    forged_marker = next(
        action
        for action in forged["transitions"][1]["emitted_actions"]
        if action.get("witness_marker") is True
    )
    forged_marker["name"] = "HostStepReached_BobAccept"
    forged_codes = {
        row["code"] for row in validate_protocol_dsl(forged)["violations"]
    }
    assert "dsl.honest_trace.marker_name" in forged_codes
    assert "dsl.honest_trace.marker_duplicate" in forged_codes

    disconnected = deepcopy(dsl)
    disconnected_marker = next(
        action
        for action in disconnected["transitions"][1]["emitted_actions"]
        if action.get("witness_marker") is True
    )
    disconnected_marker["arguments"] = []
    disconnected_codes = {
        row["code"] for row in validate_protocol_dsl(disconnected)["violations"]
    }
    assert "dsl.honest_trace.marker_arguments" in disconnected_codes


def test_host_stably_schedules_message_send_before_receive() -> None:
    plan = base_plan()
    plan["steps"] = [plan["steps"][1], plan["steps"][0], plan["steps"][2]]
    result = elaborate_semantic_action_plan(plan, base_environment())
    schedule = result["deterministic_schedule"]
    assert schedule["reordered"] is True
    assert schedule["scheduled_step_ids"] == [
        "BobChallenge", "AliceResponse", "BobAccept"
    ]
    projection = compile_semantic_action_plan(plan, base_environment())
    assert projection["protocol_dsl"]["honest_trace"] == [
        "BobChallenge", "AliceResponse", "BobAccept"
    ]


def test_host_canonicalizes_atomic_state_input_before_first_use() -> None:
    plan = base_plan()
    bob_accept = plan["steps"][2]
    state_input = bob_accept["operations"].pop(0)
    bob_accept["operations"].insert(4, state_input)

    result = elaborate_semantic_action_plan(plan, base_environment())

    report = result["deterministic_schedule"]["state_input_reordering"]
    assert report["applied"] is True
    assert report["reordered_steps"] == [
        {
            "step_id": "BobAccept",
            "state_input_count": 1,
            "receive_prefix_length": 1,
            "authority": "deterministic_atomic_rule_premise_order",
        }
    ]
    bob_ops = result["transitions"][2]["operations"]
    assert [operation["kind"] for operation in bob_ops[:2]] == [
        "receive_message",
        "consume_state",
    ]


def test_host_rejects_cyclic_step_dependencies() -> None:
    plan = base_plan()
    plan["steps"] = [plan["steps"][2], plan["steps"][0], plan["steps"][1]]
    assert error_code(base_environment(), plan) == "plan.cyclic_step_dependencies"


def test_host_splits_a_leading_send_from_a_later_receive_to_break_atomic_cycle() -> None:
    environment = base_environment()
    environment["messages"].insert(
        0,
        {
            "id": "HelloMessage",
            "sender": "Alice",
            "receiver": "Bob",
            "fields": ["alice_id"],
        },
    )
    plan = base_plan()
    plan["steps"][1]["operations"].insert(
        0, {"kind": "send_message", "message_id": "HelloMessage"}
    )
    plan["steps"][0]["operations"].insert(
        0, {"kind": "receive_message", "message_id": "HelloMessage"}
    )
    plan["steps"] = [plan["steps"][1], plan["steps"][0], plan["steps"][2]]

    elaborated = elaborate_semantic_action_plan(plan, environment)
    schedule = elaborated["deterministic_schedule"]
    assert schedule["phase_expansion"]["applied"] is True
    assert schedule["phase_expansion"]["split_steps"] == [
        {
            "model_step_id": "AliceResponse",
            "generated_step_id": "AliceResponse__host_presend",
            "leading_send_count": 1,
            "authority": "deterministic_atomicity_preserving_phase_split",
        }
    ]
    assert schedule["scheduled_step_ids"] == [
        "AliceResponse__host_presend",
        "BobChallenge",
        "AliceResponse",
        "BobAccept",
    ]


def test_model_contract_excludes_low_level_dsl_fields() -> None:
    contract = semantic_action_plan_contract(validate_requirement_environment(base_environment()))
    material = json.dumps(contract, sort_keys=True)
    for forbidden in (
        '"requires_knowledge"',
        '"let_bindings"',
        '"state_arguments"',
        '"binder_id"',
        '"tamarin"',
        '"projection"',
        '"term"',
    ):
        assert forbidden not in material


def test_model_contract_separates_linear_and_persistent_state_operations() -> None:
    environment = base_environment()
    environment["states"].append(
        {
            "id": "RegisteredIdentity",
            "owner": "Bob",
            "access_roles": ["Bob"],
            "persistent": True,
            "initial": True,
            "fields": ["alice_id"],
        }
    )
    contract = semantic_action_plan_contract(environment)
    variants = contract["properties"]["steps"]["items"]["properties"][
        "operations"
    ]["items"]["oneOf"]
    by_kind = {
        row["properties"]["kind"]["enum"][0]: row
        for row in variants
    }
    assert by_kind["consume_state"]["properties"]["state_id"]["enum"] == [
        "PendingChallenge"
    ]
    assert by_kind["read_persistent_state"]["properties"]["state_id"]["enum"] == [
        "RegisteredIdentity"
    ]


def test_model_contract_omits_impossible_state_operation_variants() -> None:
    contract = semantic_action_plan_contract(base_environment())
    variants = contract["properties"]["steps"]["items"]["properties"][
        "operations"
    ]["items"]["oneOf"]
    kinds = {
        row["properties"]["kind"]["enum"][0]
        for row in variants
    }
    assert "consume_state" in kinds
    assert "read_persistent_state" not in kinds


def test_local_patch_replaces_only_the_failed_step_and_restores_validity() -> None:
    broken = base_plan()
    broken["steps"][1]["operations"].pop(1)
    before_first = deepcopy(broken["steps"][0])
    before_last = deepcopy(broken["steps"][2])
    patch = {
        "schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION,
        "protocol_id": "SignedChallenge",
        "step_id": "AliceResponse",
        "operations": deepcopy(base_plan()["steps"][1]["operations"]),
    }
    repaired = apply_semantic_action_plan_patch(broken, patch, base_environment())
    assert repaired["steps"][0] == before_first
    assert repaired["steps"][2] == before_last
    assert repaired["steps"][1]["role"] == "Alice"
    assert elaborate_semantic_action_plan(repaired, base_environment())["deterministic"] is True


def test_local_patch_contract_cannot_change_role_or_other_steps() -> None:
    contract = semantic_action_plan_patch_contract(
        base_environment(), failed_step_id="AliceResponse"
    )
    assert set(contract["properties"]) == {
        "schema_version", "protocol_id", "step_id", "operations"
    }
    assert contract["properties"]["step_id"]["enum"] == ["AliceResponse"]
    patch = {
        "schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION,
        "protocol_id": "SignedChallenge",
        "step_id": "AliceResponse",
        "role": "Bob",
        "operations": deepcopy(base_plan()["steps"][1]["operations"]),
    }
    with pytest.raises(SemanticActionError) as caught:
        apply_semantic_action_plan_patch(base_plan(), patch, base_environment())
    assert caught.value.code == "semantic.fields"


def test_unbound_value_is_rejected() -> None:
    plan = base_plan()
    plan["steps"][1]["operations"].pop(1)
    assert error_code(base_environment(), plan) == "scope.unbound_value"


def test_cross_transition_value_leakage_is_rejected() -> None:
    plan = base_plan()
    response = plan["steps"][1]
    response["operations"] = response["operations"][:2]
    plan["steps"].insert(
        2,
        {
            "step_id": "AliceIllegalCarry",
            "role": "Alice",
            "operations": [
                {"kind": "sign_registered", "key_ref": "alice_sk", "message_ref": "auth_transcript", "output_ref": "alice_signature"}
            ],
        },
    )
    assert error_code(base_environment(), plan) == "lifecycle.missing_continuation_state"


def test_continuation_diagnostic_aggregates_all_later_prior_bindings() -> None:
    plan = base_plan()
    response = plan["steps"][1]
    response["operations"] = response["operations"][:2]
    plan["steps"].insert(
        2,
        {
            "step_id": "AliceIllegalCarry",
            "role": "Alice",
            "operations": [
                {
                    "kind": "sign_registered",
                    "key_ref": "alice_sk",
                    "message_ref": "auth_transcript",
                    "output_ref": "alice_signature",
                },
                {"kind": "emit_running", "event_id": "AliceRunning"},
            ],
        },
    )
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, base_environment())
    diagnostic = caught.value.to_data()
    assert diagnostic["code"] == "lifecycle.missing_continuation_state"
    evidence = json.loads(diagnostic["message"])
    assert evidence["passed"] is False
    assert evidence["requirements"] == [
        {
            "role": "Alice",
            "consumer_step_id": "AliceIllegalCarry",
            "missing_value_refs": ["auth_transcript", "challenge"],
            "producer_steps": {
                "auth_transcript": "AliceResponse",
                "challenge": "AliceResponse",
            },
        }
    ]
    assert evidence["requirements"][0]["producer_steps"] == {
        "auth_transcript": "AliceResponse",
        "challenge": "AliceResponse",
    }
    assert evidence["claim"].endswith("not_root_cause")


def test_cross_role_missing_value_is_mapped_to_a_conservative_message_field_edge() -> None:
    environment = base_environment()
    environment["messages"][0]["fields"] = ["bob_id"]
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(base_plan(), environment)
    diagnostic = caught.value.to_data()
    assert diagnostic["code"] == "requirement.message_field_missing"
    evidence = json.loads(diagnostic["message"])
    assert evidence["passed"] is False
    assert evidence["requirements"] == [
        {
            "role": "Alice",
            "consumer_step_id": "AliceResponse",
            "message_id": "ChallengeMessage",
            "sender": "Bob",
            "receiver": "Alice",
            "missing_field_refs": ["challenge"],
            "claim": "conservative_candidate_message_edge_not_root_cause",
        }
    ]


def test_local_verified_witness_is_never_suggested_as_a_message_field() -> None:
    environment = base_environment()
    environment["messages"].append(
        {
            "id": "AcceptanceReceipt",
            "sender": "Bob",
            "receiver": "Alice",
            "fields": ["challenge"],
        }
    )
    environment["events"].append(
        {
            "id": "AliceObservedAcceptance",
            "kind": "commit",
            "arguments": ["alice_id", "bob_id", "challenge"],
            "guard_verified": ["verified_auth"],
        }
    )
    plan = base_plan()
    plan["steps"][2]["operations"].insert(
        -1, {"kind": "send_message", "message_id": "AcceptanceReceipt"}
    )
    plan["steps"].append(
        {
            "step_id": "AliceObservesAcceptance",
            "role": "Alice",
            "operations": [
                {"kind": "receive_message", "message_id": "AcceptanceReceipt"},
                {"kind": "emit_commit", "event_id": "AliceObservedAcceptance"},
                {"kind": "terminate"},
            ],
        }
    )

    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, environment)

    assert caught.value.code == "event.commit_before_verification"
    assert "verified_auth" in caught.value.message


def test_verified_capability_survives_trusted_state_boundary() -> None:
    environment = base_environment()
    environment["states"].append(
        {
            "id": "VerifiedPending",
            "owner": "Bob",
            "access_roles": ["Bob"],
            "persistent": False,
            "initial": False,
            "fields": [
                "alice_id",
                "bob_id",
                "challenge",
                "auth_transcript",
                "verified_auth",
            ],
        }
    )
    plan = base_plan()
    plan["steps"][2] = {
        "step_id": "BobVerify",
        "role": "Bob",
        "operations": [
            {"kind": "consume_state", "state_id": "PendingChallenge"},
            {"kind": "receive_message", "message_id": "AuthenticationMessage"},
            {
                "kind": "build_transcript",
                "output_ref": "auth_transcript",
                "components": ["alice_id", "bob_id", "challenge"],
            },
            {
                "kind": "verify_registered_signature",
                "key_ref": "alice_pk",
                "message_ref": "auth_transcript",
                "signature_ref": "alice_signature",
                "output_ref": "verified_auth",
            },
            {"kind": "create_state", "state_id": "VerifiedPending"},
        ],
    }
    plan["steps"].append(
        {
            "step_id": "BobCommitLater",
            "role": "Bob",
            "operations": [
                {"kind": "consume_state", "state_id": "VerifiedPending"},
                {"kind": "emit_commit", "event_id": "BobCommit"},
                {"kind": "terminate"},
            ],
        }
    )

    elaborated = elaborate_semantic_action_plan(plan, environment)
    assert elaborated["deterministic"] is True


def test_network_received_verified_shape_does_not_grant_verified_capability() -> None:
    environment = base_environment()
    for value in environment["values"]:
        if value["id"] == "verified_auth":
            value["public"] = True
    environment["messages"][1]["fields"].append("verified_auth")
    plan = base_plan()
    del plan["steps"][2]["operations"][3]

    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, environment)

    assert caught.value.code == "event.commit_before_verification"


def test_received_hash_reconstruction_uses_cross_layer_alias_diagnostic() -> None:
    environment = base_environment()
    environment["values"].append(
        {
            "id": "challenge_hash",
            "type": {"kind": "Hash", "message_type": {"kind": "Challenge"}},
            "creator": None,
            "public": False,
        }
    )
    environment["messages"][1]["fields"].append("challenge_hash")
    plan = base_plan()
    plan["steps"][1]["operations"].insert(
        -1,
        {
            "kind": "hash_value",
            "input_ref": "challenge",
            "output_ref": "challenge_hash",
        },
    )
    plan["steps"][2]["operations"].insert(
        2,
        {
            "kind": "hash_value",
            "input_ref": "challenge",
            "output_ref": "challenge_hash",
        },
    )

    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, environment)

    assert caught.value.code == "requirement.reconstruction_alias_collision"
    evidence = json.loads(caught.value.message)
    assert evidence["received_or_state_ref"] == "challenge_hash"
    assert evidence["reconstruction_kind"] == "hash_value"
    assert evidence["required_distinct_local_ref"] is True


def test_event_can_only_be_emitted_by_host_assigned_role() -> None:
    environment = base_environment()
    for event in environment["events"]:
        if event["id"] == "AliceRunning":
            event["emitter_roles"] = ["Bob"]

    assert error_code(environment, base_plan()) == "event.wrong_emitter_role"


def test_received_transcript_reconstruction_aliases_are_aggregated() -> None:
    environment = base_environment()
    environment["messages"][1]["fields"] = [
        "auth_transcript",
        "alice_signature",
    ]

    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(base_plan(), environment)

    diagnostic = caught.value.to_data()
    assert diagnostic["code"] == "requirement.transcript_alias_collision"
    evidence = json.loads(diagnostic["message"])
    assert evidence["requirements"] == [
        {
            "role": "Bob",
            "consumer_step_id": "BobAccept",
            "received_or_state_ref": "auth_transcript",
            "required_distinct_local_transcript": True,
            "claim": (
                "conservative_received_vs_local_reconstruction_alias_not_root_cause"
            ),
        }
    ]


def test_linear_state_cannot_be_created_and_consumed_in_one_transition() -> None:
    plan = base_plan()
    plan["steps"][0]["operations"].insert(
        2, {"kind": "consume_state", "state_id": "PendingChallenge"}
    )
    assert error_code(base_environment(), plan) == "lifecycle.same_transition_linear_state"


def test_output_type_mismatch_is_rejected() -> None:
    plan = base_plan()
    plan["steps"][1]["operations"][1]["output_ref"] = "challenge"
    assert error_code(base_environment(), plan) == "type.mismatch"


def test_private_signing_key_is_owner_only() -> None:
    environment = base_environment()
    for value in environment["values"]:
        if value["id"] == "auth_transcript":
            value["public"] = True
    environment["security_goals"] = []
    plan = {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": "SignedChallenge",
        "steps": [{"step_id": "BobSigns", "role": "Bob", "operations": [
            {"kind": "sign_registered", "key_ref": "alice_sk", "message_ref": "auth_transcript", "output_ref": "alice_signature"},
            {"kind": "terminate"},
        ]}],
    }
    assert error_code(environment, plan) == "capability.private_key_owner"


def test_network_supplied_verification_key_is_not_trusted() -> None:
    environment = base_environment()
    environment["keys"][1]["trust_source"] = "network"
    assert error_code(environment, base_plan()) == "trust.network_key"


def received_signature_fixture() -> tuple[dict, dict]:
    environment, plan = base_environment(), base_plan()
    environment["keys"][1]["trust_source"] = "network"
    environment["security_goals"] = []
    environment["values"].extend([
        {"id": "advertised_key", "type": {"kind": "VerificationKey", "owner": "Alice", "key_ref": "alice_sk"},
         "creator": None, "public": False},
        {"id": "signature_valid", "type": {"kind": "SignatureValid", "message_type": atomic("Transcript")},
         "creator": None, "public": False},
    ])
    environment["messages"][1]["fields"].append("advertised_key")
    sender = plan["steps"][1]["operations"]
    sender.insert(next(i for i, op in enumerate(sender) if op["kind"] == "send_message"),
                  {"kind": "derive_public_key", "key_ref": "alice_sk", "output_ref": "advertised_key"})
    receiver = plan["steps"][2]["operations"]
    receiver[:] = [
        {"kind": "consume_state", "state_id": "PendingChallenge"},
        {"kind": "receive_message", "message_id": "AuthenticationMessage"},
        {"kind": "build_transcript", "output_ref": "auth_transcript",
         "components": ["alice_id", "bob_id", "challenge"]},
        {"kind": "verify_received_signature", "key_ref": "alice_pk", "public_key_ref": "advertised_key",
         "message_ref": "auth_transcript", "signature_ref": "alice_signature", "output_ref": "signature_valid"},
        {"kind": "terminate"},
    ]
    return environment, plan


def test_received_key_verification_is_integrity_only_and_compiles_without_registered_key_equality() -> None:
    environment, plan = received_signature_fixture()
    contract = semantic_action_plan_contract(environment, role="Bob")
    operations = contract["properties"]["steps"]["items"]["properties"]["operations"]["items"]["oneOf"]
    assert "verify_received_signature" in {row["properties"]["kind"]["enum"][0] for row in operations}
    compiled = compile_semantic_action_plan(plan, environment)
    transition = next(row for row in compiled["protocol_dsl"]["transitions"] if row["id"] == "BobAccept")
    verification = next(row for row in transition["let_bindings"] if row["name"] == "signature_valid")
    assert verification["term"]["kind"] == "signature_verify"
    assert verification["term"]["key"] == {"kind": "variable", "name": "advertised_key", "type": "public_key"}
    assert not any(row["name"].startswith("registered_key_") for row in transition["let_bindings"])


def test_received_key_signature_validity_cannot_guard_identity_commit() -> None:
    environment, plan = received_signature_fixture()
    environment["events"][1]["guard_verified"] = ["signature_valid"]
    assert error_code(environment, plan) == "requirement.event_guard"


def test_received_key_check_requires_key_from_proof_not_preloaded_value() -> None:
    environment, plan = received_signature_fixture()
    environment["messages"][1]["fields"].remove("advertised_key")
    next(row for row in environment["values"] if row["id"] == "advertised_key")["public"] = True
    plan["steps"][1]["operations"] = [op for op in plan["steps"][1]["operations"]
                                         if op["kind"] != "derive_public_key"]
    assert error_code(environment, plan) == "capability.received_public_key_required"


def test_received_key_check_rejects_signature_and_key_spliced_from_two_messages() -> None:
    environment, plan = received_signature_fixture()
    environment["messages"][1]["fields"].remove("advertised_key")
    environment["messages"].append({"id": "SeparateKeyMessage", "sender": "Alice", "receiver": "Bob",
                                    "fields": ["advertised_key"]})
    plan["steps"][1]["operations"].append({"kind": "send_message", "message_id": "SeparateKeyMessage"})
    receiver = plan["steps"][2]["operations"]
    receiver.insert(next(i for i, op in enumerate(receiver) if op["kind"] == "verify_received_signature"),
                    {"kind": "receive_message", "message_id": "SeparateKeyMessage"})
    assert error_code(environment, plan) == "capability.received_signature_key_binding"


def test_received_key_check_keeps_same_proof_binding_through_internal_state() -> None:
    environment, plan = received_signature_fixture()
    environment["states"].append({"id": "PendingProof", "owner": "Bob", "access_roles": ["Bob"],
                                  "persistent": False, "initial": False,
                                  "fields": ["challenge", "alice_signature", "advertised_key"]})
    receiver = plan["steps"][2]
    receiver["operations"] = [
        {"kind": "consume_state", "state_id": "PendingChallenge"},
        {"kind": "receive_message", "message_id": "AuthenticationMessage"},
        {"kind": "create_state", "state_id": "PendingProof"},
    ]
    plan["steps"].append({"step_id": "BobVerify", "role": "Bob", "operations": [
        {"kind": "consume_state", "state_id": "PendingProof"},
        {"kind": "build_transcript", "output_ref": "auth_transcript",
         "components": ["alice_id", "bob_id", "challenge"]},
        {"kind": "verify_received_signature", "key_ref": "alice_pk", "public_key_ref": "advertised_key",
         "message_ref": "auth_transcript", "signature_ref": "alice_signature", "output_ref": "signature_valid"},
        {"kind": "terminate"},
    ]})
    assert compile_semantic_action_plan(plan, environment)["compiled_protocol"]["local_derivability"]["passed"]


def test_internal_state_cannot_launder_signature_and_key_from_separate_receives() -> None:
    environment, plan = received_signature_fixture()
    environment["messages"][1]["fields"].remove("advertised_key")
    environment["messages"].append({"id": "SeparateKeyMessage", "sender": "Alice", "receiver": "Bob",
                                    "fields": ["advertised_key"]})
    plan["steps"][1]["operations"].append({"kind": "send_message", "message_id": "SeparateKeyMessage"})
    environment["states"].append({"id": "PendingProof", "owner": "Bob", "access_roles": ["Bob"],
                                  "persistent": False, "initial": False,
                                  "fields": ["challenge", "alice_signature", "advertised_key"]})
    plan["steps"][2]["operations"] = [
        {"kind": "consume_state", "state_id": "PendingChallenge"},
        {"kind": "receive_message", "message_id": "AuthenticationMessage"},
        {"kind": "receive_message", "message_id": "SeparateKeyMessage"},
        {"kind": "create_state", "state_id": "PendingProof"},
    ]
    plan["steps"].append({"step_id": "BobVerify", "role": "Bob", "operations": [
        {"kind": "consume_state", "state_id": "PendingProof"},
        {"kind": "build_transcript", "output_ref": "auth_transcript",
         "components": ["alice_id", "bob_id", "challenge"]},
        {"kind": "verify_received_signature", "key_ref": "alice_pk", "public_key_ref": "advertised_key",
         "message_ref": "auth_transcript", "signature_ref": "alice_signature", "output_ref": "signature_valid"},
        {"kind": "terminate"},
    ]})
    assert error_code(environment, plan) == "capability.received_signature_key_binding"


def test_received_key_check_accepts_fields_projected_from_one_received_proof() -> None:
    environment, plan = received_signature_fixture()
    signature = next(v for v in environment["values"] if v["id"] == "alice_signature")
    key = next(v for v in environment["values"] if v["id"] == "advertised_key")
    environment["values"].append({"id": "proof_pair", "type": {"kind": "Pair", "items": [signature["type"], key["type"]]},
                                  "creator": None, "public": False})
    environment["messages"][1]["fields"] = ["proof_pair"]
    sender = plan["steps"][1]["operations"]
    sender.insert(-1, {"kind": "build_pair", "left_ref": "alice_signature", "right_ref": "advertised_key",
                       "output_ref": "proof_pair"})
    receiver = plan["steps"][2]["operations"]
    receive_at = next(i for i, op in enumerate(receiver) if op["kind"] == "receive_message")
    receiver[receive_at + 1:receive_at + 1] = [
        {"kind": "project_pair", "pair_ref": "proof_pair", "index": 0, "output_ref": "alice_signature"},
        {"kind": "project_pair", "pair_ref": "proof_pair", "index": 1, "output_ref": "advertised_key"},
    ]
    assert compile_semantic_action_plan(plan, environment)["compiled_protocol"]["local_derivability"]["passed"]


def test_received_key_check_does_not_accept_registered_key_as_same_operation() -> None:
    environment, plan = received_signature_fixture()
    environment["keys"][1]["trust_source"] = "registered"
    assert error_code(environment, plan) == "trust.received_key_required"


def test_received_key_check_result_cannot_be_sent_as_wire_evidence() -> None:
    environment, plan = received_signature_fixture()
    environment["messages"][1]["fields"].append("signature_valid")
    assert error_code(environment, plan) == "requirement.local_evidence_on_wire"


def test_signature_does_not_reveal_its_message() -> None:
    plan = base_plan()
    plan["steps"][2]["operations"].pop(2)
    assert error_code(base_environment(), plan) == "scope.unbound_value"


def test_hash_does_not_reveal_its_input() -> None:
    environment = base_environment()
    environment["security_goals"] = []
    environment["values"].append({"id": "challenge_hash", "type": {"kind": "Hash", "message_type": atomic("Challenge")}, "creator": None, "public": False})
    environment["messages"] = [{"id": "HashMessage", "sender": "Bob", "receiver": "Alice", "fields": ["challenge_hash"]}]
    plan = {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": "SignedChallenge",
        "steps": [
            {"step_id": "BobHash", "role": "Bob", "operations": [
                {"kind": "fresh_value", "value_ref": "challenge"},
                {"kind": "hash_value", "input_ref": "challenge", "output_ref": "challenge_hash"},
                {"kind": "send_message", "message_id": "HashMessage"},
            ]},
            {"step_id": "AliceCannotRecover", "role": "Alice", "operations": [
                {"kind": "receive_message", "message_id": "HashMessage"},
                {"kind": "hash_value", "input_ref": "challenge", "output_ref": "challenge_hash"},
                {"kind": "terminate"},
            ]},
        ],
    }
    assert error_code(environment, plan) == "scope.unbound_value"


def test_dh_exponent_owner_and_peer_share_types_are_checked() -> None:
    environment = base_environment()
    environment["security_goals"] = []
    environment["values"].extend(
        [
            {"id": "alice_exp", "type": {"kind": "DhExponent", "owner": "Alice"}, "creator": "Alice", "public": False},
            {"id": "alice_share", "type": {"kind": "DhShare", "owner": "Alice"}, "creator": None, "public": True},
            {"id": "session_key", "type": {"kind": "SessionKey", "owners": ["Alice", "Bob"]}, "creator": None, "public": False},
        ]
    )
    plan = {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": "SignedChallenge",
        "steps": [{"step_id": "BadDh", "role": "Alice", "operations": [
            {"kind": "fresh_value", "value_ref": "alice_exp"},
            {"kind": "derive_session_key", "exponent_ref": "alice_exp", "peer_share_ref": "alice_share", "output_ref": "session_key"},
            {"kind": "terminate"},
        ]}],
    }
    assert error_code(environment, plan) == "type.peer_dh_share"


def test_fresh_and_receive_conflict_is_rejected() -> None:
    environment = base_environment()
    for value in environment["values"]:
        if value["id"] == "challenge":
            value["creator"] = "Alice"
    environment["roles"][1]["initial_values"] = ["challenge"]
    plan = base_plan()
    plan["steps"][0]["role"] = "Alice"
    plan["steps"][0]["operations"] = [
        {"kind": "fresh_value", "value_ref": "challenge"},
        {"kind": "receive_message", "message_id": "ChallengeMessage"},
    ]
    # Treat the challenge message as already produced by an earlier abstract phase.
    plan["steps"].insert(0, {"step_id": "BobSends", "role": "Bob", "operations": [{"kind": "send_message", "message_id": "ChallengeMessage"}]})
    assert error_code(environment, plan) == "scope.receive_fresh_conflict"


def state_environment(*, access_roles: list[str]) -> dict:
    environment = base_environment()
    environment["security_goals"] = []
    environment["states"] = [{
        "id": "Pending",
        "owner": "Bob",
        "access_roles": access_roles,
        "persistent": False,
        "initial": True,
        "fields": ["challenge"],
    }]
    return environment


def test_linear_state_cannot_be_consumed_twice() -> None:
    plan = {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": "SignedChallenge",
        "steps": [{"step_id": "Reuse", "role": "Bob", "operations": [
            {"kind": "consume_state", "state_id": "Pending"},
            {"kind": "consume_state", "state_id": "Pending"},
            {"kind": "terminate"},
        ]}],
    }
    assert error_code(state_environment(access_roles=["Bob"]), plan) == "lifecycle.state_unavailable"


def test_cross_role_state_access_preserves_declared_owner() -> None:
    plan = {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": "SignedChallenge",
        "steps": [{"step_id": "Steal", "role": "Alice", "operations": [
            {"kind": "consume_state", "state_id": "Pending"},
            {"kind": "terminate"},
        ]}],
    }
    assert error_code(state_environment(access_roles=["Bob"]), plan) == "capability.state_access"


def test_commit_before_verified_evidence_is_rejected() -> None:
    plan = base_plan()
    plan["steps"][2]["operations"].pop(3)
    assert error_code(base_environment(), plan) == "event.commit_before_verification"


def test_same_running_cannot_authorize_two_commit_emissions() -> None:
    plan = base_plan()
    plan["steps"][2]["operations"].insert(5, {"kind": "emit_commit", "event_id": "BobCommit"})
    assert error_code(base_environment(), plan) == "property.injective_event_multiplicity"


def test_terminal_transition_cannot_leave_new_linear_state() -> None:
    environment = base_environment()
    environment["security_goals"] = []
    environment["states"] = [{
        "id": "Pending",
        "owner": "Bob",
        "access_roles": ["Bob"],
        "persistent": False,
        "initial": False,
        "fields": ["bob_id"],
    }]
    plan = {
        "schema_version": SEMANTIC_ACTION_PLAN_VERSION,
        "protocol_id": "SignedChallenge",
        "steps": [{"step_id": "BadTerminal", "role": "Bob", "operations": [
            {"kind": "create_state", "state_id": "Pending"},
            {"kind": "terminate"},
        ]}],
    }
    assert error_code(environment, plan) == "lifecycle.terminal_state_output"


def test_terminal_transition_may_create_persistent_final_state() -> None:
    environment = base_environment()
    environment["states"].append(
        {
            "id": "Accepted",
            "owner": "Bob",
            "access_roles": ["Bob"],
            "persistent": True,
            "initial": False,
            "fields": ["alice_id", "bob_id", "challenge", "auth_transcript"],
        }
    )
    plan = base_plan()
    plan["steps"][2]["operations"].insert(
        -1, {"kind": "create_state", "state_id": "Accepted"}
    )

    elaborated = elaborate_semantic_action_plan(plan, environment)

    assert elaborated["state_lifecycle"]["Accepted"] == {
        "persistent": True,
        "initial": False,
        "create_count": 1,
        "consume_count": 0,
        "available_at_end": True,
    }


def test_unknown_low_level_field_is_rejected() -> None:
    plan = base_plan()
    plan["steps"][0]["operations"][0]["type"] = "Challenge"
    assert error_code(base_environment(), plan) == "semantic.fields"
