from __future__ import annotations

from copy import deepcopy
import json

import pytest

from sylph_tr.generation.requirement_semantic_plan import (
    REQUIREMENT_SEMANTIC_PLAN_VERSION,
    elaborate_requirement_semantic_plan,
    requirement_semantic_plan_contract,
)
from sylph_tr.generation.semantic_action_plan import SemanticActionError


def signed_challenge_requirement_plan() -> dict:
    return {
        "schema_version": REQUIREMENT_SEMANTIC_PLAN_VERSION,
        "protocol_id": "SignedChallenge",
        "roles": [{"role_id": "Alice"}, {"role_id": "Bob"}],
        "base_values": [
            {"value_id": "alice_id", "kind": "agent", "source": "public", "source_role": None},
            {"value_id": "bob_id", "kind": "agent", "source": "public", "source_role": None},
            {"value_id": "challenge", "kind": "challenge", "source": "fresh", "source_role": "Bob"},
        ],
        "transcripts": [
            {"transcript_id": "auth_transcript", "components": ["alice_id", "bob_id", "challenge"]}
        ],
        "authentications": [
            {
                "authentication_id": "AliceAuthentication",
                "kind": "signature",
                "producer_role": "Alice",
                "verifier_role": "Bob",
                "message_ref": "auth_transcript",
                "evidence_ref": "alice_signature",
                "verified_ref": "verified_auth",
                "verification_trust_source": "registered",
                "key_initialization": "repeatable",
            }
        ],
        "dh_exchanges": [],
        "hash_bindings": [],
        "messages": [
            {"message_id": "ChallengeMessage", "sender": "Bob", "receiver": "Alice", "fields": ["challenge"]},
            {"message_id": "AuthenticationMessage", "sender": "Alice", "receiver": "Bob", "fields": ["alice_signature"]},
        ],
        "states": [
            {
                "state_id": "PendingChallenge",
                "owner": "Bob",
                "access_roles": ["Bob"],
                "lifecycle": "linear",
                "initial": False,
                "fields": ["challenge"],
            }
        ],
        "security_intents": [
            {
                "goal_id": "InjectiveAgreement",
                "kind": "injective_agreement",
                "claimant_role": "Alice",
                "verifier_role": "Bob",
                "agreement_fields": ["alice_id", "bob_id", "challenge", "auth_transcript"],
                "verified_ref": "verified_auth",
            }
        ],
        "threat_assumptions": ["Dolev-Yao network attacker; long-term signing key is not compromised."],
        "modeling_abstractions": ["The registration channel is represented as trusted initial public-key binding."],
    }


def test_requirement_plan_contract_excludes_host_owned_representations() -> None:
    contract = requirement_semantic_plan_contract("SignedChallenge")
    material = json.dumps(contract, sort_keys=True)
    for forbidden in (
        '"type"',
        '"keys"',
        '"events"',
        '"guard_verified"',
        '"running_event"',
        '"commit_event"',
        '"state_arguments"',
        '"tamarin"',
    ):
        # JSON Schema itself necessarily uses the keyword "type".  What must
        # be absent is a model field named type.
        if forbidden == '"type"':
            assert '"type": {"' not in material
        else:
            assert forbidden not in material

    variants = contract["properties"]["security_intents"]["items"]["anyOf"]
    assert [set(variant["properties"]) for variant in variants] == [
        {"goal_id", "kind"},
        {"goal_id", "kind", "secret_ref"},
        {
            "goal_id", "kind", "agreement_fields", "received_agreement_fields", "verified_ref",
        },
    ]


def test_requirement_plan_elaboration_is_deterministic_and_host_typed() -> None:
    first = elaborate_requirement_semantic_plan(
        signed_challenge_requirement_plan(), source_text="Alice authenticates to Bob using a signed challenge."
    )
    second = elaborate_requirement_semantic_plan(
        deepcopy(signed_challenge_requirement_plan()), source_text="Alice authenticates to Bob using a signed challenge."
    )
    assert first == second
    assert first["deterministic"] is True
    assert first["llm_supplied_types_keys_events_or_property_ast"] is False
    environment = first["requirement_environment"]
    assert environment["keys"][0]["id"] == "AliceAuthenticationSigningPrivateKey"
    assert environment["events"][1] == {
        "id": "InjectiveAgreementCommit",
        "kind": "commit",
        "arguments": ["alice_id", "bob_id", "challenge", "auth_transcript"],
        "guard_verified": ["verified_auth"],
        "emitter_roles": ["Bob"],
    }
    assert environment["provenance"]["source_kind"] == "model_candidate"


def test_requirement_plan_rejects_network_key_as_identity_binding() -> None:
    plan = signed_challenge_requirement_plan()
    plan["authentications"][0]["verification_trust_source"] = "network"
    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(plan, source_text="signed challenge")
    assert caught.value.code == "requirement_plan.untrusted_verification"


def test_requirement_plan_rejects_unknown_transcript_component() -> None:
    plan = signed_challenge_requirement_plan()
    plan["transcripts"][0]["components"].append("not_declared")
    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(plan, source_text="signed challenge")
    assert caught.value.code == "requirement_plan.unknown_value"


def test_requirement_plan_rejects_verified_value_on_wire() -> None:
    plan = signed_challenge_requirement_plan()
    plan["messages"][1]["fields"].append("verified_auth")
    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(plan, source_text="signed challenge")
    assert caught.value.code == "requirement_plan.local_evidence_on_wire"


def test_requirement_plan_rejects_unowned_fresh_payload() -> None:
    plan = signed_challenge_requirement_plan()
    plan["base_values"].append(
        {"value_id": "document", "kind": "payload", "source": "fresh", "source_role": "Alice"}
    )
    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(plan, source_text="signed challenge")
    assert caught.value.code == "requirement_plan.invalid_fresh_kind"


def test_dh_exchange_outputs_are_host_derived_not_base_values() -> None:
    plan = signed_challenge_requirement_plan()
    plan["dh_exchanges"] = [
        {
            "exchange_id": "EphemeralJoin",
            "role_a": "Alice",
            "role_b": "Bob",
            "exponent_a_ref": "alice_ephemeral_exponent",
            "exponent_b_ref": "bob_ephemeral_exponent",
            "share_a_ref": "alice_ephemeral_share",
            "share_b_ref": "bob_ephemeral_share",
            "session_key_ref": "ephemeral_session_key",
        }
    ]

    result = elaborate_requirement_semantic_plan(plan, source_text="signed challenge with ephemeral DH")
    values = {row["id"]: row["type"] for row in result["requirement_environment"]["values"]}
    assert values["alice_ephemeral_exponent"] == {"kind": "DhExponent", "owner": "Alice"}
    assert values["bob_ephemeral_exponent"] == {"kind": "DhExponent", "owner": "Bob"}
    assert values["ephemeral_session_key"] == {"kind": "SessionKey", "owners": ["Alice", "Bob"]}


def test_transcript_can_bind_prior_authentication_evidence() -> None:
    plan = signed_challenge_requirement_plan()
    plan["transcripts"].append(
        {
            "transcript_id": "confirmation_transcript",
            "components": ["auth_transcript", "alice_signature"],
        }
    )
    plan["authentications"].append(
        {
            "authentication_id": "BobConfirmation",
            "kind": "signature",
            "producer_role": "Bob",
            "verifier_role": "Alice",
            "message_ref": "confirmation_transcript",
            "evidence_ref": "bob_confirmation_signature",
            "verified_ref": "verified_confirmation",
            "verification_trust_source": "registered",
            "key_initialization": "repeatable",
        }
    )
    plan["messages"].append(
        {
            "message_id": "ConfirmationMessage",
            "sender": "Bob",
            "receiver": "Alice",
            "fields": ["bob_confirmation_signature"],
        }
    )

    result = elaborate_requirement_semantic_plan(plan, source_text="mutually authenticated challenge")
    values = {row["id"]: row["type"] for row in result["requirement_environment"]["values"]}
    assert values["confirmation_transcript"] == {"kind": "Transcript"}
    assert values["bob_confirmation_signature"]["message_type"] == {"kind": "Transcript"}
    relations = result["requirement_environment"]["semantic_relations"]
    assert relations["transcripts"]["confirmation_transcript"] == [
        "auth_transcript",
        "alice_signature",
    ]
    assert relations["authentications"]["verified_confirmation"] == {
        "kind": "signature",
        "producer_role": "Bob",
        "verifier_role": "Alice",
        "message_ref": "confirmation_transcript",
        "evidence_ref": "bob_confirmation_signature",
    }


def test_derived_dependency_cycle_fails_closed() -> None:
    plan = signed_challenge_requirement_plan()
    plan["transcripts"] = [
        {"transcript_id": "left_transcript", "components": ["right_transcript", "alice_id"]},
        {"transcript_id": "right_transcript", "components": ["left_transcript", "bob_id"]},
    ]
    plan["authentications"][0]["message_ref"] = "left_transcript"

    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(plan, source_text="cyclic transcript bindings")
    assert caught.value.code == "requirement_plan.derived_dependency"


def test_security_intent_variants_reject_cross_kind_fields() -> None:
    plan = signed_challenge_requirement_plan()
    plan["security_intents"] = [
        {
            "goal_id": "ChallengeSecrecy",
            "kind": "secrecy",
            "secret_ref": "challenge",
            "claimant_role": "Alice",
        }
    ]

    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(plan, source_text="invalid mixed security intent")
    assert caught.value.code == "requirement_plan.fields"


def test_security_intent_guard_must_be_locally_produced_by_agreement_verifier() -> None:
    plan = signed_challenge_requirement_plan()
    plan["security_intents"][0]["claimant_role"] = "Bob"
    plan["security_intents"][0]["verifier_role"] = "Alice"

    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(
            plan,
            source_text="Bob cannot use Alice-local evidence as an agreement guard",
        )

    assert caught.value.code == "requirement_plan.goal_guard_role"
    assert "verified_auth" in caught.value.message


def test_host_assigns_running_and_commit_event_emitter_roles() -> None:
    result = elaborate_requirement_semantic_plan(
        signed_challenge_requirement_plan(),
        source_text="Alice authenticates to Bob using a signed challenge.",
    )
    events = {
        row["id"]: row
        for row in result["requirement_environment"]["events"]
    }

    assert events["InjectiveAgreementRunning"]["emitter_roles"] == ["Alice"]
    assert events["InjectiveAgreementCommit"]["emitter_roles"] == ["Bob"]


def test_new_contract_derives_verifier_role_from_verified_reference() -> None:
    plan = signed_challenge_requirement_plan()
    plan["security_intents"][0].pop("claimant_role")
    plan["security_intents"][0].pop("verifier_role")

    result = elaborate_requirement_semantic_plan(
        plan,
        source_text="Alice authenticates to Bob using a signed challenge.",
    )
    events = {
        row["id"]: row
        for row in result["requirement_environment"]["events"]
    }

    assert events["InjectiveAgreementCommit"]["emitter_roles"] == ["Bob"]
    contract = requirement_semantic_plan_contract("SignedChallenge")
    agreement = contract["properties"]["security_intents"]["items"]["anyOf"][2]
    assert "claimant_role" not in agreement["properties"]
    assert "verifier_role" not in agreement["properties"]
