from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.generation.requirement_semantic_plan import (
    REQUIREMENT_SEMANTIC_PLAN_VERSION,
    elaborate_requirement_semantic_plan,
    requirement_semantic_plan_contract,
)
from sylph_tr.generation.semantic_action_plan import SemanticActionError
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan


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
            "running_event_id", "commit_event_id",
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


def test_registered_signature_preserves_reviewed_source_key_ids() -> None:
    plan = signed_challenge_requirement_plan()
    plan["authentications"][0].update(signing_key_id="alice_sk", verification_key_id="alice_pk")
    fields = requirement_semantic_plan_contract("SignedChallenge")["properties"]["authentications"]["items"]["anyOf"][0]["properties"]
    assert {"signing_key_id", "verification_key_id"} <= set(fields)
    environment = elaborate_requirement_semantic_plan(
        plan, source_text="Bob verifies Alice's signature with registered alice_pk."
    )["requirement_environment"]
    keys = {row["id"]: row for row in environment["keys"]}
    assert set(keys) == {"alice_sk", "alice_pk"}
    assert keys["alice_pk"]["paired_with"] == "alice_sk"
    signature = next(row for row in environment["values"] if row["id"] == "alice_signature")
    assert signature["type"]["key_ref"] == "alice_sk"


@pytest.mark.parametrize("key_field", ["signing_key_id", "verification_key_id"])
def test_registered_signature_requires_both_explicit_source_key_ids(key_field: str) -> None:
    plan = signed_challenge_requirement_plan()
    plan["authentications"][0][key_field] = "source_key"
    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(plan, source_text="Alice signs for Bob.")
    assert caught.value.code == "requirement_plan.key_identity_fields"


def test_reviewed_key_and_event_ids_compile_with_existing_action_plan() -> None:
    plan = signed_challenge_requirement_plan()
    plan["authentications"][0].update(signing_key_id="alice_sk", verification_key_id="alice_pk")
    goal = plan["security_intents"][0]
    goal.update(goal_id="PeerAgreement", kind="noninjective_agreement",
                running_event_id="AliceRunning", commit_event_id="BobCommit")
    fields = requirement_semantic_plan_contract("SignedChallenge")["properties"]["security_intents"]["items"]["anyOf"][2]["properties"]
    assert {"running_event_id", "commit_event_id"} <= set(fields)
    environment = elaborate_requirement_semantic_plan(
        plan, source_text="Alice emits AliceRunning; Bob emits BobCommit after checking alice_signature."
    )["requirement_environment"]
    assert {row["id"] for row in environment["events"]} == {"AliceRunning", "BobCommit"}
    action_path = Path(__file__).resolve().parents[2] / "examples/bounded-signature-v1/normal/plan.json"
    action = json.loads(action_path.read_text(encoding="utf-8"))
    assert compile_semantic_action_plan(action, environment)["compiled_protocol"]["local_derivability"]["passed"]


@pytest.mark.parametrize("field", ["running_event_id", "commit_event_id"])
def test_agreement_intent_requires_both_explicit_source_event_ids(field: str) -> None:
    plan = signed_challenge_requirement_plan()
    plan["security_intents"][0][field] = "SourceEvent"
    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(plan, source_text="Alice and Bob use named events.")
    assert caught.value.code == "requirement_plan.event_identity_fields"


def test_explicit_agreement_event_id_cannot_alias_a_source_object() -> None:
    plan = signed_challenge_requirement_plan()
    plan["security_intents"][0].update(running_event_id="alice_id", commit_event_id="BobCommit")
    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(plan, source_text="Alice and Bob use named events.")
    assert caught.value.code == "requirement_plan.event_identity_fields"


def received_key_requirement_plan() -> dict:
    plan = signed_challenge_requirement_plan()
    plan["authentications"] = []
    plan["security_intents"] = [{"goal_id": "ReachProofCheck", "kind": "exists_trace"}]
    plan["messages"][1]["fields"] = ["alice_signature", "advertised_key"]
    plan["signature_checks"] = [{
        "check_id": "AliceProofCheck", "key_pair_id": "AliceProofKey",
        "signer_role": "Alice", "verifier_role": "Bob", "message_ref": "auth_transcript",
        "signature_ref": "alice_signature", "public_key_ref": "advertised_key",
        "validity_ref": "signature_valid",
    }]
    return plan


def received_key_action_plan() -> dict:
    return {"schema_version": "sylph-tr.semantic-action-plan/1.0", "protocol_id": "SignedChallenge", "steps": [
        {"step_id": "BobChallenge", "role": "Bob", "operations": [
            {"kind": "fresh_value", "value_ref": "challenge"},
            {"kind": "create_state", "state_id": "PendingChallenge"},
            {"kind": "send_message", "message_id": "ChallengeMessage"},
        ]},
        {"step_id": "AliceResponse", "role": "Alice", "operations": [
            {"kind": "receive_message", "message_id": "ChallengeMessage"},
            {"kind": "build_transcript", "output_ref": "auth_transcript",
             "components": ["alice_id", "bob_id", "challenge"]},
            {"kind": "sign_registered", "key_ref": "AliceProofKeySigningPrivateKey",
             "message_ref": "auth_transcript", "output_ref": "alice_signature"},
            {"kind": "derive_public_key", "key_ref": "AliceProofKeySigningPrivateKey",
             "output_ref": "advertised_key"},
            {"kind": "send_message", "message_id": "AuthenticationMessage"},
        ]},
        {"step_id": "BobCheck", "role": "Bob", "operations": [
            {"kind": "consume_state", "state_id": "PendingChallenge"},
            {"kind": "receive_message", "message_id": "AuthenticationMessage"},
            {"kind": "build_transcript", "output_ref": "auth_transcript",
             "components": ["alice_id", "bob_id", "challenge"]},
            {"kind": "verify_received_signature", "key_ref": "AliceProofKeyVerificationKey",
             "public_key_ref": "advertised_key", "message_ref": "auth_transcript",
             "signature_ref": "alice_signature", "output_ref": "signature_valid"},
            {"kind": "terminate"},
        ]},
    ]}


def test_requirement_plan_expresses_received_key_check_without_identity_authentication() -> None:
    plan = received_key_requirement_plan()
    assert "signature_checks" in requirement_semantic_plan_contract("SignedChallenge")["properties"]
    elaborated = elaborate_requirement_semantic_plan(plan, source_text="Alice sends a signed proof and its public key to Bob.")
    environment = elaborated["requirement_environment"]
    values = {row["id"]: row["type"] for row in environment["values"]}
    keys = {row["id"]: row for row in environment["keys"]}
    assert values["signature_valid"] == {"kind": "SignatureValid", "message_type": {"kind": "Transcript"}}
    assert values["advertised_key"] == {"kind": "VerificationKey", "owner": "Alice",
                                         "key_ref": "AliceProofKeySigningPrivateKey"}
    assert keys["AliceProofKeyVerificationKey"]["trust_source"] == "network"
    assert environment["semantic_relations"]["authentications"] == {}
    assert environment["semantic_relations"]["signature_checks"]["signature_valid"]["public_key_ref"] == "advertised_key"
    assert compile_semantic_action_plan(received_key_action_plan(), environment)["compiled_protocol"]["local_derivability"]["passed"]


def test_received_key_check_preserves_reviewed_source_key_ids() -> None:
    plan = received_key_requirement_plan()
    plan["signature_checks"][0].update(signing_key_id="alice_sk", verification_key_id="alice_pk")
    contract = requirement_semantic_plan_contract("SignedChallenge")
    fields = contract["properties"]["signature_checks"]["items"]["properties"]
    assert {"signing_key_id", "verification_key_id"} <= set(fields)
    environment = elaborate_requirement_semantic_plan(
        plan, source_text="Alice sends a signed proof with alice_pk to Bob."
    )["requirement_environment"]
    assert {row["id"] for row in environment["keys"]} == {"alice_sk", "alice_pk"}
    values = {row["id"]: row["type"] for row in environment["values"]}
    assert values["alice_signature"]["key_ref"] == "alice_sk"
    assert values["advertised_key"]["key_ref"] == "alice_sk"
    relation = environment["semantic_relations"]["signature_checks"]["signature_valid"]
    assert relation["verification_key_id"] == "alice_pk"
    action = received_key_action_plan()
    for step in action["steps"]:
        for op in step["operations"]:
            if op.get("key_ref") == "AliceProofKeySigningPrivateKey":
                op["key_ref"] = "alice_sk"
            elif op.get("key_ref") == "AliceProofKeyVerificationKey":
                op["key_ref"] = "alice_pk"
    assert compile_semantic_action_plan(action, environment)["compiled_protocol"]["local_derivability"]["passed"]


@pytest.mark.parametrize("key_field", ["signing_key_id", "verification_key_id"])
def test_received_key_check_requires_both_explicit_source_key_ids(key_field: str) -> None:
    plan = received_key_requirement_plan()
    plan["signature_checks"][0][key_field] = "source_key"
    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(plan, source_text="Alice sends a signed proof to Bob.")
    assert caught.value.code == "requirement_plan.key_identity_fields"


def test_received_key_check_rejects_source_key_id_aliasing_a_value() -> None:
    plan = received_key_requirement_plan()
    plan["signature_checks"][0].update(signing_key_id="advertised_key", verification_key_id="alice_pk")
    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(plan, source_text="Alice sends a signed proof to Bob.")
    assert caught.value.code == "requirement_plan.key_identity_fields"


def test_reused_received_key_pair_cannot_change_reviewed_object_ids() -> None:
    plan = received_key_requirement_plan()
    plan["signature_checks"][0].update(signing_key_id="alice_sk", verification_key_id="alice_pk")
    second = deepcopy(plan["signature_checks"][0])
    second.update(check_id="OtherCheck", signing_key_id="other_sk", verification_key_id="other_pk",
                  signature_ref="other_signature", public_key_ref="other_advertised_key",
                  validity_ref="other_valid")
    plan["signature_checks"].append(second)
    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(plan, source_text="Alice sends two signed proofs to Bob.")
    assert caught.value.code == "requirement_plan.signing_key_identity"


def test_received_key_requirement_relation_rejects_wrong_network_key_descriptor() -> None:
    environment = elaborate_requirement_semantic_plan(
        received_key_requirement_plan(), source_text="Alice sends a signed proof and its public key to Bob."
    )["requirement_environment"]
    environment["keys"].append({"id": "OtherNetworkKey", "kind": "verification_public", "owner": "Alice",
                                "owners": [], "trust_source": "network", "paired_with": "AliceProofKeySigningPrivateKey"})
    action = received_key_action_plan()
    action["steps"][2]["operations"][3]["key_ref"] = "OtherNetworkKey"
    with pytest.raises(SemanticActionError) as caught:
        compile_semantic_action_plan(action, environment)
    assert caught.value.code == "requirement.signature_check_relation_mismatch"


def test_declared_received_key_requirement_needs_real_check_action() -> None:
    environment = elaborate_requirement_semantic_plan(
        received_key_requirement_plan(), source_text="Alice sends a signed proof and its public key to Bob."
    )["requirement_environment"]
    action = received_key_action_plan()
    action["steps"][2]["operations"] = [op for op in action["steps"][2]["operations"]
                                          if op["kind"] != "verify_received_signature"]
    with pytest.raises(SemanticActionError) as caught:
        compile_semantic_action_plan(action, environment)
    assert caught.value.code == "requirement.signature_check_coverage"


def test_received_key_validity_cannot_become_identity_agreement_guard() -> None:
    plan = received_key_requirement_plan()
    plan["security_intents"] = [{"goal_id": "PeerAgreement", "kind": "noninjective_agreement",
                                 "agreement_fields": ["alice_id", "challenge"],
                                 "verified_ref": "signature_valid"}]
    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(plan, source_text="Alice sends a signed proof and its public key to Bob.")
    assert caught.value.code == "requirement_plan.goal_guard"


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
