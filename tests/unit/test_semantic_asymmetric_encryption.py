"""Hand-built nesting fixtures; no model calls and no reference synthesis."""
from copy import deepcopy

import pytest
from integration.test_semantic_action_pipeline import _fixture_toolchain_identity  # noqa: F401

from sylph_tr.generation.semantic_action_plan import (
    SemanticActionError, compile_semantic_action_plan,
    elaborate_semantic_action_plan, semantic_action_plan_contract,
    validate_requirement_environment,
)
from unit.test_semantic_action_plan import base_environment, base_plan
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan
from sylph_tr.generation.requirement_semantic_plan import elaborate_requirement_semantic_plan


def requirement_encryption_fixture(order="sign_then_encrypt"):
    requirement = signed_challenge_requirement_plan()
    # This hand-written nesting fixture protects both signing and decryption
    # keys. The inherited singular signing-key statement cannot express that.
    requirement["threat_assumptions"] = ["Dolev-Yao without key compromise."]
    requirement["threat_model"] = {"network": "active_dolev_yao", "compromises": []}
    _, plan = encrypted_signature_fixture(order)
    requirement["encryptions"] = [{
        "encryption_id": "Envelope", "key_pair_id": "BobDelivery",
        "producer_role": "Alice", "recipient_role": "Bob",
        "encryption_trust_source": "registered",
        "key_initialization": "repeatable",
        "message_ref": "alice_signature" if order == "sign_then_encrypt" else "auth_transcript",
        "ciphertext_ref": "encrypted",
        "decrypted_ref": "alice_signature" if order == "sign_then_encrypt" else "decrypted",
    }]
    requirement["messages"][1]["fields"] = ["encrypted"] if order == "sign_then_encrypt" else ["encrypted", "alice_signature"]
    next(r for r in requirement['behavior_constraints'] if r.get('message_id') == 'AuthenticationMessage'
         and r.get('direction') == 'receive_message')['receive_fields'] = list(requirement['messages'][1]['fields'])
    if order == "encrypt_then_sign":
        requirement["authentications"][0]["message_ref"] = "encrypted"
    for step in plan["steps"]:
        for op in step["operations"]:
            if "key_ref" in op:
                op["key_ref"] = {"alice_sk": "AliceAuthenticationSigningPrivateKey", "alice_pk": "AliceAuthenticationVerificationKey", "bob_enc": "BobDeliveryEncryptionPublicKey", "bob_dec": "BobDeliveryDecryptionPrivateKey"}[op["key_ref"]]
            if "event_id" in op:
                op["event_id"] = {"AliceRunning": "InjectiveAgreementRunning", "BobCommit": "InjectiveAgreementCommit"}[op["event_id"]]
    from current_requirements import source_atomic_groups
    if order == 'encrypt_then_sign':
        requirement['behavior_constraints'].append(dict(constraint_id='CompareDecryptedTranscript',kind='compare',role='Bob',
            left_ref='decrypted',right_ref='auth_transcript',acceptance_id='BobAcceptance',input_message_id=None))
    requirement['atomic_groups']=source_atomic_groups(plan,[c for c in requirement['behavior_constraints'] if c['kind']=='compare'])
    return requirement, plan


def encrypted_signature_fixture(order="sign_then_encrypt"):
    env, plan = base_environment(), base_plan()
    env["keys"].extend([
        {"id": "bob_dec", "kind": "decryption_private", "owner": "Bob", "owners": [], "trust_source": "initial"},
        {"id": "bob_enc", "kind": "encryption_public", "owner": "Bob", "owners": [], "trust_source": "registered", "paired_with": "bob_dec"},
    ])
    transcript = {"kind": "Transcript"}
    signature = {"kind": "Signature", "signer": "Alice", "message_type": transcript}
    ciphertext = {"kind": "Ciphertext", "owner": "Bob", "key_ref": "bob_enc", "message_type": signature if order == "sign_then_encrypt" else transcript}
    env["values"].append({"id": "encrypted", "type": ciphertext, "creator": None, "public": False})
    encrypt = {"kind": "encrypt_registered", "key_ref": "bob_enc", "message_ref": "alice_signature", "output_ref": "encrypted"}
    decrypt = {"kind": "decrypt_owned", "key_ref": "bob_dec", "ciphertext_ref": "encrypted", "output_ref": "alice_signature"}
    alice, bob = plan["steps"][1]["operations"], plan["steps"][2]["operations"]
    if order == "sign_then_encrypt":
        alice.insert(3, encrypt)
        bob.insert(2, decrypt)
        env["messages"][1]["fields"] = ["encrypted"]
    else:
        encrypt["message_ref"] = "auth_transcript"
        alice[2]["message_ref"] = "encrypted"
        alice.insert(2, encrypt)
        env["values"][4]["type"]["message_type"] = deepcopy(ciphertext)
        env["values"][5]["type"]["message_type"] = deepcopy(ciphertext)
        env["values"].append({"id": "decrypted", "type": transcript, "creator": None, "public": False})
        decrypt["output_ref"] = "decrypted"
        bob[3]["message_ref"] = "encrypted"
        bob.insert(3, decrypt)
        bob.insert(4, {"kind": "compare_bound_field", "left_ref": "decrypted", "right_ref": "auth_transcript"})
        env["messages"][1]["fields"] = ["encrypted", "alice_signature"]
    return env, plan


def encrypted_secret_fixture(leak_plaintext=False):
    """Development control: matched encryption vs an explicit plaintext leak."""
    env, plan = encrypted_signature_fixture()
    env["protocol_id"] = plan["protocol_id"] = "EncryptedFreshSecret"
    env["keys"] = env["keys"][2:]
    env["values"] = [
        {"id": "secret", "type": {"kind": "Nonce"}, "creator": "Alice", "public": False},
        {"id": "recovered", "type": {"kind": "Nonce"}, "creator": None, "public": False},
        {"id": "encrypted", "type": {"kind": "Ciphertext", "owner": "Bob", "key_ref": "bob_enc", "message_type": {"kind": "Nonce"}}, "creator": None, "public": False},
    ]
    env["messages"] = [{"id": "Delivery", "sender": "Alice", "receiver": "Bob", "fields": ["encrypted", "secret"] if leak_plaintext else ["encrypted"]}]
    env["states"] = []
    env["events"] = [{"id": "FreshSecret", "kind": "secret", "arguments": ["secret"], "guard_verified": []}]
    env["security_goals"] = [{"id": "Secrecy", "kind": "secrecy", "running_event": None, "commit_event": None, "secret_ref": "secret"}]
    plan["steps"] = [
        {"step_id": "SendSecret", "role": "Alice", "operations": [
            {"kind": "fresh_value", "value_ref": "secret"},
            {"kind": "encrypt_registered", "key_ref": "bob_enc", "message_ref": "secret", "output_ref": "encrypted"},
            {"kind": "emit_secret", "event_id": "FreshSecret"},
            {"kind": "send_message", "message_id": "Delivery"},
        ]},
        {"step_id": "RecoverSecret", "role": "Bob", "operations": [
            {"kind": "receive_message", "message_id": "Delivery"},
            {"kind": "decrypt_owned", "key_ref": "bob_dec", "ciphertext_ref": "encrypted", "output_ref": "recovered"},
            {"kind": "terminate"},
        ]},
    ]
    return env, plan


@pytest.mark.parametrize("order", ["sign_then_encrypt", "encrypt_then_sign"])
def test_nesting_survives_real_compiler_and_closed_model_interface(order):
    env, plan = encrypted_signature_fixture(order)
    result = compile_semantic_action_plan(plan, env)
    assert result["compiled_protocol"]["local_derivability"]["passed"] is True
    transitions = {row["id"]: row for row in result["protocol_dsl"]["transitions"]}
    alice = {row["name"]: row["term"] for row in transitions["AliceResponse"]["let_bindings"]}
    bob = {row["name"]: row["term"] for row in transitions["BobAccept"]["let_bindings"]}
    assert alice["encrypted"]["kind"] == "asymmetric_encrypt"
    assert alice["encrypted"]["key"] == {"kind": "public_key", "key_id": "bob_dec"}
    assert alice["encrypted"]["message"]["name"] == ("alice_signature" if order == "sign_then_encrypt" else "auth_transcript")
    assert alice["alice_signature"]["message"]["name"] == ("auth_transcript" if order == "sign_then_encrypt" else "encrypted")
    output = "alice_signature" if order == "sign_then_encrypt" else "decrypted"
    assert bob[output]["kind"] == "asymmetric_decrypt"
    assert bob[output]["key"] == {"kind": "long_term_private_key", "key_id": "bob_dec"}
    # Decryption must be a checked destructor, not an arbitrary typed term.
    assert any(row["name"] == "Eq" and row["arguments"][1].get("kind") == "asymmetric_encrypt" for row in transitions["BobAccept"]["emitted_actions"])
    variants = semantic_action_plan_contract(env)["properties"]["steps"]["items"]["properties"]["operations"]["items"]["oneOf"]
    for kind in ("encrypt_registered", "decrypt_owned"):
        assert any(row["properties"]["kind"]["enum"] == [kind] for row in variants)


def code_for(env, plan):
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, env)
    return caught.value.code


def test_same_owner_wrong_pair_cannot_decrypt():
    env, plan = encrypted_signature_fixture()
    env["keys"].append({"id": "bob_other_dec", "kind": "decryption_private", "owner": "Bob", "owners": [], "trust_source": "initial"})
    plan["steps"][2]["operations"][2]["key_ref"] = "bob_other_dec"
    assert code_for(env, plan) == "type.decryption_key_pair"


def test_foreign_private_key_cannot_decrypt():
    env, plan = encrypted_signature_fixture()
    plan["steps"][1]["operations"].insert(4, {"kind": "decrypt_owned", "key_ref": "bob_dec", "ciphertext_ref": "encrypted", "output_ref": "alice_signature"})
    assert code_for(env, plan) == "capability.private_key_owner"


@pytest.mark.parametrize("key_ref", ["alice_sk", "alice_pk", "bob_dec"])
def test_encryption_rejects_keys_with_other_uses(key_ref):
    env, plan = encrypted_signature_fixture()
    plan["steps"][1]["operations"][3]["key_ref"] = key_ref
    assert code_for(env, plan) == "type.encryption_key"


def test_receiving_ciphertext_does_not_recover_signature():
    env, plan = encrypted_signature_fixture()
    del plan["steps"][2]["operations"][2]
    assert code_for(env, plan) in {"scope.unbound_value", "requirement.message_field_missing"}


def test_decrypt_requires_locally_available_ciphertext():
    env, plan = encrypted_signature_fixture()
    bob = plan["steps"][2]["operations"]
    bob[1], bob[2] = bob[2], bob[1]
    assert code_for(env, plan) in {"scope.unbound_value", "requirement.message_field_missing"}


def test_ordinary_signature_cannot_be_used_as_ciphertext():
    env, plan = encrypted_signature_fixture()
    plan["steps"][1]["operations"].insert(3, {"kind": "decrypt_owned", "key_ref": "alice_sk", "ciphertext_ref": "alice_signature", "output_ref": "encrypted"})
    assert code_for(env, plan) == "type.ciphertext"


def test_decryption_does_not_mint_verified_capability():
    env, plan = encrypted_signature_fixture()
    plan["steps"][2]["operations"][2]["output_ref"] = "verified_auth"
    plan["steps"][2]["operations"] = plan["steps"][2]["operations"][:3] + [{"kind": "terminate"}]
    assert code_for(env, plan) == "type.mismatch"


def test_network_key_is_not_registered_encryption_key():
    env, plan = encrypted_signature_fixture()
    env["keys"][-1]["trust_source"] = "network"
    assert code_for(env, plan) == "trust.network_key"


@pytest.mark.parametrize("pair", [None, "missing", "alice_sk"])
def test_encryption_key_requires_explicit_valid_pair(pair):
    env, _ = encrypted_signature_fixture()
    if pair is None:
        del env["keys"][-1]["paired_with"]
    else:
        env["keys"][-1]["paired_with"] = pair
    with pytest.raises(SemanticActionError) as caught:
        validate_requirement_environment(env)
    assert caught.value.code == "requirement.key_pair"


def test_ciphertext_type_cannot_claim_another_owner():
    env, _ = encrypted_signature_fixture()
    env["values"][-1]["type"]["owner"] = "Alice"
    with pytest.raises(SemanticActionError) as caught:
        validate_requirement_environment(env)
    assert caught.value.code == "requirement.crypto_type_key"


@pytest.mark.parametrize("nested", [False, True])
def test_ciphertext_cannot_transport_local_verified_capabilities(nested):
    env, _ = encrypted_signature_fixture()
    capability = {"kind": "Verified", "message_type": {"kind": "Transcript"}}
    if nested:
        capability = {"kind": "Signature", "signer": "Alice", "message_type": capability}
    env["values"][-1]["type"]["message_type"] = capability
    with pytest.raises(SemanticActionError) as caught:
        validate_requirement_environment(env)
    assert caught.value.code == "requirement.local_evidence_in_ciphertext"


@pytest.mark.parametrize("order", ["sign_then_encrypt", "encrypt_then_sign"])
def test_requirement_choices_elaborate_through_the_existing_compiler(order):
    requirement, plan = requirement_encryption_fixture(order)
    elaborated = elaborate_requirement_semantic_plan(requirement, source_text="Explicit development fixture; no automatic fidelity claim.")
    env = elaborated["requirement_environment"]
    ciphertext = next(row for row in env["values"] if row["id"] == "encrypted")
    assert ciphertext["type"]["key_ref"] == "BobDeliveryEncryptionPublicKey"
    assert ciphertext["type"]["message_type"]["kind"] == ("Signature" if order == "sign_then_encrypt" else "Transcript")
    compiled = compile_semantic_action_plan(plan, env)
    assert compiled["compiled_protocol"]["local_derivability"]["passed"] is True
    assert compiled["typed_action_ir"]["requirement_sha256"] == elaborated["requirement_environment_sha256"]


def test_declared_encryption_cannot_switch_to_another_same_typed_message():
    requirement, plan = requirement_encryption_fixture("encrypt_then_sign")
    requirement["transcripts"].append({"transcript_id": "weaker", "components": ["alice_id", "challenge"]})
    env = elaborate_requirement_semantic_plan(requirement, source_text="Encrypt the full transcript.")["requirement_environment"]
    alice = plan["steps"][1]["operations"]
    alice.insert(2, {"kind": "build_transcript", "output_ref": "weaker", "components": ["alice_id", "challenge"]})
    alice[3]["message_ref"] = "weaker"
    assert code_for(env, plan) == "requirement.encryption_relation_mismatch"


def test_declared_encryption_cannot_be_removed_even_when_ciphertext_is_not_sent():
    requirement, plan = requirement_encryption_fixture()
    requirement["messages"][1]["fields"] = ["alice_signature"]
    next(r for r in requirement['behavior_constraints'] if r.get('message_id') == 'AuthenticationMessage'
         and r.get('direction') == 'receive_message')['receive_fields'] = ['alice_signature']
    env = elaborate_requirement_semantic_plan(requirement, source_text="Signing and encryption are mandatory.")["requirement_environment"]
    for step in plan["steps"]:
        step["operations"] = [op for op in step["operations"] if op["kind"] not in {"encrypt_registered", "decrypt_owned"}]
    assert code_for(env, plan) == "requirement.encryption_coverage"


def test_unproved_crypto_extension_cannot_enter_certified_acceptance(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sylph_tr.benchmark.semantic_action_pipeline import (
        REQUIRED_SEMANTIC_FIDELITY_CHECKS, SemanticActionPipelineConfig,
        make_semantic_action_fidelity_evidence, semantic_action_fidelity_binding,
        run_semantic_action_pipeline,
    )
    from integration.test_semantic_action_pipeline import adapter
    private = Ed25519PrivateKey.generate()
    signing_key = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def evaluator(environment, projection):
        return make_semantic_action_fidelity_evidence(
            semantic_action_fidelity_binding(projection),
            checks={name: True for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS},
            evaluator="test-reviewer", signing_private_key=signing_key,
            evaluation_report_sha256="a" * 64,
        )

    env, plan = encrypted_signature_fixture()
    result = run_semantic_action_pipeline(
        run_id="experimental", requirement_environment=env, semantic_action_plan=plan,
        config=SemanticActionPipelineConfig(tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path / "runs", trusted_fidelity_evaluators={"test-reviewer": public}),
        fidelity_evaluator=evaluator,
    )
    assert result["executability_proved"] is True
    assert result["security_goal_proved"] is True
    assert result["semantic_fidelity_passed"] is True
    assert result["accepted"] is False
    assert result["status"] == "experimental_refinement_required"
    assert result["experimental_features"] == ["typed_asymmetric_encryption"]
    assert result["certification_blockers"] == ["typed_asymmetric_encryption.concrete_refinement_unproved",
                                               "canonical_kernel.unsupported_profile"]
    assert result["canonical_kernel_check"]["status"] == "unsupported"
