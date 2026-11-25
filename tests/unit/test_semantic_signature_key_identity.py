"""Signature key identity must not collapse to the name of its owner."""
from copy import deepcopy

import pytest
from integration.test_semantic_action_pipeline import _fixture_toolchain_identity  # noqa: F401

from sylph_tr.generation.semantic_action_plan import (
    SemanticActionError, compile_semantic_action_plan, validate_requirement_environment,
)
from sylph_tr.generation.requirement_semantic_plan import elaborate_requirement_semantic_plan
from unit.test_semantic_action_plan import base_environment, base_plan
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan


def two_key_fixture():
    env, plan = base_environment(), base_plan()
    env["keys"][1]["paired_with"] = "alice_sk"
    env["keys"].extend([
        {"id": "alice_other_sk", "kind": "signing_private", "owner": "Alice", "owners": [], "trust_source": "initial"},
        {"id": "alice_other_pk", "kind": "verification_public", "owner": "Alice", "owners": [], "trust_source": "registered", "paired_with": "alice_other_sk"},
    ])
    env["values"][4]["type"]["key_ref"] = "alice_sk"
    return env, plan


def two_signatures_fixture(shared=False):
    """Explicit development model: two authentication relations, chosen aliasing."""
    requirement = signed_challenge_requirement_plan()
    requirement["threat_assumptions"] = ["Dolev-Yao without key compromise."]
    requirement["threat_model"] = {"network": "active_dolev_yao", "compromises": []}
    requirement["authentications"][0]["key_pair_id"] = "AliceAuthentication"
    other = deepcopy(requirement["authentications"][0])
    other.update(authentication_id="SecondAuthentication",
                 key_pair_id="AliceAuthentication" if shared else "SecondAuthentication",
                 evidence_ref="second_signature", verified_ref="second_verified")
    requirement["authentications"].append(other)
    requirement["messages"][1]["fields"].append("second_signature")
    next(r for r in requirement['behavior_constraints'] if r.get('message_id') == 'AuthenticationMessage'
         and r.get('direction') == 'receive_message')['receive_fields'].append('second_signature')
    goal = deepcopy(requirement["security_intents"][0])
    goal.update(goal_id="SecondAgreement", verified_ref="second_verified", acceptance_id='SecondAcceptance')
    requirement["security_intents"].append(goal)
    requirement['behavior_constraints'].append(dict(constraint_id='SecondAcceptance', kind='accept', role='Bob',
        goal_id='SecondAgreement', state_id='PendingChallenge', state_access='consume_state', verified_refs=['second_verified'], condition='all_verified'))
    # Both accept events intentionally occur in the same atomic rule and both
    # verifications are its explicit source condition.
    for condition in requirement['behavior_constraints']:
        if condition['kind'] == 'accept':
            condition['verified_refs'] = ['verified_auth', 'second_verified']
    plan = base_plan()
    for step in plan["steps"]:
        for op in step["operations"]:
            if "key_ref" in op:
                op["key_ref"] = {"alice_sk": "AliceAuthenticationSigningPrivateKey", "alice_pk": "AliceAuthenticationVerificationKey"}[op["key_ref"]]
            if "event_id" in op:
                op["event_id"] = {"AliceRunning": "InjectiveAgreementRunning", "BobCommit": "InjectiveAgreementCommit"}[op["event_id"]]
    other_pair = other["key_pair_id"]
    plan["steps"][1]["operations"][3:3] = [
        {"kind": "sign_registered", "key_ref": other_pair + "SigningPrivateKey", "message_ref": "auth_transcript", "output_ref": "second_signature"},
        {"kind": "emit_running", "event_id": "SecondAgreementRunning"},
    ]
    plan["steps"][2]["operations"][4:4] = [
        {"kind": "verify_registered_signature", "key_ref": other_pair + "VerificationKey", "message_ref": "auth_transcript", "signature_ref": "second_signature", "output_ref": "second_verified"},
        {"kind": "emit_commit", "event_id": "SecondAgreementCommit"},
    ]
    from current_requirements import source_atomic_groups
    requirement['atomic_groups']=source_atomic_groups(plan)
    env = elaborate_requirement_semantic_plan(requirement, source_text="Two explicit signature relations; not a blind experiment.")["requirement_environment"]
    return env, plan


@pytest.mark.parametrize("shared", [False, True])
def test_two_signature_relations_compile_the_requested_key_aliasing(shared):
    env, plan = two_signatures_fixture(shared)
    result = compile_semantic_action_plan(plan, env)
    accept = next(row for row in result["protocol_dsl"]["transitions"] if row["id"] == "BobAccept")
    verifiers = {row["name"]: row["term"]["key"]["key_id"] for row in accept["let_bindings"] if row["term"]["kind"] == "signature_verify"}
    assert verifiers == {"verified_auth": "AliceAuthenticationSigningPrivateKey",
                         "second_verified": "AliceAuthenticationSigningPrivateKey" if shared else "SecondAuthenticationSigningPrivateKey"}
    assert result["compiled_protocol"]["local_derivability"]["passed"] is True


@pytest.mark.parametrize("reverse", [False, True])
def test_public_pair_determines_compiled_verifier_not_key_insertion_order(reverse):
    env, plan = two_key_fixture()
    if reverse:
        env["keys"].reverse()
    compiled = compile_semantic_action_plan(plan, env)
    accept = next(row for row in compiled["protocol_dsl"]["transitions"] if row["id"] == "BobAccept")
    verify = next(row["term"] for row in accept["let_bindings"] if row["name"] == "verified_auth")
    assert verify["key"] == {"kind": "public_key", "key_id": "alice_sk"}
    assert compiled["compiled_protocol"]["local_derivability"]["passed"] is True


def test_legacy_owner_only_pair_is_rejected_when_ambiguous():
    env, _ = two_key_fixture()
    del env["keys"][1]["paired_with"]
    with pytest.raises(SemanticActionError) as caught:
        validate_requirement_environment(env)
    assert caught.value.code == "requirement.key_pair"


def test_legacy_single_key_model_is_still_compilable():
    compiled = compile_semantic_action_plan(base_plan(), base_environment())
    assert compiled["compiled_protocol"]["local_derivability"]["passed"] is True


@pytest.mark.parametrize("pair", ["missing", "alice_pk", "bob_sk"])
def test_verification_pair_requires_declared_same_owner_signing_private_key(pair):
    env, _ = two_key_fixture()
    env["keys"].append({"id": "bob_sk", "kind": "signing_private", "owner": "Bob", "owners": [], "trust_source": "initial"})
    env["keys"][1]["paired_with"] = pair
    with pytest.raises(SemanticActionError) as caught:
        validate_requirement_environment(env)
    assert caught.value.code == "requirement.key_pair"


@pytest.mark.parametrize("operation", ["sign_registered", "verify_registered_signature"])
def test_other_key_of_same_owner_cannot_satisfy_signature_type(operation):
    env, plan = two_key_fixture()
    for step in plan["steps"]:
        for op in step["operations"]:
            if op["kind"] == operation:
                op["key_ref"] = "alice_other_sk" if operation == "sign_registered" else "alice_other_pk"
    with pytest.raises(SemanticActionError) as caught:
        compile_semantic_action_plan(plan, env)
    assert caught.value.code == "type.signature_key_identity"


def test_signature_type_cannot_omit_key_identity_in_multi_key_environment():
    env, _ = two_key_fixture()
    del env["values"][4]["type"]["key_ref"]
    with pytest.raises(SemanticActionError) as caught:
        validate_requirement_environment(env)
    assert caught.value.code == "requirement.signature_key_ambiguous"


def test_public_key_value_binds_derived_key_identity():
    env, plan = two_key_fixture()
    env["values"].append({"id": "advertised", "type": {"kind": "VerificationKey", "owner": "Alice", "key_ref": "alice_sk"}, "creator": None, "public": False})
    plan["steps"][1]["operations"].insert(0, {"kind": "derive_public_key", "key_ref": "alice_other_sk", "output_ref": "advertised"})
    with pytest.raises(SemanticActionError) as caught:
        compile_semantic_action_plan(plan, env)
    assert caught.value.code == "type.signature_key_identity"


def test_two_requirement_authentications_keep_their_distinct_key_pairs():
    requirement = signed_challenge_requirement_plan()
    requirement["threat_assumptions"] = ["Dolev-Yao without key compromise."]
    requirement["threat_model"] = {"network": "active_dolev_yao", "compromises": []}
    requirement["authentications"][0]["key_pair_id"] = "AliceAuthentication"
    other = deepcopy(requirement["authentications"][0])
    other.update(authentication_id="SecondAuthentication", key_pair_id="SecondAuthentication", evidence_ref="second_signature", verified_ref="second_verified")
    requirement["authentications"].append(other)
    env = elaborate_requirement_semantic_plan(requirement, source_text="Two distinct signing keys are explicitly required.")["requirement_environment"]
    keys = {row["id"]: row for row in env["keys"]}
    types = {row["id"]: row["type"] for row in env["values"]}
    assert keys["AliceAuthenticationVerificationKey"]["paired_with"] == "AliceAuthenticationSigningPrivateKey"
    assert keys["SecondAuthenticationVerificationKey"]["paired_with"] == "SecondAuthenticationSigningPrivateKey"
    assert types["alice_signature"]["key_ref"] == "AliceAuthenticationSigningPrivateKey"
    assert types["second_signature"]["key_ref"] == "SecondAuthenticationSigningPrivateKey"


def test_explicit_reuse_does_not_invent_a_second_key_pair():
    requirement = signed_challenge_requirement_plan()
    requirement["authentications"][0]["key_pair_id"] = "Reusable"
    other = deepcopy(requirement["authentications"][0])
    other.update(authentication_id="Second", evidence_ref="second_signature", verified_ref="second_verified")
    requirement["authentications"].append(other)
    env = elaborate_requirement_semantic_plan(requirement, source_text="Both signatures reuse one key pair.")["requirement_environment"]
    assert [row["id"] for row in env["keys"]] == ["ReusableSigningPrivateKey", "ReusableVerificationKey"]
    assert next(row for row in env["values"] if row["id"] == "second_signature")["type"]["key_ref"] == "ReusableSigningPrivateKey"


def test_multiple_authentications_without_explicit_key_choice_remain_ambiguous():
    requirement = signed_challenge_requirement_plan()
    other = deepcopy(requirement["authentications"][0])
    other.update(authentication_id="Second", evidence_ref="second_signature", verified_ref="second_verified")
    requirement["authentications"].append(other)
    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(requirement, source_text="Two unspecified signatures.")
    assert caught.value.code == "requirement_plan.ambiguous_signing_key"


def test_new_key_identity_extension_cannot_certify_without_refinement(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from sylph_tr.benchmark.semantic_action_pipeline import (
        REQUIRED_SEMANTIC_FIDELITY_CHECKS, SemanticActionPipelineConfig,
        make_semantic_action_fidelity_evidence, semantic_action_fidelity_binding,
        run_semantic_action_pipeline,
    )
    from integration.test_semantic_action_pipeline import adapter
    private = Ed25519PrivateKey.generate()
    pem = private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    public = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)

    def evaluator(environment, projection):
        return make_semantic_action_fidelity_evidence(semantic_action_fidelity_binding(projection),
            checks={name: True for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS}, evaluator="test-only",
            signing_private_key=pem, evaluation_report_sha256="a" * 64)

    env, plan = two_key_fixture()
    result = run_semantic_action_pipeline(run_id="key-identity", requirement_environment=env, semantic_action_plan=plan,
        config=SemanticActionPipelineConfig(tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path / "runs",
                                           trusted_fidelity_evaluators={"test-only": public}), fidelity_evaluator=evaluator)
    assert result["semantic_fidelity_passed"] is True
    assert result["executability_proved"] is True
    assert result["security_goal_proved"] is True
    assert result["accepted"] is False
    assert result["status"] == "experimental_refinement_required"
    assert "typed_signature_key_identity.concrete_refinement_unproved" in result["certification_blockers"]
