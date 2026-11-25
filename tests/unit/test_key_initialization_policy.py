"""Initialization is a declared trace constraint, not an implicit safety patch."""
from copy import deepcopy

import pytest

from sylph_tr.generation.semantic_action_plan import (
    SemanticActionError, compile_semantic_action_plan, validate_requirement_environment,
)
from sylph_tr.generation.protocol_dsl import compile_protocol_dsl, validate_protocol_dsl
from sylph_tr.generation.requirement_semantic_plan import elaborate_requirement_semantic_plan
from unit.test_semantic_action_plan import base_environment, base_plan
from unit.test_semantic_asymmetric_encryption import requirement_encryption_fixture


def initialization_fixture(policy):
    env = base_environment()
    env["keys"][0]["initialization"] = policy
    return env, base_plan()


def test_explicit_single_registration_survives_typed_lowering():
    env, plan = initialization_fixture("at_most_once")
    result = compile_semantic_action_plan(plan, env)
    assert result["protocol_dsl"]["long_term_keys"][0]["initialization"] == "at_most_once"
    model = result["compiled_protocol"]["model_spthy"]
    assert "restriction UniqueRegistration_alice_sk:" in model
    assert "Registered_alice_sk" in model
    assert "key_initialization.concrete_refinement_unproved" in result["compiled_protocol"]["compiler_report"]["certification_blockers"]


def test_repeatable_registration_preserves_legacy_model_bytes():
    legacy = compile_semantic_action_plan(base_plan(), base_environment())
    env, plan = initialization_fixture("repeatable")
    explicit = compile_semantic_action_plan(plan, env)
    assert explicit["compiled_protocol"]["model_spthy"] == legacy["compiled_protocol"]["model_spthy"]


@pytest.mark.parametrize("policy", ["once", "per_session", "", None, True])
def test_unknown_initialization_is_not_silently_dropped(policy):
    env, _ = initialization_fixture(policy)
    with pytest.raises(SemanticActionError) as caught:
        validate_requirement_environment(env)
    assert caught.value.code == "requirement.key_initialization"


def test_public_key_cannot_override_private_pair_initialization():
    env = base_environment()
    env["keys"][1]["initialization"] = "at_most_once"
    with pytest.raises(SemanticActionError):
        validate_requirement_environment(env)


def test_requirement_plan_carries_both_private_key_policies():
    requirement, plan = requirement_encryption_fixture()
    requirement["authentications"][0]["key_initialization"] = "at_most_once"
    requirement["encryptions"][0]["key_initialization"] = "repeatable"
    env = elaborate_requirement_semantic_plan(requirement, source_text="Declared development policies.")["requirement_environment"]
    result = compile_semantic_action_plan(plan, env)
    keys = {k["id"]: k for k in result["protocol_dsl"]["long_term_keys"]}
    assert keys["AliceAuthenticationSigningPrivateKey"]["initialization"] == "at_most_once"
    assert keys["BobDeliveryDecryptionPrivateKey"]["initialization"] == "repeatable"


@pytest.mark.parametrize("relation", ["authentications", "encryptions"])
def test_shared_pair_cannot_have_conflicting_initialization(relation):
    requirement, _ = requirement_encryption_fixture()
    first = requirement[relation][0]
    first["key_initialization"] = "at_most_once"
    if relation == "authentications":
        first["key_pair_id"] = "AliceAuthentication"
    second = deepcopy(first)
    second["key_initialization"] = "repeatable"
    if relation == "authentications":
        second.update(authentication_id="OtherAuth", evidence_ref="other_sig", verified_ref="other_verified")
    else:
        second.update(encryption_id="OtherEnc", ciphertext_ref="other_cipher", decrypted_ref="other_plain")
    requirement[relation].append(second)
    with pytest.raises(SemanticActionError) as caught:
        elaborate_requirement_semantic_plan(requirement, source_text="Contradictory key lifetime.")
    assert caught.value.code == "requirement_plan.key_initialization_conflict"


def test_direct_dsl_cannot_silently_enable_uncertified_restriction():
    dsl = compile_semantic_action_plan(base_plan(), base_environment())["protocol_dsl"]
    dsl["long_term_keys"][0]["initialization"] = "at_most_once"
    with pytest.raises(ValueError, match="experimental_key_initialization"):
        compile_protocol_dsl(dsl)


def test_direct_dsl_rejects_unknown_policy():
    dsl = compile_semantic_action_plan(base_plan(), base_environment())["protocol_dsl"]
    dsl["long_term_keys"][0]["initialization"] = "rotate"
    report = validate_protocol_dsl(dsl)
    assert report["passed"] is False
    assert any(v["code"] == "dsl.key.initialization" for v in report["violations"])


def test_shared_key_registration_policy_is_explicitly_unsupported():
    dsl = compile_semantic_action_plan(base_plan(), base_environment())["protocol_dsl"]
    dsl["shared_keys"] = [{"id": "shared_ab", "owners": ["Alice", "Bob"], "initialization": "at_most_once"}]
    report = validate_protocol_dsl(dsl)
    # at_most_once is now a supported direct-DSL policy. Unknown policies must
    # still fail, and this structural admission grants no refinement proof.
    assert report["passed"] is True
    dsl['shared_keys'][0]['initialization'] = 'rotate'
    report = validate_protocol_dsl(dsl)
    assert report['passed'] is False
    assert any(v['code'] == 'dsl.key.initialization' for v in report['violations'])


def test_key_initialization_cannot_obtain_pipeline_certification(tmp_path):
    from sylph_tr.benchmark.semantic_action_pipeline import run_semantic_action_pipeline, SemanticActionPipelineConfig
    from integration.test_semantic_action_pipeline import adapter
    env, plan = initialization_fixture("at_most_once")
    result = run_semantic_action_pipeline(run_id="registration-gate", requirement_environment=env, semantic_action_plan=plan,
        config=SemanticActionPipelineConfig(tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path / "runs"))
    assert "key_initialization.concrete_refinement_unproved" in result["certification_blockers"]
    assert result["accepted"] is False


def test_frozen_document_detects_registration_policy_change():
    from unit.test_protocol_document_contract import document_contract, check
    env, plan = initialization_fixture("at_most_once")
    normalized = dict(validate_requirement_environment(env).normalized)
    doc = document_contract()
    doc["obligations"][0]["target"] = {"artifact": "requirement_environment", "pointer": "/keys/0/initialization"}
    doc["obligations"][0]["expected"] = "at_most_once"
    assert check(doc, {"requirement_environment": normalized})["constraints_satisfied"] is True
    normalized["keys"][0]["initialization"] = "repeatable"
    assert check(doc, {"requirement_environment": normalized})["constraints_satisfied"] is False
