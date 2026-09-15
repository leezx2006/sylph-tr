"""Concrete contracts reject bad applications; old certificates keep their hashes."""
from copy import deepcopy

import pytest

from sylph_tr.generation import signature_operator_search as search
from sylph_tr.generation.semantic_action_plan import SemanticActionError, compile_semantic_action_plan
from unit.test_signature_goal_negative_contract import explicit_goal

VERSION = "sylph-tr.signature-atomic-operator/4.0"


@pytest.mark.parametrize("version,digest", [
    ("1.0", "26ceb5e8d3d20767fee8054e0d2baeb83b3c49ae1fdb6855e7eafb72cf7ecd91"),
    ("2.0", "2fffdb2fa051ad3293398280237fb3659c8eb52d31c7ebce16b96308fdfde015"),
    ("3.0", "80ae7f3c2d18b429389226e42d712164ef31fbcfed02d67746c143622c0bebb2"),
])
def test_historical_catalog_hashes_remain_verifiable(version, digest):
    assert search.signature_atomic_operator_catalog(version="sylph-tr.signature-atomic-operator/" + version)["catalog_sha256"] == digest


@pytest.mark.parametrize("policy", [False, True])
def test_every_actual_goal_operation_satisfies_concrete_contract(policy):
    composition = search.synthesize_signature_operator_graph(explicit_goal(), synthesis_constraints={
        "explore_state_reuse_first": policy, "public_key_mode": "derived_pinned",
        "transcript_construction_order": ["staged"],
    })
    assert composition["supported"] is True
    env = composition["augmented_requirement_environment"]
    steps = {step["step_id"]: step for step in composition["semantic_action_plan"]["steps"]}
    for origin in composition["action_origins"]:
        step = steps[origin["step_id"]]
        result = search.validate_signature_atomic_application(
            origin["origin"]["operator_id"], step["operations"][origin["operation_index"]], step["role"], env)
        assert result["proof_authority"] == "none"
        assert result["requires_contextual_validation"] is True
        assert origin["origin"]["operator_version"] == VERSION


@pytest.mark.parametrize("fault", ["persistent_consume", "linear_load", "wrong_key_owner", "wrong_output_type", "wrong_sender", "wrong_event_role", "missing_port", "extra_port"])
def test_bad_atomic_applications_fail_before_prover(fault):
    composition = search.synthesize_signature_operator_graph(explicit_goal())
    env = deepcopy(composition["augmented_requirement_environment"])
    signer, verifier = explicit_goal()["signer"], explicit_goal()["verifier"]
    state = env["states"][0]
    private = next(k["id"] for k in env["keys"] if k["kind"] == "signing_private")
    if fault in ("persistent_consume", "linear_load"):
        state["persistent"] = fault == "persistent_consume"
        operator = "consume_state" if state["persistent"] else "load_state"
        op = {"kind": "consume_state" if state["persistent"] else "read_persistent_state", "state_id": state["id"]}
        role = state["owner"]
    elif fault in ("wrong_key_owner", "wrong_output_type", "missing_port", "extra_port"):
        operator, role = "derive_public_key", verifier if fault == "wrong_key_owner" else signer
        env["values"].append({"id": "Advertised", "type": {"kind": "VerificationKey", "owner": signer}, "creator": None, "public": False})
        op = {"kind": "derive_public_key", "key_ref": private, "output_ref": "Advertised"}
        if fault == "wrong_output_type":
            op["output_ref"] = "HostSignatureTranscript"
        if fault == "missing_port":
            del op["key_ref"]
        if fault == "extra_port":
            op["security_proved"] = True
    elif fault == "wrong_sender":
        message = env["messages"][0]
        operator, role = "send", message["receiver"]
        op = {"kind": "send_message", "message_id": message["id"]}
    else:
        event = next(e for e in env["events"] if e["kind"] == "commit")
        operator, role = "emit_commit", signer
        op = {"kind": "emit_commit", "event_id": event["id"]}
    with pytest.raises(SemanticActionError, match="atomic\\."):
        search.validate_signature_atomic_application(operator, op, role, env)


def test_registered_verification_does_not_require_an_advertised_network_key():
    composition = search.synthesize_signature_operator_graph(explicit_goal())
    step = next(s for s in composition["semantic_action_plan"]["steps"] if any(o["kind"] == "verify_registered_signature" for o in s["operations"]))
    op = next(o for o in step["operations"] if o["kind"] == "verify_registered_signature")
    assert "public_key_ref" not in op
    result = search.validate_signature_atomic_application("verify_signature", op, step["role"], composition["augmented_requirement_environment"])
    assert result["proof_authority"] == "none"


def test_latest_catalog_has_executable_port_types_not_generic_placeholder_text():
    catalog = search.signature_atomic_operator_catalog(version=VERSION)
    for row in catalog["operators"]:
        contract = row["contract"]
        assert isinstance(contract["type_constraints"], dict)
        assert set(contract["ports"]) == set(contract["type_constraints"])
        assert contract["contextual_enforcer"] == "compile_semantic_action_plan"


def test_all_required_primitive_applications_have_real_positive_examples():
    seen = set()
    for constraints in ({}, {"explore_state_reuse_first": True, "public_key_mode": "derived_pinned", "transcript_construction_order": ["staged"]}):
        composition = search.synthesize_signature_operator_graph(explicit_goal(), synthesis_constraints=constraints)
        env = composition["augmented_requirement_environment"]
        steps = {step["step_id"]: step for step in composition["semantic_action_plan"]["steps"]}
        for row in composition["action_origins"]:
            operator = row["origin"]["operator_id"]
            step = steps[row["step_id"]]
            search.validate_signature_atomic_application(operator, step["operations"][row["operation_index"]], step["role"], env)
            seen.add(operator)
    # Secret is an executable primitive, but not synthesized as a secrecy goal
    # by the authentication-only Goal grammar. Exercise its actual compiler path.
    composition = search.synthesize_signature_operator_graph(explicit_goal())
    env, plan = deepcopy(composition["augmented_requirement_environment"]), deepcopy(composition["semantic_action_plan"])
    env["events"].append({"id": "BusinessSecret", "kind": "secret", "arguments": ["scope"],
                          "guard_verified": [], "emitter_roles": ["Applicant"]})
    step = next(step for step in plan["steps"] if step["role"] == "Applicant")
    op = {"kind": "emit_secret", "event_id": "BusinessSecret"}
    step["operations"].insert(0, op)
    search.validate_signature_atomic_application("emit_secret", op, "Applicant", env)
    compiled = compile_semantic_action_plan(plan, env)
    assert "BusinessSecret" in compiled["typed_action_ir"]["emitted_events"]
    seen.add("emit_secret")
    assert seen == {"fresh", "send", "receive", "construct_transcript", "reconstruct_transcript", "sign",
                    "verify_signature", "create_state", "load_state", "consume_state", "emit_running",
                    "emit_commit", "emit_secret", "check_equality", "derive_public_key", "bind_identity",
                    "bind_context", "terminate"}


def test_static_interface_acceptance_does_not_authorize_double_consumption():
    composition = search.synthesize_signature_operator_graph(explicit_goal())
    env, plan = composition["augmented_requirement_environment"], deepcopy(composition["semantic_action_plan"])
    step = next(step for step in plan["steps"] if any(op["kind"] == "consume_state" for op in step["operations"]))
    op = next(op for op in step["operations"] if op["kind"] == "consume_state")
    receipt = search.validate_signature_atomic_application("consume_state", op, step["role"], env)
    assert receipt["requires_contextual_validation"] is True
    step["operations"].insert(step["operations"].index(op) + 1, deepcopy(op))
    with pytest.raises(SemanticActionError, match="lifecycle"):
        compile_semantic_action_plan(plan, env)
