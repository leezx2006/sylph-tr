"""Internal state must preserve verification evidence, never manufacture it."""
import pytest

from sylph_tr.generation.semantic_action_plan import (
    SemanticActionError, compile_semantic_action_plan, elaborate_semantic_action_plan,
)
from unit.test_semantic_action_plan import base_environment, base_plan
from unit.test_mac_comparison_compilation import mac_fixture


def verified_state_fixture(kind="signature"):
    env, plan = mac_fixture() if kind == "mac" else (base_environment(), base_plan())
    env["protocol_id"] = plan["protocol_id"] = "VerifiedStateDevelopment" + kind.title()
    env["states"].append({"id": "VerifiedPending", "owner": "Bob", "access_roles": ["Bob"],
        "persistent": False, "initial": False,
        "fields": ["alice_id", "bob_id", "challenge", "auth_transcript", "verified_auth"]})
    plan["steps"][2]["step_id"] = "BobVerify"
    plan["steps"][2]["operations"] = plan["steps"][2]["operations"][:4] + [
        {"kind": "create_state", "state_id": "VerifiedPending"}]
    plan["steps"].append({"step_id": "BobCommitLater", "role": "Bob", "operations": [
        {"kind": "consume_state", "state_id": "VerifiedPending"},
        {"kind": "emit_commit", "event_id": "BobCommit"}, {"kind": "terminate"}]})
    return env, plan


def unverified_state_fixture(source):
    env, plan = verified_state_fixture()
    del plan["steps"][2]["operations"][3]
    if source == "network":
        env["messages"][1]["fields"].append("verified_auth")
        next(r for r in env["roles"] if r["id"] == "Alice")["initial_values"].append("verified_auth")
    elif source == "public":
        next(v for v in env["values"] if v["id"] == "verified_auth")["public"] = True
    else:
        env["states"][-1]["initial"] = True
        plan["steps"][2]["operations"].pop()
    return env, plan


@pytest.mark.parametrize("source", ["network", "public", "initial_state"])
def test_unverified_marker_cannot_be_laundered_through_internal_state(source):
    env, plan = unverified_state_fixture(source)
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, env)
    assert caught.value.code == (
        "requirement.initial_verified_state" if source == "initial_state" else "capability.unverified_state_write")


@pytest.mark.parametrize("kind", ["signature", "mac"])
def test_genuine_verification_survives_internal_state(kind):
    env, plan = verified_state_fixture(kind)
    ir = elaborate_semantic_action_plan(plan, env)
    assert ir["transitions"][-1]["verified_evidence"] == ["verified_auth"]
    compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    producer = next(u for u in compiled["codegen_units"] if u.get("name") == "Step_BobVerify")
    consumer = next(u for u in compiled["codegen_units"] if u.get("name") == "Step_BobCommitLater")
    expected = {"name": "State_VerifiedPending", "persistent": False,
        "arguments": ["'Bob'", "'alice_id'", "'bob_id'", "challenge", "auth_transcript", "verified_auth"]}
    assert expected in producer["conclusions"]
    assert expected in consumer["premises"]


@pytest.mark.parametrize("source", ["network", "public", "initial_state"])
def test_canonical_pipeline_rejects_before_starting_verifier(tmp_path, source):
    from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
    env, plan = unverified_state_fixture(source)
    result = run_semantic_action_pipeline(run_id=source, requirement_environment=env, semantic_action_plan=plan,
        config=SemanticActionPipelineConfig(tamarin="must-not-run-nonexistent-verifier", artifact_dir=tmp_path))
    assert result["status"] == "semantic_action_rejected"
    assert not result["accepted"] and not result["security_goal_proved"] and not result["semantic_fidelity_passed"]
    assert not result.get("proofs")


def test_state_transfer_cannot_unlock_certification_without_refinement(tmp_path):
    from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
    env, plan = verified_state_fixture()
    result = run_semantic_action_pipeline(run_id="unproved-transfer", requirement_environment=env, semantic_action_plan=plan,
        config=SemanticActionPipelineConfig(tamarin="nonexistent-verifier", artifact_dir=tmp_path))
    assert "verified_state_transfer.concrete_refinement_unproved" in result["certification_blockers"]
    assert not result["accepted"]
