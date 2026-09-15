"""Independent state-fact checks must inspect actual compiled evidence."""
from copy import deepcopy
from unittest.mock import patch
import pytest

from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, validate_requirement_environment
from sylph_tr.hashing import text_sha256
from sylph_tr.verification.event_compilation import check_event_compilation
from unit.test_event_compilation_check import rerender
from unit.test_verified_state_provenance import verified_state_fixture
from unit.test_mac_comparison_compilation import comparison_fixture


def state_only_fixture(source="public"):
    env, plan = comparison_fixture()
    plan["steps"][1]["operations"].pop(1)  # no crypto or comparison to enable the gate
    field = "alice_id"
    if source != "public":
        field = "setup_token"
        env["values"].append({"id": field, "type": {"kind": "Nonce"}, "creator": None, "public": False})
        if source == "initial":
            next(r for r in env["roles"] if r["id"] == "Bob")["initial_values"].append(field)
    env["states"].append({"id": "Record", "owner": "Bob", "access_roles": ["Bob"],
        "persistent": True, "initial": True, "fields": [field]})
    plan["steps"][1]["operations"].insert(1, {"kind": "read_persistent_state", "state_id": "Record"})
    return env, plan


def checked(env, plan, compiled):
    return check_event_compilation(validate_requirement_environment(env), plan, compiled)


def test_real_verified_state_fact_routes_are_in_the_report():
    env, plan = verified_state_fixture()
    report = checked(env, plan, compile_semantic_action_plan(plan, env)["compiled_protocol"])
    assert report["passed"]
    assert [(r["step_id"], r["kind"], r["state_id"]) for r in report["checked_state_operations"]] == [
        ("BobChallenge", "create_state", "PendingChallenge"),
        ("BobVerify", "consume_state", "PendingChallenge"),
        ("BobVerify", "create_state", "VerifiedPending"),
        ("BobCommitLater", "consume_state", "VerifiedPending")]
    assert not report["refinement_proved"]


@pytest.mark.parametrize("fault", ["owner", "fields", "persistent", "marker", "missing", "duplicate", "extra_producer", "extra_consumer"])
def test_changed_state_routes_are_rejected(fault):
    env, plan = verified_state_fixture()
    compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    producer = next(u for u in compiled["codegen_units"] if u.get("name") == "Step_BobVerify")
    consumer = next(u for u in compiled["codegen_units"] if u.get("name") == "Step_BobCommitLater")
    fact = next(f for f in producer["conclusions"] if f["name"] == "State_VerifiedPending")
    if fault == "owner":
        fact["arguments"][0] = "'Alice'"
    elif fault == "fields":
        fact["arguments"][3], fact["arguments"][4] = fact["arguments"][4], fact["arguments"][3]
    elif fault == "persistent":
        fact["persistent"] = True
    elif fault == "marker":
        fact["arguments"][-1] = "'forged'"
    elif fault == "missing":
        consumer["premises"] = [f for f in consumer["premises"] if not f["name"].startswith("State_")]
    elif fault == "duplicate":
        producer["conclusions"].append(deepcopy(fact))
    else:
        compiled["codegen_units"].append({"kind": "rule", "name": "UnrequestedStateRule", "let_bindings": [],
            "premises": [deepcopy(fact)] if fault == "extra_consumer" else [], "actions": [],
            "conclusions": [deepcopy(fact)] if fault == "extra_producer" else []})
    rerender(compiled)
    compiled["model_sha256"] = text_sha256(compiled["model_spthy"])
    report = checked(env, plan, compiled)
    assert not report["passed"]
    assert "event_compilation.state_routes" in {v["code"] for v in report["violations"]}


@pytest.mark.parametrize("source", ["public", "initial", "fresh"])
def test_state_setup_sources_checked_independently(source):
    env, plan = state_only_fixture(source)
    compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    report = checked(env, plan, compiled)
    assert report["passed"]
    assert report["checked_initial_states"] == ["Record"]
    setup = next(u for u in compiled["codegen_units"] if u.get("name") == "SetupState_Record")
    setup["premises"] = []
    setup["conclusions"][0]["arguments"][-1] = "'wrong_origin'"
    rerender(compiled)
    compiled["model_sha256"] = text_sha256(compiled["model_spthy"])
    report = checked(env, plan, compiled)
    assert not report["passed"]
    assert "event_compilation.state_setup" in {v["code"] for v in report["violations"]}


def test_state_only_canonical_workflow_cannot_skip_the_gate(tmp_path):
    from sylph_tr.benchmark.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
    env, plan = state_only_fixture()
    def faulty(*args, **kwargs):
        projection = compile_semantic_action_plan(*args, **kwargs)
        compiled = projection["compiled_protocol"]
        rule = next(u for u in compiled["codegen_units"] if u.get("name") == "Step_RecoverSecret")
        next(f for f in rule["premises"] if f["name"] == "State_Record")["persistent"] = False
        rerender(compiled)
        compiled["model_sha256"] = text_sha256(compiled["model_spthy"])
        return projection
    with patch("sylph_tr.benchmark.semantic_action_pipeline.compile_semantic_action_plan", side_effect=faulty):
        result = run_semantic_action_pipeline(run_id="state-only", requirement_environment=env, semantic_action_plan=plan,
            config=SemanticActionPipelineConfig(tamarin="must-not-run-nonexistent-verifier", artifact_dir=tmp_path))
    assert result["status"] == "compilation_evidence_rejected"
    assert not result["accepted"]
