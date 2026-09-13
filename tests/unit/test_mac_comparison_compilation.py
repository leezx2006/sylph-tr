"""Standalone MAC/comparison controls must not borrow a signing restriction."""
from unittest.mock import patch
import pytest

from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, validate_requirement_environment
from sylph_tr.hashing import text_sha256
from sylph_tr.verification.event_compilation import check_event_compilation
from unit.test_event_compilation_check import rerender
from unit.test_semantic_action_plan import base_environment, base_plan
from unit.test_semantic_asymmetric_encryption import encrypted_secret_fixture


def mac_fixture():
    env, plan = base_environment(), base_plan()
    env["protocol_id"] = plan["protocol_id"] = "MacChallengeDevelopment"
    env["keys"] = [{"id": "auth_shared", "kind": "shared", "owner": None,
                    "owners": ["Alice", "Bob"], "trust_source": "initial"}]
    env["values"][4]["type"] = {"kind": "Mac", "owners": ["Alice", "Bob"], "message_type": {"kind": "Transcript"}}
    for step in plan["steps"]:
        for op in step["operations"]:
            if op["kind"] == "sign_registered":
                op.update(kind="compute_mac", key_ref="auth_shared")
            elif op["kind"] == "verify_registered_signature":
                op.update(kind="verify_mac", key_ref="auth_shared", mac_ref=op.pop("signature_ref"))
    return env, plan


def comparison_fixture(equal=True):
    env, plan = encrypted_secret_fixture()
    env["protocol_id"] = plan["protocol_id"] = "PublicComparisonDevelopment"
    env["keys"] = []
    env["values"] = [env["values"][0]] + [
        {"id": name, "type": {"kind": "Agent"}, "creator": None, "public": True}
        for name in ("alice_id", "bob_id")]
    env["messages"][0]["fields"] = ["secret"]
    plan["steps"][0]["operations"].pop(1)
    plan["steps"][1]["operations"][1] = {"kind": "compare_bound_field", "left_ref": "alice_id", "right_ref": "alice_id" if equal else "bob_id"}
    return env, plan


@pytest.mark.parametrize("factory", [mac_fixture, comparison_fixture])
def test_standalone_operations_are_actually_in_the_check_report(factory):
    env, plan = factory()
    compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    report = check_event_compilation(validate_requirement_environment(env), plan, compiled)
    assert report["passed"]
    checked = {row["kind"] for row in report["checked_crypto_operations"]}
    assert ({"compute_mac", "verify_mac"} if factory == mac_fixture else {"compare_bound_field"}) <= checked


@pytest.mark.parametrize("fault", ["mac_payload", "mac_guard", "mac_owner", "verified_marker", "comparison_guard"])
def test_changed_mac_or_comparison_is_rejected_before_tamarin(tmp_path, fault):
    from sylph_tr.benchmark.semantic_action_pipeline import run_semantic_action_pipeline, SemanticActionPipelineConfig
    env, plan = comparison_fixture() if fault == "comparison_guard" else mac_fixture()
    def broken(*args, **kwargs):
        projection = compile_semantic_action_plan(*args, **kwargs)
        compiled = projection["compiled_protocol"]
        rule = next(u for u in compiled["codegen_units"] if u.get("name") == ("Step_RecoverSecret" if fault == "comparison_guard" else "Step_BobAccept"))
        if fault in {"comparison_guard", "mac_guard"}:
            rule["actions"] = [a for a in rule["actions"] if a["name"] != "Eq"]
        elif fault == "mac_payload":
            next(b for b in rule["let_bindings"] if b["name"] == "calculated_verified_auth")["term"] = "mac(challenge, key_auth_shared)"
        elif fault == "verified_marker":
            next(b for b in rule["let_bindings"] if b["name"] == "verified_auth")["term"] = "alice_signature"
        else:
            next(p for p in rule["premises"] if p["name"] == "Shared_auth_shared")["arguments"][0] = "'Bob'"
        rerender(compiled)
        compiled["model_sha256"] = text_sha256(compiled["model_spthy"])
        return projection
    with patch("sylph_tr.benchmark.semantic_action_pipeline.compile_semantic_action_plan", side_effect=broken):
        result = run_semantic_action_pipeline(run_id=fault, requirement_environment=env, semantic_action_plan=plan,
            config=SemanticActionPipelineConfig(tamarin="nonexistent-must-not-run", artifact_dir=tmp_path))
    assert result["status"] == "compilation_evidence_rejected"
    assert not result["accepted"]
    expected = "crypto_guard" if fault in {"comparison_guard", "mac_guard"} else "key_source" if fault == "mac_owner" else "crypto_binding"
    assert "event_compilation." + expected in {v["code"] for v in result["event_compilation_check"]["violations"]}
