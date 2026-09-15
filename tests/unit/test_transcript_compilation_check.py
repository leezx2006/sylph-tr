"""A checked signature must still cover the transcript required by the plan."""
from copy import deepcopy
from unittest.mock import patch

import pytest

from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, validate_requirement_environment
from sylph_tr.hashing import text_sha256
from sylph_tr.verification.event_compilation import check_event_compilation
from unit.test_event_compilation_check import rerender
from unit.test_verified_state_provenance import verified_state_fixture


def transcript_fault(compiled, term="'fixed_transcript'"):
    changed = deepcopy(compiled)
    for rule in changed["codegen_units"]:
        for binding in rule.get("let_bindings", []):
            if binding["name"] == "auth_transcript":
                binding["term"] = term
    rerender(changed)
    changed["model_sha256"] = text_sha256(changed["model_spthy"])
    return changed


@pytest.mark.parametrize("kind", ["signature", "mac"])
def test_transcript_construction_is_actually_checked(kind):
    env, plan = verified_state_fixture(kind)
    compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    report = check_event_compilation(validate_requirement_environment(env), plan, compiled)
    assert report["passed"]
    assert [(r["step_id"], r["kind"]) for r in report["checked_crypto_operations"] if r["kind"] == "build_transcript"] == [
        ("AliceResponse", "build_transcript"), ("BobVerify", "build_transcript")]


@pytest.mark.parametrize("term", ["'fixed_transcript'", "<'alice_id', 'bob_id'>", "<'bob_id', 'alice_id', challenge>"])
def test_rehashed_actual_transcript_weakening_is_rejected(term):
    env, plan = verified_state_fixture()
    changed = transcript_fault(compile_semantic_action_plan(plan, env)["compiled_protocol"], term)
    report = check_event_compilation(validate_requirement_environment(env), plan, changed)
    assert not report["passed"]
    assert "event_compilation.crypto_binding" in {v["code"] for v in report["violations"]}


@pytest.mark.parametrize("kind", ["bind_identity", "bind_context"])
def test_staged_binding_must_retain_its_prefix_and_appended_field(kind):
    from unit.test_signature_staged_binding import staged
    candidate = staged()
    env, plan = candidate["augmented_requirement_environment"], candidate["semantic_action_plan"]
    compiled = compile_semantic_action_plan(plan, env)["compiled_protocol"]
    for step in plan["steps"]:
        found = next((op for op in step["operations"] if op["kind"] == kind), None)
        if found:
            break
    rule = next(r for r in compiled["codegen_units"] if r.get("name") == "Step_" + step["step_id"])
    next(b for b in rule["let_bindings"] if b["name"] == found["output_ref"])["term"] = found["transcript_ref"]
    rerender(compiled)
    compiled["model_sha256"] = text_sha256(compiled["model_spthy"])
    report = check_event_compilation(validate_requirement_environment(env), plan, compiled)
    assert not report["passed"]
    assert "event_compilation.crypto_binding" in {v["code"] for v in report["violations"]}


def test_canonical_workflow_rejects_transcript_fault_before_tamarin(tmp_path):
    from sylph_tr.benchmark.semantic_action_pipeline import run_semantic_action_pipeline, SemanticActionPipelineConfig
    env, plan = verified_state_fixture()
    def broken(*args, **kwargs):
        result = compile_semantic_action_plan(*args, **kwargs)
        result["compiled_protocol"] = transcript_fault(result["compiled_protocol"])
        return result
    with patch("sylph_tr.benchmark.semantic_action_pipeline.compile_semantic_action_plan", side_effect=broken):
        result = run_semantic_action_pipeline(run_id="transcript-fault", requirement_environment=env, semantic_action_plan=plan,
            config=SemanticActionPipelineConfig(tamarin="must-not-run-nonexistent", artifact_dir=tmp_path))
    assert result["status"] == "compilation_evidence_rejected"
    assert not result["accepted"]
