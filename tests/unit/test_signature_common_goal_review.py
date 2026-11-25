from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.generation.signature_fixed_goal_baseline import compose_signature_goal_fixed_baseline
from sylph_tr.generation.signature_operator_search import synthesize_signature_operator_graph


def fixture(method, index=2):
    goals = json.loads((Path(__file__).resolve().parents[2] / "configs/signature-goal-v3-positive-20260904.json").read_text(encoding="utf-8"))["cases"]
    # These are new unit-test candidates, not a replay of the frozen 20260904
    # experiment. Select registration cardinality explicitly; never mutate or
    # silently upgrade the historical input file.
    goal = deepcopy(goals[index]["signature_goal"])
    goal['key_initialization'] = 'repeatable'
    candidate = (compose_signature_goal_fixed_baseline(goal) if method == "fixed" else
                 synthesize_signature_operator_graph(goal, synthesis_constraints={
                     "transcript_construction_order": ["staged"], "public_key_mode": "derived_pinned"}))
    assert candidate["supported"]
    return goal, candidate


def review(goal, candidate):
    from sylph_tr.benchmark.signature_common_goal_review import review_signature_goal_candidate
    return review_signature_goal_candidate(signature_goal=goal,
        requirement_environment=candidate["augmented_requirement_environment"],
        semantic_action_plan=candidate["semantic_action_plan"], evaluator="test-common")


@pytest.mark.parametrize("method", ["fixed", "search"])
@pytest.mark.parametrize("index", range(5))
def test_common_goal_review_accepts_both_methods_without_method_metadata(method, index):
    goal, candidate = fixture(method, index)
    result = review(goal, candidate)
    assert result["passed"] is True, result["violations"]
    assert result["binding"] is not None
    assert result["evidence"]["natural_language_reviewed"] is False
    assert result["evidence"]["search_witness_used_for_scoring"] is False


@pytest.mark.parametrize("method", ["fixed", "search"])
@pytest.mark.parametrize("fault", ["anonymous", "early_commit_requirement", "unavailable_input",
    "missing_key", "drop_agreement_field", "wrong_input_owner", "over_budget", "reuse_state",
    "missing_commit", "wrong_local_tree"])
def test_same_fidelity_fault_is_rejected_for_both_methods(method, fault):
    goal, candidate = fixture(method)
    env = candidate["augmented_requirement_environment"]
    plan = candidate["semantic_action_plan"]
    if fault == "anonymous":
        goal["anonymity_required"] = True
    elif fault == "early_commit_requirement":
        goal["commit_order"] = "before_verification"
    elif fault == "unavailable_input":
        goal["unavailable_verifier_fields"] = ["sessionLabel"]
    elif fault == "missing_key":
        goal["signing_key_available"] = False
    elif fault == "drop_agreement_field":
        for e in env["events"]:
            e["arguments"].remove("sessionLabel")
    elif fault == "wrong_input_owner":
        goal["inputs"][0]["source_role"] = goal["signer"]
    elif fault == "over_budget":
        goal["max_messages"] = 1
    elif fault == "reuse_state":
        env["states"][0]["persistent"] = True
    elif fault == "missing_commit":
        for step in plan["steps"]:
            step["operations"] = [op for op in step["operations"] if op["kind"] != "emit_commit"]
    else:
        local = next(op["message_ref"] for s in plan["steps"] for op in s["operations"] if op["kind"] == "verify_registered_signature")
        env["semantic_relations"]["transcripts"][local].reverse()
    result = review(goal, candidate)
    assert result["passed"] is False
    assert result["binding"] is None


def test_common_review_cannot_use_generation_or_search_as_a_reference(monkeypatch):
    goal, candidate = fixture("fixed")
    from sylph_tr.generation import signature_goal_search as search
    def forbidden(*args, **kwargs):
        raise AssertionError("review must not derive expected protocol with generator")
    monkeypatch.setattr(search, "_goal_environment", forbidden)
    monkeypatch.setattr(search, "synthesize_signature_goal", forbidden)
    result = review(goal, candidate)
    assert result["passed"] is True


@pytest.mark.parametrize("method", ["fixed", "search"])
@pytest.mark.parametrize("verify_received", [True, False])
@pytest.mark.parametrize("swap_equality", [True, False])
def test_common_review_accepts_same_rule_equality_substitution(method, verify_received, swap_equality):
    goal, candidate = fixture(method, 0)
    ops = [op for step in candidate["semantic_action_plan"]["steps"] for op in step["operations"]]
    verify = next(op for op in ops if op["kind"] == "verify_registered_signature")
    compare = next(op for op in ops if op["kind"] == "compare_bound_field")
    if verify_received:
        verify["message_ref"] = "HostSignatureTranscript"
    if swap_equality:
        compare["left_ref"], compare["right_ref"] = compare["right_ref"], compare["left_ref"]
    result = review(goal, candidate)
    assert result["passed"] is True, result["violations"]
    assert result["checks"]["cryptographic_bindings_preserved"] is True


@pytest.mark.parametrize("fault", ["self_comparison", "missing_comparison", "late_comparison"])
def test_received_transcript_verification_requires_prior_local_equality(fault):
    goal, candidate = fixture("fixed", 0)
    step = next(s for s in candidate["semantic_action_plan"]["steps"]
                if any(o["kind"] == "verify_registered_signature" for o in s["operations"]))
    ops=step["operations"]
    verify=next(o for o in ops if o["kind"] == "verify_registered_signature")
    verify["message_ref"]="HostSignatureTranscript"
    compare=next(o for o in ops if o["kind"] == "compare_bound_field")
    if fault == "self_comparison":
        compare["left_ref"] = compare["right_ref"] = "HostSignatureTranscript"
    elif fault == "missing_comparison":
        ops.remove(compare)
    else:
        ops.remove(compare)
        ops.insert(ops.index(verify)+1, compare)
    result=review(goal,candidate)
    assert result["passed"] is False
    assert result["binding"] is None
