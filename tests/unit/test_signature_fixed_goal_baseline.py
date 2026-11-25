from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.generation import signature_goal_search
from sylph_tr.generation import signature_operator_search
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256


def cases():
    rows = json.loads((Path(__file__).resolve().parents[2] / "configs/signature-goal-v3-positive-20260904.json").read_text(encoding="utf-8"))["cases"]
    # Current baseline tests declare registration explicitly. The frozen
    # historical experiment configuration is preserved and is not rerun here.
    for row in rows:
        row['signature_goal']['key_initialization'] = 'repeatable'
    return rows


def compose(goal):
    from sylph_tr.generation.signature_fixed_goal_baseline import compose_signature_goal_fixed_baseline
    return compose_signature_goal_fixed_baseline(goal)


@pytest.mark.parametrize("index,rounds", [(0, 2), (2, 2), (3, 3)])
def test_fixed_goal_baseline_uses_no_search_or_target_topology(index, rounds, monkeypatch):
    def forbidden(*args, **kwargs):
        raise AssertionError("fixed baseline must not use a searched solution")
    monkeypatch.setattr(signature_goal_search, "synthesize_signature_goal", forbidden)
    monkeypatch.setattr(signature_goal_search, "search_knowledge_transfers", forbidden)
    monkeypatch.setattr(signature_operator_search, "synthesize_signature_operator_graph", forbidden)
    goal = cases()[index]["signature_goal"]
    original = deepcopy(goal)
    result = compose(goal)
    assert result["supported"] is True, result.get("diagnostics")
    assert goal == original
    assert result["signature_goal"] == original
    assert result["baseline"]["public_goal_sha256"] == canonical_sha256(goal)
    assert result["baseline"]["target_topology_supplied"] is False
    assert result["baseline"]["method"] == "fixed_vertical_slice_goal_adapter"
    assert result["proof_authority"] == "none"
    assert "search" not in result
    environment = result["augmented_requirement_environment"]
    assert len(environment["messages"]) == rounds
    assert environment["security_goals"] == result["goal_requirement_environment"]["security_goals"]
    projection = compile_semantic_action_plan(result["semantic_action_plan"], environment)
    assert projection["compiled_protocol"]["local_derivability"]["passed"]


@pytest.mark.parametrize("index", [1, 4])
def test_fixed_baseline_carries_prechallenge_values_without_rebinding_them(index):
    goal = cases()[index]["signature_goal"]
    original = deepcopy(goal)
    result = compose(goal)
    assert result["supported"] is True, result.get("diagnostics")
    environment = result["augmented_requirement_environment"]
    response = next(message for message in environment["messages"] if message["sender"] == goal["signer"]
                    and "HostSignatureEvidence" in message["fields"])
    pending = next(state for state in environment["states"] if state["owner"] == goal["verifier"])
    for ref in goal["before_challenge"]:
        assert ref in pending["fields"]
        assert ref not in response["fields"]
    projection = compile_semantic_action_plan(result["semantic_action_plan"], environment)
    assert projection["compiled_protocol"]["local_derivability"]["passed"] is True
    assert environment["security_goals"] == result["goal_requirement_environment"]["security_goals"]
    assert result["proof_authority"] == "none"
    assert goal == original


def test_historical_goal_without_registration_policy_requires_clarification():
    goal = cases()[0]["signature_goal"]
    goal.pop("key_initialization")
    result = compose(goal)
    assert result["supported"] is False
    assert "needs_clarification" in result["diagnostics"][0]["message"]
    assert "semantic_action_plan" not in result


@pytest.mark.parametrize("change", [{"commit_order": "before_verification"}, {"freshness_allowed": False},
    {"unavailable_verifier_fields": ["requestedScope"]}, {"signing_key_available": False},
    {"anonymity_required": True}, {"injective": False}, {"max_messages": 1}])
def test_fixed_goal_baseline_does_not_rewrite_unsupported_requirements(change):
    goal = cases()[1]["signature_goal"]
    goal.update(change)
    original = deepcopy(goal)
    result = compose(goal)
    assert result["supported"] is False
    assert result["decision"] == "unsupported"
    assert "semantic_action_plan" not in result
    assert goal == original


def test_fixed_goal_baseline_is_not_a_protocol_name_lookup():
    goal = cases()[2]["signature_goal"]
    goal["protocol_id"] = "PreviouslyUnseenExperiment"
    goal["signer"], goal["verifier"] = "SignerZZ", "VerifierZZ"
    for row in goal["inputs"]:
        row["source_role"] = "VerifierZZ"
        row["value_id"] += "ZZ"
    goal["agreement_fields"] = [row["value_id"] for row in goal["inputs"]]
    result = compose(goal)
    assert result["supported"] is True, result.get("diagnostics")
    assert result["semantic_action_plan"]["protocol_id"] == "PreviouslyUnseenExperiment"
    assert {s["role"] for s in result["semantic_action_plan"]["steps"]} == {"SignerZZ", "VerifierZZ"}


def test_fixed_runner_accepts_public_goals_without_search_or_false_fidelity(tmp_path, monkeypatch):
    import sys
    from tools.evaluation import run_signature_operator_fixed_baseline as runner
    dataset = tmp_path / "goals.json"
    dataset.write_text(json.dumps({"cases": [cases()[0]]}), encoding="utf-8")
    output = tmp_path / "run"
    monkeypatch.setattr(sys, "argv", ["runner", "--signature-goals", str(dataset),
                                      "--artifact-dir", str(output), "--tamarin", sys.executable])
    def pipeline(**kwargs):
        # Only the expensive verification boundary is replaced. The actual
        # public Goal adapter, composition and compiler are exercised.
        assert kwargs["operator_composition"]["baseline"]["target_topology_supplied"] is False
        compile_semantic_action_plan(kwargs["semantic_action_plan"], kwargs["requirement_environment"])
        return {"status": "semantic_fidelity_required", "accepted": False,
                "semantic_fidelity_passed": False, "executability_proved": True,
                "security_goal_proved": True, "rule_seal_report": {"passed": True}}
    monkeypatch.setattr(runner, "run_semantic_action_pipeline", pipeline)
    assert runner.main() == 0
    report = json.loads((output / "REPORT.json").read_text(encoding="utf-8"))
    assert report["public_input_scope"] == "signature_goal_only"
    assert report["counts"]["strict_three_endpoint"] == 0
    assert report["cases"][0]["public_goal_sha256"] == canonical_sha256(cases()[0]["signature_goal"])
    assert json.loads((output / "possession/public-signature-goal.json").read_text(encoding="utf-8")) == cases()[0]["signature_goal"]
    assert not (output / "possession/public-requirement-environment.json").exists()
    with pytest.raises(ValueError, match="exist"):
        runner.main()
