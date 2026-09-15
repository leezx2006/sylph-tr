"""Direct LLM workflows must use the same Goal review without forged search provenance."""

import json
from pathlib import Path
import sys

import pytest

from integration.test_signature_common_review_cli import setup_run
from unit.test_signature_common_goal_review import fixture
from tools.evaluation import review_signature_operator_search_pilot as cli


def workflow_source(tmp_path, monkeypatch, change=None):
    source, output = setup_run(tmp_path, monkeypatch)
    goal, candidate = fixture("fixed")
    workflow = {"workflow_kind": "semantic_action", "state": "awaiting_fidelity",
        "options": {"executable_operator_mode": False},
        "input": {"signature_goal": goal,
                  "requirement_environment": candidate["augmented_requirement_environment"]},
        "semantic_action_plan": candidate["semantic_action_plan"]}
    if change == "goal":
        workflow["input"]["signature_goal"] = {**goal, "max_messages": 1}
    elif change == "running":
        workflow["state"] = "running"
    elif change == "missing_plan":
        workflow.pop("semantic_action_plan")
    (source / "REPORT.json").write_text(json.dumps({"records": [{"case_id": "sample"}]}), encoding="utf-8")
    (source / "sample/workflow.json").write_text(json.dumps(workflow), encoding="utf-8")
    # A stale search result must never be used as a fallback for a workflow.
    (source / "sample/synthesis-result.json").write_text('{"forbidden":"stale search candidate"}', encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [*sys.argv, "--source-kind", "workflow"])
    return source, output, workflow


def test_direct_workflow_review_uses_actual_candidate_without_search_composition(tmp_path, monkeypatch):
    source, output, workflow = workflow_source(tmp_path, monkeypatch)
    before = {str(p): p.read_bytes() for p in source.rglob("*") if p.is_file()}
    def pipeline(**kwargs):
        assert kwargs["operator_composition"] is None
        assert kwargs["requirement_environment"] == workflow["input"]["requirement_environment"]
        assert kwargs["semantic_action_plan"] == workflow["semantic_action_plan"]
        assert kwargs["fidelity_evaluator"](None, None) is not None
        return {"status":"verified", "accepted":True, "semantic_fidelity_passed":True,
                "executability_proved":True, "security_goal_proved":True}
    monkeypatch.setattr(cli, "run_semantic_action_pipeline", pipeline)
    assert cli.main() == 0
    report=json.loads((output / "STRICT-REPORT.json").read_text(encoding="utf-8"))
    assert report["source_kind"] == "workflow"
    assert report["counts"]["strict_three_endpoint"] == 1
    manifest=json.loads((output / "STRICT-MANIFEST.json").read_text(encoding="utf-8"))
    assert str(Path("sample/workflow.json")) in manifest["source_inputs"]
    assert str(Path("sample/synthesis-result.json")) not in manifest["source_inputs"]
    assert before == {str(p):p.read_bytes() for p in source.rglob("*") if p.is_file()}


@pytest.mark.parametrize("change,diagnostic", [("goal","goal"),("running","frozen"),("missing_plan","plan")])
def test_workflow_review_refuses_inconsistent_or_unfrozen_source(tmp_path, monkeypatch, change, diagnostic):
    source, output, _ = workflow_source(tmp_path, monkeypatch, change)
    def forbidden(**kwargs):
        raise AssertionError("invalid source must not be signed or proved")
    monkeypatch.setattr(cli, "make_semantic_action_fidelity_evidence", forbidden)
    monkeypatch.setattr(cli, "run_semantic_action_pipeline", forbidden)
    with pytest.raises((ValueError, SystemExit), match=diagnostic):
        cli.main()
    assert not list(output.rglob("signed-fidelity-evidence.json"))
