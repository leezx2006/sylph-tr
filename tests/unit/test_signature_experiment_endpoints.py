"""Reject contradictory success summaries and unacknowledged experiment arms."""

import sys

import pytest

from tools.evaluation.run_signature_operator_fixed_baseline import _summarize_pipeline
from tools.evaluation import run_signature_operator_canonical_cegis as runner


@pytest.mark.parametrize("field,value", [
    ("semantic_fidelity_passed", False), ("executability_proved", False),
    ("security_goal_proved", None), ("security_goal_proved", "true"),
    ("status", "timeout"), ("status", "tool_error"), ("accepted", False),
])
def test_fixed_arm_rejects_contradictory_acceptance(field, value):
    result = {"status": "verified", "accepted": True,
              "semantic_fidelity_passed": True, "executability_proved": True,
              "security_goal_proved": True}
    # A legacy positive must not implicitly authorize the current endpoint.
    assert _summarize_pipeline("case", result)["strict_three_endpoint"] is False
    result["unified_verdict"] = {
        "schema_version": "sylph-tr.strict-verdict/1.0", "status": "accepted", "accepted": True,
        "proof_status": "verified", "semantic_fidelity_passed": True,
        "executability_proved": True, "security_goal_proved": True,
    }
    result["strict_acceptance"] = {
        "schema_version": "sylph-tr.strict-verdict/1.0", "status": "accepted", "passed": True,
    }
    assert _summarize_pipeline("case", result)["strict_three_endpoint"] is True
    result[field] = value
    assert _summarize_pipeline("case", result)["strict_three_endpoint"] is False


@pytest.mark.parametrize("options,history", [
    ({}, []), ({"operator_cegis_enabled": True}, []),
    ({"operator_cegis_enabled": "false"}, []),
    ({"operator_cegis_enabled": False}, [{"blocking_constraint": {"kind": "exclude_candidate_graph"}}]),
    ({"operator_cegis_enabled": False}, [{"round_index": 0}, {"round_index": 1}]),
])
def test_c_arm_refuses_backend_that_ignored_or_violated_feedback_flag(tmp_path, monkeypatch, options, history):
    monkeypatch.setattr(sys, "argv", ["pilot", "--artifact-dir", str(tmp_path),
                                      "--real-cegis-probe", "--disable-cegis"])
    # Only HTTP is replaced; actual CLI submission, persistence and gating run.
    monkeypatch.setattr(runner, "_request_json", lambda *a, **kw: {
        "workflow_id": "wrong-arm", "state": "rejected", "options": options,
        "operator_cegis": history,
    })
    with pytest.raises(ValueError, match="feedback"):
        runner.main()
    assert not (tmp_path / "REPORT.json").exists()
    assert (tmp_path / "experiment-state.json").exists()
