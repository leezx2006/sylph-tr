"""The experiment arm must survive CLI submission and frozen-state resume."""

import json
import sys

import pytest

from tools.evaluation import run_signature_operator_canonical_cegis as runner


@pytest.mark.parametrize("disabled", [True, False])
def test_cli_freezes_feedback_arm_and_never_reposts_terminal_case(tmp_path, monkeypatch, disabled):
    # A network boundary double leaves argument parsing, payload construction,
    # persistence, resume checks and report generation real.
    args = ["pilot", "--artifact-dir", str(tmp_path), "--real-cegis-probe"]
    if disabled:
        args.append("--disable-cegis")
    monkeypatch.setattr(sys, "argv", args)
    submitted = []
    def request(method, url, payload=None):
        if method == "POST":
            submitted.append(payload)
        return {
            "workflow_id": "terminal-probe", "state": "rejected",
            "options": {"operator_cegis_enabled": not disabled},
            "semantic_fidelity_passed": False, "executability_proved": True,
            "security_goal_proved": False, "operator_cegis": [
                {"terminal_reason": "operator_cegis_disabled"} if disabled else
                {"blocking_constraint": {"kind": "exclude_candidate_graph"}}
            ],
        }
    monkeypatch.setattr(runner, "_request_json", request)
    assert runner.main() == 1
    assert len(submitted) == 1
    assert submitted[0]["operator_cegis_enabled"] is (not disabled)
    report = json.loads((tmp_path / "REPORT.json").read_text())
    assert report["operator_cegis_enabled"] is (not disabled)
    assert report["counts"]["strict_three_endpoint"] == 0
    if disabled:
        assert report["arm"] == "C_atomic_operator_search_without_cegis"
        assert "probe_assertions" not in report
    assert runner.main() == 1
    assert len(submitted) == 1
    # Changing the arm in an existing directory must fail before any HTTP call.
    opposite_args = args[:-1] if disabled else args + ["--disable-cegis"]
    monkeypatch.setattr(sys, "argv", opposite_args)
    monkeypatch.setattr(runner, "_request_json", lambda *a, **kw: pytest.fail("mixed-arm resume reached network"))
    with pytest.raises(ValueError, match="frozen experiment inputs differ"):
        runner.main()
