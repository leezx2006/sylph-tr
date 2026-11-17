"""The current TOTP task scope must expose newly found missing time inputs."""
import json
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests/fixtures/rfc_v27_totp_scope_probe_v1.json"
REVIEW = ROOT / "tests/fixtures/rfc_v27_totp_partial_source_review_v1"


def build(review=REVIEW):
    from tools.evaluation.build_rfc_v27_totp_scope_probe import build_report

    return build_report(review_dir=review)


def test_rebased_scope_blocks_on_window_inputs_but_tracks_risk_as_supporting():
    report = build()
    assert report == json.loads(FIXTURE.read_text(encoding="utf8"))
    assert report["task_sufficiency"]["status"] == "incomplete"
    blockers = set(report["task_sufficiency"]["blocking_targets"])
    assert "fact_local_check_delay_window/inputs" in blockers
    assert "statement/stmt_023" not in blockers
    assert report["supporting_source_statements"] == ["stmt_023"]
    assert len(blockers) == 8
    assert report["independent_scope_review"] is False
    assert report["correct_layer1_label_issued"] is False
    assert report["runtime_admission_granted"] is False


def test_scope_probe_rejects_modified_partial_review(tmp_path):
    for path in REVIEW.glob("*.json"):
        (tmp_path / path.name).write_bytes(path.read_bytes())
    path = tmp_path / "review.json"
    value = json.loads(path.read_text(encoding="utf8"))
    value["reviewer_id"] = "forged"
    path.write_text(json.dumps(value), encoding="utf8")
    with pytest.raises(ValueError, match="frozen v7 review changed"):
        build(tmp_path)
