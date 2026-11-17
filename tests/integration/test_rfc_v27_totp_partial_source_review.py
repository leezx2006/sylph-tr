"""Versioned carry-forward of only unchanged TOTP source review targets."""
import json
from pathlib import Path

import pytest

from sylph_tr.requirements.layer1_gaps import (require_reviewed_source_interpretation,
                                                validate_source_interpretation_review)


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests/fixtures/rfc_v27_totp_partial_source_review_v1"
CANDIDATE = ROOT / "tests/fixtures/rfc_v27_totp_delay_window_candidate_v1"
PREVIOUS = ROOT / "tests/fixtures/rfc_v26_totp_partial_source_review_v1"


def build(candidate=CANDIDATE, previous=PREVIOUS):
    from tools.evaluation.build_rfc_v27_totp_partial_source_review import build_review

    return build_review(candidate, previous)


def test_new_handoff_keeps_only_unchanged_analyst_decisions_pending_admission():
    handoff, review, report = build()
    assert report["carried_forward_unchanged_targets"] == 29
    assert report["newly_accepted_targets"] == 0
    assert report["unapproved_count"] > 0
    assert report["independent_semantic_review"] is False
    assert report["correct_layer1_label_issued"] is False
    assert report["runtime_admission_granted"] is False
    assert review["layer1_output_sha256"] == handoff["content_sha256"]
    assessed = validate_source_interpretation_review(handoff, review)
    assert len(assessed["unapproved_targets"]) == report["unapproved_count"]
    with pytest.raises(ValueError, match="non-accepted"):
        require_reviewed_source_interpretation(handoff, {"source_interpretation_review": review})
    with pytest.raises(ValueError, match="stale"):
        validate_source_interpretation_review(
            handoff, json.loads((PREVIOUS / "review.json").read_text(encoding="utf8")))
    decisions = [row for key in ("statement_decisions", "object_decisions", "field_decisions", "logic_decisions")
                 for row in review[key]]
    assert sum(row["verdict"] == "accepted" for row in decisions) == 29
    assert next(row for row in review["statement_decisions"] if row["statement_id"] == "stmt_023")["verdict"] == "revision_required"
    assert not any(row["field_id"].startswith("fact_security_delay_window/")
                   for row in review["field_decisions"])


def test_review_fixture_rebuilds_exactly_and_rejects_modified_candidate(tmp_path):
    for name, value in zip(("handoff.json", "review.json", "report.json"), build()):
        assert value == json.loads((FIXTURE / name).read_text(encoding="utf8"))
    for path in CANDIDATE.glob("*.json"):
        (tmp_path / path.name).write_bytes(path.read_bytes())
    proposal_path = tmp_path / "proposal.json"
    proposal = json.loads(proposal_path.read_text(encoding="utf8"))
    proposal["structure"]["statements"][0]["note"] += " changed"
    proposal_path.write_text(json.dumps(proposal), encoding="utf8")
    with pytest.raises(ValueError, match="frozen v7 candidate changed"):
        build(tmp_path)
