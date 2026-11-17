"""The v6 source review carries only unchanged decisions and stays partial."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from sylph_tr.requirements.layer1_gaps import (require_reviewed_source_interpretation,
                                                validate_source_interpretation_review)


ROOT = Path(__file__).resolve().parents[2]
CANDIDATE = ROOT / "tests/fixtures/rfc_v26_totp_source_attribution_candidate_v1"
OLD_REVIEW = ROOT / "tests/fixtures/rfc_v25_totp_partial_source_review_v2"
FIXTURE = ROOT / "tests/fixtures/rfc_v26_totp_partial_source_review_v1"
SCRIPT = ROOT / "tools/evaluation/build_rfc_v26_totp_partial_source_review.py"


def _read(path):
    return json.loads(path.read_text(encoding="utf8"))


def test_v6_review_accepts_only_locally_checked_source_targets(tmp_path):
    out = tmp_path / "v6-review"
    run = subprocess.run([sys.executable, str(SCRIPT), "--output-dir", str(out)],
                         cwd=ROOT, capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    for name in ("handoff.json", "review.json", "report.json"):
        assert _read(out / name) == _read(FIXTURE / name)
    handoff, review, report = (_read(out / name) for name in
                               ("handoff.json", "review.json", "report.json"))
    assert len(report["accepted_targets"]) == 29
    assert report["unapproved_count"] == 145
    assert report["carried_forward_unchanged_targets"] == 18
    assert report["newly_accepted_targets"] == 11
    assessed = validate_source_interpretation_review(handoff, review)
    assert len(assessed["unapproved_targets"]) == 145
    with pytest.raises(ValueError, match="non-accepted"):
        require_reviewed_source_interpretation(handoff, {"source_interpretation_review": review})
    with pytest.raises(ValueError, match="stale"):
        validate_source_interpretation_review(handoff, _read(OLD_REVIEW / "review.json"))
    assert report["runtime_admission_granted"] is False
    assert report["correct_layer1_label_issued"] is False


def test_v6_review_rejects_changed_candidate(tmp_path):
    changed = tmp_path / "changed-candidate"
    shutil.copytree(CANDIDATE, changed)
    path = changed / "proposal.json"
    proposal = _read(path)
    proposal["structure"]["objects"][0]["aliases"].append("forged")
    path.write_text(json.dumps(proposal), encoding="utf8")
    out = tmp_path / "v6-review"
    run = subprocess.run([sys.executable, str(SCRIPT), "--candidate-dir", str(changed),
                          "--output-dir", str(out)], cwd=ROOT, capture_output=True, text=True)
    assert run.returncode != 0
    assert not out.exists()
