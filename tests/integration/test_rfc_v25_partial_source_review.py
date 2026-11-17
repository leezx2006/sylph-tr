"""A real-source partial review stays machine-readable and cannot grant admission."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from sylph_tr.requirements.layer1_gaps import (require_reviewed_source_interpretation,
                                                validate_source_interpretation_review)


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "tests/fixtures/rfc_v25_totp_key_identity_candidate_v1"
FIXTURE = ROOT / "tests/fixtures/rfc_v25_totp_partial_source_review_v1"
SCRIPT = ROOT / "tools/evaluation/build_rfc_v25_totp_partial_source_review.py"


def run(tmp_path, *, base=BASE):
    output = tmp_path / "partial-review"
    result = subprocess.run([sys.executable, str(SCRIPT), "--candidate-dir", str(base),
                             "--output-dir", str(output)], cwd=ROOT, text=True, capture_output=True)
    return result, output


def test_partial_r2_review_is_bound_and_rejects_correct_input_label(tmp_path):
    result, output = run(tmp_path)
    assert result.returncode == 0, result.stderr
    for name in ("handoff.json", "review.json", "report.json"):
        assert json.loads((output / name).read_text(encoding="utf8")) == json.loads(
            (FIXTURE / name).read_text(encoding="utf8"))
    handoff = json.loads((output / "handoff.json").read_text(encoding="utf8"))
    review = json.loads((output / "review.json").read_text(encoding="utf8"))
    report = json.loads((output / "report.json").read_text(encoding="utf8"))
    assessed = validate_source_interpretation_review(handoff, review)
    assert assessed["unapproved_targets"]
    assert report["unapproved_count"] == len(assessed["unapproved_targets"])
    assert next(row for row in review["logic_decisions"] if row["logic_id"] ==
                "logic_r2_secret_acquisition")["verdict"] == "accepted"
    assert next(row for row in review["field_decisions"] if row["field_id"] ==
                "fact_key_unique_secret/key")["verdict"] == "revision_required"
    assert report["independent_semantic_review"] is False
    assert report["correct_layer1_label_issued"] is False
    with pytest.raises(ValueError, match="non-accepted"):
        require_reviewed_source_interpretation(handoff, {"source_interpretation_review": review})


def test_partial_review_refuses_changed_source_candidate(tmp_path):
    changed = tmp_path / "changed-candidate"
    shutil.copytree(BASE, changed)
    path = changed / "proposal.json"
    proposal = json.loads(path.read_text(encoding="utf8"))
    proposal["structure"]["logic_groups"][0]["alternatives"][1]["text"] += " forged"
    path.write_text(json.dumps(proposal), encoding="utf8")
    result, output = run(tmp_path, base=changed)
    assert result.returncode != 0
    assert not output.exists()
