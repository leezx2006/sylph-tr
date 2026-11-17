"""Reviewed source sentences can remain unmapped without becoming modeled facts."""
import json
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

from sylph_tr.requirements.layer1_gaps import (require_reviewed_source_interpretation,
                                                validate_source_interpretation_review)


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / "tests/fixtures/rfc_v25_totp_partial_source_review_v1"
FIXTURE = ROOT / "tests/fixtures/rfc_v25_totp_partial_source_review_v2"
SCRIPT = ROOT / "tools/evaluation/extend_rfc_v25_totp_unmapped_statement_review.py"
IDS = {"stmt_006", "stmt_012", "stmt_013", "stmt_015", "stmt_016", "stmt_017",
       "stmt_018", "stmt_019", "stmt_020", "stmt_021", "stmt_024", "stmt_026"}


def run(tmp_path, *, base=BASE):
    output = tmp_path / "review-v2"
    result = subprocess.run([sys.executable, str(SCRIPT), "--base-review-dir", str(base),
                             "--output-dir", str(output)], cwd=ROOT, text=True, capture_output=True)
    return result, output


def test_v2_review_accepts_source_interpretation_but_preserves_unmapped_status(tmp_path):
    result, output = run(tmp_path)
    assert result.returncode == 0, result.stderr
    for name in ("handoff.json", "review.json", "report.json"):
        assert json.loads((output / name).read_text(encoding="utf8")) == json.loads(
            (FIXTURE / name).read_text(encoding="utf8"))
    handoff = json.loads((output / "handoff.json").read_text(encoding="utf8"))
    review = json.loads((output / "review.json").read_text(encoding="utf8"))
    report = json.loads((output / "report.json").read_text(encoding="utf8"))
    statements = {row["id"]: row for row in handoff["structure"]["statements"]}
    assert all(statements[identity]["status"] == "unmapped"
               and statements[identity]["fact_ids"] == [] for identity in IDS)
    approved = {row["statement_id"] for row in review["statement_decisions"]
                if row["verdict"] == "accepted"}
    assert IDS | {"stmt_001"} == approved
    assessed = validate_source_interpretation_review(handoff, review)
    assert report["unapproved_count"] == len(assessed["unapproved_targets"]) == 156
    assert report["correct_layer1_label_issued"] is False
    with pytest.raises(ValueError, match="non-accepted"):
        require_reviewed_source_interpretation(handoff, {"source_interpretation_review": review})


def test_v2_review_refuses_mutated_base_record(tmp_path):
    changed = tmp_path / "changed-base"
    shutil.copytree(BASE, changed)
    path = changed / "review.json"
    review = json.loads(path.read_text(encoding="utf8"))
    review["logic_decisions"][0]["rationale"] += " forged"
    path.write_text(json.dumps(review), encoding="utf8")
    result, output = run(tmp_path, base=changed)
    assert result.returncode != 0
    assert not output.exists()
