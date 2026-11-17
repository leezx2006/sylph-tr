"""Source-location matching cannot certify an observed TOTP proposal."""
import json
from pathlib import Path
import subprocess
import sys

from sylph_tr.hashing import canonical_sha256


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests/fixtures/rfc_v21_totp_observed"
REVISION = ROOT / "tools/evaluation/prepare_rfc_v21_totp_analyst_candidate.py"
BRIDGE = ROOT / "tools/evaluation/compare_observed_totp_source_obligations.py"


def run_revision(path):
    result = subprocess.run([sys.executable, str(REVISION), "--observed-dir", str(FIXTURE),
                             "--source-verification", str(FIXTURE / "source-verification.json"),
                             "--output-dir", str(path)], cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_obligation_bridge_marks_location_matches_as_review_only(tmp_path):
    candidate = tmp_path / "candidate"
    run_revision(candidate)
    output = tmp_path / "bridge.json"
    result = subprocess.run([sys.executable, str(BRIDGE), "--candidate-dir", str(candidate),
                             "--readiness", str(FIXTURE / "rfc-task-readiness-v7.json"),
                             "--output", str(output)], cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    report = json.loads(output.read_text(encoding="utf8"))
    rows = {row["obligation_id"]: row for row in report["obligations"]}
    assert len(rows) == 12
    assert rows["successful_otp_single_use"]["candidate_statement_ids"] == ["stmt_one_time_use"]
    assert rows["provisioned_parameters"]["location_status"] == "ambiguous_location"
    assert rows["otp_submission"]["match_authority"] == "source_location_only_not_semantic_correspondence"
    assert "fact_message_otp" in rows["otp_submission"]["location_fact_ids_not_linked_by_matched_statements"]
    assert "stmt_default_time_step" in report["unmapped_candidate_statement_ids"]
    assert report["normal_generation_eligible"] is False
    assert report["correct_layer1_label_issued"] is False
    assert report["semantic_fidelity_passed"] is False
    assert report["second_layer_calls"] == 0


def test_obligation_bridge_rejects_modified_readiness(tmp_path):
    candidate = tmp_path / "candidate"
    run_revision(candidate)
    readiness = json.loads((FIXTURE / "rfc-task-readiness-v7.json").read_text(encoding="utf8"))
    readiness["tasks"]["totp_validation_core_shared_secret"]["source_candidate"]["source_sha256"] = "0" * 64
    altered = tmp_path / "readiness.json"
    altered.write_text(json.dumps(readiness), encoding="utf8")
    output = tmp_path / "bridge.json"
    result = subprocess.run([sys.executable, str(BRIDGE), "--candidate-dir", str(candidate),
                             "--readiness", str(altered), "--output", str(output)],
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode != 0
    assert "readiness" in result.stderr
    assert not output.exists()


def test_obligation_bridge_rebuilds_draft_from_source_and_proposal(tmp_path):
    candidate = tmp_path / "candidate"
    run_revision(candidate)
    draft_path = candidate / "draft.json"
    draft = json.loads(draft_path.read_text(encoding="utf8"))
    draft["sections"]["participants"]["text"] = "forged section"
    draft["draft_sha256"] = canonical_sha256({key: value for key, value in draft.items() if key != "draft_sha256"})
    draft_path.write_text(json.dumps(draft), encoding="utf8")
    report_path = candidate / "report.json"
    report = json.loads(report_path.read_text(encoding="utf8"))
    report["draft_sha256"] = draft["draft_sha256"]
    report_path.write_text(json.dumps(report), encoding="utf8")
    output = tmp_path / "bridge.json"
    result = subprocess.run([sys.executable, str(BRIDGE), "--candidate-dir", str(candidate),
                             "--readiness", str(FIXTURE / "rfc-task-readiness-v7.json"),
                             "--output", str(output)], cwd=ROOT, capture_output=True, text=True)
    assert result.returncode != 0
    assert "reconstruct" in result.stderr
    assert not output.exists()
