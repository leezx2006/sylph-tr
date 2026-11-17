"""The real-response analyst candidate gets a complete blank review inventory."""
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
OBSERVED = ROOT / "tests/fixtures/rfc_v22_totp_observed"
CANDIDATE = ROOT / "tests/fixtures/rfc_v22_totp_analyst_candidate_v2"
SCRIPT = ROOT / "tools/evaluation/build_rfc_v22_totp_review_packet.py"
FROZEN_PACKET = ROOT / "tests/fixtures/rfc_v22_totp_review_packet_v1.json"


def run_packet(tmp_path, *, candidate=CANDIDATE, observed=OBSERVED):
    output = tmp_path / "packet.json"
    result = subprocess.run([
        sys.executable, str(SCRIPT), "--candidate-dir", str(candidate),
        "--observed-dir", str(observed),
        "--readiness", str(OBSERVED / "rfc-task-readiness-v7.json"),
        "--output", str(output),
    ], cwd=ROOT, capture_output=True, text=True)
    return result, output


def test_review_packet_enumerates_every_source_item_with_blank_decisions(tmp_path):
    result, output = run_packet(tmp_path)
    assert result.returncode == 0, result.stderr
    packet = json.loads(output.read_text(encoding="utf8"))
    assert packet == json.loads(FROZEN_PACKET.read_text(encoding="utf8"))
    assert packet["schema_version"] == "sylph-tr.rfc-v22-totp-review-packet/1.0"
    assert packet["origin"] == "analyst_revision_of_observed_model_proposal"
    assert packet["independent_semantic_review"] is False
    assert packet["reviewed_correct_label_issued"] is False
    assert packet["runtime_admission_granted"] is False
    assert packet["model_calls"] == packet["second_layer_calls"] == packet["prover_calls"] == 0
    assert len(packet["objects"]) == 10
    assert len(packet["facts"]) == 22
    assert sum(len(row["field_reviews"]) for row in packet["facts"]) == 137
    assert len(packet["statements"]) == 26
    assert len(packet["relations"]) == 7
    assert len(packet["task_obligations"]) == 12
    assert all(row["task_scope_review"] == {"disposition": None, "rationale": None}
               for row in packet["task_obligations"])
    assert all(row["interpretation_review"] == {"verdict": None, "rationale": None}
               and row["task_scope_review"] == {"disposition": None, "rationale": None}
               for row in packet["statements"])
    assert all(row["semantic_review"] == {"verdict": None, "rationale": None}
               and row["task_scope_review"] == {"disposition": None, "rationale": None}
               for row in packet["relations"])
    assert all(field["interpretation_review"] == {"verdict": None, "rationale": None}
               for row in packet["facts"] for field in row["field_reviews"])
    assert all(row["interpretation_review"] == {"verdict": None, "rationale": None}
               for row in packet["objects"])
    assert all(row["review"] == {"decision": None, "rationale": None}
               for row in packet["risk_questions"])
    by_statement = {row["id"]: row for row in packet["statements"]}
    assert by_statement["stmt_007"]["fact_ids"] == ["fact_message_otp"]
    assert "fact_state_otp_validation" not in by_statement["stmt_008"]["fact_ids"]
    assert len([row for row in packet["statements"] if row["source_status"] == "unmapped"]) == 12
    assert any(row["id"] == "r2_alternative_not_typed" for row in packet["risk_questions"])
    assert packet["source_location_complete_count"] == 12
    assert packet["obligations_with_unmapped_statement_count"] == 2
    single_use = next(row for row in packet["task_obligations"]
                      if row["obligation_id"] == "successful_otp_single_use")
    assert "fact_state_otp_validation" in single_use["observed_original_linked_fact_ids"]
    assert "fact_state_otp_validation" not in single_use["current_candidate_linked_fact_ids"]
    assert single_use["location_match_authority"] == "source_location_only_not_semantic_correspondence"


def test_review_packet_refuses_modified_candidate_proposal(tmp_path):
    copy = tmp_path / "candidate"
    shutil.copytree(CANDIDATE, copy)
    proposal_path = copy / "proposal.json"
    proposal = json.loads(proposal_path.read_text(encoding="utf8"))
    proposal["structure"]["statements"][0]["note"] += " forged"
    proposal_path.write_text(json.dumps(proposal), encoding="utf8")
    result, output = run_packet(tmp_path, candidate=copy)
    assert result.returncode != 0
    assert "candidate" in result.stderr or "binding" in result.stderr
    assert not output.exists()


def test_review_packet_refuses_modified_raw_response(tmp_path):
    copy = tmp_path / "observed"
    shutil.copytree(OBSERVED, copy)
    response_path = copy / "runtime/model-calls/response.json"
    raw = json.loads(response_path.read_text(encoding="utf8"))
    raw["choices"][0]["message"]["content"] += " "
    response_path.write_text(json.dumps(raw), encoding="utf8")
    result, output = run_packet(tmp_path, observed=copy)
    assert result.returncode != 0
    assert "reconstruct" in result.stderr or "binding" in result.stderr
    assert not output.exists()
