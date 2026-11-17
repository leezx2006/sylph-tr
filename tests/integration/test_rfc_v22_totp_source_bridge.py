"""The finer source catalog exposes unmapped parts of broad legacy obligations."""
import json
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests/fixtures/rfc_v22_totp_observed"
BRIDGE = ROOT / "tools/evaluation/compare_rfc_v22_totp_observed_source_obligations.py"


def run_bridge(tmp_path, observed_dir=FIXTURE, readiness=None):
    output = tmp_path / "bridge.json"
    result = subprocess.run([
        sys.executable, str(BRIDGE), "--observed-dir", str(observed_dir),
        "--readiness", str(readiness or FIXTURE / "rfc-task-readiness-v7.json"),
        "--output", str(output),
    ], cwd=ROOT, capture_output=True, text=True)
    return result, output


def test_v22_observed_bridge_exposes_unmapped_slices_without_claiming_semantics(tmp_path):
    result, output = run_bridge(tmp_path)
    assert result.returncode == 0, result.stderr
    report = json.loads(output.read_text(encoding="utf8"))
    assert report == json.loads((FIXTURE / "source-bridge-v1.json").read_text(encoding="utf8"))
    rows = {row["obligation_id"]: row for row in report["obligations"]}
    assert len(rows) == 12
    assert report["location_complete_count"] == 12
    assert report["obligations_with_unmapped_statement_count"] == 2
    assert rows["otp_submission"]["matched_statement_ids"] == ["stmt_007"]
    assert rows["otp_submission"]["linked_fact_ids"] == ["fact_message_otp"]
    assert rows["successful_otp_single_use"]["matched_statement_ids"] == ["stmt_008"]
    assert rows["current_unix_time"]["unmapped_statement_ids"] == ["stmt_012", "stmt_013"]
    assert rows["validation_delay_window"]["unmapped_statement_ids"] == [
        "stmt_015", "stmt_016", "stmt_017", "stmt_018", "stmt_019",
        "stmt_020", "stmt_021", "stmt_024",
    ]
    assert report["candidate_consistency_status"] == "conflict"
    assert report["semantic_fidelity_passed"] is False
    assert report["correct_layer1_label_issued"] is False
    assert report["normal_generation_eligible"] is False
    assert report["second_layer_calls"] == 0


def test_v22_bridge_rebuilds_draft_from_frozen_raw_response(tmp_path):
    import shutil

    copy = tmp_path / "observed"
    shutil.copytree(FIXTURE, copy)
    raw_path = copy / "runtime/model-calls/response.json"
    raw = json.loads(raw_path.read_text(encoding="utf8"))
    proposal = json.loads(raw["choices"][0]["message"]["content"])
    proposal["sections"]["participants"]["text"] = "forged section"
    raw["choices"][0]["message"]["content"] = json.dumps(proposal)
    raw_path.write_text(json.dumps(raw), encoding="utf8")
    result, output = run_bridge(tmp_path, observed_dir=copy)
    assert result.returncode != 0
    assert "reconstruct" in result.stderr or "binding" in result.stderr
    assert not output.exists()


def test_v22_bridge_rejects_changed_readiness(tmp_path):
    readiness = json.loads((FIXTURE / "rfc-task-readiness-v7.json").read_text(encoding="utf8"))
    readiness["tasks"]["totp_validation_core_shared_secret"]["source_candidate"]["source_sha256"] = "0" * 64
    altered = tmp_path / "readiness.json"
    altered.write_text(json.dumps(readiness), encoding="utf8")
    result, output = run_bridge(tmp_path, readiness=altered)
    assert result.returncode != 0
    assert "readiness" in result.stderr
    assert not output.exists()


def test_real_v22_draft_cannot_be_relabelled_reviewed_correct_with_test_only_acceptance():
    from sylph_tr.requirements.requirement_outline import resolve_outline
    from sylph_tr.requirements.layer1_gaps import require_reviewed_source_interpretation
    from unit.test_requirement_gaps import _source_review

    draft = json.loads((FIXTURE / "observed-draft.json").read_text(encoding="utf8"))
    response = {
        "draft_sha256": draft["draft_sha256"], "confirmed": True,
        "sections": {key: {"text": row["text"], "retain_unknown": True}
                     for key, row in draft["sections"].items()},
        "structure_review": {"decisions": [], "supplements": []},
    }
    # This in-memory response is a gate probe, not a real user confirmation.
    source = resolve_outline(draft, response)["generation_input"]["layer1_output"]
    assert source["consistency"]["status"] == "conflict"
    audit = {"source_interpretation_review": _source_review(source)}
    with pytest.raises(ValueError, match="reference.missing@/modules/interaction"):
        require_reviewed_source_interpretation(source, audit)
