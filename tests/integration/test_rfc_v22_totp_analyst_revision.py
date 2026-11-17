"""A separate analyst candidate must preserve the real extraction failure."""
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
FIXTURE = ROOT / "tests/fixtures/rfc_v22_totp_observed"
ARCHIVE = ROOT / "tests/fixtures/rfc_v22_totp_analyst_candidate_v2"
SCRIPT = ROOT / "tools/evaluation/prepare_rfc_v22_totp_analyst_candidate.py"


def run_revision(tmp_path, observed=FIXTURE):
    target = tmp_path / "candidate"
    result = subprocess.run([
        sys.executable, str(SCRIPT), "--observed-dir", str(observed),
        "--source-verification", str(FIXTURE / "source-verification.json"),
        "--output-dir", str(target),
    ], cwd=ROOT, capture_output=True, text=True)
    return result, target


def fact(structure, identity):
    return next(row for module in structure["modules"].values() for rows in module.values()
                for row in rows if row["id"] == identity)


def test_v22_analyst_candidate_repairs_references_without_claiming_source_fidelity(tmp_path):
    response_before = (FIXTURE / "runtime/model-calls/response.json").read_bytes()
    result, target = run_revision(tmp_path)
    assert result.returncode == 0, result.stderr
    report = json.loads((target / "report.json").read_text(encoding="utf8"))
    proposal = json.loads((target / "proposal.json").read_text(encoding="utf8"))
    draft = json.loads((target / "draft.json").read_text(encoding="utf8"))
    assert proposal == json.loads((ARCHIVE / "proposal.json").read_text(encoding="utf8"))
    assert draft == json.loads((ARCHIVE / "draft.json").read_text(encoding="utf8"))
    assert report["status"] == "structural_conflicts_removed_pending_semantic_review"
    assert report["consistency"]["status"] == "needs_review"
    assert not any(row["status"] == "conflict" for row in report["consistency"]["diagnostics"])
    assert report["correct_layer1_label_issued"] is False
    assert report["semantic_fidelity_passed"] is False
    assert report["human_confirmation"] is False
    assert report["model_calls"] == report["second_layer_calls"] == report["prover_calls"] == 0
    assert (FIXTURE / "runtime/model-calls/response.json").read_bytes() == response_before

    structure = proposal["structure"]
    message = fact(structure, "fact_message_otp")
    message_id = message["fields"]["message"]["value"]
    assert message_id in {row["id"] for row in structure["objects"] if row["kind"] == "message"}
    assert not any(row["id"] == "fact_state_otp_validation"
                   for row in structure["modules"]["state_and_threat"]["state_facts"])
    assert "fact_state_otp_validation" not in next(row for row in structure["statements"]
                                                    if row["id"] == "stmt_008")["fact_ids"]
    check = fact(structure, "fact_local_check_otp_reuse")
    assert check["fields"]["predicate"]["value"].startswith("second attempt")
    assert check["fields"]["on_success"]["value"] == "MUST NOT accept"
    assert check["fields"]["on_failure"]["status"] == "not_stated"
    shared = fact(structure, "fact_key_shared_secret")
    assert all(shared["fields"][name]["status"] == "not_stated"
               for name in ("owners", "knowers", "knowers_complete", "uses"))
    assert "or" in shared["fields"]["acquisition"]["value"]
    unique = fact(structure, "fact_key_unique_secret")
    assert unique["fields"]["key_kind"]["value"] == "unique secret per prover"
    assert all(unique["fields"][name]["status"] == "not_stated"
               for name in ("owners", "knowers", "knowers_complete", "uses"))
    assert len([row for row in structure["statements"] if row["status"] == "unmapped"]) == 12
    assert draft["consistency"] == report["consistency"]
    assert {row["target"] for row in report["changes"]} == {
        "object/message_otp_submission", "fact_message_otp/message",
        "fact_state_otp_validation", "fact_local_check_otp_reuse",
        "fact_key_shared_secret", "fact_key_unique_secret",
    }


def test_v22_analyst_candidate_rejects_modified_model_response(tmp_path):
    copy = tmp_path / "observed"
    shutil.copytree(FIXTURE, copy)
    raw_path = copy / "runtime/model-calls/response.json"
    raw = json.loads(raw_path.read_text(encoding="utf8"))
    raw["choices"][0]["message"]["content"] += " "
    raw_path.write_text(json.dumps(raw), encoding="utf8")
    result, target = run_revision(tmp_path, observed=copy)
    assert result.returncode != 0
    assert "response" in result.stderr or "binding" in result.stderr
    assert not target.exists()


def test_v22_analyst_candidate_rejects_modified_source_catalog(tmp_path):
    copy = tmp_path / "observed"
    shutil.copytree(FIXTURE, copy)
    path = copy / "source-catalog.json"
    catalog = json.loads(path.read_text(encoding="utf8"))
    catalog["segments"][0]["text"] += "forged"
    path.write_text(json.dumps(catalog), encoding="utf8")
    result, target = run_revision(tmp_path, observed=copy)
    assert result.returncode != 0
    assert "catalog" in result.stderr or "binding" in result.stderr
    assert not target.exists()
