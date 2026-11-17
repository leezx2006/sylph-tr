"""A real-model TOTP proposal may be revised without rewriting its origin."""
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/evaluation/prepare_rfc_v21_totp_analyst_candidate.py"
ORIGINAL = ROOT / "tests/fixtures/rfc_v21_totp_observed"
SOURCE_VERIFICATION = ORIGINAL / "source-verification.json"


def test_analyst_revision_is_bound_to_original_and_remains_unconfirmed(tmp_path):
    before = (ORIGINAL / "report.json").read_bytes()
    output = tmp_path / "candidate"
    result = subprocess.run([sys.executable, str(SCRIPT), "--observed-dir", str(ORIGINAL),
                             "--source-verification", str(SOURCE_VERIFICATION),
                             "--output-dir", str(output)],
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    report = json.loads((output / "report.json").read_text(encoding="utf8"))
    proposal = json.loads((output / "proposal.json").read_text(encoding="utf8"))
    assert json.loads((output / "request.json").read_text(encoding="utf8")) == json.loads((ORIGINAL / "request.json").read_text(encoding="utf8"))
    assert report["origin"] == "analyst_revision_of_observed_model_proposal"
    assert report["model_calls"] == 0
    assert report["correct_layer1_label_issued"] is False
    assert report["human_confirmation"] is False
    assert report["semantic_fidelity_passed"] is False
    assert report["consistency"]["consistent"] is True
    assert report["base_proposal_sha256"] == "448e4250c8b0a7785f45c502ce0ba2ce5ecf177534cc98eaab34b3b057118a13"
    assert (ORIGINAL / "report.json").read_bytes() == before
    facts = proposal["structure"]["modules"]
    assert all(fact["id"] != "fact_key_time_step" for fact in facts["interaction"]["facts"])
    shared = next(fact for fact in facts["initial_trust"]["facts"] if fact["id"] == "fact_key_shared_secret")
    assert shared["fields"]["knowers"]["status"] == "not_stated"
    assert shared["fields"]["knowers_complete"]["status"] == "not_stated"
    assert next(fact for fact in facts["interaction"]["facts"] if fact["id"] == "fact_message_otp")["fields"]["message"]["value"] == "message_otp_submission"


def test_analyst_revision_refuses_existing_output_dir(tmp_path):
    output = tmp_path / "candidate"
    output.mkdir()
    result = subprocess.run([sys.executable, str(SCRIPT), "--observed-dir", str(ORIGINAL),
                             "--source-verification", str(SOURCE_VERIFICATION),
                             "--output-dir", str(output)],
                            cwd=ROOT, capture_output=True, text=True)
    assert result.returncode != 0
    assert "FileExistsError" in result.stderr
    assert not (output / "report.json").exists()


def test_analyst_revision_refuses_changed_frozen_source_binding(tmp_path):
    observed = tmp_path / "observed"
    observed.mkdir()
    shutil.copyfile(ORIGINAL / "request.json", observed / "request.json")
    report = json.loads((ORIGINAL / "report.json").read_text(encoding="utf8"))
    report["source_sha256"] = "0" * 64
    (observed / "report.json").write_text(json.dumps(report), encoding="utf8")
    output = tmp_path / "candidate"
    result = subprocess.run([sys.executable, str(SCRIPT), "--observed-dir", str(observed),
                             "--source-verification", str(SOURCE_VERIFICATION),
                             "--output-dir", str(output)], cwd=ROOT, capture_output=True, text=True)
    assert result.returncode != 0
    assert "source changed" in result.stderr
    assert not output.exists()


def test_analyst_revision_does_not_write_into_observed_evidence(tmp_path):
    observed = tmp_path / "observed"
    shutil.copytree(ORIGINAL, observed)
    output = observed / "candidate"
    result = subprocess.run([sys.executable, str(SCRIPT), "--observed-dir", str(observed),
                             "--source-verification", str(observed / "source-verification.json"),
                             "--output-dir", str(output)], cwd=ROOT, capture_output=True, text=True)
    assert result.returncode != 0
    assert "observed evidence" in result.stderr
    assert not output.exists()
