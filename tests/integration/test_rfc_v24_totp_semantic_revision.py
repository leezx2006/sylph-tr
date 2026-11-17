"""A source-checked analyst revision must not erase the frozen v2/v3 evidence."""
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
V3 = ROOT / "tests/fixtures/rfc_v23_totp_logic_candidate_v1"
V4 = ROOT / "tests/fixtures/rfc_v24_totp_semantic_candidate_v1"
SCRIPT = ROOT / "tools/evaluation/prepare_rfc_v24_totp_semantic_candidate.py"


def run(tmp_path, *, base=V3):
    output = tmp_path / "v4"
    result = subprocess.run([sys.executable, str(SCRIPT), "--base-candidate-dir", str(base),
                             "--output-dir", str(output)], cwd=ROOT, text=True, capture_output=True)
    return result, output


def test_v4_separates_transformation_knowledge_from_shared_secret(tmp_path):
    result, output = run(tmp_path)
    assert result.returncode == 0, result.stderr
    for name in ("request.json", "proposal.json", "draft.json", "report.json"):
        assert json.loads((output / name).read_text(encoding="utf8")) == json.loads(
            (V4 / name).read_text(encoding="utf8"))
    proposal = json.loads((output / "proposal.json").read_text(encoding="utf8"))
    structure = proposal["structure"]
    shared = next(row for row in structure["objects"] if row["id"] == "key_shared_secret")
    knowledge = next(row for row in structure["objects"] if row["id"] == "data_secret_transformation_knowledge")
    assert "secret transformation" not in shared["aliases"]
    assert knowledge["kind"] == "data"
    alternatives = structure["logic_groups"][0]["alternatives"]
    assert "data_secret_transformation_knowledge" not in alternatives[0]["object_ids"]
    assert "data_secret_transformation_knowledge" in alternatives[1]["object_ids"]
    report = json.loads((output / "report.json").read_text(encoding="utf8"))
    assert report["base_proposal_sha256"] == json.loads((V3 / "report.json").read_text(
        encoding="utf8"))["proposal_sha256"]
    assert report["semantic_fidelity_passed"] is False
    assert report["correct_layer1_label_issued"] is False
    assert report["model_calls"] == report["second_layer_calls"] == report["prover_calls"] == 0


def test_v4_refuses_mutated_v3_input(tmp_path):
    changed = tmp_path / "changed-v3"
    shutil.copytree(V3, changed)
    path = changed / "proposal.json"
    data = json.loads(path.read_text(encoding="utf8"))
    data["structure"]["objects"][0]["name"] += " forged"
    path.write_text(json.dumps(data), encoding="utf8")
    result, output = run(tmp_path, base=changed)
    assert result.returncode != 0
    assert not output.exists()


def test_v4_refuses_changed_source_even_if_proposal_is_unchanged(tmp_path):
    changed = tmp_path / "changed-source"
    shutil.copytree(V3, changed)
    path = changed / "request.json"
    data = json.loads(path.read_text(encoding="utf8"))
    data["natural_language"] += "\nAn uncited extra deployment requirement."
    path.write_text(json.dumps(data), encoding="utf8")
    result, output = run(tmp_path, base=changed)
    assert result.returncode != 0
    assert not output.exists()


def test_v4_refuses_mutated_v3_draft_with_old_hash_label(tmp_path):
    changed = tmp_path / "changed-draft"
    shutil.copytree(V3, changed)
    path = changed / "draft.json"
    data = json.loads(path.read_text(encoding="utf8"))
    data["sections"]["participants"]["text"] += " forged"
    path.write_text(json.dumps(data), encoding="utf8")
    result, output = run(tmp_path, base=changed)
    assert result.returncode != 0
    assert not output.exists()


def test_v4_refuses_mutated_v3_report(tmp_path):
    changed = tmp_path / "changed-report"
    shutil.copytree(V3, changed)
    path = changed / "report.json"
    data = json.loads(path.read_text(encoding="utf8"))
    data["original_response_sha256"] = "0" * 64
    path.write_text(json.dumps(data), encoding="utf8")
    result, output = run(tmp_path, base=changed)
    assert result.returncode != 0
    assert not output.exists()
