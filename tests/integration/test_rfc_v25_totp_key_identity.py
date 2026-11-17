"""RFC 6238 R5 constrains the TOTP key per prover, not a second key object."""
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
V4 = ROOT / "tests/fixtures/rfc_v24_totp_semantic_candidate_v1"
V5 = ROOT / "tests/fixtures/rfc_v25_totp_key_identity_candidate_v1"
SCRIPT = ROOT / "tools/evaluation/prepare_rfc_v25_totp_key_identity_candidate.py"


def run(tmp_path, *, base=V4):
    output = tmp_path / "v5"
    result = subprocess.run([sys.executable, str(SCRIPT), "--base-candidate-dir", str(base),
                             "--output-dir", str(output)], cwd=ROOT, text=True, capture_output=True)
    return result, output


def test_r5_reuses_effective_totp_key_object_without_new_key_or_session_rotation(tmp_path):
    result, output = run(tmp_path)
    assert result.returncode == 0, result.stderr
    for name in ("request.json", "proposal.json", "draft.json", "report.json"):
        assert json.loads((output / name).read_text(encoding="utf8")) == json.loads(
            (V5 / name).read_text(encoding="utf8"))
    proposal = json.loads((output / "proposal.json").read_text(encoding="utf8"))
    structure = proposal["structure"]
    ids = {row["id"] for row in structure["objects"]}
    assert "key_shared_secret" in ids
    assert "key_unique_secret" not in ids
    key_facts = structure["modules"]["initial_trust"]["facts"]
    r5 = next(row for row in key_facts if row["id"] == "fact_key_unique_secret")
    assert r5["fields"]["key"]["value"] == "key_shared_secret"
    functions = structure["modules"]["goals"]["functional_facts"]
    uniqueness = next(row for row in functions if row["id"] == "fact_function_unique_secret")
    assert uniqueness["fields"]["data"]["value"] == ["key_shared_secret"]
    relation = next(row for row in structure["relations"] if row["id"] == "rel_prover_unique_secret")
    assert relation["to_id"] == "key_shared_secret"
    assert all("session" not in str(row).lower() for row in (r5, uniqueness, relation))
    assert structure["logic_groups"][0]["operator"] == "at_least_one"
    report = json.loads((output / "report.json").read_text(encoding="utf8"))
    assert report["correct_layer1_label_issued"] is False
    assert report["semantic_fidelity_passed"] is False
    assert report["runtime_admission_granted"] is False


def test_r5_revision_refuses_changed_base_source(tmp_path):
    changed = tmp_path / "changed-base"
    shutil.copytree(V4, changed)
    path = changed / "request.json"
    data = json.loads(path.read_text(encoding="utf8"))
    data["natural_language"] += "\nA forged key-rotation requirement."
    path.write_text(json.dumps(data), encoding="utf8")
    result, output = run(tmp_path, base=changed)
    assert result.returncode != 0
    assert not output.exists()
