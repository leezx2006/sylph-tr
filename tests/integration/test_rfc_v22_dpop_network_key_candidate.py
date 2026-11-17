"""A received proof JWK must not remain an initial-trust fact."""
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
V1 = ROOT / "tests/fixtures/rfc_v21_dpop_analyst_candidate_v1"
V2 = ROOT / "tests/fixtures/rfc_v22_dpop_network_key_candidate_v1"
SCRIPT = ROOT / "tools/evaluation/prepare_rfc_v22_dpop_network_key_candidate.py"


def run(tmp_path, base=V1):
    output = tmp_path / "v2"
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--base-candidate-dir", str(base),
         "--output-dir", str(output)],
        cwd=ROOT, text=True, capture_output=True,
    )
    return result, output


def test_received_public_key_is_network_sourced_in_interaction(tmp_path):
    result, output = run(tmp_path)
    assert result.returncode == 0, result.stderr
    for name in ("request.json", "proposal.json", "draft.json", "report.json"):
        assert json.loads((output / name).read_text(encoding="utf8")) == json.loads(
            (V2 / name).read_text(encoding="utf8"))
    proposal = json.loads((output / "proposal.json").read_text(encoding="utf8"))
    modules = proposal["structure"]["modules"]
    assert "fact_key_client_public" not in {f["id"] for f in modules["initial_trust"]["facts"]}
    public_key = next(f for f in modules["interaction"]["facts"]
                      if f["id"] == "fact_key_client_public")
    assert public_key["fields"]["acquisition"]["value"] == "network"
    assert public_key["fields"]["trust_basis"]["status"] == "not_stated"
    assert "jwk" not in proposal["sections"]["initial_trust"]["text"].lower()
    assert proposal["sections"]["initial_trust"]["citation_ids"] == ["source_0002"]
    report = json.loads((output / "report.json").read_text(encoding="utf8"))
    assert report["runtime_admission_granted"] is False
    assert report["correct_layer1_label_issued"] is False
    assert report["model_calls"] == report["second_layer_calls"] == report["prover_calls"] == 0


def test_network_key_revision_rejects_changed_base(tmp_path):
    changed = tmp_path / "changed-v1"
    shutil.copytree(V1, changed)
    path = changed / "proposal.json"
    proposal = json.loads(path.read_text(encoding="utf8"))
    proposal["structure"]["objects"][0]["aliases"].append("forged")
    path.write_text(json.dumps(proposal), encoding="utf8")
    result, output = run(tmp_path, base=changed)
    assert result.returncode != 0
    assert not output.exists()
