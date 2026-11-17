"""The TOTP source disjunction candidate is separate from the real model output."""
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
V2 = ROOT / "tests/fixtures/rfc_v22_totp_analyst_candidate_v2"
OBSERVED = ROOT / "tests/fixtures/rfc_v22_totp_observed"
V3 = ROOT / "tests/fixtures/rfc_v23_totp_logic_candidate_v1"
SCRIPT = ROOT / "tools/evaluation/prepare_rfc_v23_totp_logic_candidate.py"


def run(tmp_path, *, candidate=V2):
    output = tmp_path / "v3"
    result = subprocess.run([sys.executable, str(SCRIPT), "--base-candidate-dir", str(candidate),
                             "--observed-dir", str(OBSERVED), "--output-dir", str(output)],
                            cwd=ROOT, text=True, capture_output=True)
    return result, output


def test_v3_preserves_source_or_and_stays_unreviewed(tmp_path):
    result, output = run(tmp_path)
    assert result.returncode == 0, result.stderr
    for name in ("request.json", "proposal.json", "draft.json", "report.json"):
        assert json.loads((output / name).read_text(encoding="utf8")) == json.loads(
            (V3 / name).read_text(encoding="utf8"))
    proposal = json.loads((output / "proposal.json").read_text(encoding="utf8"))
    draft = json.loads((output / "draft.json").read_text(encoding="utf8"))
    report = json.loads((output / "report.json").read_text(encoding="utf8"))
    assert proposal["structure"]["logic_groups"][0]["operator"] == "at_least_one"
    assert next(s for s in proposal["structure"]["statements"] if s["id"] == "stmt_001")["status"] == "unresolved"
    assert any(row["code"] == "logic.alternatives_unselected" for row in draft["consistency"]["diagnostics"])
    assert report["correct_layer1_label_issued"] is False
    assert report["semantic_fidelity_passed"] is False
    assert report["model_calls"] == report["second_layer_calls"] == report["prover_calls"] == 0


def test_v3_refuses_changed_base_candidate(tmp_path):
    candidate = tmp_path / "changed-v2"
    shutil.copytree(V2, candidate)
    path = candidate / "proposal.json"
    data = json.loads(path.read_text(encoding="utf8"))
    data["structure"]["statements"][0]["note"] += " forged"
    path.write_text(json.dumps(data), encoding="utf8")
    result, output = run(tmp_path, candidate=candidate)
    assert result.returncode != 0
    assert not output.exists()
