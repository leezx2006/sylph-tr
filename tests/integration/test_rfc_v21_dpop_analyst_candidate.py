"""The frozen DPoP model failure can be revised without erasing its provenance."""
import json
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
OBSERVED = ROOT / "artifacts/layer1-handoff-20260924/rfc-v21-observed-dpop-prompt1"
SCRIPT = ROOT / "tools/evaluation/prepare_rfc_v21_dpop_analyst_candidate.py"
FIXTURE = ROOT / "tests/fixtures/rfc_v21_dpop_analyst_candidate_v1"


def run(tmp_path, *, observed=OBSERVED):
    output = tmp_path / "candidate"
    result = subprocess.run(
        [sys.executable, str(SCRIPT), "--observed-dir", str(observed), "--output-dir", str(output)],
        cwd=ROOT, text=True, capture_output=True,
    )
    return result, output


def test_frozen_dpop_response_yields_unconfirmed_review_candidate(tmp_path):
    result, output = run(tmp_path)
    assert result.returncode == 0, result.stderr
    for name in ("request.json", "proposal.json", "draft.json", "report.json"):
        assert json.loads((output / name).read_text(encoding="utf8")) == json.loads(
            (FIXTURE / name).read_text(encoding="utf8"))
    proposal = json.loads((output / "proposal.json").read_text(encoding="utf8"))
    draft = json.loads((output / "draft.json").read_text(encoding="utf8"))
    report = json.loads((output / "report.json").read_text(encoding="utf8"))
    structure = proposal["structure"]
    objects = {obj["id"]: obj for obj in structure["objects"]}
    modules = structure["modules"]
    assert objects["message_dpop_request"]["kind"] == "message"
    assert objects["data_jti"]["kind"] == "data"
    assert modules["interaction"]["facts"][0]["fields"]["message"]["value"] == "message_dpop_request"
    assert modules["state_and_threat"]["state_facts"][0]["fields"]["contents"]["value"] == ["data_jti"]
    assert modules["goals"]["security_facts"][1]["fields"]["data"]["value"] == ["data_jti"]
    unmapped = [row for row in structure["statements"] if row["status"] == "unmapped"]
    assert len(unmapped) == 24
    assert all(row["fact_ids"] == [] for row in unmapped)
    assert all(row["fact_ids"] for row in structure["statements"] if row["status"] == "mapped")
    assert draft["consistency"]["consistent"] is True
    assert draft["consistency"]["status"] == "needs_review"
    assert report["status"] == "mechanically_consistent_pending_source_review"
    assert report["unmapped_source_statements"] == 24
    assert report["correct_layer1_label_issued"] is False
    assert report["runtime_admission_granted"] is False
    assert report["model_calls"] == report["second_layer_calls"] == report["prover_calls"] == 0


def test_dpop_revision_rejects_modified_or_inplace_observation(tmp_path):
    changed = tmp_path / "changed-observed"
    shutil.copytree(OBSERVED, changed)
    path = changed / "request.json"
    request = json.loads(path.read_text(encoding="utf8"))
    request["natural_language"] += "\nforged requirement"
    path.write_text(json.dumps(request), encoding="utf8")
    result, output = run(tmp_path, observed=changed)
    assert result.returncode != 0
    assert not output.exists()
    in_place = subprocess.run(
        [sys.executable, str(SCRIPT), "--observed-dir", str(OBSERVED),
         "--output-dir", str(OBSERVED / "analyst-revision")],
        cwd=ROOT, text=True, capture_output=True,
    )
    assert in_place.returncode != 0
    assert not (OBSERVED / "analyst-revision").exists()
