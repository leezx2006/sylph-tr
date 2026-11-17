"""Bind a real Tamarin development result to its exact abstract models."""
import importlib.util
import json
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "artifacts/layer1-handoff-20260923/totp-t1-ideal-window-v2-proof.json"


def api():
    path = ROOT / "tools/evaluation/run_totp_t1_probe.py"
    spec = importlib.util.spec_from_file_location("totp_t1_probe", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_bounded_proof_report_is_bound_to_both_theories_and_source_matrix():
    report = json.loads(REPORT.read_text(encoding="utf8"))
    api().validate_report(report, ROOT)
    assert report["tamarin_version"].startswith("tamarin-prover 1.12.0")
    assert report["prover_calls"] == 2
    assert report["model_calls"] == 0
    assert report["runtime_admission_granted"] is False
    assert report["semantic_fidelity_verified"] is False
    assert report["security_verified_for_full_rfc"] is False
    assert len(report["positive_lemmas"]) == 9
    assert report["positive_lemmas"]["GenerationHasProverCredential"]["result"] == "verified"
    assert report["positive_lemmas"]["AcceptanceHasVerifierCredential"]["result"] == "verified"
    assert {row["result"] for row in report["positive_lemmas"].values()} == {"verified"}
    assert report["negative_control"]["result"] == "falsified - found trace"


def test_proof_report_rejects_modified_model_or_promoted_authority(tmp_path):
    artifact_dir = tmp_path / "artifacts/layer1-handoff-20260923"
    artifact_dir.mkdir(parents=True)
    for name in ("totp-t1-ideal-window-v2.spthy", "totp-t1-broken-replay-v2.spthy",
                 "rfc-model-gate-matrix-v1.json"):
        (artifact_dir / name).write_bytes((ROOT / "artifacts/layer1-handoff-20260923" / name).read_bytes())
    report = json.loads(REPORT.read_text(encoding="utf8"))
    api().validate_report(report, tmp_path)
    path = artifact_dir / "totp-t1-ideal-window-v2.spthy"
    path.write_text(path.read_text(encoding="utf8") + "\n", encoding="utf8")
    with pytest.raises(ValueError, match="theory|hash"):
        api().validate_report(report, tmp_path)
    path.write_bytes((ROOT / "artifacts/layer1-handoff-20260923/totp-t1-ideal-window-v2.spthy").read_bytes())
    report["runtime_admission_granted"] = True
    with pytest.raises(ValueError, match="authority|checksum"):
        api().validate_report(report, tmp_path)
