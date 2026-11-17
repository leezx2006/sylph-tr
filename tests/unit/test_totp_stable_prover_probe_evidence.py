"""A stable prover identity must be exercised by a real negative control."""
import importlib.util
import json
from pathlib import Path

import pytest


ROOT = Path(__file__).resolve().parents[2]
FOLDER = ROOT / "artifacts/layer1-handoff-20260923"
REPORT = FOLDER / "totp-t1-stable-prover-v3-proof.json"


def api():
    path = ROOT / "tools/evaluation/run_totp_stable_prover_probe.py"
    spec = importlib.util.spec_from_file_location("totp_stable_prover_probe", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_stable_prover_result_proves_two_real_registrations_and_detects_reprovisioning():
    report = json.loads(REPORT.read_text(encoding="utf8"))
    api().validate_report(report)
    assert report["positive_lemmas"]["TwoStableProversProvisioned"]["result"] == "verified"
    assert report["positive_lemmas"]["OneProverGeneratesAcrossSteps"]["result"] == "verified"
    assert report["positive_lemmas"]["OneProvisioningPerProver"]["result"] == "verified"
    assert report["negative_controls"]["reprovisioning"]["result"] == "falsified - found trace"
    assert report["negative_controls"]["replay"]["result"] == "falsified - found trace"
    assert report["runtime_admission_granted"] is False
    assert report["security_verified_for_full_rfc"] is False


def test_stable_prover_report_rejects_modified_registration_theory(tmp_path):
    target = tmp_path / "artifacts/layer1-handoff-20260923"
    target.mkdir(parents=True)
    for name in ("totp-t1-stable-prover-v3.spthy", "totp-t1-stable-prover-replay-v3.spthy",
                 "totp-t1-stable-prover-reprovision-v3.spthy", "rfc-model-gate-matrix-v1.json"):
        (target / name).write_bytes((FOLDER / name).read_bytes())
    report = json.loads(REPORT.read_text(encoding="utf8"))
    api().validate_report(report, tmp_path)
    theory = target / "totp-t1-stable-prover-v3.spthy"
    theory.write_text(theory.read_text(encoding="utf8").replace("Unprovisioned(p)", "!Eligible(p)"), encoding="utf8")
    with pytest.raises(ValueError, match="theory|hash|mutant"):
        api().validate_report(report, tmp_path)
