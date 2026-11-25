"""Run the actual Lean state-frame obligations, not a source-text assertion."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest
from sylph_tr.verification.lean_kernel_client import LeanKernelClient
from sylph_tr.verification.lean_development import run_development_lean


@pytest.mark.real_lean
def test_formal_runner_checks_state_frames_and_rejects_forged_capability():
    root = Path(__file__).resolve().parents[2]
    lean = Path(LeanKernelClient.discover().lake_path)
    run = subprocess.run(
        [sys.executable, str(root / "tools/evaluation/run_verified_state_development.py"), "--formal-only"],
        cwd=root, env={**os.environ, "PYTHONIOENCODING": "utf-8",
                       "PYTHONPATH": os.pathsep.join([str(root / "src"), str(root / "tests")])},
        capture_output=True, text=True, encoding="utf-8", timeout=60,
    )
    assert run.returncode == 0, run.stdout + run.stderr
    output = Path(run.stdout.strip().splitlines()[-1])
    report = json.loads((output / "summary.json").read_text(encoding="utf-8"))
    checked = {Path(row["command"][-1]).name: row for row in report["formal_checks"]}
    assert "SignatureStateFramesTests.lean" in checked
    assert "SignatureStateMachineTests.lean" in checked
    assert "SignatureStateMatchingTests.lean" in checked
    assert all(row["return_code"] == 0 for row in checked.values())
    for name, digest in report["source_sha256"].items():
        assert hashlib.sha256((output / name).read_bytes()).hexdigest() == digest
    negative = report["state_frame_negative_control"]
    assert negative["return_code"] != 0
    assert "Tactic `decide` proved that the proposition" in negative["stdout"]
    assert negative["forgery_rejected"] is True
    reuse = report["state_machine_negative_control"]
    assert reuse["return_code"] != 0
    assert "Tactic `decide` proved that the proposition" in reuse["stdout"]
    assert reuse["linear_reuse_rejected"] is True
    assert report["full_refinement_proved"] is False
    assert report["certification_unlocked"] is False
