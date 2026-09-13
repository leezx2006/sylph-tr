"""Development runner remains an explicit, bounded CLI, not import-time work."""

from pathlib import Path
import subprocess
import sys


def test_help_can_be_read_without_launching_the_development_verification():
    root = Path(__file__).resolve().parents[2]
    completed = subprocess.run(
        [sys.executable, str(root / "tools/evaluation/verify_workflow_evidence_tamarin.py"), "--help"],
        cwd=root, capture_output=True, text=True, timeout=30, check=False)
    assert completed.returncode == 0, completed.stderr
    assert "usage:" in completed.stdout
    assert "fresh_proof_calls" not in completed.stdout
