"""Operator preflight must reject a fake end-to-end report before release."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys


SCRIPT = Path(__file__).resolve().parents[2] / "tools/rag/validate_actual_end_to_end.py"


def test_cli_rejects_self_reported_end_to_end_pass_without_creating_report(tmp_path: Path):
    bundle = tmp_path / "bundle.json"
    bundle.write_text(json.dumps({"passed": True}), encoding="utf-8")
    config = tmp_path / "host.json"
    config.write_text(json.dumps({"backend": "bm25_dense_rrf"}), encoding="utf-8")
    report = tmp_path / "report.json"
    completed = subprocess.run(
        [sys.executable, str(SCRIPT), "--bundle", str(bundle),
         "--host-config", str(config), "--report", str(report)],
        capture_output=True, text=True, check=False,
    )
    assert completed.returncode != 0
    assert "end-to-end" in completed.stderr
    assert not report.exists()
