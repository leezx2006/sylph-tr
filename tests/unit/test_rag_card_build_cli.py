from __future__ import annotations

import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/rag/build_reviewed_card_index.py"
LEDGER = ROOT / "knowledge_base/rag_sources/source_ledger.json"
DEVELOPMENT = ROOT / "knowledge_base/rag_cards/development/initial-10.json"


def test_card_index_cli_has_explicit_namespace_and_source_options() -> None:
    run = subprocess.run([sys.executable, str(SCRIPT), "--help"],
                         capture_output=True, text=True)
    assert run.returncode == 0
    assert "--namespace" in run.stdout
    assert "--source-ledger" in run.stdout
    assert "--output-dir" in run.stdout


def test_formal_index_cli_rejects_pending_development_catalog(tmp_path: Path) -> None:
    target = tmp_path / "formal-index"
    run = subprocess.run([
        sys.executable, str(SCRIPT), "--namespace", "formal",
        "--release", str(DEVELOPMENT), "--expected-release-sha256", "0" * 64,
        "--source-ledger", str(LEDGER), "--output-dir", str(target),
        "--model-cache", str(tmp_path / "absent-cache"),
    ], capture_output=True, text=True)
    assert run.returncode != 0
    assert "release" in run.stderr.lower() or "review" in run.stderr.lower()
    assert not target.exists()


def test_card_index_cli_rejects_checkpoint_inside_index_before_source_loading(tmp_path: Path) -> None:
    target = tmp_path / "index"
    run = subprocess.run([
        sys.executable, str(SCRIPT), "--namespace", "development",
        "--output-dir", str(target), "--checkpoint-dir", str(target / "checkpoint"),
        "--source-ledger", str(tmp_path / "missing-ledger.json"),
        "--model-cache", str(tmp_path / "absent-cache"),
    ], capture_output=True, text=True)
    assert run.returncode == 2
    assert "checkpoint directory must be separate" in run.stderr.lower()
    assert not target.exists()
