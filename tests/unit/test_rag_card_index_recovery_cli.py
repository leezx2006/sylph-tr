from __future__ import annotations

from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools/rag/recover_development_card_index.py"


def _run(*arguments):
    return subprocess.run([sys.executable, str(SCRIPT), *arguments],
                          capture_output=True, text=True)


def test_recovery_cli_exposes_explicit_pins_and_separate_output():
    result = _run("--help")
    assert result.returncode == 0
    assert "--expected-index-manifest-sha256" in result.stdout
    assert "--expected-source-ledger-sha256" in result.stdout
    assert "--expected-encoder-fingerprint-sha256" in result.stdout
    assert "--output-dir" in result.stdout


def test_recovery_cli_rejects_missing_pins_before_reading_sources(tmp_path):
    target = tmp_path / "restored"
    result = _run("--namespace", "development", "--index-dir", str(tmp_path / "missing"),
                  "--output-dir", str(target), "--source-ledger", str(tmp_path / "absent.json"))
    assert result.returncode == 2
    assert "pins" in result.stderr
    assert not target.exists()


def test_recovery_cli_cannot_use_formal_namespace_as_a_recovery_shortcut(tmp_path):
    target = tmp_path / "restored"
    result = _run("--namespace", "formal", "--index-dir", str(tmp_path / "missing"),
                  "--output-dir", str(target))
    assert result.returncode == 2
    assert "only development" in result.stderr
    assert not target.exists()


def test_recovery_cli_preserves_existing_output_before_source_loading(tmp_path):
    target = tmp_path / "operator-material"
    target.mkdir()
    (target / "notes.txt").write_bytes(b"preserve this material")
    result = _run("--namespace", "development", "--index-dir", str(tmp_path / "missing"),
        "--output-dir", str(target), "--expected-index-manifest-sha256", "a" * 64,
        "--expected-source-ledger-sha256", "b" * 64,
        "--expected-encoder-fingerprint-sha256", "c" * 64,
        "--source-ledger", str(tmp_path / "absent.json"))
    assert result.returncode == 2
    assert "unused" in result.stderr
    assert (target / "notes.txt").read_bytes() == b"preserve this material"
