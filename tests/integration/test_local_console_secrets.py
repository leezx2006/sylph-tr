"""Restarting the local console must not rotate or disclose its login secret."""
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
PWSH = shutil.which("pwsh")
pytestmark = pytest.mark.skipif(sys.platform != "win32" or not PWSH, reason="Windows launcher")


def run_secret(directory):
    script = ROOT / "tools/environment/local_console_secrets.ps1"
    command = (
        "$ErrorActionPreference='Stop'; "
        f". '{str(script).replace(chr(39), chr(39)*2)}'; "
        f"$value=Get-LocalConsoleSecret -Directory '{str(directory).replace(chr(39), chr(39)*2)}' "
        "-Name 'browser-session-token.txt'; "
        "if ($value -notmatch '^[A-Fa-f0-9]{64}$') {throw 'invalid secret'}; "
        "Write-Output 'configured'"
    )
    return subprocess.run([PWSH, "-NoProfile", "-Command", command], capture_output=True, text=True, encoding="utf-8", timeout=20)


def test_fresh_secret_is_persisted_and_not_rotated_or_printed(tmp_path):
    target = tmp_path / "auth"
    first = run_secret(target)
    assert first.returncode == 0, first.stderr
    value = (target / "browser-session-token.txt").read_text()
    assert len(value) == 64
    second = run_secret(target)
    assert second.returncode == 0, second.stderr
    assert (target / "browser-session-token.txt").read_text() == value
    assert first.stdout.strip() == second.stdout.strip() == "configured"
    assert value not in first.stderr + second.stderr


def test_existing_login_is_reused_without_silent_replacement(tmp_path):
    token = tmp_path / "browser-session-token.txt"
    token.write_text("7" * 64)
    result = run_secret(tmp_path)
    assert result.returncode == 0, result.stderr
    assert token.read_text() == "7" * 64
    assert "7" * 64 not in result.stdout + result.stderr


def test_corrupt_existing_secret_fails_closed_without_overwriting(tmp_path):
    token = tmp_path / "browser-session-token.txt"
    token.write_text("invalid-secret")
    result = run_secret(tmp_path)
    assert result.returncode != 0
    assert token.read_text() == "invalid-secret"
    assert "invalid-secret" not in result.stdout + result.stderr
