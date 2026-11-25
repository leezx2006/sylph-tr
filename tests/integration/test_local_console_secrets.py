"""Restarting the local console must not rotate or disclose its login secret."""
from pathlib import Path
import shutil
import subprocess
import sys

import pytest

ROOT = Path(__file__).resolve().parents[2]
SHELLS = [shell for shell in (shutil.which("powershell"), shutil.which("pwsh")) if shell]
pytestmark = pytest.mark.skipif(sys.platform != "win32" or not SHELLS, reason="Windows launcher")


@pytest.fixture(params=SHELLS)
def shell(request):
    return request.param


def run_secret(directory, shell):
    script = ROOT / "tools/environment/local_console_secrets.ps1"
    command = (
        "$ErrorActionPreference='Stop'; "
        f". '{str(script).replace(chr(39), chr(39)*2)}'; "
        f"$value=Get-LocalConsoleSecret -Directory '{str(directory).replace(chr(39), chr(39)*2)}' "
        "-Name 'browser-session-token.txt'; "
        "if ($value -notmatch '^[A-Fa-f0-9]{64}$') {throw 'invalid secret'}; "
        f"$paths=@('{str(directory).replace(chr(39), chr(39)*2)}', "
        f"'{str(directory / 'browser-session-token.txt').replace(chr(39), chr(39)*2)}'); "
        "foreach($path in $paths) { $acl=Get-ConsoleAccessAcl -Path $path -Directory:(Test-Path -LiteralPath $path -PathType Container); "
        "$rules=@($acl.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])); "
        "if(-not $acl.AreAccessRulesProtected -or $rules.Count -ne 1 -or "
        "$rules[0].IdentityReference -ne [Security.Principal.WindowsIdentity]::GetCurrent().User -or "
        "$rules[0].AccessControlType -ne 'Allow' -or $rules[0].FileSystemRights -ne 'FullControl') "
        "{throw 'credential DACL is not private'} }; "
        "Write-Output 'configured'"
    )
    # Windows PowerShell error formatting can use the machine code page even
    # when Python UTF-8 mode is enabled. Decode after binary capture so a pipe
    # reader cannot die with UnicodeDecodeError and silently leave stderr=None.
    result = subprocess.run([shell, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", command], capture_output=True, timeout=20)
    assert isinstance(result.stdout, bytes) and isinstance(result.stderr, bytes)
    result.raw_stdout, result.raw_stderr = result.stdout, result.stderr
    result.stdout = result.stdout.decode("utf-8", "backslashreplace")
    result.stderr = result.stderr.decode("utf-8", "backslashreplace")
    return result


def test_fresh_secret_is_persisted_and_not_rotated_or_printed(tmp_path, shell):
    target = tmp_path / "auth"
    first = run_secret(target, shell)
    assert first.returncode == 0, first.stderr
    value = (target / "browser-session-token.txt").read_text()
    assert len(value) == 64
    second = run_secret(target, shell)
    assert second.returncode == 0, second.stderr
    assert (target / "browser-session-token.txt").read_text() == value
    assert first.stdout.strip() == second.stdout.strip() == "configured"
    assert value not in first.stderr + second.stderr


def test_existing_login_is_reused_without_silent_replacement(tmp_path, shell):
    token = tmp_path / "browser-session-token.txt"
    token.write_text("7" * 64)
    result = run_secret(tmp_path, shell)
    assert result.returncode == 0, result.stderr
    assert token.read_text() == "7" * 64
    assert "7" * 64 not in result.stdout + result.stderr


def test_corrupt_existing_secret_fails_closed_without_overwriting(tmp_path, shell):
    token = tmp_path / "browser-session-token.txt"
    token.write_text("invalid-secret")
    result = run_secret(tmp_path, shell)
    assert result.returncode != 0
    assert token.read_text() == "invalid-secret"
    assert "invalid-secret" not in result.stdout + result.stderr
    assert b"invalid-secret" not in result.raw_stdout + result.raw_stderr


def test_secret_capture_keeps_non_utf8_diagnostics_without_losing_a_stream(tmp_path, shell, monkeypatch):
    def localized_error(command, **kwargs):
        assert kwargs.get('text', False) is False
        assert kwargs['capture_output'] is True
        return subprocess.CompletedProcess(command, 1, b'', b'localized error: \xff\xfe')
    monkeypatch.setattr(subprocess, 'run', localized_error)
    result = run_secret(tmp_path, shell)
    assert result.returncode == 1
    assert result.stdout == ''
    assert result.stderr == r'localized error: \xff\xfe'
    assert result.raw_stderr == b'localized error: \xff\xfe'
