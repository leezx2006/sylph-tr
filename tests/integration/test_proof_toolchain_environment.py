from __future__ import annotations

import hashlib
import os
from pathlib import Path
import shutil
import subprocess

import pytest

from sylph_tr.verification import environment


TAMARIN_VERSION = (
    "tamarin-prover 1.12.0, (C) Tamarin authors\n"
    "Generated from:\nTamarin version 1.12.0\nMaude version 3.2.1\n"
)
TAMARIN_CHECKS = (
    "maude tool: 'maude'\n checking version: 3.2.1. OK.\n"
    " checking installation: OK.\n"
)


def _collect(tamarin: Path | str):
    function = getattr(environment, "collect_proof_toolchain_fingerprint", None)
    assert callable(function), "proof cache needs a verified runtime fingerprint API"
    return function(str(tamarin))


@pytest.fixture
def native_tools(tmp_path, monkeypatch):
    tamarin = tmp_path / "tamarin-prover"
    maude = tmp_path / "maude"
    tamarin.write_bytes(b"\x7fELFtest tamarin build 1")
    maude.write_bytes(b"\x7fELFtest maude build 1")
    responses = {
        str(tamarin): [0, TAMARIN_VERSION, TAMARIN_CHECKS],
        str(maude): [0, "3.2.1\n", ""],
    }

    def run(command, **_kwargs):
        if len(command) != 2 or command[1] != "--version":
            raise AssertionError(f"unexpected process operation: {command}")
        result = responses[str(command[0])]
        if isinstance(result, BaseException):
            raise result
        return subprocess.CompletedProcess(command, *result)

    monkeypatch.setattr(environment.subprocess, "run", run)
    monkeypatch.setattr(environment.shutil, "which", lambda name: str(maude) if name == "maude" else None)
    return tamarin, maude, responses


def test_native_runtime_identity_changes_when_maude_bytes_change(native_tools):
    tamarin, maude, _responses = native_tools
    first = _collect(tamarin)
    assert first["verified_identity"] is True
    assert first["adapter"] == "direct"
    assert first["runtime"]["tamarin_version"] == "1.12.0"
    assert first["runtime"]["maude_version"] == "3.2.1"
    assert first["runtime"]["tamarin_binary_sha256"] == hashlib.sha256(b"\x7fELFtest tamarin build 1").hexdigest()
    maude.write_bytes(b"\x7fELFtest maude build 2")
    second = _collect(tamarin)
    assert second["verified_identity"] is True
    assert second["runtime"]["maude_binary_sha256"] != first["runtime"]["maude_binary_sha256"]


@pytest.mark.parametrize("result", [
    [0, "unknown", ""],
    [0, "unavailable (TimeoutExpired)", ""],
    [0, "Python 3.12.3", ""],
    [2, TAMARIN_VERSION, TAMARIN_CHECKS],
    subprocess.TimeoutExpired("tamarin-prover", 15),
])
def test_unknown_or_failed_tamarin_probe_cannot_identify_runtime(native_tools, result):
    tamarin, _maude, responses = native_tools
    responses[str(tamarin)] = result
    fingerprint = _collect(tamarin)
    assert fingerprint["verified_identity"] is False
    assert fingerprint["diagnostics"]


@pytest.mark.parametrize("maude_output", ["", "unknown", "unavailable", "3.5.1\n"])
def test_missing_or_inconsistent_maude_version_cannot_identify_runtime(native_tools, maude_output):
    tamarin, maude, responses = native_tools
    responses[str(maude)] = [0, maude_output, ""]
    fingerprint = _collect(tamarin)
    assert fingerprint["verified_identity"] is False
    assert any("maude" in text.lower() for text in fingerprint["diagnostics"])


def test_missing_maude_binary_is_explicitly_unknown(native_tools, monkeypatch):
    tamarin, _maude, _responses = native_tools
    monkeypatch.setattr(environment.shutil, "which", lambda _name: None)
    fingerprint = _collect(tamarin)
    assert fingerprint["verified_identity"] is False
    assert any("maude" in text.lower() for text in fingerprint["diagnostics"])


def test_local_file_not_selected_by_path_does_not_supply_maude_identity(native_tools, monkeypatch):
    tamarin, maude, _responses = native_tools
    monkeypatch.chdir(maude.parent)
    monkeypatch.setattr(environment.shutil, "which", lambda _name: None)
    fingerprint = _collect(tamarin)
    assert fingerprint["verified_identity"] is False
    assert any("maude" in text.lower() for text in fingerprint["diagnostics"])


def test_arbitrary_wrapper_is_not_executed_or_trusted(tmp_path, monkeypatch):
    wrapper = tmp_path / "tamarin-prover.cmd"
    wrapper.write_text("@echo tamarin-prover 1.12.0\n", encoding="utf-8")

    def forbidden_process(*_args, **_kwargs):
        pytest.fail("unrecognized wrappers must be rejected before execution")

    monkeypatch.setattr(environment.subprocess, "run", forbidden_process)
    fingerprint = _collect(wrapper)
    assert fingerprint["verified_identity"] is False
    assert any("wrapper" in text.lower() for text in fingerprint["diagnostics"])


def test_missing_tamarin_binary_is_explicitly_unknown(tmp_path):
    fingerprint = _collect(tmp_path / "missing-tamarin-prover")
    assert fingerprint["verified_identity"] is False
    assert fingerprint["diagnostics"]


@pytest.fixture(params=['Ubuntu-24.04', 'Sylph-TR'])
def wsl_tools(tmp_path, monkeypatch, request):
    if os.name != "nt":
        pytest.skip("the Windows WSL bridge only executes on Windows")
    monkeypatch.setenv('SYLPH_TR_WSL_DISTRIBUTION', request.param)
    source = Path(__file__).resolve().parents[2] / "tools" / "environment"
    launcher = tmp_path / "tamarin-wsl.cmd"
    powershell_script = tmp_path / "tamarin-wsl.ps1"
    shutil.copyfile(source / launcher.name, launcher)
    shutil.copyfile(source / powershell_script.name, powershell_script)
    hosts = {}
    for name in ("cmd.exe", "powershell.exe", "wsl.exe"):
        path = tmp_path / name
        path.write_bytes(b"MZnative host " + name.encode("ascii"))
        hosts[name] = str(path)
    monkeypatch.setenv("COMSPEC", hosts["cmd.exe"])
    monkeypatch.setattr(environment.shutil, "which", lambda name: hosts.get(name))
    remote_hashes = {"/usr/local/bin/tamarin-prover": "a" * 64, "/opt/maude-3.2.1/maude.linux64": "b" * 64}

    def run(command, **_kwargs):
        if command[0] != hosts["wsl.exe"] or command[1:3] != ["-d", request.param]:
            raise AssertionError(f"unrecognized WSL launcher: {command}")
        args = command[command.index("--") + 1:]
        if args == ["/usr/local/bin/tamarin-prover", "--version"]:
            return subprocess.CompletedProcess(command, 0, TAMARIN_VERSION, TAMARIN_CHECKS)
        if args == ["/bin/sh", "-c", "command -v maude"]:
            output = "/usr/local/bin/maude\n"
        elif args[0] == "/usr/bin/readlink" and args[1] == "-f":
            output = {"/usr/local/bin/tamarin-prover": "/usr/local/bin/tamarin-prover\n", "/usr/local/bin/maude": "/opt/maude-3.2.1/maude.linux64\n"}[args[2]]
        elif args[0] == "/usr/bin/sha256sum":
            output = remote_hashes[args[1]] + "  " + args[1] + "\n"
        elif args[0] == "/usr/bin/od":
            output = " 7f 45 4c 46\n"
        elif args == ["/opt/maude-3.2.1/maude.linux64", "--version"]:
            output = "3.2.1\n"
        else:
            raise AssertionError(f"unexpected WSL runtime operation: {args}")
        return subprocess.CompletedProcess(command, 0, output, "WSL proxy warning\n")

    monkeypatch.setattr(environment.subprocess, "run", run)
    return launcher, powershell_script, remote_hashes


def test_known_wsl_launcher_identifies_runtime_without_windows_maude(wsl_tools):
    launcher, _script, remote_hashes = wsl_tools
    first = _collect(launcher)
    assert first["verified_identity"] is True
    assert first["adapter"] == "wsl-ubuntu-24.04"
    assert first["runtime"] == {
        "tamarin_binary": "/usr/local/bin/tamarin-prover",
        "tamarin_binary_sha256": "a" * 64,
        "tamarin_version": "1.12.0",
        "maude_binary": "/opt/maude-3.2.1/maude.linux64",
        "maude_binary_sha256": "b" * 64,
        "maude_version": "3.2.1",
    }
    assert {Path(row["path"]).name for row in first["launcher_chain"]} >= {"tamarin-wsl.cmd", "tamarin-wsl.ps1"}
    remote_hashes["/usr/local/bin/tamarin-prover"] = "c" * 64
    second = _collect(launcher)
    assert second["verified_identity"] is True
    assert second["runtime"]["tamarin_binary_sha256"] != first["runtime"]["tamarin_binary_sha256"]


@pytest.mark.parametrize("changed_name", ["tamarin-wsl.cmd", "tamarin-wsl.ps1"])
def test_changed_wsl_adapter_is_rejected_before_probing(wsl_tools, changed_name, monkeypatch):
    launcher, _script, _remote_hashes = wsl_tools
    changed = launcher.with_name(changed_name)
    changed.write_bytes(changed.read_bytes().replace(b"tamarin", b"other-prover"))

    def forbidden_process(*_args, **_kwargs):
        pytest.fail("a changed adapter must not be silently interpreted as the audited WSL runtime")

    monkeypatch.setattr(environment.subprocess, "run", forbidden_process)
    fingerprint = _collect(launcher)
    assert fingerprint["verified_identity"] is False
    assert any("adapter" in text.lower() for text in fingerprint["diagnostics"])


def test_wsl_launcher_byte_change_is_bound_even_when_line_endings_only(wsl_tools):
    launcher, script, _remote_hashes = wsl_tools
    first = _collect(launcher)
    original = script.read_bytes()
    lf_only = original.replace(b"\r\n", b"\n")
    script.write_bytes(lf_only if original != lf_only else lf_only.replace(b"\n", b"\r\n"))
    second = _collect(launcher)
    assert first["verified_identity"] is second["verified_identity"] is True
    assert first["launcher_chain"] != second["launcher_chain"]
