"""Real installed WSL/POSIX supervisor checks, using independent child code."""
import os
import hashlib
import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest


def test_wsl_runtime_does_not_promote_an_unenforced_address_limit(monkeypatch):
    from sylph_tr.verification import bounded_process as bounded
    monkeypatch.setattr(bounded, 'os', SimpleNamespace(name='nt'))
    monkeypatch.setattr('sylph_tr.verification.environment.collect_proof_toolchain_fingerprint',
        lambda _: {'verified_identity': True, 'adapter': 'wsl-ubuntu-24.04', 'wsl_distribution': 'Ubuntu-24.04', 'runtime': {'tamarin_binary': '/usr/local/bin/tamarin-prover'}})
    monkeypatch.setattr(bounded.shutil, 'which', lambda _: '/fake/wsl.exe')
    payload = {'path': '/usr/bin/python3.12', 'sha256': 'a' * 64, 'version': 'fixture',
               'memory_limit': {'enforced': False, 'reason': 'allocation_succeeded'}}
    monkeypatch.setattr(bounded.subprocess, 'run', lambda *args, **kwargs:
        subprocess.CompletedProcess(args[0], 0, json.dumps(payload).encode(), b''))
    with pytest.raises(ValueError, match='unsupported.*memory'):
        bounded.execution_runtime_identity('tamarin-wsl.cmd')


@pytest.mark.parametrize('memory_claim', [None, False, True])
def test_resumable_command_cannot_use_an_unproved_memory_guard(tmp_path, memory_claim):
    from sylph_tr.verification import bounded_process as bounded
    runtime = {'backend': 'wsl-linux-supervisor', 'memory_limit_enforced': memory_claim,
        'wsl': '/fake/wsl.exe', 'interpreter': {'path': '/usr/bin/python3'}, 'tamarin_binary': '/usr/local/bin/tamarin-prover'}
    with pytest.raises(ValueError, match='unsupported.*memory'):
        bounded.execution_command_for(['tamarin-wsl.cmd', '--prove=Goal'], cwd=tmp_path,
            runtime=runtime, timeout_seconds=1, max_memory_bytes=64 * 1024 * 1024)


def test_native_fake_preserves_capture_without_claiming_memory_enforcement(tmp_path):
    from sylph_tr.verification import bounded_process as bounded
    runtime = bounded.execution_runtime_identity(sys.executable)
    assert runtime['backend'] == 'native' and runtime['memory_limit_enforced'] is False
    command = [sys.executable, '-c', 'print("fake")']
    assert bounded.execution_command_for(command, cwd=tmp_path, runtime=runtime,
        timeout_seconds=1, max_memory_bytes=64 * 1024 * 1024) == command
    with pytest.raises(ValueError, match='memory'):
        bounded.execution_command_for(command, cwd=tmp_path, runtime={**runtime, 'memory_limit_enforced': True},
            timeout_seconds=1, max_memory_bytes=64 * 1024 * 1024)


def test_actual_guest_capability_blocks_child_launch_when_memory_is_unsupported():
    from sylph_tr.verification import bounded_process as bounded
    prefix = ['wsl.exe', '-d', 'Ubuntu-24.04', '--exec'] if os.name == 'nt' else []
    result = subprocess.run([*prefix, '/usr/bin/python3', '-c', bounded.LINUX_RUNTIME_PROBE],
        stdin=subprocess.DEVNULL, capture_output=True, timeout=15, check=False)
    assert result.returncode == 0, result.stderr
    capability = json.loads(result.stdout)['memory_limit']
    assert type(capability['enforced']) is bool
    assert capability['probe_source_sha256'] == hashlib.sha256(bounded.LINUX_MEMORY_PROBE_CHILD.encode()).hexdigest()
    assert capability['limit_bytes'] == 64 * 1024 * 1024
    assert capability['attempt_bytes'] == 128 * 1024 * 1024
    if capability['enforced']:
        bounded._require_memory_capability({'memory_limit_enforced': True, 'memory_limit_capability': capability})
    else:
        with pytest.raises(ValueError, match='unsupported.*memory'):
            bounded._require_memory_capability({'memory_limit_enforced': True, 'memory_limit_capability': capability})
        command = bounded.linux_supervisor_command(
            ['/usr/bin/python3', '-c', 'print("prover-child-started")'], timeout_seconds=3,
            max_memory_bytes=64 * 1024 * 1024)
        process = subprocess.Popen([*prefix, *command], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            process.wait(timeout=15)
            assert process.returncode == 127
            assert b'prover-child-started' not in process.stdout.read()
            assert b'SYLPH_RUNTIME_STOP:memory_limit_unsupported' in process.stderr.read()
        finally:
            process.stdin.close()
            process.stdout.close()
            process.stderr.close()


def test_linux_supervisor_memory_limit_cannot_return_success():
    from sylph_tr.verification import bounded_process
    assert hasattr(bounded_process, "linux_supervisor_command"), "Linux supervisor is required for WSL child resource enforcement"
    command = bounded_process.linux_supervisor_command(
        ["/usr/bin/python3", "-c", "x=bytearray(200*1024*1024);print('verified')"],
        timeout_seconds=3, max_memory_bytes=64*1024*1024)
    if os.name == "nt":
        command = ["wsl.exe", "-d", "Ubuntu-24.04", "--exec", *command]
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        process.wait(timeout=15)
        output = process.stdout.read()
        error = process.stderr.read()
        assert process.returncode != 0
        assert b"verified" not in output
        assert b"MemoryError" in error or b"memory_limit" in error
    finally:
        process.stdin.close()
        process.stdout.close()
        process.stderr.close()


def test_linux_supervisor_fast_address_allocation_cannot_bypass_rss_polling():
    from sylph_tr.verification import bounded_process
    command = bounded_process.linux_supervisor_command(
        ['/usr/bin/python3', '-c', 'import mmap;x=mmap.mmap(-1,256*1024*1024);print("verified")'],
        timeout_seconds=3, max_memory_bytes=64 * 1024 * 1024)
    if os.name == 'nt':
        command = ['wsl.exe', '-d', 'Ubuntu-24.04', '--exec', *command]
    process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        process.wait(timeout=15)
        assert process.returncode != 0
        assert b'verified' not in process.stdout.read()
    finally:
        process.stdin.close()
        process.stdout.close()
        process.stderr.close()


def test_linux_supervisor_stdin_loss_terminates_own_children():
    from sylph_tr.verification import bounded_process
    assert hasattr(bounded_process, "linux_supervisor_command"), "WSL process tree needs an in-guest supervisor"
    command = bounded_process.linux_supervisor_command(
        ["/usr/bin/python3", "-c", "import time;time.sleep(30)"],
        timeout_seconds=10, max_memory_bytes=512*1024*1024)
    if os.name == "nt":
        command = ["wsl.exe", "-d", "Ubuntu-24.04", "--exec", *command]
    # Closed stdin models a crashed host worker, independently of taskkill.
    result = subprocess.run(command, input=b"", capture_output=True, timeout=15)
    assert result.returncode == 125
    assert b"host_disconnected" in result.stderr
