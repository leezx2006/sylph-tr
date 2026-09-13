"""Real installed WSL/POSIX supervisor checks, using independent child code."""
import os
from pathlib import Path
import subprocess
import sys

import pytest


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
