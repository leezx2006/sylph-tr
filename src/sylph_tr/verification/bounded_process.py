"""Bounded subprocess capture with wall-time and cancellation enforcement.

Output is read concurrently in fixed chunks. A hard output limit terminates
the invocation; it is never merely a UI truncation of a successful proof.
The process group belongs only to this invocation, not the whole machine.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import math
import os
from pathlib import Path
import signal
import shutil
import subprocess
import threading
import time
from typing import Callable, Sequence


DEFAULT_MAX_MEMORY_BYTES = 4 * 1024 * 1024 * 1024
LINUX_SUPERVISOR = r'''
import math, os, resource, select, signal, subprocess, sys, time
timeout, memory = float(sys.argv[1]), int(sys.argv[2])
def limits():
    os.setsid()
    resource.setrlimit(resource.RLIMIT_AS, (memory, memory))
    cpu = max(1, math.ceil(timeout))
    resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
child_env = dict(os.environ)
if os.path.basename(sys.argv[3]) == 'tamarin-prover':
    # Bound GHC capabilities as well as heap. The installed binary defaults to
    # all host cores, whose stacks otherwise exhaust a finite address budget.
    child_env['GHCRTS'] = '-N2 -M' + str(max(32, memory // (1024 * 1024))) + 'm'
child = subprocess.Popen(sys.argv[3:], stdin=subprocess.DEVNULL, preexec_fn=limits, env=child_env)
def stop(reason, code):
    try: os.killpg(child.pid, signal.SIGKILL)
    except ProcessLookupError: pass
    child.wait()
    print('SYLPH_RUNTIME_STOP:' + reason, file=sys.stderr, flush=True)
    sys.exit(code)
for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
    signal.signal(sig, lambda *_: stop('host_disconnected', 125))
deadline = time.monotonic() + timeout
while child.poll() is None:
    if time.monotonic() >= deadline: stop('timeout', 124)
    if select.select([sys.stdin.buffer], [], [], 0.05)[0]:
        data = os.read(sys.stdin.fileno(), 1024)
        stop('host_disconnected' if not data else 'cancelled', 125)
    rss = 0
    for entry in os.scandir('/proc'):
        if not entry.name.isdigit(): continue
        try:
            stat = open(entry.path + '/stat').read().rsplit(')', 1)[1].split()
            if int(stat[2]) == child.pid:
                rss += int(open(entry.path + '/statm').read().split()[1]) * os.sysconf('SC_PAGE_SIZE')
        except (OSError, ValueError, IndexError): pass
    if rss > memory: stop('memory_limit', 126)
# Even a normally exited prover may leave Maude/oracle children behind.
try: os.killpg(child.pid, signal.SIGKILL)
except ProcessLookupError: pass
sys.exit(child.returncode if child.returncode >= 0 else 128 - child.returncode)
'''


def linux_supervisor_command(command: Sequence[str], *, timeout_seconds: float,
                             max_memory_bytes: int, python: str = "/usr/bin/python3") -> list[str]:
    return [python, "-c", LINUX_SUPERVISOR, str(timeout_seconds), str(max_memory_bytes), *command]


def execution_runtime_identity(tamarin: str) -> dict:
    """Bind this host adapter and, for audited WSL, its actual interpreter.

    This is code identity, not an upstream publisher endorsement. Native
    Windows test executables retain bounded capture but do not claim Linux
    memory/process-tree enforcement.
    """
    identity = {"schema_version": "sylph-tr.bounded-runtime/1.0",
                "adapter_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                "supervisor_source_sha256": hashlib.sha256(LINUX_SUPERVISOR.encode()).hexdigest(),
                "backend": "native", "memory_limit_enforced": False}
    if os.name == "nt" and Path(tamarin).name.lower() == "tamarin-wsl.cmd":
        from .environment import collect_proof_toolchain_fingerprint
        fingerprint = collect_proof_toolchain_fingerprint(tamarin)
        if fingerprint.get("verified_identity") is not True or fingerprint.get("adapter") != "wsl-ubuntu-24.04":
            raise ValueError("WSL supervisor requires an independently recognized toolchain")
        probe = "import hashlib,json,os,sys;p=os.path.realpath(sys.executable);print(json.dumps({'path':p,'sha256':hashlib.sha256(open(p,'rb').read()).hexdigest(),'version':sys.version}))"
        wsl = shutil.which("wsl.exe")
        if not wsl:
            raise ValueError("WSL launcher unavailable")
        result = subprocess.run([wsl, "-d", "Ubuntu-24.04", "--exec", "/usr/bin/python3", "-c", probe],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15, check=False)
        if result.returncode != 0:
            raise ValueError("WSL supervisor interpreter cannot be fingerprinted")
        interpreter = json.loads(result.stdout.decode("utf-8"))
        if not interpreter.get("path", "").startswith("/usr/bin/python3") or len(interpreter.get("sha256", "")) != 64:
            raise ValueError("unrecognized WSL supervisor interpreter")
        identity.update(backend="wsl-linux-supervisor", memory_limit_enforced=True,
                        interpreter=interpreter, wsl=wsl, tamarin_binary=fingerprint["runtime"]["tamarin_binary"])
    return identity


def execution_command_for(command: Sequence[str], *, cwd: Path, runtime: dict,
                          timeout_seconds: float, max_memory_bytes: int) -> list[str]:
    """Pure reconstruction used both before launch and on cached receipt reads."""
    if runtime["backend"] != "wsl-linux-supervisor":
        return list(command)
    absolute = str(cwd.resolve())
    if len(absolute) < 3 or absolute[1] != ":":
        raise ValueError("WSL cwd must be drive-qualified")
    wsl_cwd = "/mnt/" + absolute[0].lower() + "/" + absolute[3:].replace("\\", "/")
    return [runtime["wsl"], "-d", "Ubuntu-24.04", "--cd", wsl_cwd, "--exec",
        *linux_supervisor_command([runtime["tamarin_binary"], *command[1:]],
            timeout_seconds=timeout_seconds, max_memory_bytes=max_memory_bytes,
            python=runtime["interpreter"]["path"])]


@dataclass(frozen=True)
class BoundedResult:
    return_code: int | None
    stdout: str
    stderr: str
    stop_reason: str | None
    duration_seconds: float
    execution_command: tuple[str, ...] = ()
    runtime_identity: dict | None = None


def terminate_process_tree(process: subprocess.Popen) -> None:
    # Even an exited parent can leave pipe-owning children alive on POSIX.
    if os.name == "nt":
        if process.poll() is None:
            try:
                subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, check=False)
            except (OSError, subprocess.TimeoutExpired):
                pass
    else:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        process.kill()
    except OSError:
        pass


def run_bounded(command: Sequence[str], *, cwd: Path, timeout_seconds: float,
                max_output_bytes: int, cancelled: Callable[[], bool] | None = None,
                max_memory_bytes: int = DEFAULT_MAX_MEMORY_BYTES) -> BoundedResult:
    if not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be finite and positive")
    if isinstance(max_output_bytes, bool) or not isinstance(max_output_bytes, int) or max_output_bytes <= 0:
        raise ValueError("max_output_bytes must be positive; unlimited capture is forbidden")
    if type(max_memory_bytes) is not int or max_memory_bytes < 32 * 1024 * 1024:
        raise ValueError("max_memory_bytes must be at least 32 MiB")
    start = time.perf_counter()
    if cancelled is not None and cancelled():
        return BoundedResult(None, "", "", "cancelled", 0.0)
    # Preserve the caller's console codepage. CREATE_NO_WINDOW allocates a
    # different Windows codepage and breaks existing UTF-8 .cmd paths.
    kwargs = ({"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
              if os.name == "nt" else {"start_new_session": True})
    runtime = execution_runtime_identity(str(command[0]))
    supervised = runtime["backend"] == "wsl-linux-supervisor"
    execution_command = execution_command_for(command, cwd=cwd, runtime=runtime,
        timeout_seconds=timeout_seconds, max_memory_bytes=max_memory_bytes)
    process = subprocess.Popen(execution_command, cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               stdin=subprocess.PIPE if supervised else subprocess.DEVNULL,
                               bufsize=0, **kwargs)
    buffers = [bytearray(), bytearray()]
    lock = threading.Lock()
    exceeded = threading.Event()
    read_error = threading.Event()

    def drain(pipe, index):
        try:
            while True:
                chunk = pipe.read(8192)
                if not chunk:
                    break
                with lock:
                    remaining = max_output_bytes - sum(len(buffer) for buffer in buffers)
                    buffers[index].extend(chunk[:max(0, remaining)])
                    if len(chunk) > remaining:
                        exceeded.set()
        except (OSError, ValueError):
            read_error.set()
        finally:
            pipe.close()

    threads = [threading.Thread(target=drain, args=(pipe, index), daemon=True)
               for index, pipe in enumerate((process.stdout, process.stderr))]
    for thread in threads:
        thread.start()
    reason = None
    try:
        while process.poll() is None or any(thread.is_alive() for thread in threads):
            if exceeded.is_set():
                reason = "output_limit"
            elif read_error.is_set():
                reason = "output_read_error"
            elif cancelled is not None and cancelled():
                reason = "cancelled"
            elif time.perf_counter() - start >= timeout_seconds:
                reason = "timeout"
            if reason:
                if supervised:
                    try:
                        process.stdin.write(b"cancel\n")
                        process.stdin.flush()
                        process.wait(timeout=2)
                    except (OSError, subprocess.TimeoutExpired):
                        pass
                terminate_process_tree(process)
                break
            time.sleep(0.02)
    except BaseException:
        terminate_process_tree(process)
        raise
    finally:
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            terminate_process_tree(process)
            reason = reason or "termination_failed"
        for thread in threads:
            thread.join(timeout=1)
        if supervised:
            process.stdin.close()
    if any(thread.is_alive() for thread in threads):
        reason = reason or "termination_failed"
    if exceeded.is_set():
        reason = "output_limit"
    elif read_error.is_set():
        reason = reason or "output_read_error"
    with lock:
        stdout, stderr = [bytes(buffer).decode("utf-8", errors="replace") for buffer in buffers]
    if "SYLPH_RUNTIME_STOP:timeout" in stderr:
        reason = reason or "timeout"
    elif "SYLPH_RUNTIME_STOP:" in stderr:
        reason = reason or "supervisor_stopped"
    return BoundedResult(process.returncode if reason is None else None, stdout, stderr,
                         reason, round(time.perf_counter() - start, 6), tuple(execution_command), runtime)
