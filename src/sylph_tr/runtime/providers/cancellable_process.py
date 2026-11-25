"""Bounded subprocess transport shared by local CLI and remote HTTP calls."""
from __future__ import annotations
import os
import subprocess
import time
import threading
import json
import sys
import base64
from sylph_tr.execution.control import TaskCancelledError
from sylph_tr.execution.process_owner import _WindowsJob


_WINDOWS_LAUNCHER = r'''
import base64, json, subprocess, sys
# No child can start before the parent assigns this launcher to its Job Object
# and sends the request. Descendants inherit that job even if this parent exits.
packet = json.load(sys.stdin)
child = subprocess.Popen(packet['command'], stdin=subprocess.PIPE,
    creationflags=subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP)
child.communicate(input=base64.b64decode(packet['input']))
sys.exit(child.returncode)
'''




def run_cancellable_process(command, *, input, timeout, cancelled=None, **kwargs):
    """Poll an owned provider process, terminating its process tree before returning a slot."""
    if cancelled is not None and cancelled():
        raise TaskCancelledError("model call cancelled before process start")
    from sylph_tr.execution.budget import check_execution_deadline
    timeout = check_execution_deadline(timeout)
    kwargs.pop("check", None)
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
        encoded_input = input.encode(kwargs.get('encoding') or 'utf-8') if isinstance(input, str) else input
        input = json.dumps({'command': list(command), 'input': base64.b64encode(encoded_input or b'').decode('ascii')})
        if not (kwargs.get('text') or kwargs.get('universal_newlines') or kwargs.get('encoding')):
            input = input.encode('utf-8')
        launch_command = [sys.executable, '-I', '-c', _WINDOWS_LAUNCHER]
    else:
        kwargs["start_new_session"] = True
        launch_command = command
    process = subprocess.Popen(launch_command, stdin=subprocess.PIPE, **kwargs)
    job = None
    if os.name == 'nt':
        try:
            job = _WindowsJob(process)
        except BaseException:
            process.kill()
            process.communicate()
            raise
    deadline = time.monotonic() + timeout
    finished = threading.Event()
    exchange = {}

    def communicate():
        try:
            exchange['stdout'], exchange['stderr'] = process.communicate(input=input)
        except BaseException as exc:
            exchange['error'] = exc
        finally:
            finished.set()

    # On Windows communicate(timeout=...) still writes stdin synchronously.
    # One owned I/O thread keeps large prompt writes out of the cancellation
    # controller; it is always joined before the worker returns its capacity.
    io_thread = threading.Thread(target=communicate, name='sylph-provider-io')
    io_thread.start()
    was_cancelled = timed_out = False
    while not finished.wait(0.05):
        was_cancelled = cancelled is not None and cancelled()
        timed_out = time.monotonic() >= deadline
        if not was_cancelled and not timed_out:
            continue
        if os.name == "nt":
            job.terminate()
        else:
            import signal
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        if process.poll() is None:
            process.kill()
        break
    io_thread.join()
    if job is not None:
        job.close()
    stdout, stderr = exchange.get('stdout', ''), exchange.get('stderr', '')
    if was_cancelled or (cancelled is not None and cancelled()):
        result = subprocess.CompletedProcess(command, process.returncode, stdout, stderr)
        result.cancelled = True
        return result
    if timed_out:
        raise subprocess.TimeoutExpired(command, timeout, output=stdout, stderr=stderr)
    if 'error' in exchange:
        raise exchange['error']
    return subprocess.CompletedProcess(command, process.returncode, stdout, stderr)

