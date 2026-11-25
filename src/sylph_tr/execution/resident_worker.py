"""One owned resident process, bounded admission and request-isolated exchange.

No model imports. Windows enforces a job commit limit; POSIX enforces RLIMIT_AS
before the reviewed worker is executed. Neither limit is an RSS measurement.
"""
from __future__ import annotations

import json
import math
import os
from pathlib import Path
import signal
import subprocess
import threading
import time
import uuid

from sylph_tr.execution.budget import check_execution_deadline
from sylph_tr.execution.control import TaskCancelledError
from sylph_tr.execution.process_owner import _WindowsJob

_BOOTSTRAP = '''
import os, runpy, sys
if os.name != 'nt':
    import resource
    cap = int(sys.argv[2]) * 1024 * 1024
    resource.setrlimit(resource.RLIMIT_AS, (cap, cap))
path = sys.argv[1]
sys.argv = [path, '--serve']
runpy.run_path(path, run_name='__main__')
'''


class WorkerBusyError(RuntimeError):
    pass


class ResidentWorker:
    """A host-owned lane; pending callers cannot interrupt another request."""

    def __init__(self, python: Path, worker: Path, *, memory_limit_mb: int,
                 idle_seconds: int = 60, max_pending: int = 1, max_requests: int = 16):
        for value, low, high in ((memory_limit_mb, 64, 262144), (idle_seconds, 1, 900),
                                 (max_pending, 0, 8), (max_requests, 1, 1024)):
            if type(value) is not int or not low <= value <= high:
                raise ValueError('invalid resident worker bound')
        self.python, self.worker = Path(python).resolve(), Path(worker).resolve()
        self.memory_limit_mb, self.idle_seconds = memory_limit_mb, idle_seconds
        self.max_requests = max_requests
        self._slots = threading.BoundedSemaphore(1 + max_pending)
        self._lane = threading.Lock()
        self._state = threading.RLock()
        self._closed = threading.Event()
        self._process = self._job = self._stderr_thread = self._timer = None
        self._identity = None
        self._used = self._starts = self._waiting = 0
        self._stderr = bytearray()
        self._stderr_bytes = 0

    def snapshot(self):
        with self._state:
            return {'resident': self._process is not None and self._process.poll() is None,
                'closed': self._closed.is_set(), 'process_starts': self._starts,
                'completed_requests_current_process': self._used, 'admitted_requests': self._waiting,
                'memory_limit_mb': self.memory_limit_mb,
                'memory_limit_kind': 'job_commit' if os.name == 'nt' else 'process_virtual_address_space',
                'proof_authority': 'none'}

    def _stop(self):
        with self._state:
            process, job, reader = self._process, self._job, self._stderr_thread
            self._process = self._job = self._stderr_thread = None
            self._identity = None
            if self._timer is not None:
                self._timer.cancel()
                self._timer = None
            if process is None:
                return
            if job is not None:
                job.close()  # Kill every descendant before returning a slot.
            else:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
            process.wait(timeout=5)
        if reader is not None:
            reader.join(timeout=5)
        for stream in (process.stdin, process.stdout, process.stderr):
            if stream is not None:
                stream.close()
        return process.returncode

    def _start(self, identity, environment):
        self._stop()
        kwargs = ({'creationflags': subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP}
                  if os.name == 'nt' else {'start_new_session': True})
        process = subprocess.Popen([str(self.python), '-I', '-u', '-c', _BOOTSTRAP,
            str(self.worker), str(self.memory_limit_mb)], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=environment, **kwargs)
        try:
            job = _WindowsJob(process, memory_limit_mb=self.memory_limit_mb) if os.name == 'nt' else None
        except BaseException:
            process.kill()
            process.communicate()
            raise
        with self._state:
            self._process, self._job, self._identity = process, job, identity
            self._used = 0
            self._starts += 1
            self._stderr.clear()
            self._stderr_bytes = 0

        def drain():
            while True:
                line = process.stderr.readline(4096)
                if not line:
                    return
                with self._state:
                    self._stderr.extend(line)
                    self._stderr_bytes += len(line)
                    del self._stderr[:-65536]
        reader = threading.Thread(target=drain, name='sylph-resident-stderr', daemon=True)
        self._stderr_thread = reader
        reader.start()

    def _control(self, cancelled, deadline):
        if self._closed.is_set() or (cancelled is not None and cancelled()):
            raise TaskCancelledError('resident request cancelled or owner closed')
        if time.monotonic() >= deadline:
            raise subprocess.TimeoutExpired('resident-worker', 0)

    def run(self, packet, *, identity: str, timeout: float, cancelled=None, env=None):
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout <= 0:
            raise ValueError('resident timeout must be finite and positive')
        if not isinstance(identity, str) or len(identity) != 64 or any(c not in '0123456789abcdef' for c in identity):
            raise ValueError('resident identity must be a bound SHA-256')
        timeout = check_execution_deadline(timeout)
        deadline = time.monotonic() + timeout
        request_id = uuid.uuid4().hex
        wire = json.dumps({'request_id': request_id, 'identity': identity, 'packet': packet},
                          ensure_ascii=False, allow_nan=False).encode('utf-8') + b'\n'
        if len(wire) > 2_000_000:
            raise ValueError('resident request exceeds transport bound')
        if not self._slots.acquire(blocking=False):
            raise WorkerBusyError('resident worker queue is full')
        acquired = False
        dispatched = False
        io_thread = None
        exchange = {}
        with self._state:
            self._waiting += 1
        try:
            while not acquired:
                self._control(cancelled, deadline)
                acquired = self._lane.acquire(timeout=min(.05, max(.001, deadline - time.monotonic())))
            self._control(cancelled, deadline)
            with self._state:
                if self._timer is not None:
                    self._timer.cancel()
                reused = (self._process is not None and self._process.poll() is None
                          and self._identity == identity and self._used < self.max_requests)
            if not reused:
                self._start(identity, {**os.environ, **(env or {})})
            with self._state:
                process = self._process
                self._stderr.clear()
                self._stderr_bytes = 0
            done, exchange = threading.Event(), {}

            def io():
                try:
                    process.stdin.write(wire)
                    process.stdin.flush()
                    raw = process.stdout.readline(16_000_001)
                    exchange['raw_stdout'] = raw
                    if not raw or len(raw) > 16_000_000 or not raw.endswith(b'\n'):
                        raise ValueError('resident response absent, incomplete or oversized')
                    exchange['reply'] = json.loads(raw)
                except BaseException as error:
                    exchange['error'] = error
                finally:
                    done.set()
            io_thread = threading.Thread(target=io, name='sylph-resident-request')
            dispatched = True
            io_thread.start()
            while not done.wait(.02):
                self._control(cancelled, deadline)
                if process.poll() is not None:
                    # A descendant may still hold stdout open. Do not wait for
                    # its EOF before killing the owned process group/job.
                    raise ValueError('resident worker exited before completing its response')
            self._control(cancelled, deadline)
            if 'error' in exchange:
                raise exchange['error']
            reply = exchange['reply']
            if (not isinstance(reply, dict) or reply.get('request_id') != request_id
                    or reply.get('identity') != identity or set(reply) != {'request_id', 'identity', 'result'}):
                raise ValueError('resident response belongs to another request or model')
            if not isinstance(reply['result'], dict):
                raise ValueError('resident response result must be an object')
            with self._state:
                self._used += 1
                stderr = self._stderr.decode('utf-8', errors='replace')
                truncated = self._stderr_bytes > 65536
            result = subprocess.CompletedProcess('resident-worker', 0, json.dumps(reply['result']), stderr)
            result.worker_reused = reused
            result.worker_identity = identity
            result.stderr_truncated = truncated
            return result
        except BaseException as error:
            error.request_dispatched = dispatched
            if acquired:
                with self._state:
                    already_exited = self._process is not None and self._process.poll() is not None
                error.worker_exit_code = self._stop()
                error.worker_terminated_by_host = not already_exited
                if io_thread is not None:
                    io_thread.join(timeout=5)
                with self._state:
                    error.stderr = self._stderr.decode('utf-8', errors='replace')
                    error.stderr_truncated = self._stderr_bytes > 65536
                error.stdout = exchange.get('raw_stdout', b'')
            raise
        finally:
            if io_thread is not None:
                io_thread.join(timeout=5)
            if acquired:
                def idle():
                    if self._lane.acquire(blocking=False):
                        try:
                            self._stop()
                        finally:
                            self._lane.release()
                with self._state:
                    if self._process is not None and not self._closed.is_set():
                        self._timer = threading.Timer(self.idle_seconds, idle)
                        self._timer.daemon = True
                        self._timer.start()
                self._lane.release()
            with self._state:
                self._waiting -= 1
            self._slots.release()

    def close(self):
        self._closed.set()
        self._stop()
        # A barrier for an active call, so ownership cannot outlive teardown.
        with self._lane:
            pass
