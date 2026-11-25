"""Host-owned Lean process transport. Receipts describe execution, not proofs."""
from __future__ import annotations

import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
from .wsl_config import distribution_name


def _digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def _wsl_path(path):
    value = str(Path(path).resolve())
    if len(value) < 3 or value[1] != ':':
        raise ValueError('WSL ownership path must be drive-qualified')
    return '/mnt/' + value[0].lower() + '/' + value[3:].replace('\\', '/')


def _heartbeat(lease, stop, evidence):
    """Sharing violations may defer one heartbeat, never extend its lease/deadline."""
    counter = 1
    while not stop.wait(0.2):
        try:
            pending = lease.with_suffix('.heartbeat')
            pending.write_text(str(counter), encoding='utf-8')
            pending.replace(lease)
            evidence['writes'] = counter
            evidence['last_write_monotonic'] = time.monotonic()
            counter += 1
        except OSError as exc:
            evidence['errors'] = evidence.get('errors', 0) + 1
            evidence['last_error'] = {'type': type(exc).__name__, 'errno': exc.errno,
                                      'winerror': getattr(exc, 'winerror', None)}
            # Windows/DrvFS readers can briefly hold the old file against rename.
            # The supervisor's existing two-second expiry remains authoritative.
            if getattr(exc, 'winerror', None) not in {5, 32, 33}:
                evidence['stopped_on_error'] = True
                return


def validate_receipt(owner, stopped, token, command_hash):
    """Never accept a previous invocation's stopped file as current evidence."""
    if not isinstance(owner, dict) or not isinstance(stopped, dict):
        raise ValueError('receipt must be an object')
    for row in (owner, stopped):
        if (row.get('schema_version') != 'sylph-tr.lean-process/2.0'
                or row.get('token') != token or row.get('command_sha256') != command_hash
                or type(row.get('pid')) is not int or row['pid'] < 2):
            raise ValueError('receipt invocation binding mismatch')
        instance = row.get('instance')
        if not isinstance(instance, dict) or any(not isinstance(instance.get(k), str) or not instance[k]
                                                 for k in ('boot_id', 'pid_namespace')):
            raise ValueError('receipt instance identity is incomplete')
        if (not isinstance(row.get('actual_command_sha256'), str) or len(row['actual_command_sha256']) != 64
                or 'start_time' not in row or type(row.get('started_monotonic')) not in (int, float)):
            raise ValueError('receipt process evidence is incomplete')
    if owner.get('phase') != 'started':
        raise ValueError('owner receipt is not a start record')
    if any(stopped.get(key) != owner.get(key) for key in ('pid', 'start_time', 'actual_command_sha256', 'instance', 'started_monotonic')):
        raise ValueError('receipt process identity mismatch')
    if stopped.get('phase') != 'stopped' or type(stopped.get('return_code')) is not int:
        raise ValueError('receipt is not terminal')
    if stopped.get('reason') not in {'exited', 'timeout', 'host_cancelled_or_disconnected'}:
        raise ValueError('unknown supervisor stop reason')
    cleanup = stopped.get('cleanup')
    if (not isinstance(cleanup, dict) or type(cleanup.get('live_members_after')) is not int
            or cleanup['live_members_after'] != 0 or type(cleanup.get('signalled_members')) is not int
            or cleanup['signalled_members'] < 0):
        raise ValueError('receipt does not confirm owned group cleanup')
    if (type(stopped.get('stopped_monotonic')) not in (int, float)
            or not math.isfinite(stopped['stopped_monotonic'])
            or not math.isfinite(owner['started_monotonic'])
            or stopped['stopped_monotonic'] < owner['started_monotonic']):
        raise ValueError('receipt timeline is invalid')


def run_lean_command(client, arguments, *, cancelled=None, timeout_seconds=None, extra_env=None):
    from sylph_tr.execution.budget import check_execution_deadline
    from sylph_tr.runtime.providers.cancellable_process import run_cancellable_process
    from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError
    from sylph_tr.verification.lean_kernel_client import LeanKernelError
    check_execution_deadline()
    for value in (client.timeout_seconds, timeout_seconds):
        if value is not None and (type(value) not in (int, float) or not math.isfinite(value) or value <= 0):
            raise LeanKernelError('Lean timeout must be finite and positive', status='invalid_input')
    started = time.monotonic()
    invocation = uuid.uuid4().hex
    command = [client.lake_path, 'env', 'lean', *map(str, arguments)]
    command_hash = _digest(json.dumps(command, ensure_ascii=False, separators=(',', ':')))
    execution = {'execution_id': invocation, 'command': command, 'command_sha256': command_hash,
                 'status': 'not_started', 'kernel_process_calls': 0, 'timeline': []}

    def stage(name, **values):
        execution.update(values)
        execution['timeline'].append({'phase': name, 'elapsed_seconds': time.monotonic() - started})

    def fail(status, message, cause=None):
        execution.update(status=status, duration_seconds=time.monotonic() - started)
        raise LeanKernelError(message, status=status, execution=execution) from cause

    if cancelled is not None and cancelled():
        error = TaskCancelledError('Lean execution cancelled before dispatch')
        execution['status'] = 'cancelled'
        error.execution = execution
        raise error
    environment = {**os.environ, **(extra_env or {})}
    lake = Path(client.lake_path)
    if lake.parent.name.lower() == 'bin' and (lake.parent.parent / 'toolchains').is_dir():
        environment.setdefault('ELAN_HOME', str(lake.parent.parent))
    limit = min(client.timeout_seconds, timeout_seconds) if timeout_seconds is not None else client.timeout_seconds
    timeout = check_execution_deadline(limit)
    execution['timeout_seconds'] = timeout
    is_wsl = lake.name.lower() == 'lake-wsl.cmd'
    completed, caught = None, None
    with tempfile.TemporaryDirectory(prefix='sylph-lean-execution-') as temporary:
        lease = Path(temporary) / 'lease'
        stop, worker = threading.Event(), None
        cleanup_end = None
        def stop_lease():
            nonlocal cleanup_end
            if cleanup_end is None:
                cleanup_end = time.monotonic()+5.0
                execution['cleanup_budget_seconds'] = 5.0
            stop.set()
            if worker is not None:
                worker.join()
            try:
                lease.unlink(missing_ok=True)
            except OSError as error:
                if getattr(error,'winerror',None) not in {5,32,33}:
                    raise
                # Stopping heartbeats still expires the existing two-second
                # lease; a brief sharing violation cannot extend that lease.
                execution['lease_remove_error'] = {'winerror':error.winerror,'errno':error.errno}
        if is_wsl:
            lease.write_text('0', encoding='utf-8')
            execution['heartbeat'] = {'writes': 0, 'errors': 0}
            worker = threading.Thread(target=_heartbeat, args=(lease, stop, execution['heartbeat']), name='sylph-lean-lease')
            worker.start()
            environment.update(SYLPH_TR_LEAN_LEASE_FILE=str(lease), SYLPH_TR_LEAN_OWNER_TOKEN=invocation,
                               SYLPH_TR_LEAN_COMMAND_SHA256=command_hash,
                               SYLPH_TR_LEAN_TIMEOUT_SECONDS=str(timeout))
        try:
            stage('dispatch', status='running', kernel_process_calls=1)
            runner, extra = run_cancellable_process, {}
            if is_wsl:
                from sylph_tr.verification.lean_wsl_transport import run_wsl_leased_process
                runner, extra = run_wsl_leased_process, {'stop_lease':stop_lease}
                execution['host_ownership'] = 'wsl_client_handle_only; Linux nonce-bound group; no Windows descendant Job'
            completed = runner(command, input='', cancelled=cancelled,
                cwd=client.formal_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, encoding='utf-8', errors='replace', timeout=timeout, env=environment, **extra)
            if hasattr(completed,'transport_command'):
                execution['transport_command'] = completed.transport_command
            stage('transport_returned', return_code=completed.returncode,
                  stdout_sha256=_digest(completed.stdout), stderr_sha256=_digest(completed.stderr))
        except (OSError, subprocess.SubprocessError, TaskCancelledError) as exc:
            caught = exc
            stage('transport_exception', exception_type=type(exc).__name__)
        finally:
            if worker is not None:
                stop_lease()
                owner_path, stopped_path = lease.with_suffix('.owner.json'), lease.with_suffix('.stopped.json')
                if owner_path.exists():
                    try:
                        execution['supervisor_owner'] = json.loads(owner_path.read_text(encoding='utf-8'))
                    except (OSError, ValueError) as exc:
                        fail('receipt_invalid', 'WSL owner receipt is unreadable', exc)
                    remaining = max(0, cleanup_end-time.monotonic())
                    cleanup_deadline = time.monotonic() + min(2.0, max(0,remaining-3.0))
                    while not stopped_path.exists() and time.monotonic() < cleanup_deadline:
                        time.sleep(0.025)
                    if not stopped_path.exists():
                        remaining = cleanup_end-time.monotonic()
                        if remaining <= 0:
                            fail('cleanup_unconfirmed', 'owned WSL cleanup exceeded its existing five-second envelope')
                        try:
                            cleanup = subprocess.run([shutil.which('wsl.exe') or 'wsl.exe', '-d', distribution_name(environment),
                                '--exec', '/usr/bin/python3', _wsl_path(lake.with_name('lean_process_supervisor.py')),
                                '--cleanup', _wsl_path(owner_path), '--token', invocation,
                                '--command-sha256', command_hash], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=min(3,remaining), check=False)
                            stage('owned_cleanup', cleanup_process_calls=1, cleanup_return_code=cleanup.returncode)
                            execution['cleanup_stdout'] = cleanup.stdout.decode('utf-8', errors='replace')[-8192:]
                            execution['cleanup_stderr'] = cleanup.stderr.decode('utf-8', errors='replace')[-8192:]
                            if cleanup.returncode != 0:
                                fail('cleanup_unconfirmed', 'owned WSL cleanup was not confirmed: ' + execution['cleanup_stderr'])
                            try:
                                cleanup_result = json.loads(execution['cleanup_stdout'])
                                if not isinstance(cleanup_result, dict) or cleanup_result.get('live_members_after') != 0:
                                    raise ValueError('cleanup did not confirm terminal group')
                            except (ValueError, TypeError) as exc:
                                fail('cleanup_unconfirmed', 'owned WSL cleanup result is malformed', exc)
                            execution['supervisor_receipt'] = {'reason': 'nonce_and_birth_bound_cleanup_completed', 'cleanup': cleanup_result}
                        except (OSError, subprocess.SubprocessError) as exc:
                            fail('cleanup_unconfirmed', 'owned WSL cleanup transport failed', exc)
                    else:
                        try:
                            owner = json.loads(owner_path.read_text(encoding='utf-8'))
                            receipt = json.loads(stopped_path.read_text(encoding='utf-8'))
                            validate_receipt(owner, receipt, invocation, command_hash)
                            execution['supervisor_receipt'] = receipt
                            stage('receipt_validated')
                        except (OSError, ValueError, TypeError) as exc:
                            fail('receipt_invalid', 'WSL receipt identity or terminal state is invalid', exc)
                    execution['process_lifetime_guard'] = 'wsl_owned_group_with_host_lease_and_monotonic_timeout'
                elif completed is not None and completed.returncode == 0:
                    fail('receipt_missing', 'WSL stdout without an owned terminal receipt cannot authorize a result')
            else:
                execution['process_lifetime_guard'] = 'native_owned_process_tree'
        execution['duration_seconds'] = time.monotonic() - started
        if isinstance(caught, TaskCancelledError) or (completed is not None and getattr(completed, 'cancelled', False)) or (cancelled is not None and cancelled()):
            execution['status'] = 'cancelled'
            error = caught if isinstance(caught, TaskCancelledError) else TaskCancelledError('Lean execution cancelled')
            error.execution = execution
            raise error
        if caught is not None:
            fail('timeout' if isinstance(caught, subprocess.TimeoutExpired) else 'startup_failed', 'Lean transport did not complete', caught)
        reason = execution.get('supervisor_receipt', {}).get('reason')
        if reason == 'timeout':
            fail('timeout', 'owned Lean child exceeded its deadline')
        if reason == 'host_cancelled_or_disconnected':
            fail('host_disconnected', 'owned Lean child lost its host lease')
        if is_wsl and completed.returncode == 0:
            if reason != 'exited':
                fail('receipt_missing', 'successful transport lacks a normal terminal receipt')
            if execution['supervisor_receipt']['return_code'] != 0:
                fail('receipt_invalid', 'transport and supervisor exit codes disagree')
        try:
            check_execution_deadline()
        except Exception as exc:
            execution['status'] = 'budget_exhausted'
            exc.execution = execution
            raise
        execution['status'] = 'exited' if completed.returncode == 0 else 'abnormal_exit'
        return completed, execution
