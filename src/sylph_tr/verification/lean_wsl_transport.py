"""WSL client handle plus Linux lease ownership, never a Windows descendant job.

WSL1 may attach shared distribution processes below a launching Windows client.
A per-call kill-on-close Job Object can therefore terminate another Linux call.
The fixed Linux supervisor owns Lean; the host only owns its wsl.exe handle.
"""
import os
from pathlib import Path
import shutil
import subprocess
import time

from sylph_tr.verification.lean_transport import _wsl_path
from sylph_tr.verification.wsl_config import distribution_name


def wsl_command(command, cwd, env):
    if Path(command[0]).name.lower() != 'lake-wsl.cmd' or list(command[1:3]) != ['env','lean']:
        raise ValueError('WSL Lean transport requires the fixed lake adapter')
    def mapped(value):
        value = str(value)
        return _wsl_path(value) if len(value)>2 and value[1]==':' else value
    lake = ['/opt/lean-4.33.0-linux/bin/lake']
    if env.get('LEAN_PATH'):
        lake = ['/usr/bin/env','LEAN_PATH='+':'.join(mapped(p) for p in env['LEAN_PATH'].split(';'))]+lake
    return [shutil.which('wsl.exe') or 'wsl.exe','-d',distribution_name(env),'--cd',_wsl_path(cwd),
        '--exec','/usr/bin/python3',_wsl_path(Path(command[0]).with_name('lean_process_supervisor.py')),
        '--lease',_wsl_path(env['SYLPH_TR_LEAN_LEASE_FILE']),
        '--timeout',env['SYLPH_TR_LEAN_TIMEOUT_SECONDS'],'--token',env['SYLPH_TR_LEAN_OWNER_TOKEN'],
        '--command-sha256',env['SYLPH_TR_LEAN_COMMAND_SHA256'],'--',*lake,*map(mapped,command[1:])]


def run_wsl_leased_process(command, *, input, timeout, cancelled=None, stop_lease, cwd, env, **kwargs):
    """Return only after exit, or fail within deadline plus bounded owned cleanup."""
    if input not in ('', b'', None):
        raise ValueError('Lean WSL transport does not accept interactive stdin')
    transport = wsl_command(command,cwd,env)
    flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP if os.name=='nt' else 0
    process = subprocess.Popen(transport,stdin=subprocess.DEVNULL,cwd=cwd,env=env,
                               creationflags=flags,**kwargs)
    deadline = time.monotonic()+timeout
    was_cancelled = timed_out = False
    while True:
        was_cancelled = cancelled is not None and cancelled()
        timed_out = time.monotonic() >= deadline
        if was_cancelled or timed_out:
            # Let the Linux supervisor reclaim its nonce-bound group first.
            # Killing a host tree here would include WSL's shared runtime.
            stop_lease()
            try:
                stdout,stderr = process.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                process.kill()  # This exact client handle, never a descendant tree.
                stdout,stderr = process.communicate(timeout=1)
            break
        try:
            stdout,stderr = process.communicate(timeout=min(.05,max(.001,deadline-time.monotonic())))
            break
        except subprocess.TimeoutExpired:
            continue
    if timed_out:
        raise subprocess.TimeoutExpired(transport,timeout,output=stdout,stderr=stderr)
    result = subprocess.CompletedProcess(command,process.returncode,stdout,stderr)
    result.cancelled = was_cancelled
    result.transport_command = transport
    return result
