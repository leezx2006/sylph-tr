"""Owned WSL Lean child group: monotonic timeout and host-lease cancellation.

This is a process lifetime guard, not a hard memory limit or proof checker.
It never changes the Tamarin resource policy. Invoked only by lake-wsl.ps1
when the host Lean client supplies its private, per-call lease directory.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import time


def _write(path, value):
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value), encoding="utf-8")
    temporary.replace(path)


def instance_identity():
    return {'boot_id': Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
            'pid_namespace': os.readlink('/proc/self/ns/pid')}


def cleanup(owner_path, token, command_sha256):
    """Kill only an independently identified group created by this invocation."""
    owner = json.loads(owner_path.read_text(encoding="utf-8"))
    if owner.get('token') != token or owner.get('command_sha256') != command_sha256:
        raise ValueError('cleanup invocation mismatch')
    instance = instance_identity()
    if 'instance' in owner and owner['instance'] != instance:
        # A fresh WSL instance may reuse both PID and boot-relative start ticks.
        # Never signal its unrelated group. The original instance has ended.
        return {'signalled_members':0, 'live_members_after':0,
                'reason':'original_instance_ended', 'owner_instance':owner['instance'],
                'current_instance':instance}
    pid = owner["pid"]
    if type(pid) is not int or pid < 2:
        raise ValueError("invalid owned child pid")
    marker = ("SYLPH_TR_LEAN_OWNER=" + owner["token"]).encode()
    def live_members():
        result = []
        for process in Path('/proc').iterdir():
            if not process.name.isdigit():
                continue
            try:
                stat = process.joinpath('stat').read_text().rsplit(')',1)[1].split()
                if int(stat[2]) != pid or stat[0] == 'Z':
                    continue
                environment = process.joinpath('environ').read_bytes().split(b'\0')
                if (int(stat[3]) != pid or marker not in environment
                        or (int(process.name) == pid and stat[19] != owner['start_time'])
                        or (owner['start_time'] is not None and int(stat[19]) < int(owner['start_time']))):
                    raise ValueError('owned group identity changed; refusing unrelated process: ' + json.dumps({
                        'pid': int(process.name), 'group': int(stat[2]), 'session': int(stat[3]),
                        'expected_group': pid, 'marker_matches': marker in environment,
                        'start_time': stat[19], 'expected_start_time': owner['start_time']}))
                result.append(int(process.name))
            except (FileNotFoundError, ProcessLookupError):
                continue
        return result
    members = live_members()
    if members:
        try:
            os.killpg(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + .8
        while live_members():
            if time.monotonic() >= deadline:
                raise RuntimeError('owned process group did not stop')
            time.sleep(.01)
    return {'signalled_members':len(members), 'live_members_after':0}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--cleanup", type=Path)
    parser.add_argument("--lease", type=Path)
    parser.add_argument("--timeout", type=float)
    parser.add_argument("--token")
    parser.add_argument("--command-sha256")
    parser.add_argument("command", nargs=argparse.REMAINDER)
    args = parser.parse_args()
    if args.cleanup is not None:
        print(json.dumps(cleanup(args.cleanup, args.token, args.command_sha256)), flush=True)
        return 0
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command or args.lease is None or not args.timeout or args.timeout <= 0 or not args.token or not args.command_sha256:
        raise ValueError("host-owned lease, deadline and command are required")
    owner_path = args.lease.with_suffix(".owner.json")
    stopped_path = args.lease.with_suffix(".stopped.json")
    # No child is created if cancellation preceded the WSL startup.
    previous = args.lease.read_bytes()
    environment = {**os.environ, "SYLPH_TR_LEAN_OWNER": args.token}
    child = subprocess.Popen(command, stdin=subprocess.DEVNULL, env=environment, start_new_session=True)
    stat = Path("/proc") / str(child.pid) / "stat"
    try:
        try:
            birth = stat.read_text().rsplit(")", 1)[1].split()[19]
        except FileNotFoundError:
            birth = None  # An already-exited child cannot need identity cleanup.
        receipt = {"schema_version": "sylph-tr.lean-process/2.0", "pid": child.pid,
                   "token": args.token, "start_time": birth, "command_sha256": args.command_sha256,
                   "actual_command_sha256": hashlib.sha256(json.dumps(command).encode()).hexdigest(),
                   "supervisor_pid": os.getpid(), "phase": "started", "started_monotonic": time.monotonic(),
                   "instance": instance_identity()}
        _write(owner_path, receipt)
    except BaseException:
        try:
            os.killpg(child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        child.wait()
        raise
    deadline, lease_seen = time.monotonic() + args.timeout, time.monotonic()
    stopped = [False]
    for number in (signal.SIGTERM, signal.SIGHUP, signal.SIGINT):
        signal.signal(number, lambda *_: stopped.__setitem__(0, True))
    reason = "exited"
    lease_detail = None
    try:
        while child.poll() is None:
            try:
                current = args.lease.read_bytes()
            except OSError as exc:
                reason = "host_cancelled_or_disconnected"
                lease_detail = {'cause':'lease_read_failed', 'errno':exc.errno}
                break
            if current != previous:
                previous, lease_seen = current, time.monotonic()
            if stopped[0] or time.monotonic() - lease_seen > 2.0:
                reason = "host_cancelled_or_disconnected"
                lease_detail = {'cause':'host_signal' if stopped[0] else 'heartbeat_expired',
                                'age_seconds':time.monotonic() - lease_seen}
                break
            if time.monotonic() >= deadline:
                reason = "timeout"
                break
            time.sleep(0.025)
    finally:
        cleaned = cleanup(owner_path, args.token, args.command_sha256)
        child.wait()
        _write(stopped_path, {**receipt, "phase": "stopped", "reason": reason,
                             "return_code": child.returncode, "stopped_monotonic": time.monotonic(),
                             "cleanup": cleaned, "lease_detail":lease_detail})
    return child.returncode if reason == "exited" else 124 if reason == "timeout" else 125


if __name__ == "__main__":
    raise SystemExit(main())
