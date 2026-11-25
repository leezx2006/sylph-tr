"""Resource admission controls; synthetic probes never count as real proofs."""
import hashlib
import json
from pathlib import Path
from types import SimpleNamespace
import subprocess
import sys

import pytest

from sylph_tr.verification import bounded_process as bounded


def capability():
    return {'schema_version': 'sylph-tr.rlimit-as-probe/1.0',
            'limit_bytes': 64 * 1024 * 1024, 'attempt_bytes': 128 * 1024 * 1024,
            'probe_source_sha256': hashlib.sha256(bounded.LINUX_MEMORY_PROBE_CHILD.encode()).hexdigest(),
            'enforced': True}


def test_native_linux_tamarin_uses_the_same_demonstrated_supervisor(monkeypatch, tmp_path):
    # Simulate Linux tool discovery on this Windows unit host. Real capability
    # probes are a separate integration and deployment qualification.
    monkeypatch.setattr(bounded, 'platform', SimpleNamespace(system=lambda: 'Linux'), raising=False)
    monkeypatch.setattr('sylph_tr.verification.environment.collect_proof_toolchain_fingerprint',
        lambda _: {'verified_identity': True, 'adapter': 'direct',
                   'runtime': {'tamarin_binary': '/usr/local/bin/tamarin-prover'}})
    payload = {'path': '/usr/bin/python3.12', 'sha256': 'a' * 64, 'version': 'fixture',
               'memory_limit': capability(), 'host': {'kernel': 'fixture'}}
    monkeypatch.setattr(bounded.subprocess, 'run', lambda *a, **k:
        subprocess.CompletedProcess(a[0], 0, json.dumps(payload).encode(), b''))
    runtime = bounded.execution_runtime_identity('tamarin-prover')
    assert runtime['backend'] == 'linux-supervisor'
    bounded._require_memory_capability(runtime)
    command = bounded.execution_command_for(['tamarin-prover', '--prove=Goal'], cwd=tmp_path,
        runtime=runtime, timeout_seconds=3, max_memory_bytes=64*1024*1024)
    assert command[:2] == ['/usr/bin/python3.12', '-c']
    assert command[-2:] == ['/usr/local/bin/tamarin-prover', '--prove=Goal']
    assert bounded.LINUX_SUPERVISOR in command


def test_cancel_during_identity_probe_never_starts_a_child(monkeypatch, tmp_path):
    cancelled = [False]
    def identity(_):
        cancelled[0] = True
        return {'backend': 'native', 'memory_limit_enforced': False}
    monkeypatch.setattr(bounded, 'execution_runtime_identity', identity)
    def forbidden(*a, **k):
        raise AssertionError('child started after cancellation during probe')
    monkeypatch.setattr(bounded.subprocess, 'Popen', forbidden)
    result = bounded.run_bounded([sys.executable, '-c', 'print(1)'], cwd=tmp_path,
        timeout_seconds=3, max_output_bytes=1024, cancelled=lambda: cancelled[0])
    assert result.stop_reason == 'cancelled' and result.return_code is None


@pytest.mark.parametrize('cap', [None, {'enforced': True}, {**capability(), 'enforced': False}])
def test_native_linux_commands_reject_unsupported_or_forged_memory(cap, tmp_path):
    runtime = {'backend': 'linux-supervisor', 'memory_limit_enforced': True,
               'memory_limit_capability': cap}
    with pytest.raises(ValueError, match='memory'):
        bounded.execution_command_for(['tamarin-prover'], cwd=tmp_path, runtime=runtime,
            timeout_seconds=3, max_memory_bytes=64*1024*1024)


def test_existing_compiler_experiment_preflight_requires_memory_capability(tmp_path, monkeypatch):
    from sylph_tr.evaluation.compiler_v4_experiment import Experiment
    from sylph_tr.evaluation import public_trace_pilot
    monkeypatch.setattr(public_trace_pilot, '_configuration', lambda *a: {'TAMARIN_PROVER':'fixture'})
    monkeypatch.setattr(public_trace_pilot, '_wsl_inventory', lambda: {})
    monkeypatch.setattr('shutil.which', lambda _: None)
    monkeypatch.setattr(bounded, 'execution_runtime_identity',
        lambda _: {'backend':'native', 'memory_limit_enforced':False})
    experiment = Experiment.__new__(Experiment)
    experiment.root, experiment.output, experiment.result = tmp_path, tmp_path, {}
    experiment.preflight()
    assert experiment.result['preflight']['proof_runtime']['ready'] is False
