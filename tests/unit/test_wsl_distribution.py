import hashlib
import os
from pathlib import Path

import pytest

from sylph_tr.verification.wsl_config import distribution_name
from sylph_tr.verification.bounded_process import LINUX_MEMORY_PROBE_CHILD, execution_command_for


@pytest.mark.parametrize('value', ['', '--exec', 'a b', 'a;sh', '../other', 'x' * 65])
def test_invalid_instance_is_rejected(value):
    with pytest.raises(ValueError):
        distribution_name({'SYLPH_TR_WSL_DISTRIBUTION': value})


def test_default_is_compatible_and_explicit_environment_wins(monkeypatch):
    monkeypatch.setenv('SYLPH_TR_WSL_DISTRIBUTION', 'unrelated')
    assert distribution_name({}) == 'Ubuntu-24.04'
    assert distribution_name({'SYLPH_TR_WSL_DISTRIBUTION': 'Sylph-TR'}) == 'Sylph-TR'


@pytest.mark.skipif(os.name != 'nt', reason='Windows path transport')
def test_prover_dispatch_uses_fingerprinted_instance_not_current_environment(monkeypatch):
    runtime = {'backend': 'wsl-linux-supervisor', 'memory_limit_enforced': True,
        'wsl': 'wsl.exe', 'wsl_distribution': 'Sylph-TR', 'tamarin_binary': '/opt/tamarin/tamarin-prover',
        'interpreter': {'path': '/usr/bin/python3'},
        'memory_limit_capability': {'schema_version': 'sylph-tr.rlimit-as-probe/1.0',
            'limit_bytes': 64 * 1024 * 1024, 'attempt_bytes': 128 * 1024 * 1024,
            'probe_source_sha256': hashlib.sha256(LINUX_MEMORY_PROBE_CHILD.encode()).hexdigest(), 'enforced': True}}
    monkeypatch.setenv('SYLPH_TR_WSL_DISTRIBUTION', 'different-instance')
    command = execution_command_for(['tamarin-wsl.cmd', '--version'], cwd=Path.cwd(), runtime=runtime,
        timeout_seconds=10, max_memory_bytes=1024**3)
    assert command[1:3] == ['-d', 'Sylph-TR']
    del runtime['wsl_distribution']
    with pytest.raises(ValueError):
        execution_command_for(['tamarin-wsl.cmd'], cwd=Path.cwd(), runtime=runtime,
            timeout_seconds=10, max_memory_bytes=1024**3)
