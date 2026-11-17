"""Probe the test-only guard in child interpreters, never open real hidden data."""
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]


def probe(code):
    env = {**os.environ, 'SYLPH_TEST_GUARD': 'offline', 'PYTHONDONTWRITEBYTECODE': '1',
           'PYTHONPATH': str(ROOT / 'tools/testing/guards')}
    return subprocess.run([sys.executable, '-B', '-c', code], cwd=ROOT,
                          env=env, capture_output=True, text=True)


def test_hidden_name_is_denied_before_open_even_if_nonexistent():
    result = probe("open('does-not-exist/blind-oracle.json')")
    assert result.returncode != 0
    assert 'test guard: hidden oracle' in result.stderr


def test_daily_configuration_is_not_loaded():
    # Emit an audit event, not an actual file read (even before the guard exists).
    result = probe("import sys; sys.audit('open', '.env', 'r', 0)")
    assert result.returncode != 0
    assert 'test guard: private or historical path' in result.stderr


def test_network_is_blocked_before_connect():
    result = probe("import sys; sys.audit('socket.connect', None, ('203.0.113.1', 443))")
    assert result.returncode != 0
    assert 'test guard: non-loopback network' in result.stderr


def test_external_tool_is_blocked_before_launch():
    result = probe("import sys; sys.audit('subprocess.Popen', 'codex.exe', ['codex.exe'], None, None)")
    assert result.returncode != 0
    assert 'test guard: external tool' in result.stderr


def test_source_and_isolated_fixture_remain_readable():
    result = probe("import pathlib, tempfile; assert pathlib.Path('pyproject.toml').read_text(); "
                   "d=tempfile.TemporaryDirectory(); p=pathlib.Path(d.name)/'fixture.json'; "
                   "p.write_text('{}'); assert p.read_text()=='{}'; d.cleanup()")
    assert result.returncode == 0, result.stderr


def test_guard_is_inherited_by_python_child():
    result = probe("import subprocess, sys; raise SystemExit(subprocess.run([sys.executable, '-c', "
                   "\"import sys; sys.audit('open', 'blind-oracle.json', 'r', 0)\"]).returncode)")
    assert result.returncode != 0
    assert 'test guard: hidden oracle' in result.stderr
