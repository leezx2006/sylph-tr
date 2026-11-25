"""Transport evidence is not a Boolean proof; exercise the production boundary."""
import subprocess
from pathlib import Path
from unittest.mock import patch

import pytest

from sylph_tr.verification.lean_kernel_client import LeanKernelClient, LeanKernelError

ROOT = Path(__file__).resolve().parents[2]
pytestmark = pytest.mark.kernel_transport_boundary


def fake_result(code=0, version='4.33.0'):
    return subprocess.CompletedProcess([], code, f'"SYLPH_TR_LEAN_VERSION:{version}"\ntrue\n', '')


def test_successful_wsl_stdout_without_owned_receipt_cannot_authorize():
    client = LeanKernelClient(ROOT / 'formal', str(ROOT / 'tools/environment/lake-wsl.cmd'))
    with patch('sylph_tr.verification.lean_wsl_transport.run_wsl_leased_process', return_value=fake_result()):
        with pytest.raises(LeanKernelError) as error:
            client.evaluate_bool_checked('', 'true')
    assert error.value.status == 'receipt_missing'


def test_wrong_actual_tool_version_cannot_authorize(tmp_path):
    import sys
    client = LeanKernelClient(ROOT / 'formal', sys.executable)
    with patch('sylph_tr.runtime.providers.cancellable_process.run_cancellable_process', return_value=fake_result(version='0.0.1')):
        with pytest.raises(LeanKernelError) as error:
            client.evaluate_bool_checked('', 'true')
    assert error.value.status == 'version_mismatch'


def test_nonzero_exit_has_terminal_status_and_output_evidence():
    import sys
    client = LeanKernelClient(ROOT / 'formal', sys.executable)
    with patch('sylph_tr.runtime.providers.cancellable_process.run_cancellable_process', return_value=fake_result(code=9)):
        with pytest.raises(LeanKernelError) as error:
            client.evaluate_bool_checked('', 'true')
    assert error.value.status == 'abnormal_exit'
    assert error.value.execution['status'] == 'abnormal_exit'
    assert error.value.execution['return_code'] == 9
    assert error.value.execution['stdout_sha256']


def test_client_discovery_honors_shared_host_configuration(monkeypatch):
    import sys
    monkeypatch.setenv('SYLPH_TR_LEAN_LAKE_PATH', sys.executable)
    monkeypatch.delenv('SYLPH_TR_LAKE_PATH', raising=False)
    assert Path(LeanKernelClient.discover().lake_path) == Path(sys.executable).resolve()


def test_conflicting_host_configuration_is_rejected(monkeypatch, tmp_path):
    monkeypatch.setenv('SYLPH_TR_LEAN_LAKE_PATH', str(tmp_path / 'a'))
    monkeypatch.setenv('SYLPH_TR_LAKE_PATH', str(tmp_path / 'b'))
    with pytest.raises(LeanKernelError) as error:
        LeanKernelClient.discover()
    assert error.value.status == 'configuration_conflict'


@pytest.mark.parametrize('field,value', [('token', 'previous-call'), ('pid', True),
    ('start_time', 'different-birth'), ('command_sha256', '0'*64), ('phase', 'started'),
    ('return_code', '0'), ('reason', 'unknown'), ('stopped_monotonic', float('nan')),
    ('instance', {}), ('instance', {'boot_id':'other', 'pid_namespace':'pid:[123]'}),
    ('started_monotonic',1.5), ('cleanup',{}),
    ('cleanup',{'live_members_after':1,'signalled_members':0})])
def test_replayed_or_malformed_terminal_receipt_is_rejected(field, value):
    from sylph_tr.verification.lean_transport import validate_receipt
    owner = {'schema_version': 'sylph-tr.lean-process/2.0', 'pid': 42, 'token': 'current-call',
             'command_sha256': '1'*64, 'actual_command_sha256': '2'*64, 'start_time': '123',
             'phase': 'started', 'started_monotonic': 1.0,
             'instance': {'boot_id':'test-boot', 'pid_namespace':'pid:[123]'}}
    receipt = {**owner, 'phase': 'stopped', 'reason': 'exited', 'return_code': 0, 'stopped_monotonic': 2.0,
               'cleanup':{'live_members_after':0,'signalled_members':0}}
    validate_receipt(owner, receipt, 'current-call', '1'*64)
    receipt[field] = value
    with pytest.raises(ValueError):
        validate_receipt(owner, receipt, 'current-call', '1'*64)


@pytest.mark.parametrize('limit', [False, 0, -1, float('nan'), float('inf'), '30'])
def test_development_transport_rejects_invalid_timeout_before_dispatch(limit):
    import sys
    from sylph_tr.verification.lean_transport import run_lean_command
    client = LeanKernelClient(ROOT / 'formal', sys.executable)
    with patch('sylph_tr.runtime.providers.cancellable_process.run_cancellable_process', side_effect=AssertionError('must not dispatch')):
        with pytest.raises(LeanKernelError, match='finite and positive'):
            run_lean_command(client, ['--version'], timeout_seconds=limit)


@pytest.mark.parametrize('temporary', [True, False])
def test_heartbeat_sharing_violation_does_not_silently_disable_lease(tmp_path, temporary):
    from sylph_tr.verification.lean_transport import _heartbeat
    lease = tmp_path/'lease'
    lease.write_text('0')
    calls = []
    error = PermissionError('controlled file access failure')
    error.winerror = 32 if temporary else 999
    replace = Path.replace
    def attempt(path, target):
        calls.append(path)
        if len(calls) == 1:
            raise error
        return replace(path, target)
    class ThreeTicks:
        count = 0
        def wait(self, interval):
            assert interval == .2
            self.count += 1
            return self.count > 3
    evidence = {'writes':0, 'errors':0}
    with patch.object(Path, 'replace', attempt):
        _heartbeat(lease, ThreeTicks(), evidence)
    assert evidence['errors'] == 1
    assert evidence['last_error']['winerror'] == error.winerror
    assert evidence['writes'] == (2 if temporary else 0)
    assert lease.read_text() == ('2' if temporary else '0')
    assert evidence.get('stopped_on_error', False) is (not temporary)
