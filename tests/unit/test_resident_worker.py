"""Actual lightweight subprocesses; no torch, weights or model inference."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
import sys
import threading
import time

import pytest

from sylph_tr.execution.control import TaskCancelledError
from sylph_tr.execution.resident_worker import ResidentWorker, WorkerBusyError


SCRIPT = '''
import json, os, sys, time
count = 0
for raw in sys.stdin.buffer:
    envelope = json.loads(raw)
    packet = envelope['packet']
    if packet.get('ready'):
        open(packet['ready'], 'w').write('started')
    time.sleep(packet.get('sleep', 0))
    if packet.get('error_text'): print(packet['error_text'], file=sys.stderr, flush=True)
    if packet.get('crash'): sys.exit(7)
    if packet.get('allocate'): block = bytearray(packet['allocate'] * 1024 * 1024)
    if packet.get('orphan'):
        import subprocess
        subprocess.Popen([sys.executable, '-c', "import time; time.sleep(2); open(" + repr(packet['orphan']) + ", 'w').write('orphan')"])
        sys.exit(8)
    if packet.get('mutate_nonce'): envelope['request_id'] = 'foreign'
    count += 1
    result = {'candidate': packet.get('text', ''), 'pid': os.getpid(), 'ordinal': count,
              'usage': {'input_tokens': 1, 'output_tokens': 1, 'hit_token_limit': False}}
    if packet.get('candidate_file'):
        result['candidate'] = open(packet['candidate_file'], encoding='utf-8').read()
    print(json.dumps({'request_id': envelope['request_id'], 'identity': envelope['identity'], 'result': result}), flush=True)
    del packet, envelope, result, raw
'''


@pytest.fixture
def worker(tmp_path):
    script = tmp_path / 'fixture_worker.py'
    script.write_text(SCRIPT, encoding='utf-8')
    worker = ResidentWorker(Path(sys.executable), script, memory_limit_mb=128, idle_seconds=1)
    yield worker
    worker.close()
    assert not worker.snapshot()['resident']


def run(worker, text='one', identity='a' * 64, **packet):
    return json.loads(worker.run({'text': text, **packet}, identity=identity, timeout=3).stdout)


def wait_file(path):
    deadline = time.monotonic() + 3
    while not path.exists():
        assert time.monotonic() < deadline
        time.sleep(.01)


def test_same_identity_reuses_process_and_does_not_reuse_request_content(worker):
    one = run(worker, 'private-one')
    two = run(worker, 'private-two')
    assert one['pid'] == two['pid'] and two['ordinal'] == 2
    assert two['candidate'] == 'private-two' and 'private-one' not in json.dumps(two)
    assert worker.snapshot()['process_starts'] == 1


def test_model_adapter_or_configuration_identity_change_replaces_process(worker):
    one = run(worker)
    two = run(worker, identity='b' * 64)
    assert one['pid'] != two['pid'] and two['ordinal'] == 1
    assert worker.snapshot()['process_starts'] == 2


@pytest.mark.parametrize('mutation', ['mutate_nonce', 'crash'])
def test_protocol_or_process_failure_reaps_before_next_request(worker, mutation):
    with pytest.raises(ValueError):
        run(worker, **{mutation: True})
    assert not worker.snapshot()['resident']
    assert run(worker)['ordinal'] == 1


def test_timeout_and_active_cancel_terminate_before_returning_lane(worker, tmp_path):
    with pytest.raises(subprocess.TimeoutExpired):
        worker.run({'sleep': 5}, identity='a' * 64, timeout=.15)
    assert not worker.snapshot()['resident']
    ready, cancel = tmp_path / 'ready', threading.Event()
    with ThreadPoolExecutor(1) as pool:
        task = pool.submit(worker.run, {'sleep': 5, 'ready': str(ready)}, identity='a' * 64,
                           timeout=3, cancelled=cancel.is_set)
        wait_file(ready)
        process = worker._process
        cancel.set()
        with pytest.raises(TaskCancelledError): task.result(timeout=2)
        assert process.poll() is not None
    assert run(worker)['ordinal'] == 1


def test_pending_cancellation_preserves_active_request_and_bounded_queue(worker, tmp_path):
    ready, cancel = tmp_path / 'ready', threading.Event()
    with ThreadPoolExecutor(2) as pool:
        active = pool.submit(run, worker, ready=str(ready), sleep=.5)
        wait_file(ready)
        pending = pool.submit(worker.run, {}, identity='a' * 64, timeout=3, cancelled=cancel.is_set)
        deadline = time.monotonic() + 2
        while worker.snapshot()['admitted_requests'] != 2:
            assert time.monotonic() < deadline
            time.sleep(.005)
        with pytest.raises(WorkerBusyError): run(worker)
        cancel.set()
        with pytest.raises(TaskCancelledError): pending.result(timeout=2)
        assert active.result(timeout=2)['ordinal'] == 1
    assert run(worker)['ordinal'] == 2


def test_idle_and_owner_close_release_resources_and_reject_new_work(worker):
    run(worker)
    deadline = time.monotonic() + 3
    while worker.snapshot()['resident']:
        assert time.monotonic() < deadline
        time.sleep(.025)
    assert run(worker)['ordinal'] == 1
    worker.close()
    with pytest.raises(TaskCancelledError): run(worker)


def test_memory_cap_is_enforced_before_any_unbounded_model_allocation(worker):
    with pytest.raises(ValueError): run(worker, allocate=512)
    assert not worker.snapshot()['resident']
    assert run(worker)['ordinal'] == 1


def test_failed_worker_cannot_leave_an_orphan_writer(worker, tmp_path):
    marker = tmp_path / 'orphan-marker'
    with pytest.raises(ValueError): run(worker, orphan=str(marker))
    time.sleep(2.2)
    assert not marker.exists()


def test_worker_failure_retains_bounded_stderr_and_actual_exit_code(worker):
    with pytest.raises(ValueError) as failed:
        run(worker, crash=True, error_text='owned-fixture-failure')
    assert failed.value.worker_exit_code == 7
    assert 'owned-fixture-failure' in failed.value.stderr
    assert not failed.value.stderr_truncated
    assert not worker.snapshot()['resident']


@pytest.mark.parametrize('timeout', [0, -1, True, float('nan'), float('inf')])
def test_invalid_deadlines_cannot_start_a_worker(worker, timeout):
    with pytest.raises(ValueError): worker.run({}, identity='a' * 64, timeout=timeout)
    assert worker.snapshot()['process_starts'] == 0
