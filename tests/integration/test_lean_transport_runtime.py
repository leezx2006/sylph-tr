"""Mandatory real Lean lifecycle regression; no Tamarin or model provider."""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import threading
import time

import pytest

from sylph_tr.verification.lean_kernel_client import LeanKernelClient, LeanKernelError
from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError

pytestmark = pytest.mark.real_lean


def path_for_kernel(path, kernel):
    value = str(path.resolve())
    if Path(kernel.lake_path).name.lower() == 'lake-wsl.cmd':
        return '/mnt/' + value[0].lower() + '/' + value[3:].replace('\\', '/')
    return value


def probe(kernel, marker, done, sleep_ms):
    return ('#eval (do\n  IO.FS.writeFile ' + json.dumps(path_for_kernel(marker, kernel)) + ' "started"\n'
            f'  IO.sleep {sleep_ms}\n  IO.FS.writeFile ' + json.dumps(path_for_kernel(done, kernel)) + ' "done" : IO Unit)')


def wait_marker(marker, future):
    deadline = time.monotonic() + 10
    while not marker.exists() and not future.done() and time.monotonic() < deadline:
        time.sleep(.02)
    assert marker.exists(), (future.exception() if future.done() else 'Lean did not start')


def test_real_serial_boolean_results_and_invocation_receipts_are_distinct(tmp_path):
    kernel = LeanKernelClient.discover()
    first = kernel.evaluate_bool_checked('', 'true')
    second = kernel.evaluate_bool_checked('', 'false')
    assert first['value'] is True and second['value'] is False
    assert first['execution']['execution_id'] != second['execution']['execution_id']
    for result in (first, second):
        execution = result['execution']
        assert execution['return_code'] == 0 and execution['status'] == 'checked'
        assert execution['stdout_sha256'] and execution['kernel_process_calls'] == 1
        if 'supervisor_receipt' in execution:
            receipt = execution['supervisor_receipt']
            assert receipt['token'] == execution['execution_id']
            assert receipt['command_sha256'] == execution['command_sha256']
    (tmp_path/'serial.json').write_text(json.dumps([first,second]),encoding='utf-8')


def test_real_cancelled_call_cannot_kill_concurrent_normal_call(tmp_path):
    kernel = LeanKernelClient.discover()
    cancel = threading.Event()
    marker, done = tmp_path/'slow-start', tmp_path/'slow-done'
    with ThreadPoolExecutor(max_workers=2) as pool:
        slow = pool.submit(kernel.evaluate_bool_checked, probe(kernel,marker,done,12000), 'true', cancelled=cancel.is_set)
        try:
            wait_marker(marker, slow)
            normal_marker, normal_done = tmp_path/'normal-start', tmp_path/'normal-done'
            normal = pool.submit(kernel.evaluate_bool_checked, probe(kernel,normal_marker,normal_done,2000), 'false')
            wait_marker(normal_marker, normal)
            cancel.set()
            with pytest.raises(TaskCancelledError) as error:
                slow.result(timeout=10)
            assert error.value.execution['status'] == 'cancelled'
            assert error.value.execution['kernel_process_calls'] == 1
            result = normal.result(timeout=15)
            assert result['value'] is False and result['execution']['return_code'] == 0
            assert normal_done.exists()
            (tmp_path/'concurrent-cancel.json').write_text(json.dumps({
                'cancelled':error.value.execution, 'normal':result},indent=2),encoding='utf-8')
        finally:
            cancel.set()
            evidence = {}
            for name, future in [('slow',slow), ('normal',locals().get('normal'))]:
                if future is not None and future.done():
                    exc = future.exception()
                    evidence[name] = getattr(exc,'execution',str(exc)) if exc else future.result()
            (tmp_path/'concurrent-final.json').write_text(json.dumps(evidence,indent=2),encoding='utf-8')
    time.sleep(12.1)
    assert not done.exists(), 'cancelled Lean child survived and wrote a result'


def test_real_timeout_and_abnormal_exit_do_not_reuse_prior_success(tmp_path):
    kernel = LeanKernelClient.discover()
    success = kernel.evaluate_bool_checked('', 'true')
    with pytest.raises(LeanKernelError) as broken:
        kernel.evaluate_bool_checked('#eval (throw (IO.userError "controlled failure") : IO Unit)', 'true')
    assert broken.value.status == 'abnormal_exit'
    assert broken.value.execution['execution_id'] != success['execution']['execution_id']
    marker, done = tmp_path/'timeout-start', tmp_path/'timeout-done'
    with pytest.raises(LeanKernelError) as timeout:
        kernel.evaluate_bool_checked(probe(kernel,marker,done,12000), 'true', timeout_seconds=10)
    assert marker.exists(), 'timeout must interrupt actual Lean work, not merely tool discovery'
    assert timeout.value.status == 'timeout'
    assert timeout.value.execution['kernel_process_calls'] == 1
    (tmp_path/'timeout-and-error.json').write_text(json.dumps({
        'abnormal':broken.value.execution, 'timeout':timeout.value.execution},indent=2),encoding='utf-8')
    time.sleep(12.1)
    assert not done.exists(), 'timed-out Lean child survived and wrote a result'
