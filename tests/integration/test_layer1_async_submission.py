"""A durable extraction ID precedes slow calls and duplicate submits do not call twice."""
from copy import deepcopy
from threading import Event
from unittest.mock import patch
import pytest
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from unit.test_layer1_audit_repair import case


def test_async_identity_survives_slow_call_and_duplicate_submission(tmp_path):
    request, candidate = case('baseline')
    identity = 'a' * 24
    request.update(execution_mode='async', submission_id=identity)
    runtime = _runtime(tmp_path)
    entered, release = Event(), Event()
    calls=[]
    def slow(**kwargs):
        calls.append(kwargs['schema_name']); entered.set()
        assert release.wait(10)
        return _completion(candidate)
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=slow):
            submitted = runtime.prepare_requirement_clarification(request)
            assert submitted['clarification_id'] == identity
            assert submitted['status'] in {'queued', 'running'}
            assert submitted['ready_to_resolve'] is False
            assert entered.wait(5)
            again = runtime.prepare_requirement_clarification(request)
            assert again['clarification_id'] == identity
            assert runtime.get_requirement_clarification(identity)['status'] == 'running'
            changed = deepcopy(request); changed['natural_language'] += ' Changed input.'
            with pytest.raises(ValueError, match='submission.*binding'):
                runtime.prepare_requirement_clarification(changed)
            release.set()
            runtime._task_executor.close()
        result = runtime.get_requirement_clarification(identity)
        assert result['draft_sha256']
        assert result['extraction']['first_pass_is_repair_success'] is False
        assert len(calls) == 1
        assert runtime.prepare_requirement_clarification(request)['clarification_id'] == identity
        assert len(calls) == 1
    finally:
        release.set(); runtime.close()


def test_failed_async_call_remains_queryable_and_is_not_reissued(tmp_path):
    request, _ = case('baseline'); request.update(execution_mode='async', submission_id='b'*24)
    runtime = _runtime(tmp_path)
    entered = Event()
    def fail(**kwargs):
        entered.set()
        raise RuntimeError('provider unavailable')
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=fail) as model:
            receipt = runtime.prepare_requirement_clarification(request)
            assert entered.wait(5)
            runtime._task_executor.close()
            failed = runtime.get_requirement_clarification(receipt['clarification_id'])
            assert failed['ready_to_resolve'] is False
            assert failed['execution']['status'] == 'failed'
            runtime.prepare_requirement_clarification(request)
            assert model.call_count == 1
    finally:
        runtime.close()


def test_interrupted_submission_is_readable_after_restart_without_model_retry(tmp_path):
    from sylph_tr.hashing import canonical_sha256
    request, _ = case('baseline')
    identity = 'c' * 24
    runtime = _runtime(tmp_path)
    try:
        runtime._contract_store.save_clarification(identity, 'async-submission', {
            'schema_version': 'sylph-tr.layer1-submission-request/1.0',
            'request': request, 'request_sha256': canonical_sha256(request), 'owner': 'previous-process'})
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('No duplicate paid request')):
            result = runtime.prepare_requirement_clarification({**request, 'execution_mode': 'async', 'submission_id': identity})
        assert result['status'] == 'interrupted'
        assert not result['ready_to_resolve']
    finally:
        runtime.close()


def test_shutdown_of_queued_extraction_does_not_leave_it_running_forever(tmp_path):
    from sylph_tr.runtime.workflow.task_runtime import BoundedTaskExecutor
    request, _ = case('baseline'); request.update(execution_mode='async', submission_id='d'*24)
    runtime = _runtime(tmp_path)
    runtime._task_executor.close()
    runtime._task_executor = BoundedTaskExecutor(max_workers=1, max_queue=1)
    started, release = Event(), Event()
    def block(cancel):
        started.set(); assert release.wait(30)
    runtime._task_executor.submit('occupied', block)
    try:
        assert started.wait(5)
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('Queued call must not start')):
            queued = runtime.prepare_requirement_clarification(request)
            assert queued['status'] == 'queued'
            assert runtime._task_executor.cancel('layer1:' + queued['clarification_id']) == 'cancelled'
            release.set(); runtime._task_executor.close()
            assert runtime.get_requirement_clarification(queued['clarification_id'])['status'] == 'interrupted'
    finally:
        release.set(); runtime.close()
