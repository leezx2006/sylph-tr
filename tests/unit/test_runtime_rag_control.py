"""Resource, process and delivered-context regressions; no LLM/prover calls."""
import subprocess
import json
import sys
import threading
import time
from pathlib import Path
from copy import deepcopy
from types import SimpleNamespace
from urllib.request import Request, urlopen
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from sylph_tr.runtime.workflow.task_runtime import BoundedTaskExecutor, TaskCancelledError, TaskQueueFullError
from sylph_tr.runtime.providers.cancellable_process import run_cancellable_process
from sylph_tr.runtime.providers.runtime_provider import _read_provider_response
from sylph_tr.runtime.providers.codex_cli_provider import CodexCliProvider
from sylph_tr.runtime.api.runtime_clarification import prepare_requirement_clarification, get_requirement_clarification, cancel_requirement_clarification
from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context, validate_retrieval_search_context
from unit.test_review_correction_flow import runtime_with_parent
from unit.test_structured_requirement_review import review_request
from unit.test_semantic_action_rag import public_test_snapshot
from sylph_tr.acceptance.host_contracts import HostContractStore, REGISTRY_SCHEMA
from sylph_tr.runtime.providers.call_evidence import (derive_prompt_context, canonical_guidance_delivery,
    build_model_call_record, persist_model_call_evidence, verify_model_call_directory)
from sylph_tr.runtime.storage.workflow_models import _retrieval_delivery_projection


def test_extraction_uses_existing_capacity_and_running_cancel_releases_slot():
    runtime, _parent = runtime_with_parent()
    runtime._task_executor.close()
    runtime._task_executor = BoundedTaskExecutor(max_workers=1, max_queue=0)
    started = threading.Event()
    def model(**_kwargs):
        started.set()
        assert runtime._task_executor.current_cancel_event().wait(3)
        raise TaskCancelledError('cancelled external model double')
    runtime._call_generation_chat = model
    try:
        receipt = prepare_requirement_clarification(runtime, review_request(), asynchronous=True)
        assert started.wait(3)
        assert receipt['state'] in {'queued', 'running'}
        with pytest.raises(TaskQueueFullError):
            prepare_requirement_clarification(runtime, review_request(), asynchronous=True)
        cancel_requirement_clarification(runtime, receipt['clarification_id'])
        # Executor close is the authoritative lifecycle barrier for active work.
        runtime._task_executor.close()
        final = get_requirement_clarification(runtime, receipt['clarification_id'])
        assert final['status'] == 'cancelled'
        assert not final['ready_to_resolve'] and not final['accepted']
        assert runtime._task_executor.stats()['tracked'] == 0
    finally:
        runtime._task_executor.close()


def test_queued_extraction_cancel_never_calls_model():
    runtime, _parent = runtime_with_parent()
    release = threading.Event()
    calls = []
    runtime._call_generation_chat = lambda **kwargs: calls.append(kwargs)
    runtime._task_executor.submit('other-generation', lambda _event: release.wait(3))
    try:
        receipt = prepare_requirement_clarification(runtime, review_request(), asynchronous=True)
        assert receipt['state'] == 'queued'
        cancel_requirement_clarification(runtime, receipt['clarification_id'])
        assert get_requirement_clarification(runtime, receipt['clarification_id'])['status'] == 'cancelled'
        assert calls == []
    finally:
        release.set()
        runtime._task_executor.close()


def test_pending_extraction_survives_restart_as_interrupted_without_repeating_call(tmp_path):
    runtime, _parent = runtime_with_parent()
    registry = {'schema_version': REGISTRY_SCHEMA, 'tasks': {}}
    runtime._contract_store = HostContractStore(tmp_path, registry)
    release, arrived = threading.Event(), threading.Event()
    calls = []
    def model(**_kwargs):
        calls.append(True)
        arrived.set()
        release.wait(3)
        raise TaskCancelledError('fixture stopped')
    runtime._call_generation_chat = model
    restarted = SimpleNamespace(_contract_store=HostContractStore(tmp_path, registry),
        _task_executor=BoundedTaskExecutor(max_workers=1, max_queue=0), _lock=threading.RLock())
    try:
        receipt = prepare_requirement_clarification(runtime, review_request(), asynchronous=True)
        assert arrived.wait(3)
        identity = receipt['clarification_id']
        assert runtime._contract_store.load_clarification(identity, 'extraction')
        recovered = get_requirement_clarification(restarted, identity)
        assert recovered['status'] == 'interrupted'
        assert not recovered['ready_to_resolve'] and not recovered['accepted']
        assert recovered['input'] == receipt['input']
        assert calls == [True]
    finally:
        release.set()
        runtime._task_executor.close()
        restarted._task_executor.close()


def test_cli_child_is_reaped_on_cancel_and_capacity_is_reusable(tmp_path):
    executor = BoundedTaskExecutor(max_workers=1, max_queue=0)
    child_started = tmp_path / 'started'
    result = []
    script = "from pathlib import Path; import time; Path(__import__('sys').argv[1]).write_text('ready'); time.sleep(30)"
    def work(event):
        result.append(run_cancellable_process([sys.executable, '-c', script, str(child_started)], input='',
            timeout=30, cancelled=event.is_set, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
    try:
        control = executor.submit('owned-model', work)
        for _ in range(150):
            if child_started.exists():
                break
            threading.Event().wait(0.02)
        assert child_started.exists()
        executor.cancel('owned-model')
        control.future.result(timeout=3)
        assert result[0].cancelled and result[0].returncode != 0
        executor.submit('next-task', lambda _event: None).future.result(timeout=3)
    finally:
        executor.close()


@pytest.mark.parametrize('cancel', [True, False])
def test_nonreading_child_large_stdin_does_not_block_cancel_or_deadline(cancel):
    event = threading.Event()
    timer = threading.Timer(0.2, event.set) if cancel else None
    if timer is not None:
        timer.start()
    started = time.monotonic()
    try:
        kwargs = dict(input='x' * 1024 * 1024, timeout=1, cancelled=event.is_set,
                      text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        command = [sys.executable, '-c', 'import time; time.sleep(20)']
        if cancel:
            assert run_cancellable_process(command, **kwargs).cancelled
        else:
            with pytest.raises(subprocess.TimeoutExpired):
                run_cancellable_process(command, **kwargs)
        assert time.monotonic() - started < 3
    finally:
        if timer is not None:
            timer.join()


@pytest.mark.parametrize('cancel', [True, False])
@pytest.mark.parametrize('startup_delay', [0, .6])
def test_exited_parent_cannot_leave_pipe_owning_grandchild_outside_deadline(tmp_path, monkeypatch, cancel, startup_delay):
    marker = tmp_path / 'parent-exited'
    ready = tmp_path / 'grandchild-ready'
    # The descendant holds inherited stdout/stderr open. Its marker is written
    # after observing the parent's actual exit, rather than before parent exit.
    grandchild = r'''
import os, sys, time
from pathlib import Path
parent, ready, exited = int(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])
if os.name == 'nt':
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    handle = kernel.OpenProcess(0x100000, False, parent)
    assert handle, ctypes.get_last_error()
    ready.write_text('descendant owns inherited pipes')
    assert kernel.WaitForSingleObject(handle, 5000) == 0
    kernel.CloseHandle(handle)
else:
    ready.write_text('descendant owns inherited pipes')
    deadline = time.monotonic() + 5
    while os.getppid() == parent:
        assert time.monotonic() < deadline
        time.sleep(.01)
exited.write_text('parent exited; descendant still owns pipes')
time.sleep(20)
'''
    script = r'''
import os, subprocess, sys, time
from pathlib import Path
time.sleep(float(sys.argv[4]))
subprocess.Popen([sys.executable, '-c', sys.argv[1], str(os.getpid()), sys.argv[2], sys.argv[3]])
deadline = time.monotonic() + 5
while not Path(sys.argv[2]).exists():
    assert time.monotonic() < deadline
    time.sleep(.01)
'''
    event = threading.Event()
    expire = threading.Event()
    if not cancel:
        # Advance the supervisor clock only after the fixture handshake. This
        # tests an expired deadline with pipes still owned, independently of
        # machine-dependent interpreter startup time. The large-stdin test
        # above separately covers a real wall-clock deadline.
        import sylph_tr.runtime.providers.cancellable_process as transport
        monkeypatch.setattr(transport, 'time', SimpleNamespace(monotonic=lambda: 2.0 if expire.is_set() else 0.0))
    outcomes = []
    def run():
        try:
            outcomes.append(run_cancellable_process(
                [sys.executable, '-c', script, grandchild, str(ready), str(marker), str(startup_delay)],
                input='', timeout=30 if cancel else 1, cancelled=event.is_set,
                text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE))
        except BaseException as exc:
            outcomes.append(exc)
    worker = threading.Thread(target=run, daemon=True)
    worker.start()
    try:
        startup_deadline = time.monotonic() + 5
        while not marker.exists() and worker.is_alive() and time.monotonic() < startup_deadline:
            threading.Event().wait(.01)
        assert marker.exists(), f'parent exit handshake failed: {outcomes!r}'
        assert worker.is_alive(), 'descendant must still own the inherited pipe before control is triggered'
        started = time.monotonic()
        if cancel:
            event.set()
        else:
            expire.set()
        worker.join(timeout=3)
        assert not worker.is_alive(), 'control must reclaim the descendant-owned pipes'
        assert len(outcomes) == 1
        if cancel:
            assert isinstance(outcomes[0], subprocess.CompletedProcess) and outcomes[0].cancelled
        else:
            assert isinstance(outcomes[0], subprocess.TimeoutExpired)
        assert time.monotonic() - started < 3
    finally:
        event.set()
        expire.set()
        worker.join(timeout=3)


def test_deepseek_waiting_for_http_headers_is_cancellable_without_leaking_auth():
    arrived, release = threading.Event(), threading.Event()
    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            assert self.headers.get('Authorization') == 'Bearer fixture-private-token'
            self.rfile.read(int(self.headers.get('Content-Length', 0)))
            arrived.set()
            release.wait(5)
            self.send_response(200)
            self.end_headers()
            try:
                self.wfile.write(b'{}')
            except OSError:
                pass
        def log_message(self, *_args):
            pass
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    executor = BoundedTaskExecutor(max_workers=1, max_queue=0)
    request = Request(f'http://127.0.0.1:{server.server_port}/chat/completions', data=b'{}',
        headers={'Authorization': 'Bearer fixture-private-token'})
    try:
        control = executor.submit('http-model', lambda event: _read_provider_response(request,
            timeout_seconds=30, cancelled=event.is_set, transport=urlopen))
        assert arrived.wait(5)
        executor.cancel('http-model')
        with pytest.raises(TaskCancelledError, match='transport process terminated'):
            control.future.result(timeout=3)
        executor.submit('after-http-cancel', lambda _event: None).future.result(timeout=3)
    finally:
        release.set()
        executor.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=3)


@pytest.mark.parametrize('phase', ['initial', 'retry', 'repair'])
def test_public_knowledge_and_atomic_scope_have_one_delivery_and_are_independent_of_search(phase):
    context = prepare_retrieval_search_context(natural_language='A signed challenge response binds both identities',
        candidate_id='candidate:' + phase, phase=phase, rag_enabled=True,
        retrieval_scope='public_and_atomic', **public_test_snapshot())
    packet = context['retrieval']
    assert context['availability']['effective_scope'] == 'public_and_atomic'
    assert packet['retrieved_units']
    for channel in packet['channels'].values():
        assert channel['enabled'] and channel['candidate_count'] >= channel['hit_count']
    assert context['prompt_context']['retrieved_cross_family_semantics'] == packet['retrieved_units']
    validate_retrieval_search_context(context, benchmark_policy=public_test_snapshot()['benchmark_policy'])
    atomic = prepare_retrieval_search_context(natural_language='A signed challenge response binds both identities',
        candidate_id='atomic:' + phase, phase=phase, rag_enabled=True,
        retrieval_scope='atomic_only', **public_test_snapshot())
    assert not atomic['retrieval']['retrieved_units']
    assert not atomic['retrieval']['channels']['public_knowledge']['enabled']
    assert atomic['availability']['public_knowledge_status'] == 'disabled'


def test_missing_public_provenance_reports_unavailable_without_loading_legacy_catalog(monkeypatch):
    monkeypatch.setattr('sylph_tr.rag.semantic_action_rag.semantic_rag_catalog',
        lambda: pytest.fail('legacy catalog must never load'))
    context = prepare_retrieval_search_context(natural_language='Signature authentication',
        candidate_id='public-unavailable', phase='initial', rag_enabled=True,
        retrieval_scope='public_and_atomic')
    assert context['availability']['public_knowledge_status'] == 'unavailable'
    assert context['availability']['diagnostics'] == ['trusted_public_catalog_not_configured', 'host_public_source_policy_not_configured']
    assert context['retrieval']['retrieved_units'] == []
    assert context['retrieval']['channels']['atomic_operators']['enabled']
    validate_retrieval_search_context(context)


def _wire_context():
    context = prepare_retrieval_search_context(natural_language='A signed challenge response binds both identities',
        candidate_id='wire-candidate', phase='initial', rag_enabled=True,
        retrieval_scope='public_and_atomic', **public_test_snapshot())
    payload = {**context['prompt_context'], 'retrieval_search_binding': {
        'phase': 'initial', 'candidate_id': 'wire-candidate',
        'prompt_context_sha256': context['delivery']['prompt_context_sha256']}}
    return context, [{'role': 'user', 'content': json.dumps(payload)}]


def test_prepared_context_without_model_call_is_not_reported_as_sent():
    context, _messages = _wire_context()
    rows = _retrieval_delivery_projection({'retrieval_search_audit': [context], 'model_call_records': []})
    assert rows[0]['prepared_prompt_context'] == context['prompt_context']
    assert rows[0]['delivery_state'] == 'not_sent' and rows[0]['model_calls'] == []
    assert 'prompt_context' not in rows[0]


@pytest.mark.parametrize('mutation', ['usage', 'authority', 'missing_guardrails', 'disabled_with_public'])
def test_call_binding_checks_advisory_permissions_even_if_wire_rehashes_itself(mutation):
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.rag.semantic_action_rag import atomic_prompt_guidance
    context, messages = _wire_context()
    payload = json.loads(messages[0]['content'])
    assert payload['advisory_knowledge_guidance']['documents']
    if mutation == 'usage':
        payload['advisory_knowledge_guidance']['documents'][0]['usage'] = 'proof_authority'
    elif mutation == 'authority':
        payload['advisory_knowledge_guidance']['authority'] = 'override_host_requirements'
    elif mutation == 'missing_guardrails':
        del payload['advisory_knowledge_guidance']
    else:
        payload['atomic_guidance'] = atomic_prompt_guidance(context['retrieval'], enabled=False)
    actual = {k: v for k, v in payload.items() if k != 'retrieval_search_binding'}
    payload['retrieval_search_binding']['prompt_context_sha256'] = canonical_sha256(actual)
    delivery = canonical_guidance_delivery([{'role': 'user', 'content': json.dumps(payload)}],
        context['retrieval'], provider_called=True, transport_completed=True)
    assert delivery['prepared_context_matches_actual']
    assert not delivery['retrieval_context_bound']


def test_bound_evidence_without_provider_attempt_remains_not_sent():
    context, messages = _wire_context()
    delivery = canonical_guidance_delivery(messages, context['retrieval'],
        provider_called=False, transport_completed=False)
    rows = _retrieval_delivery_projection({'retrieval_search_audit': [context],
        'model_call_records': [{'call_id': 'no-provider-attempt', 'canonical_guidance_delivery': delivery}]})
    assert rows[0]['delivery_state'] == 'not_sent'
    assert rows[0]['model_calls'][0]['status'] == 'not_sent'
    assert rows[0]['model_calls'][0]['provider_called'] is False


def test_actual_wire_guidance_has_call_binding_ids_content_and_verifiable_evidence(tmp_path):
    context, messages = _wire_context()
    actual = derive_prompt_context(messages)
    assert actual == context['prompt_context'] and actual
    record = build_model_call_record(model_call_id='wire-call', workflow_id='wire-workflow',
        round_index=0, langgraph_node='semantic_action_plan', purpose='offline_wire_double',
        model='offline-fixture', provider_attempt=1, request_payload={'messages': messages},
        context_payload=actual, retrieval_payload=context['retrieval'], response_payload={},
        source_text='public fixture', provider_called=True, success=True, usage={})
    delivery = record['canonical_guidance_delivery']
    assert delivery['prepared_context_matches_actual'] and delivery['retrieval_context_bound']
    assert delivery['delivered_ids']
    stored = persist_model_call_evidence(artifacts_root=tmp_path, record=record,
        request_payload={'messages': messages}, context_payload=actual,
        retrieval_payload=context['retrieval'], response_payload={}, source_text='public fixture')
    assert verify_model_call_directory(tmp_path / stored['artifact_directory'])['passed']
    rows = _retrieval_delivery_projection({'retrieval_search_audit': [context], 'model_call_records': [record]})
    assert rows[0]['delivery_state'] == 'sent_to_provider'
    assert rows[0]['model_calls'][0]['model_call_id'] == 'wire-call'
    assert rows[0]['model_calls'][0]['prompt_context'] == actual
    payload = json.loads(messages[0]['content'])
    payload['atomic_guidance']['operators'] = []
    changed = canonical_guidance_delivery([{'role': 'user', 'content': json.dumps(payload)}],
        context['retrieval'], provider_called=True, transport_completed=False)
    assert changed['status'] == 'request_attempted'
    assert not changed['prepared_context_matches_actual'] and not changed['retrieval_context_bound']
    assert changed['prompt_context']['atomic_guidance']['operators'] == []


def test_codex_transport_record_binds_actual_canonical_guidance(tmp_path, monkeypatch):
    context, messages = _wire_context()
    captured = []
    def external(command, **kwargs):
        from pathlib import Path
        wire = json.loads(kwargs['input'].split('\n', 1)[1])
        captured.append(wire['messages'])
        Path(command[command.index('--output-last-message') + 1]).write_text('{"result":{"ok":true}}', encoding='utf-8')
        return subprocess.CompletedProcess(command, 0, '{"type":"turn.completed"}\n', '')
    monkeypatch.setattr('sylph_tr.runtime.providers.codex_cli_provider._run_cancellable_cli', external)
    provider = CodexCliProvider(cli_path=Path(__file__), artifacts_root=tmp_path / 'calls')
    provider._model_call_context.retrieval_payload = context['retrieval']
    assert provider.call_json(messages=messages, response_schema={'type': 'object', 'additionalProperties': False,
        'required': ['ok'], 'properties': {'ok': {'type': 'boolean'}}}, timeout_seconds=30) == {'ok': True}
    record = provider._model_ledger_snapshot('unbound')['model_call_records'][0]
    assert captured == [messages]
    assert record['canonical_guidance_delivery']['status'] == 'sent_to_provider'
    assert record['canonical_guidance_delivery']['prompt_context'] == derive_prompt_context(captured[0])
    assert record['canonical_guidance_delivery']['prepared_context_matches_actual']


@pytest.mark.parametrize('mutation', ['phase', 'prepared_context', 'binding_flag', 'advisory_self_rebind'])
def test_wire_delivery_cannot_rebind_another_phase_or_prepared_context(mutation):
    from sylph_tr.hashing import canonical_sha256
    context, messages = _wire_context()
    delivery = canonical_guidance_delivery(messages, context['retrieval'], provider_called=True, transport_completed=True)
    if mutation == 'phase':
        delivery['phase'] = 'repair'
    elif mutation == 'prepared_context':
        delivery['prepared_context_sha256'] = '0' * 64
    elif mutation == 'binding_flag':
        delivery['retrieval_context_bound'] = False
    else:
        # A matching digest claimed by the wire does not authorize extra advice
        # absent from the host-prepared, candidate-bound public projection.
        delivery['prompt_context']['advisory_knowledge_guidance'] = {'extra': 'unprepared advice'}
        delivery['actual_context_sha256'] = canonical_sha256(delivery['prompt_context'])
        delivery['prepared_context_sha256'] = delivery['actual_context_sha256']
        delivery['prepared_context_matches_actual'] = True
    rows = _retrieval_delivery_projection({'retrieval_search_audit': [context],
        'model_call_records': [{'call_id': 'mismatched-call', 'canonical_guidance_delivery': delivery}]})
    assert rows[0]['delivery_state'] == 'binding_mismatch'
    assert rows[0]['model_calls'] == []
    assert rows[0]['unbound_model_calls'][0]['model_call_id'] == 'mismatched-call'
