"""Authenticated HTTP rejects ambiguous JSON before interpretation or workflow.

Transport spies establish the exact raw JSON boundary. The separate import test
uses real draft storage and review admission; no model or proof tool is called.
"""
from http.client import HTTPConnection
import json
import threading

import pytest

from integration.test_review_provider_boundary_recovery import host
from integration.test_review_provenance_transport import inline_proposal
from unit.test_structured_requirement_review import review_request
from sylph_tr.runtime.api.runtime_clarification import _review_failure
from sylph_tr.runtime.api.server import BenchmarkApiServer
from sylph_tr.runtime.api.security import ApiSecurityPolicy


@pytest.fixture
def proof_http(host):
    runtime, transport = host
    runtime._security = ApiSecurityPolicy.from_environment('proof-json-boundary-test')
    server = BenchmarkApiServer(('127.0.0.1', 0), runtime)
    thread = threading.Thread(target=server.serve_forever,
        kwargs={'poll_interval': .01}, daemon=True)
    thread.start()

    def post(raw, path='/api/requirement-clarifications'):
        connection = HTTPConnection('127.0.0.1', server.server_port, timeout=10)
        try:
            connection.request('POST', path, raw, {
                'Content-Type': 'application/json',
                'X-Sylph-TR-Client': 'benchmark-console',
                'Authorization': 'Bearer proof-json-boundary-test'})
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()

    try:
        yield runtime, transport, post
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()


@pytest.mark.parametrize('raw', [
    b'{"confirmed":false,"confirmed":true}',
    b'{"confirmed":false,"confirmed":false}',
    b'{"threat_model":{"network":"passive_only","network":"active_dolev_yao"}}',
    b'{"threat_model":{"network":"passive_only","\\u006eetwork":"active_dolev_yao"}}',
    b'{"budget":NaN}',
    b'{"budget":Infinity}',
    b'{"budget":-Infinity}',
    b'{"budget":1e9999}',
    b'{"natural_language":"\\ud800"}',
    b'{"nested":' + b'[' * 60 + b'0' + b']' * 60 + b'}',
])
def test_ambiguous_json_never_reaches_requirement_dispatch(proof_http, monkeypatch, raw):
    runtime, transport, post = proof_http
    dispatched = []

    def capture(payload, **_kwargs):
        dispatched.append(payload)
        return {'accepted': False, 'status': 'transport_spy_only'}

    monkeypatch.setattr(runtime, 'prepare_requirement_clarification', capture)
    status, reply = post(raw)
    assert status == 400, (status, reply)
    assert reply['error'] == 'invalid_request'
    assert 'proof_input.json_' in reply['message']
    assert dispatched == [] and transport.requests == []
    assert runtime._workflow_jobs == {}


@pytest.mark.parametrize('path,method', [
    ('/api/generation-workflows', 'start_semantic_action_workflow'),
    ('/api/requirement-clarifications/' + 'e' * 24 + '/resolve',
        'resolve_requirement_clarification'),
])
def test_ambiguous_json_cannot_cross_confirmation_or_generation(proof_http, monkeypatch, path, method):
    runtime, transport, post = proof_http
    called = []

    def forbidden_dispatch(*args, **kwargs):
        called.append((args, kwargs))
        raise ValueError('test dispatch reached after duplicate JSON key')

    monkeypatch.setattr(runtime, method, forbidden_dispatch)
    status, reply = post(b'{"workflow_kind":"semantic_action","confirmed":false,"confirmed":true}', path)
    assert status == 400 and reply['error'] == 'invalid_request'
    assert 'proof_input.json_' in reply['message']
    assert called == [] and transport.requests == []


def test_ordinary_json_keeps_unicode_values_and_repeated_keys_in_distinct_objects(proof_http, monkeypatch):
    runtime, transport, post = proof_http
    payload = {'natural_language': '公开协议 — signature challenge',
        'roles': [{'id': 'Alice'}, {'id': 'Bob'}], 'optional': None,
        'enabled': False, 'budget': 10.5}
    dispatched = []

    def capture(value, **_kwargs):
        dispatched.append(value)
        return {'accepted': False, 'status': 'transport_spy_only'}

    monkeypatch.setattr(runtime, 'prepare_requirement_clarification', capture)
    status, reply = post(json.dumps(payload, ensure_ascii=False).encode('utf-8'))
    assert status == 200 and reply['accepted'] is False
    assert dispatched == [payload] and transport.requests == []


def test_valid_import_uses_real_review_and_remains_unconfirmed(proof_http):
    runtime, transport, post = proof_http
    parent = _review_failure(review_request(), 'extraction_invalid', 'Malformed JSON')
    parent['clarification_id'] = 'e' * 24
    runtime._contract_store.save_clarification(parent['clarification_id'], 'draft', parent)
    payload = dict(intent='import_structured_review', clarification_id=parent['clarification_id'],
        draft_sha256=parent['draft_sha256'], source_sha256=parent['source_sha256'],
        wire_proposal=inline_proposal())
    status, child = post(json.dumps(payload).encode('utf-8'))
    assert status == 200, child
    assert child['status'] == 'needs_outline_confirmation'
    assert child['accepted'] is False and child['semantic_fidelity_passed'] is False
    status, blocked = post(json.dumps({'workflow_kind': 'semantic_action',
        'clarification_id': child['clarification_id']}).encode('utf-8'), '/api/generation-workflows')
    assert status == 400 and blocked['error'] == 'invalid_request'
    assert transport.requests == [] and runtime._workflow_jobs == {}
