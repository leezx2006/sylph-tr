"""Actual HTTP/store/workers; external model dispatch is forbidden or scripted."""
from copy import deepcopy
from http.client import HTTPConnection
import json
import threading
import uuid
import pytest
from integration.test_review_provider_boundary_recovery import host
from integration.test_review_provenance_transport import inline_proposal
from unit.test_structured_requirement_review import semantic_proposal, review_request, SOURCE
from sylph_tr.requirements.structured_requirement_review import build_review
from sylph_tr.runtime.api.server import BenchmarkApiServer
from sylph_tr.runtime.api.security import ApiSecurityPolicy


@pytest.fixture
def http_host(host, monkeypatch):
    runtime, transport=host
    runtime._security=ApiSecurityPolicy.from_environment('diagnostic-offline-http-token')
    monkeypatch.setattr(runtime,'_codex_app_readiness',lambda:{'ready':True})
    httpd=BenchmarkApiServer(('127.0.0.1',0),runtime)
    worker=threading.Thread(target=httpd.serve_forever,kwargs={'poll_interval':.02},daemon=True);worker.start()
    def call(body,path='/api/requirement-clarifications'):
        c=HTTPConnection('127.0.0.1',httpd.server_port,timeout=10)
        try:
            c.request('POST',path,json.dumps(body),headers={
                'Authorization':'Bearer diagnostic-offline-http-token','Content-Type':'application/json',
                'X-Sylph-TR-Client':'benchmark-console','Prefer':'respond-async'})
            response=c.getresponse();return response.status,json.loads(response.read())
        finally:c.close()
    try:yield runtime,transport,call
    finally:httpd.shutdown();httpd.server_close();worker.join(timeout=3);assert not worker.is_alive()


def stored_parent(runtime,count=0):
    p=semantic_proposal();p['issues']=[dict(target='messages/ChallengeMessage/fields',kind='needs_clarification',
        question=f'Review question {i}.',quotes=[SOURCE])for i in range(count)]
    d=build_review(review_request(),p);d['clarification_id']=uuid.uuid4().hex[:24]
    runtime._contract_store.save_clarification(d['clarification_id'],'draft',d)
    return d


@pytest.mark.parametrize('bad',['stale','missing','scope','source'])
def test_async_request_errors_are_controlled_before_dispatch(http_host,monkeypatch,bad):
    runtime,transport,call=http_host;p=stored_parent(runtime)
    monkeypatch.setattr(runtime,'_call_generation_chat',lambda **kw:pytest.fail('invalid request dispatched a model'))
    body={**review_request(),'correction_of':p['clarification_id'],'correction_draft_sha256':p['draft_sha256'],
          'correction_targets':['messages/ChallengeMessage/fields']}
    if bad=='stale':body['correction_draft_sha256']='0'*64
    if bad=='missing':body['correction_of']='f'*24
    if bad=='scope':body['correction_targets']=['not/a/field']
    if bad=='source':body['natural_language']+=' changed source'
    status,result=call(body)
    assert status==400 and result['error']=='invalid_request'
    assert 'review.correction' in result['message'] and not transport.requests
    assert runtime.get_requirement_clarification(p['clarification_id'])['draft_sha256']==p['draft_sha256']


@pytest.mark.parametrize('count,duplicate',[(63,False),(64,False),(64,True)])
def test_wire_and_retained_questions_have_distinct_limits_and_survive_restore(http_host,count,duplicate):
    runtime,transport,call=http_host;parent=stored_parent(runtime,count)
    p=semantic_proposal();p['issues']=[deepcopy(parent['proposal']['issues'][0]) if duplicate else dict(
        target='messages/ChallengeMessage/fields',kind='needs_clarification',question='Additional question.',quotes=[SOURCE])]
    status,child=call(dict(intent='import_structured_review',clarification_id=parent['clarification_id'],
        draft_sha256=parent['draft_sha256'],source_sha256=parent['source_sha256'],wire_proposal=inline_proposal(p)))
    assert status==200 and child['status']=='needs_outline_confirmation'
    expected=count+(not duplicate)
    assert child['question_ledger']['total']==len(child['proposal']['issues'])==expected
    assert sum(page['count']for page in child['question_ledger']['pages'])==expected
    assert runtime.get_requirement_clarification(child['clarification_id'])['question_ledger']==child['question_ledger']
    assert runtime.get_requirement_clarification(parent['clarification_id'])['draft_sha256']==parent['draft_sha256']
    assert not transport.requests and not child['accepted']
    result=runtime.resolve_requirement_clarification(child['clarification_id'],dict(draft_sha256=child['draft_sha256'],confirmed=True,patches=[]))
    assert result['status']=='needs_clarification' and result['generation_input'] is None


def test_ledger_capacity_returns_recoverable_child_without_erasing_history(http_host):
    runtime,transport,call=http_host;parent=stored_parent(runtime,1024)
    p=semantic_proposal();p['issues']=[dict(target='messages/ChallengeMessage/fields',kind='needs_clarification',question='New question.',quotes=[SOURCE])]
    status,child=call(dict(intent='import_structured_review',clarification_id=parent['clarification_id'],
        draft_sha256=parent['draft_sha256'],source_sha256=parent['source_sha256'],wire_proposal=inline_proposal(p)))
    assert status==200 and child['status']=='request_error', child
    assert child['issues'][0]['code']=='review.question_ledger_capacity'
    assert child['recovery']['action']=='return_to_parent' and child['correction_failed']
    assert len(child['proposal']['issues'])==1024 and child['failed_patch']
    assert runtime.get_requirement_clarification(parent['clarification_id'])['draft_sha256']==parent['draft_sha256']
    assert not transport.requests


def test_execution_failure_is_safe_provider_diagnostic_not_requirement_invalid(host,monkeypatch):
    runtime,transport=host
    monkeypatch.setattr(runtime,'_codex_app_readiness',lambda:{'ready':True})
    def fail(**kw):raise RuntimeError('Codex capacity exhausted; credential=SECRET_SHOULD_NOT_APPEAR')
    monkeypatch.setattr(runtime,'_call_generation_chat',fail)
    raw_ledger=dict(model_call_records=[dict(call_id='offline-receipt',transport_errors=['SECRET_SHOULD_NOT_APPEAR'],
        command=['--token','SECRET_SHOULD_NOT_APPEAR'],tool_calls=[dict(secret='SECRET_SHOULD_NOT_APPEAR')],usage_missing=True)],model_calls=1)
    monkeypatch.setattr(runtime,'_model_ledger_snapshot',lambda *a:deepcopy(raw_ledger))
    draft=runtime.prepare_requirement_clarification(review_request())
    assert draft['status']=='provider_error' and draft['issues'][0]['code']=='provider.capacity_exhausted'
    assert draft['diagnostic_summary']['categories']['execution_failure']['blocking']==1
    assert 'SECRET_SHOULD_NOT_APPEAR' not in json.dumps(draft) and 'DeepSeekIntegrationError' not in json.dumps(draft)
    assert draft['extraction']['model_call_records'][0]['transport_error_count']==1
    assert draft['extraction']['private_ledger_sha256'] and raw_ledger['model_call_records'][0]['transport_errors']==['SECRET_SHOULD_NOT_APPEAR']
    assert not draft['ready_to_resolve'] and not draft['accepted']


def test_retained_question_decisions_can_be_resolved_in_two_http_batches(http_host):
    from sylph_tr.hashing import canonical_sha256
    runtime,transport,call=http_host;parent=stored_parent(runtime,65)
    def response(d,indices):
        return dict(draft_sha256=d['draft_sha256'],confirmed=True,patches=[],issue_decisions=[dict(
            issue_id=canonical_sha256(parent['proposal']['issues'][i]),decision='dismiss_as_model_error',
            reason='The public requirement already specifies this field.')for i in indices])
    path='/api/requirement-clarifications/'+parent['clarification_id']+'/resolve'
    assert call(response(parent,range(65)),path)[0]==400
    assert runtime._contract_store.load_clarification(parent['clarification_id'],'resolution') is None
    status,first=call(response(parent,range(64)),path)
    assert status==200 and first['status']=='needs_clarification' and first['generation_input'] is None
    status,child=call(dict(intent='revise_structured_review',clarification_id=parent['clarification_id']))
    assert status==200 and len(child['issue_decisions'])==64
    restored=runtime.get_requirement_clarification(child['clarification_id'])
    assert restored['draft_sha256']==child['draft_sha256'] and len(restored['proposal']['issues'])==65
    path='/api/requirement-clarifications/'+child['clarification_id']+'/resolve'
    status,final=call(response(restored,[64]),path)
    assert status==200 and final['status']=='resolved_requires_fidelity_review' and final['generation_input']
    assert len(final['issue_decisions'])==65 and len(final['proposal']['issues'])==65
    assert runtime._contract_store.load_clarification(parent['clarification_id'],'resolution')==first
    assert not transport.requests and not final['accepted'] and not final['semantic_fidelity_passed']
