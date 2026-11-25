"""Actual authenticated HTTP, provider transport and HMAC journal; no real model.

The only external boundary is scripted HTTP. Crash fixtures explicitly simulate
interruption; ordinary hash attacks modify actual files without the host key.
"""
from copy import deepcopy
import json
import uuid
from urllib.error import URLError
import pytest

from integration.test_diagnostic_lifecycle import http_host
from integration.test_review_provider_boundary_recovery import host, _HttpResponse
from unit.test_structured_requirement_review import semantic_proposal, review_request
from unit.test_review_correction_flow import patch_row
from unit.test_requirement_auto_repair import request, TARGET
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.structured_requirement_review import build_review
from sylph_tr.runtime.api import server
from sylph_tr.runtime.api.runtime_requirement_repair import _event_id


def store_parent(runtime):
    p = semantic_proposal(); p['semantic_plan']['messages'][0]['fields'] = ['not_declared']
    d = build_review(review_request(), p); d['clarification_id'] = uuid.uuid4().hex[:24]
    runtime._contract_store.save_clarification(d['clarification_id'], 'draft', d)
    return d


def test_partial_initial_draft_http_edit_restore_and_confirmation_boundary(http_host, monkeypatch):
    """Actual HTTP and disk HMAC; no model is needed for an explicit local edit."""
    from sylph_tr.acceptance.host_contracts import HostContractStore
    runtime, provider, call = http_host
    p = semantic_proposal()
    p['semantic_plan']['base_values'].append(deepcopy(p['semantic_plan']['base_values'][0]))
    p['semantic_plan']['messages'][0]['fields'] = ['wrong_reference']
    parent = build_review(review_request(), p)
    parent['clarification_id'] = uuid.uuid4().hex[:24]
    runtime._contract_store.save_clarification(parent['clarification_id'], 'draft', parent)
    monkeypatch.setattr(runtime, '_call_generation_chat', lambda **_: pytest.fail('local edit dispatched model'))
    body = dict(intent='patch_structured_review', clarification_id=parent['clarification_id'],
        draft_sha256=parent['draft_sha256'], patches=[patch_row(TARGET, ['challenge'])])
    status, child = call(body)
    assert status == 200 and child['status'] == 'extraction_invalid', child
    assert child['semantic_plan']['messages'][0]['fields'] == ['challenge']
    assert child['semantic_plan']['base_values'] == parent['semantic_plan']['base_values']
    assert not child['accepted'] and not child['semantic_fidelity_passed']
    old = runtime._contract_store
    runtime._contract_store = HostContractStore(old.root, old.registry, source_fingerprint=old.source_fingerprint)
    restored = runtime.get_requirement_clarification(child['clarification_id'])
    assert restored['draft_sha256'] == child['draft_sha256']
    assert restored['recovery_projection'] == child['recovery_projection']
    status, rejected = call(dict(draft_sha256=child['draft_sha256'], confirmed=True, patches=[]),
        '/api/requirement-clarifications/' + child['clarification_id'] + '/resolve')
    assert status == 400 and 'extraction_invalid' in rejected['message']
    stale = {**body, 'clarification_id': child['clarification_id']}
    assert call(stale)[0] == 400
    identity = p['semantic_plan']['base_values'][0]['value_id']
    ambiguous = {**body, 'patches': [patch_row(f'base_values/{identity}/kind', 'nonce')]}
    status, failed = call(ambiguous)
    assert status == 200 and failed['correction_failed']
    assert failed['semantic_plan'] == parent['semantic_plan']
    assert failed['recovery']['action'] == 'return_to_parent'
    assert not provider.requests


def test_host_operator_actual_http_restore_and_policy_upgrade_preserve_authority(http_host, monkeypatch):
    from unit.test_requirement_repair_controller import quotation_pair
    from sylph_tr.acceptance.host_contracts import HostContractStore
    from sylph_tr.requirements import repair_operators
    runtime, _, call = http_host
    parent, _, target = quotation_pair()
    parent['clarification_id'] = uuid.uuid4().hex[:24]
    runtime._contract_store.save_clarification(parent['clarification_id'], 'draft', parent)
    attempts = []
    transport(monkeypatch, [], attempts)
    status, pending = call(request(parent, strategy='case_guided', allowed_targets=[target], max_rounds=1))
    assert status == 202
    job = wait(runtime, pending['clarification_id'])
    assert job['budget']['host_model_calls'] == 0 and not attempts
    assert job['rounds'][0]['checks']['question_lineage']
    child = runtime.get_requirement_clarification(job['current_clarification_id'])
    assert child['semantic_plan'] == parent['semantic_plan']
    assert any(i['blocking'] and i['code'] == 'review.model_question' for i in child['issues'])
    assert not child['accepted'] and not child['semantic_fidelity_passed']
    old = runtime._contract_store
    runtime._contract_store = HostContractStore(old.root, old.registry, source_fingerprint=old.source_fingerprint)
    restored = runtime.get_requirement_clarification(job['clarification_id'])
    assert restored['job_sha256'] == job['job_sha256'] and not restored['read_only']
    assert call(request(parent, strategy='case_guided', allowed_targets=[target], max_rounds=1))[0] == 202
    assert not attempts  # Duplicate request is idempotent after actual store reconstruction.
    monkeypatch.setattr(repair_operators, 'OPERATOR_POLICY_VERSION', 'controlled-upgrade-simulation')
    stale = runtime.get_requirement_clarification(job['clarification_id'])
    assert stale['read_only'] and stale['status'] == 'needs_revalidation'
    assert not stale['accepted'] and not stale['semantic_fidelity_passed']


def transport(monkeypatch, responses, attempts):
    def http(req, *, timeout):
        assert req.full_url == 'https://public-fixture.invalid/chat/completions'
        assert 0 < timeout <= 60
        attempts.append(json.loads(req.data))
        reply = responses.pop(0)
        if isinstance(reply, Exception): raise reply
        return _HttpResponse(dict(choices=[dict(finish_reason='stop', message=dict(content=json.dumps(reply)))],
            usage=dict(prompt_tokens=100, completion_tokens=20, total_tokens=120)))
    monkeypatch.setattr(server, 'urlopen', http)


def wait(runtime, identity):
    import time
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        job = runtime.get_requirement_clarification(identity)
        if job['state'] not in ('queued', 'running', 'cancelling'): return job
        time.sleep(.01)
    pytest.fail('bounded local repair did not finish')


def test_actual_async_http_repairs_and_restores_current_unconfirmed_candidate(http_host, monkeypatch):
    runtime, _, call = http_host; parent=store_parent(runtime); attempts=[]
    transport(monkeypatch,[dict(patches=[patch_row(TARGET,['challenge'])])],attempts)
    status,pending=call(request(parent));assert status==202
    job=wait(runtime,pending['clarification_id'])
    assert job['stop_reason']=='ready_for_user_review' and job['budget']['host_model_calls']==len(attempts)==1
    child=runtime.get_requirement_clarification(job['current_clarification_id'])
    assert child['semantic_plan']['messages'][0]['fields']==['challenge']
    assert child['ready_to_resolve'] and not child.get('resolution_sha256') and not child['accepted']
    assert runtime.get_requirement_clarification(parent['clarification_id'])==parent
    # Reconstruct the actual authenticated store; no projection is trusted on import.
    from sylph_tr.acceptance.host_contracts import HostContractStore
    old=runtime._contract_store
    runtime._contract_store=HostContractStore(old.root,old.registry,source_fingerprint=old.source_fingerprint)
    restored=runtime.get_requirement_clarification(job['clarification_id'])
    assert restored['job_sha256']==job['job_sha256'] and restored['budget']==job['budget']
    status,again=call(request(parent));assert status==202
    assert again['job_sha256']==job['job_sha256'] and len(attempts)==1


def test_case_guided_http_retries_with_feedback_and_retains_advisory_case(http_host, monkeypatch):
    from sylph_tr.requirements.repair_cases import CASE_GUIDED, BUILTIN_CASES, case_snapshot
    runtime, _, call = http_host
    parent, attempts = store_parent(runtime), []
    transport(monkeypatch, [dict(patches=[patch_row(TARGET, ['challenge'], quotes=[])]),
                            dict(patches=[patch_row(TARGET, ['challenge'])])], attempts)
    status, pending = call(request(parent, strategy=CASE_GUIDED, max_model_calls=2))
    assert status == 202
    job = wait(runtime, pending['clarification_id'])
    assert [r['outcome'] for r in job['rounds']] == ['patch_rejected', 'proposed'], job
    assert len(attempts) == job['budget']['host_model_calls'] == 2
    user_message = next(m for m in attempts[1]['messages'] if m['role'] == 'user' and '"case_guidance"' in m['content'])
    feedback = json.loads(user_message['content'])['case_guidance']['previous_failure']
    assert feedback['outcome'] == 'patch_rejected'
    assert job['rounds'][1]['retention']['retained']
    assert len(case_snapshot(runtime._contract_store)) == len(BUILTIN_CASES)
    assert len(case_snapshot(runtime._contract_store, include_quarantined=True)) == len(BUILTIN_CASES) + 1
    assert job['rounds'][1]['retention']['quality'] == 'quarantined_semantic_proposal'
    assert not job['rounds'][1]['retention']['eligible_for_retrieval']
    assert not job['accepted'] and not job['semantic_fidelity_passed']


def test_real_provider_retry_and_backoff_cannot_reset_repair_budget(http_host,monkeypatch):
    runtime,_,call=http_host;parent=store_parent(runtime);attempts=[]
    transport(monkeypatch,[URLError('scripted connection failure')]*3,attempts)
    status,pending=call(request(parent,max_model_calls=2));assert status==202
    job=wait(runtime,pending['clarification_id'])
    assert len(attempts)==job['budget']['host_model_calls']==2
    assert job['stop_reason']=='call_budget_exhausted'
    assert job['current_clarification_id']==parent['clarification_id'] and not job['accepted']


def test_case_feedback_actual_wire_evidence_and_tampering(http_host, monkeypatch):
    from sylph_tr.verification.model_call_evidence import verify_model_call_directory
    runtime, _, call = http_host; parent = store_parent(runtime); attempts = []
    transport(monkeypatch, [dict(patches=[patch_row(TARGET, ['challenge'], quotes=[])]),
                            dict(patches=[patch_row(TARGET, ['challenge'])])], attempts)
    _, pending = call(request(parent, strategy='case_guided', max_model_calls=2))
    job = wait(runtime, pending['clarification_id'])
    directories = list((runtime.artifacts_root / 'model-calls' / ('repair-' + job['clarification_id'])).glob('*'))
    assert len(directories) == 2
    for directory in directories:
        context = json.loads((directory / 'context.json').read_text(encoding='utf-8'))
        assert context['adapter_version'] == 'sylph-tr.repair-call-context/1.0'
        assert context['dependency_context'] and context['case_guidance']
        assert verify_model_call_directory(directory)['passed']
    directory = next(d for d in directories if json.loads((d / 'context.json').read_text(encoding='utf-8'))['case_guidance']['previous_failure'])
    path = directory / 'request.json'
    raw = json.loads(path.read_text(encoding='utf-8'))
    message = next(m for m in raw['messages'] if m['role'] == 'user' and '"case_guidance"' in m['content'])
    payload = json.loads(message['content']); payload['case_guidance']['previous_failure'] = None
    message['content'] = json.dumps(payload)
    path.write_text(json.dumps(raw), encoding='utf-8')
    checks = verify_model_call_directory(directory)
    assert not checks['passed'] and not checks['checks']['context_in_prompt']


def test_balance_failure_requires_new_bound_authorization_and_keeps_cumulative_usage(http_host, monkeypatch):
    from urllib.error import HTTPError
    runtime, _, call = http_host; parent = store_parent(runtime); attempts = []
    transport(monkeypatch, [HTTPError('https://public-fixture.invalid', 402, 'Payment required', {}, None)], attempts)
    _, pending = call(request(parent, strategy='case_guided', max_model_calls=1))
    stopped = wait(runtime, pending['clarification_id'])
    assert stopped['stop_reason'] == 'provider.insufficient_balance', stopped
    transport(monkeypatch, [dict(patches=[patch_row(TARGET, ['challenge'])])], attempts)
    body = request(parent, strategy='case_guided', request_id='b2' * 12, max_model_calls=1,
                   continuation_of=stopped['clarification_id'], continuation_job_sha256=stopped['job_sha256'])
    _, pending = call(body); followup = wait(runtime, pending['clarification_id'])
    assert followup['budget']['host_model_calls'] == 1
    assert followup['lineage_usage']['total_host_calls'] == 2
    assert followup['lineage_usage']['previous_spent_calls'] == 1
    assert runtime.get_requirement_clarification(stopped['clarification_id'])['job_sha256'] == stopped['job_sha256']
    assert not followup['accepted'] and not followup['semantic_fidelity_passed']


@pytest.mark.parametrize('attack',['journal_counter','receipt_budget','candidate_source'])
def test_plain_hash_recomputation_cannot_authenticate_saved_mutations(http_host,monkeypatch,attack):
    runtime,_,call=http_host;parent=store_parent(runtime);attempts=[]
    transport(monkeypatch,[dict(patches=[patch_row(TARGET,['challenge'])])],attempts)
    _,pending=call(request(parent));job=wait(runtime,pending['clarification_id'])
    if attack=='journal_counter':identity,stage=_event_id(job['clarification_id'],0),'extraction'
    elif attack=='receipt_budget':identity,stage=job['clarification_id'],'extraction'
    else:identity,stage=job['current_clarification_id'],'draft'
    path=runtime._contract_store.root/'clarifications'/identity/(stage+'.json')
    envelope=json.loads(path.read_text(encoding='utf-8'));row=envelope['record']
    if attack=='journal_counter':row['snapshot']['budget']['host_model_calls']=0
    elif attack=='receipt_budget':row['request']['max_model_calls']=10
    else:row['input']['natural_language']+=' Different source.'
    row['ordinary_sha256']=canonical_sha256(row)
    path.write_text(json.dumps(envelope),encoding='utf-8')
    with pytest.raises(ValueError,match='authentication'):
        runtime.get_requirement_clarification(identity if attack=='candidate_source' else job['clarification_id'])
    assert len(attempts)==1


def test_interrupted_job_requires_explicit_current_digest_and_keeps_reserved_calls(host,monkeypatch):
    runtime,_=host;parent=store_parent(runtime)
    class SimulatedInterruption(BaseException): pass
    from sylph_tr.execution.budget import reserve_execution_call
    def interrupted(**kw):
        reserve_execution_call('model',kw['timeout_seconds'])
        raise SimulatedInterruption('controlled crash fixture after durable reservation')
    monkeypatch.setattr(runtime,'_call_generation_chat',interrupted)
    with pytest.raises(SimulatedInterruption):
        runtime.prepare_requirement_clarification(request(parent,max_model_calls=1))
    job=runtime.get_requirement_clarification('a1'*12)
    assert job['status']=='interrupted' and job['budget']['host_model_calls']==1
    body=dict(intent='resume_requirement_auto_repair',clarification_id=job['clarification_id'],
        job_sha256='0'*64,confirm_model_calls=True)
    with pytest.raises(ValueError,match='resume'):runtime.prepare_requirement_clarification(body)
    monkeypatch.setattr(runtime,'_call_generation_chat',lambda **kw:pytest.fail('resume replenished spent calls'))
    body['job_sha256']=job['job_sha256']
    resumed=runtime.prepare_requirement_clarification(body)
    assert resumed['budget']['host_model_calls']==1 and resumed['stop_reason']=='call_budget_exhausted'
    assert resumed['current_clarification_id']==parent['clarification_id']


def test_policy_upgrade_is_read_only_and_cannot_resume_by_rehash(host,monkeypatch):
    runtime,_=host;parent=store_parent(runtime)
    # Controlled interruption before worker submission; receipt remains authenticated.
    monkeypatch.setattr(runtime._task_executor,'submit',lambda *a,**kw:(_ for _ in ()).throw(RuntimeError('fixture enqueue loss')))
    with pytest.raises(RuntimeError):runtime.prepare_requirement_clarification(request(parent))
    from sylph_tr.runtime.api import runtime_requirement_repair as repair
    monkeypatch.setattr(repair,'REPAIR_POLICY_VERSION','sylph-tr.requirement-auto-repair/future')
    job=runtime.get_requirement_clarification('a1'*12)
    assert job['status']=='needs_revalidation' and job['read_only']
    with pytest.raises(ValueError,match='resume'):
        runtime.prepare_requirement_clarification(dict(intent='resume_requirement_auto_repair',clarification_id=job['clarification_id'],
            job_sha256=job['job_sha256'],confirm_model_calls=True))


def test_actual_os_lease_excludes_second_process_and_releases_on_close(host):
    import subprocess,sys
    from sylph_tr.runtime.api.runtime_requirement_repair import _lease
    runtime,_=host;parent=store_parent(runtime)
    code='''import sys
from pathlib import Path
from types import SimpleNamespace
from sylph_tr.runtime.api.runtime_requirement_repair import _lease
r=SimpleNamespace(_contract_store=SimpleNamespace(root=Path(sys.argv[1])))
try:
    release=_lease(r,sys.argv[2])
except ValueError:
    print('busy');sys.exit(3)
release();print('released')
'''
    command=[sys.executable,'-c',code,str(runtime._contract_store.root),parent['clarification_id']]
    release=_lease(runtime,parent['clarification_id'])
    try:
        busy=subprocess.run(command,capture_output=True,text=True,timeout=10)
        assert busy.returncode==3 and busy.stdout.strip()=='busy'
    finally:release()
    free=subprocess.run(command,capture_output=True,text=True,timeout=10)
    assert free.returncode==0 and free.stdout.strip()=='released'


def test_resume_cannot_restart_expired_total_wall_time(host,monkeypatch):
    runtime,_=host;parent=store_parent(runtime);submit=runtime._task_executor.submit
    monkeypatch.setattr(runtime._task_executor,'submit',lambda *a,**kw:(_ for _ in ()).throw(RuntimeError('fixture interruption')))
    with pytest.raises(RuntimeError):runtime.prepare_requirement_clarification(request(parent))
    job=runtime.get_requirement_clarification('a1'*12)
    monkeypatch.setattr(runtime._task_executor,'submit',submit)
    from sylph_tr.runtime.api import runtime_requirement_repair as repair
    epoch=repair.time.time();monkeypatch.setattr(repair.time,'time',lambda:epoch+1000)
    monkeypatch.setattr(runtime,'_call_generation_chat',lambda **kw:pytest.fail('expired authorization dispatched a model'))
    restored=runtime.prepare_requirement_clarification(dict(intent='resume_requirement_auto_repair',
        clarification_id=job['clarification_id'],job_sha256=job['job_sha256'],confirm_model_calls=True))
    assert restored['stop_reason']=='execution_budget_exhausted' and restored['budget']['host_model_calls']==0
