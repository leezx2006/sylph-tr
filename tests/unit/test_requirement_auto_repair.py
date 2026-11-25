"""Offline repair controls: real review, fixed provider responses, no inference."""
from copy import deepcopy
import json
import pytest

from sylph_tr.execution.budget import reserve_execution_call, observe_execution_tokens
from sylph_tr.requirements.review_auto_repair import repair_assessment, validate_transition
from sylph_tr.runtime.api.runtime_clarification import prepare_requirement_clarification, get_requirement_clarification
from unit.test_review_correction_flow import runtime_with_parent, patch_row
from unit.test_structured_requirement_review import semantic_proposal
from sylph_tr.requirements.structured_requirement_review import build_review
from sylph_tr.runtime.api.runtime_requirement_repair import get_repair, cancel_repair


TARGET = 'messages/ChallengeMessage/fields'


def request(parent, **overrides):
    return dict(intent='start_requirement_auto_repair', request_id='a1' * 12,
        strategy='diagnostic_only',
        clarification_id=parent['clarification_id'], draft_sha256=parent['draft_sha256'],
        source_sha256=parent['source_sha256'], allowed_targets=[TARGET], provider='deepseek', model='fixture',
        confirm_model_calls=True, max_rounds=3, max_model_calls=3, max_wall_seconds=60) | overrides


def broken():
    proposal = semantic_proposal()
    proposal['semantic_plan']['messages'][0]['fields'] = ['not_declared']
    return runtime_with_parent(proposal)


def provider(runtime, patches, seen):
    def call(**kwargs):
        # Explicit transport double observes the SAME real host budget boundary.
        reserve_execution_call('model', kwargs['timeout_seconds'])
        seen.append(deepcopy(kwargs))
        observe_execution_tokens(None)
        return {'choices': [{'finish_reason': 'stop', 'message': {'content': json.dumps({'patches': patches})}}]}
    runtime._call_generation_chat = call


def test_source_bound_reference_repair_runs_and_preserves_parent():
    runtime, parent = broken(); seen = []
    provider(runtime, [patch_row(TARGET, ['challenge'])], seen)
    try:
        result = prepare_requirement_clarification(runtime, request(parent))
        assert result['stop_reason'] == 'ready_for_user_review', result
        assert result['budget']['host_model_calls'] == 1 and len(seen) == 1
        child = get_requirement_clarification(runtime, result['current_clarification_id'])
        assert child['semantic_plan']['messages'][0]['fields'] == ['challenge']
        assert not child['accepted'] and not child['semantic_fidelity_passed']
        assert get_requirement_clarification(runtime, parent['clarification_id']) == parent
    finally:
        runtime._task_executor.close()


def test_model_question_is_not_automatic_semantic_authority():
    runtime, parent = runtime_with_parent()
    try:
        assert not repair_assessment(parent)['eligible_targets']
    finally:
        runtime._task_executor.close()


@pytest.mark.parametrize('attack', ['hash', 'source', 'scope', 'authorization', 'rounds', 'calls', 'seconds', 'unknown_field'])
def test_invalid_requests_cannot_dispatch(attack):
    runtime, parent = broken(); body = request(parent); seen = []
    provider(runtime, [], seen)
    if attack == 'hash': body['draft_sha256'] = '0' * 64
    if attack == 'source': body['source_sha256'] = '0' * 64
    if attack == 'scope': body['allowed_targets'] = ['security_intents/not_declared/accepted']
    if attack == 'authorization': body['confirm_model_calls'] = False
    if attack == 'rounds': body['max_rounds'] = 6
    if attack == 'calls': body['max_model_calls'] = True
    if attack == 'seconds': body['max_wall_seconds'] = 601
    if attack == 'unknown_field': body['accepted'] = True
    try:
        with pytest.raises(ValueError): prepare_requirement_clarification(runtime, body)
        assert not seen
    finally: runtime._task_executor.close()


@pytest.mark.parametrize('fault', ['invented_quote', 'erase', 'unrelated', 'new_conflict', 'no_progress'])
def test_rejected_attempts_never_publish_confirmable_candidates(fault):
    runtime, parent = broken(); seen = []
    patch = patch_row(TARGET, ['challenge'])
    if fault == 'invented_quote': patch['source_quotes'] = ['not in source']
    if fault == 'erase': patch['value'] = []
    if fault == 'unrelated': patch['target'] = 'states/Pending/access_roles'; patch['value'] = ['Alice']
    if fault == 'new_conflict': patch['value'] = ['alice_id']
    if fault == 'no_progress': patch['value'] = ['not_declared']
    provider(runtime, [patch], seen)
    try:
        job = prepare_requirement_clarification(runtime, request(parent))
        assert job['current_clarification_id'] == parent['clarification_id']
        assert job['stop_reason'] != 'ready_for_user_review' and len(seen) == 1
        attempted = job['rounds'][0]['attempted_candidate']
        assert runtime._contract_store.load_clarification(attempted['clarification_id'], 'draft') is None
        assert not job['accepted'] and not job['semantic_fidelity_passed']
    finally: runtime._task_executor.close()


def test_idempotent_start_and_read_cannot_replenish_calls():
    runtime, parent = broken(); seen = []
    provider(runtime, [patch_row(TARGET, ['challenge'])], seen)
    try:
        first = prepare_requirement_clarification(runtime, request(parent))
        runtime.deepseek_api_key = ''  # Reading an existing transaction needs no new provider authorization.
        again = prepare_requirement_clarification(runtime, request(parent))
        assert first['job_sha256'] == again['job_sha256'] and len(seen) == 1
        with pytest.raises(ValueError, match='idempotency'):
            prepare_requirement_clarification(runtime, request(parent, max_model_calls=4))
        with pytest.raises(ValueError, match='resume'):
            prepare_requirement_clarification(runtime, dict(intent='resume_requirement_auto_repair',
                clarification_id=first['clarification_id'], job_sha256=first['job_sha256'], confirm_model_calls=True))
        assert get_repair(runtime, first['clarification_id'])['budget']['host_model_calls'] == 1
    finally: runtime._task_executor.close()


def test_repair_identity_cannot_shadow_an_existing_review():
    runtime,parent=broken();seen=[];provider(runtime,[],seen)
    try:
        with pytest.raises(ValueError,match='idempotency'):
            prepare_requirement_clarification(runtime,request(parent,request_id=parent['clarification_id']))
        assert get_requirement_clarification(runtime,parent['clarification_id'])==parent and not seen
    finally:runtime._task_executor.close()


def test_real_transport_retry_boundary_uses_one_persisted_budget():
    runtime, parent = broken(); attempts = []
    def transport_double(**kwargs):
        for _ in range(3):
            reserve_execution_call('model', kwargs['timeout_seconds'])
            attempts.append(1); observe_execution_tokens(None)
        raise AssertionError('third call should have been blocked before dispatch')
    runtime._call_generation_chat = transport_double
    try:
        job = prepare_requirement_clarification(runtime, request(parent, max_model_calls=2))
        assert len(attempts) == job['budget']['host_model_calls'] == 2
        assert job['current_clarification_id'] == parent['clarification_id']
        assert job['usage_completeness'] == 'not_established' and job['cost'] is None
    finally: runtime._task_executor.close()


def test_multiple_rounds_recheck_full_candidate_and_keep_initial_result():
    p = semantic_proposal()
    p['semantic_plan']['messages'][0]['fields'] = ['wrong_message_value']
    p['semantic_plan']['transcripts'][0]['components'][2] = 'wrong_transcript_value'
    runtime, parent = runtime_with_parent(p); seen=[]
    extra='transcripts/auth_transcript/components'
    def call(**kwargs):
        reserve_execution_call('model', kwargs['timeout_seconds']); observe_execution_tokens(3)
        seen.append(kwargs)
        patch = patch_row(TARGET,['challenge']) if len(seen)==1 else patch_row(extra,['alice_id','bob_id','challenge'])
        return {'choices':[{'finish_reason':'stop','message':{'content':json.dumps({'patches':[patch]})}}]}
    runtime._call_generation_chat=call
    try:
        job=prepare_requirement_clarification(runtime,request(parent,allowed_targets=[TARGET,extra]))
        assert job['stop_reason']=='ready_for_user_review',job
        assert len(job['rounds'])==len(seen)==job['budget']['host_model_calls']==2
        assert job['rounds'][1]['parent_clarification_id']==job['rounds'][0]['child_clarification_id']
        assert get_requirement_clarification(runtime,parent['clarification_id'])['semantic_plan']==p['semantic_plan']
    finally:runtime._task_executor.close()


def test_cancel_in_flight_preserves_parent_and_late_response_is_not_published():
    import threading
    started, finish = threading.Event(), threading.Event()
    runtime,parent=broken()
    def call(**kwargs):
        reserve_execution_call('model',kwargs['timeout_seconds']);started.set()
        assert finish.wait(5)
        return {'choices':[{'finish_reason':'stop','message':{'content':json.dumps({'patches':[patch_row(TARGET,['challenge'])]})}}]}
    runtime._call_generation_chat=call
    try:
        job=prepare_requirement_clarification(runtime,request(parent),asynchronous=True)
        assert started.wait(5)
        with pytest.raises(ValueError,match='busy'):
            prepare_requirement_clarification(runtime,request(parent,request_id='b2'*12),asynchronous=True)
        from sylph_tr.runtime.api.runtime_clarification import resolve_requirement_clarification
        with pytest.raises(ValueError,match='busy'):
            resolve_requirement_clarification(runtime,parent['clarification_id'],dict(draft_sha256=parent['draft_sha256'],confirmed=True,patches=[]))
        cancelled=cancel_repair(runtime,job['clarification_id']);assert cancelled['stop_reason']=='cancelled'
        finish.set();runtime._task_executor.close()
        restored=get_repair(runtime,job['clarification_id'])
        assert restored['current_clarification_id']==parent['clarification_id']
        assert restored['status']=='cancelled' and restored['budget']['host_model_calls']==1
    finally:finish.set();runtime._task_executor.close()


@pytest.mark.parametrize('variant',['synonym','arrow','rename'])
def test_surface_changes_and_internal_names_do_not_create_automatic_absence_judgments(variant):
    from unit.test_requirement_source_gaps import hole
    draft=hole()
    if variant=='rename':
        draft=deepcopy(draft);draft['semantic_plan']['base_values'][0]['value_id']='OpaqueToken'
    elif variant=='synonym':
        draft['input']['natural_language']=draft['input']['natural_language'].replace('creates','generates')
    else:
        draft['input']['natural_language']='Bob -> Alice: challenge.'
    report=repair_assessment(draft)
    assert not any(i['action']=='user_supplement_required' for i in report['items'])
    assert not report['grants_confirmation'] and not report['source_entailment_proved']


@pytest.mark.parametrize('mutation', ['goal', 'threat', 'known_message_field', 'state_access'])
def test_preservation_gate_checks_obligations_independently_of_error_count(mutation):
    runtime,parent=runtime_with_parent();child=deepcopy(parent)
    if mutation=='goal':child['semantic_plan']['security_intents']=[]
    if mutation=='threat':child['semantic_plan']['threat_assumptions']=[]
    if mutation=='known_message_field':child['semantic_plan']['messages'][1]['fields']=[]
    if mutation=='state_access':child['semantic_plan']['states'][0]['access_roles']=['Alice']
    try:
        with pytest.raises(ValueError,match=r'repair\.'):
            validate_transition(parent,child,[TARGET,'states/Pending/access_roles'])
    finally:runtime._task_executor.close()


def test_reviewed_missing_relation_is_added_and_still_requires_human_review():
    from unit.test_requirement_source_gaps import gap_request
    p=semantic_proposal();missing=p['semantic_plan']['authentications'].pop()
    p['provenance']=[r for r in p['provenance'] if not r['target'].startswith('authentications/')]
    runtime,parent=runtime_with_parent(p);seen=[]
    try:
        reviewed=prepare_requirement_clarification(runtime,gap_request(parent,target='authentications'))
        provider(runtime,[patch_row('authentications',[missing])],seen)
        job=prepare_requirement_clarification(runtime,request(reviewed,allowed_targets=['authentications']))
        child=get_requirement_clarification(runtime,job['current_clarification_id'])
        assert child['semantic_plan']['authentications']==[missing],job
        assert len(seen)==1 and job['stop_reason']=='human_review_required'
        assert child['source_gaps']['stale_reviews']
        assert not child['accepted'] and not child.get('resolution_sha256')
        assert not any(r.get('source_gap_answer_authority') for r in child['correction_audit'])
    finally:runtime._task_executor.close()


def test_confirmed_source_unspecified_stays_unknown_and_does_not_dispatch():
    from unit.test_requirement_source_gaps import hole,gap_request,TARGET as KEY_POLICY
    runtime,_=runtime_with_parent();parent=hole();parent['clarification_id']='12'*12
    runtime._contract_store.save_clarification(parent['clarification_id'],'draft',parent)
    try:
        reviewed=prepare_requirement_clarification(runtime,gap_request(parent,classification='source_unspecified',quotes=[]))
        runtime._call_generation_chat=lambda **kw:pytest.fail('unknown semantics were sent for automatic guessing')
        job=prepare_requirement_clarification(runtime,request(reviewed,allowed_targets=[KEY_POLICY]))
        assert job['stop_reason']=='human_review_required' and job['budget']['host_model_calls']==0
        assert get_requirement_clarification(runtime,reviewed['clarification_id'])['semantic_plan']['authentications'][0]['key_initialization'] is None
    finally:runtime._task_executor.close()


def test_round_limit_stops_with_checked_partial_progress():
    p=semantic_proposal();p['semantic_plan']['messages'][0]['fields']=['bad_one']
    p['semantic_plan']['transcripts'][0]['components'][2]='bad_two'
    runtime,parent=runtime_with_parent(p);seen=[]
    provider(runtime,[patch_row(TARGET,['challenge'])],seen)
    try:
        job=prepare_requirement_clarification(runtime,request(parent,max_rounds=1,
            allowed_targets=[TARGET,'transcripts/auth_transcript/components']))
        assert job['stop_reason']=='round_budget_exhausted' and len(seen)==1
        assert job['current_clarification_id']!=parent['clarification_id']
        assert get_requirement_clarification(runtime,job['current_clarification_id'])['issues']
    finally:runtime._task_executor.close()


@pytest.mark.parametrize('fault',['quote','address'])
def test_metadata_repair_uses_actual_source_and_retains_protocol(fault):
    p=semantic_proposal();target='provenance/0/quotes'
    if fault=='quote':p['provenance'][0]['quotes']=['invented quote'];value=[p['provenance'][1]['quotes'][0]]
    else:p['provenance'][0]['target']='not_an_object';target='provenance/0/target';value='roles/Alice'
    runtime,parent=runtime_with_parent(p);seen=[]
    provider(runtime,[patch_row(target,value)],seen)
    try:
        job=prepare_requirement_clarification(runtime,request(parent,allowed_targets=[target]))
        assert len(seen)==1 and job['current_clarification_id']!=parent['clarification_id'],job
        child=get_requirement_clarification(runtime,job['current_clarification_id'])
        assert child['semantic_plan']==parent['semantic_plan'] and not child['accepted']
    finally:runtime._task_executor.close()


def test_existing_wrong_mac_key_use_is_not_repaired_into_a_safer_protocol():
    from unit.test_source_semantics import mac_requirements
    from unit.test_structured_requirement_review import review_request, SOURCE
    from sylph_tr.requirements.review_dependencies import IDS
    p=semantic_proposal();p['semantic_plan']=mac_requirements(mismatch=True)
    source=SOURCE+' The existing protocol computes the MAC under K1 and verifies it under the distinct key K2.'
    p['provenance']=[dict(target=f'{g}/{r[f]}',quotes=[source])
        for g,f in IDS.items() for r in p['semantic_plan'].get(g,[])]
    p['provenance'] += [dict(target=g,quotes=[source]) for g in ('threat_assumptions','modeling_abstractions')]
    parent=build_review({**review_request(), 'task_mode':'model_existing','natural_language':source},p)
    assessment=repair_assessment(parent,['authentications/AliceAuthentication/verification_key_id'])
    assert assessment['eligible_targets']==[]
    auth=parent['semantic_plan']['authentications'][0]
    assert auth['shared_key_id']=='K1' and auth['verification_key_id']=='K2'
    assert not parent['accepted'] and not assessment['grants_fidelity']


@pytest.mark.parametrize('change',['default_model','endpoint','cli_settings'])
def test_restart_cannot_silently_change_default_provider_configuration(monkeypatch,change):
    runtime,parent=broken()
    monkeypatch.setattr(runtime._task_executor,'submit',lambda *a,**kw:(_ for _ in ()).throw(RuntimeError('fixture interrupted enqueue')))
    try:
        with pytest.raises(RuntimeError):prepare_requirement_clarification(runtime,request(parent,model=None,
            provider='codex_app_cli' if change=='cli_settings' else 'deepseek'))
        if change=='default_model':runtime.deepseek_model='another-model'
        elif change=='endpoint':runtime.deepseek_base_url='https://different.invalid'
        else:runtime.codex_isolated_generation=False
        job=get_repair(runtime,'a1'*12)
        assert job['status']=='needs_revalidation' and job['read_only']
    finally:runtime._task_executor.close()


def test_explicit_model_does_not_depend_on_an_unrelated_default(monkeypatch):
    runtime,parent=broken()
    monkeypatch.setattr(runtime._task_executor,'submit',lambda *a,**kw:(_ for _ in ()).throw(RuntimeError('fixture interrupted enqueue')))
    try:
        with pytest.raises(RuntimeError):prepare_requirement_clarification(runtime,request(parent,model='explicit-fixture'))
        runtime.deepseek_model='unrelated-default';runtime.codex_model='unrelated-provider'
        job=get_repair(runtime,'a1'*12)
        assert job['status']=='interrupted' and not job['read_only']
        assert job['provider_binding']['resolved_model']=='explicit-fixture'
    finally:runtime._task_executor.close()


def test_stricter_host_cap_is_persisted_before_dispatch_and_not_replenished(monkeypatch):
    from types import SimpleNamespace
    runtime,parent=broken();runtime.security=SimpleNamespace(max_model_calls_per_workflow=1)
    submit=runtime._task_executor.submit
    monkeypatch.setattr(runtime._task_executor,'submit',lambda *a,**kw:(_ for _ in ()).throw(RuntimeError('fixture enqueue interruption')))
    try:
        with pytest.raises(RuntimeError):prepare_requirement_clarification(runtime,request(parent,max_model_calls=3))
        job=get_repair(runtime,'a1'*12)
        assert job['budget']['max_host_model_calls']==1
        monkeypatch.setattr(runtime._task_executor,'submit',submit)
        class ControlledInterruption(BaseException): pass
        def lost_response(**kw):
            reserve_execution_call('model',kw['timeout_seconds'])
            raise ControlledInterruption('fixture after a spent durable reservation')
        runtime._call_generation_chat=lost_response
        def resume(record):
            return prepare_requirement_clarification(runtime,dict(intent='resume_requirement_auto_repair',
                clarification_id=record['clarification_id'],job_sha256=record['job_sha256'],confirm_model_calls=True))
        with pytest.raises(ControlledInterruption):resume(job)
        interrupted=get_repair(runtime,'a1'*12)
        assert interrupted['budget']['host_model_calls']==1
        runtime._call_generation_chat=lambda **kw:pytest.fail('stricter host cap was replenished')
        stopped=resume(interrupted)
        assert stopped['stop_reason']=='call_budget_exhausted' and stopped['budget']['host_model_calls']==1
    finally:runtime._task_executor.close()
