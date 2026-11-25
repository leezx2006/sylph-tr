"""Public, fixed-provider review; no model or prover is called."""
from copy import deepcopy
import json
import pytest
from integration.test_review_provider_boundary_recovery import host, request
from integration.test_review_provenance_transport import inline_proposal
from unit.test_structured_requirement_review import SOURCE

GOAL = 'security_intents/InjectiveAgreement'

def extract(host):
    runtime, http = host
    wire = inline_proposal()
    wire['semantic_plan']['security_intents'][0]['verified_ref'] = None
    wire['issues'] = [dict(target=GOAL + '/kind', kind='needs_clarification',
        question='Which authentication strength is intended?', quotes=[SOURCE])]
    http.enqueue(wire)
    return request(runtime)

def decision_payload(draft, target, value, *, context=None):
    question = next((i for i in draft['issues'] if i.get('code') == 'review.model_question' and i['target'] == target), None)
    decision = dict(issue_id=question['issue_id'] if question else 'relation:' + target,
        decision='confirm_choice', target=target, value=value,
        reason='I explicitly choose this requirement; this is not a source or safety certificate.')
    if context is not None: decision['relation_context'] = context
    return dict(intent='patch_structured_review', clarification_id=draft['clarification_id'],
        draft_sha256=draft['draft_sha256'], patches=[dict(target=target, value=value, source_quotes=[],
        supplement_quotes=[decision['reason']])], supplement=decision['reason'], issue_decisions=[decision])

CONTEXT = dict(producer_role='Alice', verifier_role='Bob', kind='signature',
    message_ref='auth_transcript', state_id='PendingChallenge')


def test_changing_key_semantics_invalidates_a_previous_relation_confirmation(host):
    runtime, http = host
    wire = inline_proposal()
    wire['semantic_plan']['security_intents'][0]['verified_ref'] = None
    http.enqueue(wire)
    parent = request(runtime)
    linked = runtime.prepare_requirement_clarification(decision_payload(parent, GOAL + '/verified_ref', 'verified_auth', context=CONTEXT))
    assert linked['issues'] == []
    assert len(linked['issue_decisions'][0]['dependency_sha256']) == 64
    reason = 'The registration policy is now explicitly at most once.'
    child = runtime.prepare_requirement_clarification(dict(intent='patch_structured_review',
        clarification_id=linked['clarification_id'], draft_sha256=linked['draft_sha256'], supplement=reason,
        patches=[dict(target='authentications/AliceAuthentication/key_initialization', value='at_most_once',
                      source_quotes=[], supplement_quotes=[reason])]))
    assert not child.get('correction_failed'), child['issues']
    assert any(i['code'] == 'review.choice_dependency_changed' for i in child['issues'])
    assert child['semantic_plan']['security_intents'][0]['claimant_role'] == 'Alice'
    result = runtime.resolve_requirement_clarification(child['clarification_id'],
        dict(draft_sha256=child['draft_sha256'], confirmed=True, patches=[]))
    assert result['generation_input'] is None and not result['accepted']
    assert runtime.get_requirement_clarification(linked['clarification_id']) == linked


def test_existing_failure_branch_is_visible_but_cannot_be_confirmed_as_success_only(host):
    runtime, http = host
    wire = inline_proposal()
    wire['semantic_plan']['behavior_constraints'].append(dict(constraint_id='RejectFailure',
        kind='reject_on_failure', role='Bob', authentication_id='AliceAuthentication', source_quotes=[SOURCE]))
    http.enqueue(wire)
    parent = request(runtime)
    assert parent['status'] == 'unsupported_semantics' and not parent['ready_to_resolve']
    assert parent['semantic_plan']['behavior_constraints'][-1]['kind'] == 'reject_on_failure'
    with pytest.raises(ValueError, match='unsupported_semantics'):
        runtime.resolve_requirement_clarification(parent['clarification_id'],
            dict(draft_sha256=parent['draft_sha256'], confirmed=True, patches=[]))


def test_historical_confirmation_policy_does_not_authorize_a_new_workflow(host):
    from sylph_tr.runtime.api.runtime_clarification import bind_clarification
    runtime, http = host
    http.enqueue(inline_proposal())
    draft = request(runtime)
    result = runtime.resolve_requirement_clarification(draft['clarification_id'],
        dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))
    historical = deepcopy(result)
    historical['diagnostic_policy_version'] = 'sylph-tr.review-diagnostics/7.0'
    historical['clarification_id'] = 'f' * 24
    old_draft = {**deepcopy(draft), 'clarification_id': historical['clarification_id'],
                 'diagnostic_policy_version': historical['diagnostic_policy_version']}
    runtime._contract_store.save_clarification(historical['clarification_id'], 'draft', old_draft)
    runtime._contract_store.save_clarification(historical['clarification_id'], 'resolution', historical)
    with pytest.raises(ValueError, match='needs_revalidation'):
        bind_clarification(runtime, dict(clarification_id=historical['clarification_id']))
    assert runtime._contract_store.load_clarification(historical['clarification_id'], 'resolution') == historical

def test_review_three_diagnostics_are_two_items_and_selection_is_atomic(host, tmp_path):
    runtime, http = host
    parent = extract(host)
    (tmp_path / 'before.json').write_text(json.dumps(parent, ensure_ascii=False), encoding='utf-8')
    assert len(parent['issues']) == 3
    assert len(parent.get('review_items', [])) == 2
    strength = parent['review_items'][0]
    assert strength['effective_value'] is None and strength['proposal'] == 'injective_agreement'
    assert len(strength['diagnostics']) == 2
    child = runtime.prepare_requirement_clarification(decision_payload(parent, GOAL + '/kind', 'noninjective_agreement'))
    assert not child.get('correction_failed'), child['issues']
    assert len(child['review_items']) == 1
    assert child['semantic_plan']['security_intents'][0]['kind'] == 'noninjective_agreement'
    assert child['semantic_plan']['security_intents'][0]['verified_ref'] is None
    assert runtime.get_requirement_clarification(parent['clarification_id']) == parent
    assert runtime.get_requirement_clarification(child['clarification_id']) == child
    linked = runtime.prepare_requirement_clarification(decision_payload(child, GOAL + '/verified_ref', 'verified_auth', context=CONTEXT))
    assert not linked.get('correction_failed'), linked['issues']
    assert linked['issues'] == []
    assert linked['semantic_plan']['messages'] == parent['semantic_plan']['messages']
    result = runtime.resolve_requirement_clarification(linked['clarification_id'], dict(
        draft_sha256=linked['draft_sha256'], confirmed=True, patches=[]))
    assert result['status'] == 'resolved_requires_fidelity_review', result['issues']
    assert result['generation_input'] and not result['accepted'] and not result['semantic_fidelity_passed']
    assert len(http.requests) == 1
    (tmp_path / 'after.json').write_text(json.dumps(result, ensure_ascii=False), encoding='utf-8')

def test_plain_field_edit_is_not_an_answer_to_strength_question(host):
    runtime, _ = host
    draft = extract(host)
    payload = decision_payload(draft, GOAL + '/kind', 'noninjective_agreement')
    payload.pop('issue_decisions')
    child = runtime.prepare_requirement_clarification(payload)
    result = runtime.resolve_requirement_clarification(child['clarification_id'], dict(
        draft_sha256=child['draft_sha256'], confirmed=True, patches=[]))
    assert any(i['code'] == 'review.unresolved_choice' for i in result['issues'])
    assert result['generation_input'] is None

@pytest.mark.parametrize('fault', ['wrong_subject', 'wrong_message', 'wrong_state', 'missing_context', 'forged_context'])
def test_invalid_relation_does_not_change_parent(host, fault):
    runtime, _ = host
    draft = extract(host)
    context = deepcopy(CONTEXT)
    if fault == 'wrong_subject': context['producer_role'] = 'Bob'
    if fault == 'wrong_message': context['message_ref'] = 'challenge'
    if fault == 'wrong_state': context['state_id'] = 'Nonexistent'
    if fault == 'forged_context': context['trusted'] = True
    payload = decision_payload(draft, GOAL + '/verified_ref', 'verified_auth', context=None if fault == 'missing_context' else context)
    child = runtime.prepare_requirement_clarification(payload)
    assert child.get('correction_failed'), child
    assert child['semantic_plan'] == draft['semantic_plan']
    assert runtime.get_requirement_clarification(draft['clarification_id']) == draft

def test_same_field_independent_question_is_not_merged(host):
    runtime, http = host
    wire = inline_proposal()
    wire['issues'] = [dict(target=GOAL + '/kind', kind='needs_clarification', question=q, quotes=[SOURCE])
        for q in ['Which strength?', 'Does this conflict with the intended threat model?']]
    http.enqueue(wire)
    draft = request(runtime)
    assert len(draft['issues']) == 4
    assert len(draft.get('review_items', [])) == 2

@pytest.mark.parametrize('choice', ['noninjective_agreement', 'injective_agreement'])
def test_explicit_strength_survives_read_revalidation_and_stale_submit_is_rejected(host, choice):
    runtime, http = host
    draft = extract(host)
    payload = decision_payload(draft, GOAL + '/kind', choice)
    child = runtime.prepare_requirement_clarification(payload)
    assert child['semantic_plan']['security_intents'][0]['kind'] == choice
    refreshed = runtime.prepare_requirement_clarification(dict(intent='revalidate_structured_review',clarification_id=child['clarification_id']))
    assert refreshed['issue_decisions'] == child['issue_decisions']
    assert len(refreshed['review_items']) == 1
    payload['draft_sha256'] = '0' * 64
    with pytest.raises(ValueError, match='binding'):
        runtime.prepare_requirement_clarification(payload)
    assert len(http.requests) == 1

@pytest.mark.parametrize('fault', ['foreign_issue', 'wrong_value', 'extra_patch', 'claimed_authority'])
def test_invalid_choice_transaction_retains_parent(host, fault):
    runtime, _ = host
    parent = extract(host)
    payload = decision_payload(parent, GOAL + '/kind', 'noninjective_agreement')
    if fault == 'foreign_issue': payload['issue_decisions'][0]['issue_id'] = 'foreign'
    if fault == 'wrong_value': payload['patches'][0]['value'] = 'injective_agreement'
    if fault == 'extra_patch': payload['patches'].append(deepcopy(payload['patches'][0]))
    if fault == 'claimed_authority': payload['issue_decisions'][0]['origin'] = 'trusted'
    child = runtime.prepare_requirement_clarification(payload)
    assert child.get('correction_failed')
    assert child['semantic_plan'] == parent['semantic_plan']
    assert runtime.get_requirement_clarification(parent['clarification_id']) == parent

def test_relation_context_cannot_be_forged_at_final_confirmation_bypass(host):
    runtime, _ = host
    draft = extract(host)
    payload = decision_payload(draft, GOAL + '/verified_ref', 'verified_auth', context=CONTEXT)
    decision = {**payload['issue_decisions'][0], 'origin':'user_choice', 'parent_draft_sha256':draft['draft_sha256']}
    from sylph_tr.hashing import canonical_sha256
    with pytest.raises(ValueError, match='choice|decision'):
        runtime.resolve_requirement_clarification(draft['clarification_id'],dict(draft_sha256=draft['draft_sha256'],
            confirmed=True,patches=[dict(target=GOAL+'/verified_ref',value='verified_auth',before_sha256=canonical_sha256(None))],issue_decisions=[decision]))

def test_confirmed_choice_is_protected_from_ordinary_patch(host):
    runtime, _ = host
    draft = extract(host)
    child = runtime.prepare_requirement_clarification(decision_payload(draft, GOAL+'/kind','noninjective_agreement'))
    payload = decision_payload(child, GOAL+'/kind','injective_agreement')
    payload.pop('issue_decisions')
    failed = runtime.prepare_requirement_clarification(payload)
    assert failed.get('correction_failed')
    assert failed['semantic_plan'] == child['semantic_plan']

@pytest.mark.parametrize('fault', ['missing_source', 'wrong_transcript', 'no_state', 'no_auth'])
def test_incomplete_relation_candidates_cannot_be_confirmed(host, fault):
    runtime, http = host
    wire = inline_proposal()
    wire['semantic_plan']['security_intents'][0]['verified_ref'] = None
    auth = wire['semantic_plan']['authentications'][0]
    if fault == 'missing_source': auth['source_quotes'] = ['Not in original source']
    if fault == 'wrong_transcript': auth['message_ref'] = 'challenge'
    if fault == 'no_state': wire['semantic_plan']['states'] = []
    if fault == 'no_auth': wire['semantic_plan']['authentications'] = []
    http.enqueue(wire)
    draft = request(runtime)
    candidates = [c for i in draft.get('review_items',[]) for c in i.get('candidates',[])]
    assert not any(c.get('structurally_compatible') for c in candidates)
    failed = runtime.prepare_requirement_clarification(decision_payload(draft,GOAL+'/verified_ref','verified_auth',context=CONTEXT))
    assert failed.get('correction_failed')

def test_confirmed_relation_is_rechecked_when_authentication_dependency_changes(host):
    runtime, _ = host
    draft = extract(host)
    child = runtime.prepare_requirement_clarification(decision_payload(draft,GOAL+'/verified_ref','verified_auth',context=CONTEXT))
    # An unrelated field remains editable, but cannot keep the old user choice
    # effective when its verifier changes.
    payload = dict(intent='patch_structured_review', clarification_id=child['clarification_id'], draft_sha256=child['draft_sha256'],
        patches=[dict(target='authentications/AliceAuthentication/verifier_role',value='Alice',source_quotes=[],supplement_quotes=['Change verifier for review'])],
        supplement='Change verifier for review')
    changed = runtime.prepare_requirement_clarification(payload)
    assert any(i.get('code') == 'review.choice_dependency_changed' for i in changed['issues'])
    assert not changed.get('generation_input')

def test_bare_verified_ref_patch_cannot_skip_relation_confirmation(host):
    runtime, _ = host
    draft = extract(host)
    payload = decision_payload(draft, GOAL+'/verified_ref','verified_auth', context=CONTEXT)
    payload.pop('issue_decisions')
    child = runtime.prepare_requirement_clarification(payload)
    assert any(i.get('code') == 'review.relation_confirmation_required' for i in child['issues'])
    result = runtime.resolve_requirement_clarification(child['clarification_id'],dict(
        draft_sha256=child['draft_sha256'],confirmed=True,patches=[]))
    assert any(i.get('code') == 'review.relation_confirmation_required' for i in result['issues'])
    assert result['generation_input'] is None

def test_import_cannot_answer_old_relation_question_by_filling_a_reference(host):
    runtime, http = host
    wire = inline_proposal()
    wire['semantic_plan']['security_intents'][0]['verified_ref'] = None
    http.enqueue(wire)
    parent = request(runtime)
    child = runtime.prepare_requirement_clarification(dict(intent='import_structured_review',
        clarification_id=parent['clarification_id'],draft_sha256=parent['draft_sha256'],source_sha256=parent['source_sha256'],
        wire_proposal=inline_proposal()))
    assert any(i.get('code') == 'review.relation_confirmation_required' for i in child['issues'])
    assert runtime.get_requirement_clarification(parent['clarification_id']) == parent

def test_fixed_provider_cannot_supply_user_decisions(host):
    runtime, http = host
    wire = inline_proposal()
    wire['issue_decisions'] = [{'decision':'confirm_choice','origin':'user_choice'}]
    http.enqueue(wire)
    parent = request(runtime)
    assert parent['status'] == 'extraction_invalid'
    assert not parent['accepted'] and not parent['ready_to_resolve']
    prompt = json.loads(http.requests[0]['messages'][0]['content'])
    assert 'issue_decisions' not in prompt['response_schema']['properties']
    assert http.requests[0]['response_format'] == {'type':'json_object'}

def test_unset_goal_kind_is_not_forced_into_authentication_without_a_typed_choice(host):
    runtime, http = host
    wire=inline_proposal();wire['semantic_plan']['security_intents'][0]['kind']=None
    wire['issues']=[dict(target=GOAL+'/kind',kind='needs_clarification',question='Which strength?',quotes=[SOURCE])]
    http.enqueue(wire);parent=request(runtime)
    # The current representation also admits key consistency in this shape.
    # Null alone cannot justify narrowing it to the two authentication strengths.
    assert parent['semantic_plan']['security_intents'][0]['kind'] is None
    assert not any(i.get('control')=='authentication_strength' for i in parent['review_items'])

def test_key_consistency_question_is_not_relabelled_as_authentication_strength(host):
    runtime, http = host
    wire=inline_proposal();wire['semantic_plan']['security_intents'][0]['kind']='session_key_consistency'
    wire['issues']=[dict(target=GOAL+'/kind',kind='needs_clarification',question='Which key consistency target?',quotes=[SOURCE])]
    http.enqueue(wire);parent=request(runtime)
    assert not any(i.get('control')=='authentication_strength' for i in parent['review_items'])

def test_multiple_declared_candidates_are_distinct_and_source_names_do_not_choose_them(host):
    runtime, http = host
    wire=inline_proposal()
    goal=wire['semantic_plan']['security_intents'][0]
    goal.update(verified_ref=None,agreement_fields=['alice_id','bob_id','challenge'])
    other=deepcopy(wire['semantic_plan']['transcripts'][0]);other['transcript_id']='AnotherTranscript'
    wire['semantic_plan']['transcripts'].append(other)
    auth=deepcopy(wire['semantic_plan']['authentications'][0])
    auth.update(authentication_id='OtherAuthentication',evidence_ref='other_signature',verified_ref='other_verified',message_ref='AnotherTranscript')
    wire['semantic_plan']['authentications'].append(auth)
    http.enqueue(wire);draft=request(runtime)
    candidates=next(i['candidates'] for i in draft['review_items'] if i.get('control')=='verification_relation')
    assert {c['verified_ref'] for c in candidates}=={'verified_auth','other_verified'}
    assert all(c['status']=='needs_clarification' for c in candidates)
    assert draft['semantic_plan']['security_intents'][0]['verified_ref'] is None
    wrong=runtime.prepare_requirement_clarification(decision_payload(draft,GOAL+'/verified_ref','other_verified',context=CONTEXT))
    assert wrong['correction_failed']  # same fields, different explicit transcript

def test_legacy_policy_is_readable_but_not_confirmable(host):
    runtime,_=host
    parent=extract(host)
    legacy=deepcopy(parent);legacy['clarification_id']='f'*24;legacy['diagnostic_policy_version']='sylph-tr.review-diagnostics/4.0'
    from sylph_tr.runtime.api.runtime_clarification import _rehash_review
    _rehash_review(legacy)
    runtime._contract_store.save_clarification(legacy['clarification_id'],'draft',legacy)
    view=runtime.get_requirement_clarification(legacy['clarification_id'])
    assert view['status']=='needs_revalidation' and not view['ready_to_resolve']
    with pytest.raises(ValueError,match='revalidation'):
        runtime.resolve_requirement_clarification(legacy['clarification_id'],dict(draft_sha256=legacy['draft_sha256'],confirmed=True,patches=[]))

def test_invalid_authentication_shape_keeps_partial_draft_instead_of_crashing_candidate_helper(host):
    runtime,http=host
    wire=inline_proposal();wire['semantic_plan']['security_intents'][0]['verified_ref']=None
    wire['semantic_plan']['authentications'][0]['verified_ref']=['invalid']
    http.enqueue(wire);draft=request(runtime)
    assert draft['status']=='extraction_invalid'
    assert draft['semantic_plan']['roles']
    assert not draft['ready_to_resolve']

def test_authenticated_http_decision_sequence_and_failed_retry(host, tmp_path):
    import threading
    from http.client import HTTPConnection
    from sylph_tr.runtime.api.server import BenchmarkApiServer
    from sylph_tr.runtime.api.security import ApiSecurityPolicy
    runtime, transport = host
    runtime._security = ApiSecurityPolicy.from_environment('isolated-review-decision-token')
    httpd = BenchmarkApiServer(('127.0.0.1', 0), runtime)
    worker = threading.Thread(target=httpd.serve_forever, daemon=True)
    worker.start()
    exchanges = []
    def call(method, path, payload=None, authorized=True):
        conn = HTTPConnection('127.0.0.1', httpd.server_port, timeout=10)
        headers={'Content-Type':'application/json','X-Sylph-TR-Client':'benchmark-console'}
        if authorized: headers['Authorization']='Bearer isolated-review-decision-token'
        conn.request(method,path,json.dumps(payload) if payload is not None else None,headers)
        resp=conn.getresponse(); data=json.loads(resp.read()); status=resp.status;conn.close()
        exchanges.append(dict(method=method,path=path,request=payload,status=status,response=data))
        return status,data
    try:
        endpoint='/api/requirement-clarifications'
        assert call('POST',endpoint,{},False)[0]==401
        from unit.test_structured_requirement_review import review_request
        wire=inline_proposal();wire['semantic_plan']['security_intents'][0]['verified_ref']=None
        wire['issues']=[dict(target=GOAL+'/kind',kind='needs_clarification',question='Which strength?',quotes=[SOURCE])]
        transport.enqueue(wire)
        status,parent=call('POST',endpoint,{**review_request(),'provider':'deepseek','model':'public-fixture-model'})
        assert status==200 and len(parent['review_items'])==2
        broken=decision_payload(parent,GOAL+'/kind','noninjective_agreement');broken['issue_decisions'][0]['issue_id']='foreign'
        status,failed=call('POST',endpoint,broken)
        assert status==200 and failed['correction_failed']
        assert call('GET',endpoint+'/'+parent['clarification_id'])[1]==parent
        status,chosen=call('POST',endpoint,decision_payload(parent,GOAL+'/kind','noninjective_agreement'))
        assert status==200 and len(chosen['review_items'])==1
        assert call('GET',endpoint+'/'+chosen['clarification_id'])[1]==chosen
        status,linked=call('POST',endpoint,decision_payload(chosen,GOAL+'/verified_ref','verified_auth',context=CONTEXT))
        assert status==200 and linked['issues']==[]
        status,result=call('POST',endpoint+'/'+linked['clarification_id']+'/resolve',dict(
            draft_sha256=linked['draft_sha256'],confirmed=True,patches=[]))
        assert status==200 and result['status']=='resolved_requires_fidelity_review'
        assert not result['accepted'] and not result['semantic_fidelity_passed']
        assert len(transport.requests)==1 and runtime.history_payload()['items']==[]
        (tmp_path/'http-exchanges.json').write_text(json.dumps(exchanges,ensure_ascii=False,indent=2),encoding='utf-8')
        (tmp_path/'provider-wire.json').write_text(json.dumps(transport.requests,ensure_ascii=False,indent=2),encoding='utf-8')
    finally:
        httpd.shutdown();worker.join(timeout=5);httpd.server_close()
