"""Authenticated real HTTP/store paths; model dispatch forbidden, not measured."""
from copy import deepcopy
import json
import pytest

from integration.test_diagnostic_lifecycle import host, http_host, stored_parent
from unit.test_requirement_source_gaps import hole, gap_request, item, TARGET, diagnostic_facts
from sylph_tr.requirements.review_semantic_audit import attach_semantic_audit
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.structured_requirement_review import build_review
from unit.test_structured_requirement_review import semantic_proposal,review_request,SOURCE


def store(runtime, draft):
    import uuid
    draft['clarification_id']=uuid.uuid4().hex[:24]
    runtime._contract_store.save_clarification(draft['clarification_id'],'draft',draft)
    return draft


def test_http_review_persists_without_answering_holes_or_calling_model(http_host):
    runtime,transport,call=http_host
    parent=store(runtime,hole())
    status,child=call(gap_request(parent))
    assert status==200 and child['parent_draft_sha256']==parent['draft_sha256']
    assert item(child)['classification']=='extraction_omission'
    assert child['semantic_plan']==parent['semantic_plan'] and diagnostic_facts(child)==diagnostic_facts(parent)
    assert child['elaboration'] is None and not child['accepted']
    restored=runtime.get_requirement_clarification(child['clarification_id'])
    assert restored['source_gaps']==child['source_gaps']
    status,retried=call(dict(intent='revalidate_structured_review',clarification_id=child['clarification_id']))
    assert status==200 and item(retried)['classification']=='extraction_omission'
    assert retried['semantic_plan']['authentications'][0]['key_initialization'] is None
    assert runtime.get_requirement_clarification(parent['clarification_id'])==parent
    assert not transport.requests


@pytest.mark.parametrize('attack',['stale_draft','source','dependency','authority','invalid_quote','no_evidence','wrong_target'])
def test_http_review_rejects_stale_or_forged_authority_without_model_calls(http_host,attack):
    runtime,transport,call=http_host
    parent=store(runtime,hole());body=gap_request(parent)
    if attack=='stale_draft':body['draft_sha256']='0'*64
    if attack=='source':body['source_sha256']='0'*64
    if attack=='dependency':body['item_binding']['dependency_sha256']='0'*64
    if attack=='authority':body['authority']='independent_fidelity_reviewer'
    if attack=='invalid_quote':body['source_quotes']=['invented evidence']
    if attack=='no_evidence':body['source_quotes']=[]
    if attack=='wrong_target':body['target']='messages/Unknown/fields'
    status,result=call(body)
    assert status==400 and result['error']=='invalid_request'
    assert runtime.get_requirement_clarification(parent['clarification_id'])==parent
    assert not transport.requests


def test_http_user_unspecified_decision_is_not_an_answer_and_can_be_revised(http_host):
    runtime,transport,call=http_host
    parent=store(runtime,hole())
    status,child=call(gap_request(parent,classification='source_unspecified',quotes=[]))
    assert status==200 and item(child)['classification']=='source_unspecified'
    resolved=runtime.resolve_requirement_clarification(child['clarification_id'],dict(
        draft_sha256=child['draft_sha256'],confirmed=True,patches=[]))
    assert resolved['status']=='needs_clarification' and resolved['generation_input'] is None
    status,revision=call(dict(intent='revise_structured_review',clarification_id=child['clarification_id']))
    assert status==200 and item(revision)['classification']=='source_unspecified'
    status,again=call(gap_request(revision,classification='evidence_not_located',quotes=[]))
    assert status==200 and item(again)['classification']=='evidence_not_located'
    assert again['source_gap_review_history'][0]['classification']=='source_unspecified'
    assert not transport.requests


def test_new_supplement_invalidates_old_gap_and_rechecks_the_complete_candidate(http_host):
    runtime,transport,call=http_host
    parent=store(runtime,hole())
    status,child=call(gap_request(parent,classification='source_unspecified',quotes=[]));assert status==200
    supplement='For this requirement the signing key registration is repeatable.'
    status,patched=call(dict(intent='patch_structured_review',clarification_id=child['clarification_id'],
        draft_sha256=child['draft_sha256'],patches=[dict(target=TARGET,value='repeatable',source_quotes=[],supplement_quotes=[supplement])],
        supplement=supplement))
    assert status==200 and not patched.get('correction_failed'),patched
    assert patched['semantic_plan']['authentications'][0]['key_initialization']=='repeatable'
    assert patched['source_gaps']['stale_reviews'] and not any(i['classification']=='source_unspecified'for i in patched['source_gaps']['items'])
    resolved=runtime.resolve_requirement_clarification(patched['clarification_id'],dict(
        draft_sha256=patched['draft_sha256'],confirmed=True,patches=[]))
    assert resolved['generation_input'] and not resolved['accepted'] and not resolved['semantic_fidelity_passed']
    assert runtime.get_requirement_clarification(child['clarification_id'])['semantic_plan']['authentications'][0]['key_initialization'] is None
    assert not transport.requests


def test_plain_hash_cannot_reauthenticate_a_changed_saved_review(http_host):
    runtime,transport,call=http_host
    parent=store(runtime,hole())
    status,child=call(gap_request(parent));assert status==200
    path=runtime._contract_store.root/'clarifications'/child['clarification_id']/'draft.json'
    envelope=json.loads(path.read_text(encoding='utf-8'))
    envelope['record']['source_gap_reviews'][0]['classification']='source_unspecified'
    attach_semantic_audit(envelope['record'])
    envelope['record']['draft_sha256']=canonical_sha256({k:v for k,v in envelope['record'].items()
        if k not in ('clarification_id','draft_sha256','extraction')})
    path.write_text(json.dumps(envelope),encoding='utf-8')  # adversarial private test store, never project evidence
    with pytest.raises(ValueError,match='clarification.authentication'):
        runtime.get_requirement_clarification(child['clarification_id'])
    assert not transport.requests


def test_old_policy_read_and_rehash_cannot_grant_current_gap_authority(http_host):
    runtime,transport,call=http_host
    old=hole();old['diagnostic_policy_version']='sylph-tr.review-diagnostics/15.0'
    old.pop('source_gaps');old.pop('semantic_audit')
    old['draft_sha256']=canonical_sha256({k:v for k,v in old.items()if k!='draft_sha256'})
    old=store(runtime,old)
    restored=runtime.get_requirement_clarification(old['clarification_id'])
    assert restored['status']=='needs_revalidation' and not restored['ready_to_resolve']
    assert call(gap_request(restored,classification='source_unspecified',quotes=[]))[0]==400
    status,current=call(dict(intent='revalidate_structured_review',clarification_id=old['clarification_id']))
    assert status==200 and item(current)['classification']=='evidence_not_located'
    assert not current.get('source_gap_reviews') and not current['accepted'] and not transport.requests


def test_source_judgment_changes_invalidate_related_confirmations_only(http_host):
    runtime,transport,call=http_host
    parent=stored_parent(runtime)
    resolved=runtime.resolve_requirement_clarification(parent['clarification_id'],dict(
        draft_sha256=parent['draft_sha256'],confirmed=True,patches=[]))
    assert resolved['generation_input']
    status,revision=call(dict(intent='revise_structured_review',clarification_id=parent['clarification_id']))
    assert status==200 and revision['confirmation_records']
    status,child=call(gap_request(revision,classification='source_unspecified',quotes=[]))
    assert status==200
    assert 'authentications/AliceAuthentication' in child['confirmation_impact']['needs_reconfirmation']
    assert 'security_intents/InjectiveAgreement' in child['confirmation_impact']['needs_reconfirmation']
    assert 'roles/Alice' in child['confirmation_impact']['unchanged']
    assert child['confirmation_history'] and not child.get('generation_input') and not transport.requests
    status,global_child=call(gap_request(revision,target='threat_model',classification='source_unspecified',quotes=[]))
    assert status==200
    assert not global_child['confirmation_impact']['unchanged']
    assert 'roles/Alice' in global_child['confirmation_impact']['needs_reconfirmation']


@pytest.mark.parametrize('partial',[False,True])
def test_only_previously_confirmed_supplements_can_supply_existing_fact_evidence(http_host,partial,monkeypatch):
    runtime,transport,call=http_host
    d=hole()
    if partial:
        d['proposal']['semantic_plan']['base_values'][2]['kind']=None
        from sylph_tr.requirements.structured_requirement_review import build_review
        d=build_review(d['input'],d['proposal'])
    parent=store(runtime,d)
    supplement='Key registration is repeatable for this requirement.'
    status,patched=call(dict(intent='patch_structured_review',clarification_id=parent['clarification_id'],
        draft_sha256=parent['draft_sha256'],patches=[dict(target=TARGET,value='repeatable',source_quotes=[],supplement_quotes=[supplement])],
        supplement=supplement));assert status==200
    request=gap_request(patched,quotes=[supplement]);request['evidence_source']='confirmed_supplement'
    assert call(request)[0]==400  # a proposed supplement is not a confirmed source fact
    resolved=runtime.resolve_requirement_clarification(patched['clarification_id'],dict(
        draft_sha256=patched['draft_sha256'],confirmed=True,patches=[]))
    assert bool(resolved['generation_input']) is (not partial)
    assert resolved['provenance'][TARGET]['review_status']=='user_confirmed'
    status,revision=call(dict(intent='revise_structured_review',clarification_id=patched['clarification_id']));assert status==200
    request=gap_request(revision,quotes=[supplement]);request['evidence_source']='confirmed_supplement'
    status,child=call(request);assert status==200,child
    review=item(child)['review']
    assert review['evidence_source']=='confirmed_supplement' and review['source_spans']==[]
    assert review['supplement_spans'][0]['quote']==supplement
    if partial:
        assert child['semantic_plan']['base_values'][2]['kind'] is None and child['elaboration'] is None
    assert not child['accepted'] and not transport.requests
    from sylph_tr.requirements import review_source_gaps
    monkeypatch.setattr(review_source_gaps,'GAP_POLICY_VERSION',review_source_gaps.GAP_POLICY_VERSION+'-controlled-upgrade')
    status,fresh=call(dict(intent='revalidate_structured_review',clarification_id=patched['clarification_id']))
    assert status==200 and not fresh.get('confirmation_records')
    request=gap_request(fresh,quotes=[supplement]);request['evidence_source']='confirmed_supplement'
    assert call(request)[0]==400  # rehash/revalidation cannot mint a new-policy source confirmation


@pytest.mark.parametrize('upgrade',[False,True])
def test_actual_workflow_retry_rechecks_gap_policy_and_never_copies_success(tmp_path,monkeypatch,upgrade):
    from unittest.mock import patch
    from integration.test_structured_requirement_review_runtime import _runtime, extract, resolve, queue
    from sylph_tr.requirements import review_source_gaps
    runtime=_runtime(tmp_path)
    resolved=resolve(runtime,extract(runtime))  # fixed provider response, never live inference
    job=queue(runtime,resolved)  # capability and executor doubles
    runtime._update_workflow_job(job.workflow_id,state='failed',result={
        'accepted':True,'semantic_fidelity_passed':True,'status':'verified','old_marker':'must-not-copy'})
    runtime.close()
    restored=_runtime(tmp_path)
    try:
        if upgrade:
            monkeypatch.setattr(review_source_gaps,'GAP_POLICY_VERSION',review_source_gaps.GAP_POLICY_VERSION+'-controlled-upgrade')
        with patch.object(restored,'_require_capability'),patch.object(restored,'_codex_app_readiness',return_value={'ready':True}),patch.object(restored._task_executor,'submit')as submit:
            if upgrade:
                with pytest.raises(ValueError,match='needs_revalidation|clarification'):
                    restored.retry_generation_workflow(job.workflow_id)
                submit.assert_not_called()
            else:
                retry=restored.retry_generation_workflow(job.workflow_id)
                assert retry.workflow_id!=job.workflow_id and retry.clarification_id==resolved['clarification_id']
                assert not retry.public_dict()['accepted'] and 'old_marker'not in json.dumps(retry.result)
    finally:restored.close()


@pytest.mark.parametrize('classification',['source_unspecified','extraction_omission'])
def test_selected_proposal_value_is_not_an_answer_to_a_confirmed_source_gap(http_host,classification):
    runtime,transport,call=http_host
    p,r=semantic_proposal(),review_request();r['natural_language']=SOURCE.replace('key registration is repeatable.','')
    for row in p['provenance']:row['quotes']=[r['natural_language']]
    parent=store(runtime,build_review(r,p))
    status,child=call(gap_request(parent,classification=classification,quotes=[] if classification=='source_unspecified'else[r['natural_language']]))
    assert status==200 and child['semantic_plan']==parent['semantic_plan']
    assert item(child)['blocking']
    resolved=runtime.resolve_requirement_clarification(child['clarification_id'],dict(
        draft_sha256=child['draft_sha256'],confirmed=True,patches=[]))
    assert resolved['status']=='needs_clarification' and resolved['generation_input'] is None
    assert any(i['code']=='review.source_gap_answer_required'for i in resolved['issues'])
    status,revision=call(dict(intent='revise_structured_review',clarification_id=child['clarification_id']));assert status==200
    supplement='The user explicitly chooses repeatable signing-key registration.'
    status,answered=call(dict(intent='patch_structured_review',clarification_id=revision['clarification_id'],
        draft_sha256=revision['draft_sha256'],patches=[dict(target=TARGET,value='repeatable',source_quotes=[],supplement_quotes=[supplement])],
        supplement=supplement));assert status==200 and not answered.get('correction_failed'),answered
    final=runtime.resolve_requirement_clarification(answered['clarification_id'],dict(
        draft_sha256=answered['draft_sha256'],confirmed=True,patches=[]))
    assert final['generation_input'] and not final['accepted'] and not transport.requests


def test_model_field_edit_cannot_erase_a_stale_user_gap_or_import_over_it(http_host):
    from sylph_tr.requirements.structured_requirement_review import inherit_name_resolutions
    from integration.test_review_provenance_transport import inline_proposal
    runtime,transport,call=http_host
    parent=store(runtime,hole())
    status,child=call(gap_request(parent,classification='source_unspecified',quotes=[]));assert status==200
    assert call(dict(intent='import_structured_review',clarification_id=child['clarification_id'],
        draft_sha256=child['draft_sha256'],source_sha256=child['source_sha256'],wire_proposal=inline_proposal()))[0]==400
    # Fixed model-correction proposal through the actual public correction path.
    from integration.test_structured_requirement_review_runtime import extract
    changed=extract(runtime,dict(patches=[dict(target=TARGET,value='repeatable')]),correction_of=child['clarification_id'],correction_targets=[TARGET])
    assert not changed.get('correction_failed'),changed
    assert changed['semantic_plan']['authentications'][0]['key_initialization']=='repeatable'
    assert item(changed)['blocking'] and changed['source_gaps']['stale_reviews']
    resolved=runtime.resolve_requirement_clarification(changed['clarification_id'],dict(
        draft_sha256=changed['draft_sha256'],confirmed=True,patches=[]))
    assert resolved['generation_input'] is None and any(i['code']=='review.source_gap_recheck_required'for i in resolved['issues'])
    assert not transport.requests


def test_explicit_inline_user_answer_is_bound_and_not_whole_draft_assent(http_host):
    runtime,transport,call=http_host
    parent=store(runtime,hole())
    status,child=call(gap_request(parent,classification='source_unspecified',quotes=[]));assert status==200
    resolved=runtime.resolve_requirement_clarification(child['clarification_id'],dict(
        draft_sha256=child['draft_sha256'],confirmed=True,patches=[dict(
            target=TARGET,before_sha256=canonical_sha256(None),value='repeatable')]))
    assert resolved['generation_input'] and not resolved['accepted']
    assert resolved['correction_audit'][-1]['source_gap_answer_authority']=='authenticated_user_answer'
    assert not transport.requests


def test_source_gap_cannot_be_used_to_change_a_protected_value(http_host):
    runtime,transport,call=http_host
    parent=store(runtime,build_review(review_request(),semantic_proposal()))
    status,child=call(gap_request(parent,classification='source_unspecified',quotes=[]));assert status==200
    resolved=runtime.resolve_requirement_clarification(child['clarification_id'],dict(
        draft_sha256=child['draft_sha256'],confirmed=True,patches=[]))
    assert resolved['generation_input'] is None
    status,reopened=call(dict(intent='revise_structured_review',clarification_id=child['clarification_id']));assert status==200
    supplement='Change registration to singleton.'
    status,changed=call(dict(intent='patch_structured_review',clarification_id=reopened['clarification_id'],
        draft_sha256=reopened['draft_sha256'],patches=[dict(target=TARGET,value='singleton',
            source_quotes=[],supplement_quotes=[supplement])],supplement=supplement))
    assert status==200 and changed['correction_failed']
    assert runtime.get_requirement_clarification(reopened['clarification_id'])['semantic_plan']['authentications'][0]['key_initialization']=='repeatable'
    assert not transport.requests


def test_unused_optional_collection_does_not_invent_a_required_choice(http_host):
    runtime,transport,call=http_host
    parent=store(runtime,build_review(review_request(),semantic_proposal()))
    status,child=call(gap_request(parent,target='shared_keys',classification='source_unspecified',quotes=[]));assert status==200
    assert not item(child,'shared_keys')['blocking']
    resolved=runtime.resolve_requirement_clarification(child['clarification_id'],dict(
        draft_sha256=child['draft_sha256'],confirmed=True,patches=[]))
    assert resolved['generation_input'] and resolved['semantic_plan']['shared_keys']==[]
    assert not resolved['accepted'] and not transport.requests


def test_model_evidence_edit_cannot_renew_an_existing_user_answer(http_host):
    from integration.test_structured_requirement_review_runtime import extract
    runtime,transport,call=http_host
    parent=store(runtime,hole())
    status,child=call(gap_request(parent,classification='source_unspecified',quotes=[]));assert status==200
    supplement='I choose repeatable key registration.'
    status,answered=call(dict(intent='patch_structured_review',clarification_id=child['clarification_id'],
        draft_sha256=child['draft_sha256'],patches=[dict(target=TARGET,value='repeatable',
            source_quotes=[],supplement_quotes=[supplement])],supplement=supplement));assert status==200
    assert item(answered)['answer_proposal']
    index=next(i for i,r in enumerate(answered['proposal']['provenance']) if r['target']=='authentications/AliceAuthentication')
    changed=extract(runtime,dict(patches=[dict(target=f'provenance/{index}/quotes',
        value=["Bob trusts Alice's registered key."])]),correction_of=answered['clarification_id'],
        correction_targets=[f'provenance/{index}/quotes'])
    assert not changed.get('correction_failed'),changed
    assert not item(changed)['answer_proposal'] and item(changed)['blocking']
    resolved=runtime.resolve_requirement_clarification(changed['clarification_id'],dict(
        draft_sha256=changed['draft_sha256'],confirmed=True,patches=[]))
    assert resolved['generation_input'] is None and not resolved['accepted']
    assert not transport.requests
