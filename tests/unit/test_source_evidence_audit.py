"""Hand-authored contract contrasts; no model extraction/entailment experiment."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.review_source_evidence import relation_evidence_review
from sylph_tr.requirements.review_semantic_audit import semantic_audit_is_current
from sylph_tr.requirements.structured_requirement_review import build_review, resolve_review, inherit_name_resolutions
from unit.test_structured_requirement_review import SOURCE, review_request, semantic_proposal, confirm


def signal(identity, source, kind='session_id'):
    return relation_evidence_review('base_values/'+identity,
        dict(value_id=identity, kind=kind, source='fresh', source_role='Bob', initialization=None),
        [dict(start=0,end=len(source),quote=source)], source_text=source)


@pytest.mark.parametrize('identity',['Token','SessionValue','X','Nonce','Payload','linear'])
def test_internal_name_cannot_fill_missing_source_type(identity):
    result=signal(identity,'Bob generates a token.')
    assert result['status']=='insufficient' and result['missing_concepts']==['value_subject']
    assert [m['concept']for m in result['matched_concepts']]==['value_source']
    assert result['clarifications'][0]['target']=='base_values/'+identity+'/kind'
    assert result['source_entailment_proved'] is False


@pytest.mark.parametrize('identity',['Token','SessionValue','X','Nonce','Payload','linear'])
def test_explicit_type_evidence_survives_internal_rename(identity):
    result=signal(identity,'Bob generates a fresh session identifier.')
    assert result['status']=='lexically_plausible' and not result['missing_concepts']
    assert not result['source_entailment_proved']


def test_explicit_user_interpretation_keeps_observed_lexical_gap():
    result=relation_evidence_review('base_values/X',dict(value_id='X',kind='session_id',source='fresh'),
        [dict(quote='Bob generates a token.')],source_text='Bob generates a token.',explicit_user=True)
    assert result['status']=='explicit_user_interpretation'
    assert result['observed_missing_concepts']==['value_subject']
    assert not result['source_entailment_proved']


def test_legal_renaming_of_values_and_derived_outputs_preserves_review_result():
    original=semantic_proposal()
    renames={'challenge':'Opaque1','auth_transcript':'Opaque2','alice_signature':'Opaque3','verified_auth':'Opaque4'}
    def rename(v):
        if isinstance(v,str):
            if v in renames:return renames[v]
            if '/' in v:return '/'.join(renames.get(part,part)for part in v.split('/'))
            return v
        if isinstance(v,list):return [rename(x)for x in v]
        if isinstance(v,dict):return {k:rename(x)if k not in ('quotes','kind')else x for k,x in v.items()}
        return v
    before,after=(build_review(review_request(),p)for p in (original,rename(original)))
    assert not before['issues'] and not after['issues']
    a={k: (v['evidence_review']['status'],v['evidence_review']['missing_concepts'])for k,v in before['provenance'].items()}
    b={k: (v['evidence_review']['status'],v['evidence_review']['missing_concepts'])for k,v in after['provenance'].items()}
    assert {rename(k):v for k,v in a.items()}==b
    assert confirm(before)['status']==confirm(after)['status']=='resolved_requires_fidelity_review'


def test_partial_source_knowledge_is_retained_and_question_targets_type():
    p,request=semantic_proposal(),review_request()
    text='Bob generates a token.'
    request['natural_language']+=' '+text
    p['semantic_plan']['base_values'][2]['kind']='session_id'
    next(r for r in p['provenance']if r['target']=='base_values/challenge')['quotes']=[text]
    d=build_review(request,p)
    assert d['semantic_plan']['base_values'][2]['source']=='fresh'
    evidence=d['provenance']['base_values/challenge']['evidence_review']
    assert evidence['clarifications'][0]['target']=='base_values/challenge/kind'
    assert any(m['concept']=='value_source'for m in evidence['matched_concepts'])
    result=confirm(d)
    assert result['generation_input'] and result['status']=='resolved_requires_fidelity_review'
    assert result['provenance']['base_values/challenge']['evidence_review']['observed_missing_concepts']==['value_subject']
    assert not result['accepted'] and not result['semantic_fidelity_passed']


def test_field_ledger_separates_structure_source_interpretation_and_final_fidelity():
    d=build_review(review_request(),semantic_proposal())
    item=next(i for i in d['semantic_audit']['plan_to_source']if i['target']=='messages/ChallengeMessage/sender')
    assert item['structure']['status']=='supported'
    assert item['source']['status']=='insufficient'
    assert item['source']['authority']=='pending_independent_review'
    resolved=confirm(d)
    audit=resolved['semantic_audit']
    item=next(i for i in audit['plan_to_source']if i['target']=='messages/ChallengeMessage/sender')
    assert item['source']['status']=='supported' and item['source']['authority']=='user_confirmation'
    assert item['source']['scope']=='user_interpretation_not_entailment'
    assert not audit['grants_confirmation'] and not audit['grants_fidelity']
    assert not resolved['accepted'] and not resolved['semantic_fidelity_passed']
    assert semantic_audit_is_current(resolved)


def test_structured_goal_contradiction_has_no_fabricated_nl_judgement():
    p=semantic_proposal()
    p['semantic_plan']['security_intents'][0]['claimant_role']='Bob'
    d=build_review(review_request(),p)
    items=[i for i in d['semantic_audit']['plan_to_source']if i['target'].startswith('security_intents/')]
    assert any(i['structure']['status']=='contradicted'for i in items)
    assert all(i['source']['status']=='insufficient'and not i['source_entailment_proved']for i in items)


def test_failure_branch_is_retained_and_audited_as_unsupported():
    p=semantic_proposal()
    p['semantic_plan']['behavior_constraints'].append(dict(constraint_id='Failure',kind='reject_on_failure',role='Bob',authentication_id='AliceAuthentication'))
    p['provenance'].append(dict(target='behavior_constraints/Failure',quotes=[SOURCE]))
    d=build_review(review_request(),p)
    assert d['status']=='unsupported_semantics'
    assert any(i['target']=='behavior_constraints/Failure'and i['structure']['status']=='unsupported'for i in d['semantic_audit']['plan_to_source'])
    assert d['semantic_plan']['behavior_constraints'][-1]['kind']=='reject_on_failure'


def test_model_contradiction_suggestion_is_recorded_without_adjudication():
    p=semantic_proposal()
    p['issues']=[dict(target='messages/ChallengeMessage/sender',kind='requirement_conflict',question='Review who sends this message.',quotes=[SOURCE])]
    d=build_review(review_request(),p)
    item=next(i for i in d['semantic_audit']['plan_to_source']if i['target']=='messages/ChallengeMessage/sender')
    assert item['proposals'][0]['reported_kind']=='requirement_conflict'
    assert item['proposals'][0]['authority']=='model_proposal'
    assert item['structure']['status']!='contradicted' and item['source']['status']=='insufficient'


@pytest.mark.parametrize('tamper',['source_status','delete','policy'])
def test_ordinary_rehash_cannot_authorize_changed_or_missing_audit(tamper):
    d=build_review(review_request(),semantic_proposal())
    if tamper=='source_status': d['semantic_audit']['plan_to_source'][0]['source']['status']='supported'
    if tamper=='delete':d.pop('semantic_audit')
    if tamper=='policy':d['relation_analysis']['binding']['evidence_policy_version']='sylph-tr.relation-evidence/1.0'
    if 'semantic_audit'in d:
        a=d['semantic_audit'];a['audit_sha256']=canonical_sha256({k:v for k,v in a.items()if k!='audit_sha256'})
    g=d['relation_analysis'];g['analysis_sha256']=canonical_sha256({k:v for k,v in g.items()if k!='analysis_sha256'})
    d['draft_sha256']=canonical_sha256({k:v for k,v in d.items()if k!='draft_sha256'})
    with pytest.raises(ValueError,match='needs_revalidation'):
        resolve_review(d,dict(draft_sha256=d['draft_sha256'],confirmed=True,patches=[]))


def test_quote_mapping_never_certifies_semantic_completeness():
    p,r=semantic_proposal(),review_request()
    d=build_review(r,p)
    assert d['semantic_audit']['source_to_plan'] and not d['semantic_audit']['unquoted_spans']
    assert not d['semantic_audit']['coverage_complete']
    r['natural_language']+=' Bob also documents an unspecified failure action.'
    new=build_review(r,p)
    assert new['semantic_audit']['unquoted_spans']
    assert not new['semantic_audit']['coverage_complete']


def test_evidence_change_invalidates_related_history_and_keeps_unrelated_confirmation():
    parent=confirm(build_review(review_request(),semantic_proposal()))
    p=semantic_proposal()
    next(r for r in p['provenance']if r['target']=='base_values/challenge')['quotes']=['Bob creates a fresh challenge']
    child=build_review(review_request(),p)
    inherit_name_resolutions(parent,child)
    assert 'base_values/challenge'not in child['confirmation_records']
    assert 'base_values/alice_id'in child['confirmation_records']
    assert semantic_audit_is_current(child)


def test_hand_authored_semantic_pairs_do_not_claim_model_accuracy():
    cases=json.loads((Path(__file__).parents[2]/'examples/requirements-contract-v3/semantic-review-pairs.json').read_text(encoding='utf-8'))
    assert cases['provenance']=='hand-authored review obligations; no model extraction results'
    assert len({c['pair']for c in cases['cases']})>=7
    for c in cases['cases']:
        assert c['source'] and c['review_obligation'] and c['expected_source_decision']=='independent_review_required'


@pytest.mark.parametrize('quote', ['Alice signs a challenge.', 'Alice does not sign a challenge.'])
def test_polarity_with_same_words_cannot_acquire_entailment_authority(quote):
    result=relation_evidence_review('authentications/A',dict(kind='signature',producer_role='Alice'),
        [dict(quote=quote)],source_text=quote)
    assert result['independent_fidelity_review_required'] and not result['source_entailment_proved']
    p=semantic_proposal()
    p['semantic_audit']={'supported':True,'semantic_fidelity_passed':True}
    d=build_review(review_request(),p)
    assert d['status']=='extraction_invalid' and not d['ready_to_resolve']
    assert not d['semantic_fidelity_passed'] and not d['accepted']
