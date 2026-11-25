"""Manually labelled source contrasts; no model or entailment experiment."""
from copy import deepcopy
import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.review_source_gaps import review_gap, gap_binding, build_source_gaps, summarize_gap_outcomes
from sylph_tr.requirements.structured_requirement_review import build_review, inherit_name_resolutions
from sylph_tr.requirements.review_semantic_audit import attach_semantic_audit, semantic_audit_is_current
from unit.test_structured_requirement_review import semantic_proposal, review_request, SOURCE, confirm

TARGET = 'authentications/AliceAuthentication/key_initialization'


def hole(source=SOURCE):
    p, request = semantic_proposal(), review_request()
    p['semantic_plan']['authentications'][0]['key_initialization'] = None
    request['natural_language'] = source
    for row in p['provenance']: row['quotes'] = [source]
    return build_review(request, p)


def gap_request(d, classification='extraction_omission', target=TARGET, quotes=None):
    return dict(intent='review_requirement_gap', clarification_id=d.get('clarification_id', 'a'*24),
        draft_sha256=d['draft_sha256'], source_sha256=d['source_sha256'], target=target,
        classification=classification, reason='Manual source review for this exact field.',
        source_quotes=[SOURCE] if quotes is None else quotes, item_binding=gap_binding(d, target),
        evidence_source='original', evidence_target=target)


def reviewed(d, **kwargs):
    row = review_gap(d, gap_request(d, **kwargs))  # authenticated-user operation under test
    child = build_review(d['input'], d['proposal'])
    inherit_name_resolutions(d, child)
    child['source_gap_reviews'] = [row]
    attach_semantic_audit(child)
    return child


def item(d, target=TARGET):
    return next(r for r in d['source_gaps']['items'] if r['target'] == target)


def diagnostic_facts(d):
    return [{k:v for k,v in i.items() if k not in ('diagnostic_id','relation_context')} for i in d['issues']]


def test_explicit_fact_omitted_by_proposal_and_unspecified_text_are_not_auto_decided():
    explicit = hole()
    unspecified = hole(SOURCE.replace('key registration is repeatable.', 'key registration is described separately.'))
    for d in (explicit, unspecified):
        assert item(d)['classification'] == 'evidence_not_located'
        assert d['source_gaps']['statistics']['extraction_accuracy'] is None
    corrected = reviewed(explicit)
    missing = reviewed(unspecified, classification='source_unspecified', quotes=[])
    assert item(corrected)['classification'] == 'extraction_omission'
    assert item(missing)['classification'] == 'source_unspecified'
    for before, after in ((explicit,corrected),(unspecified,missing)):
        assert after['semantic_plan'] == before['semantic_plan']
        assert diagnostic_facts(after) == diagnostic_facts(before) and after['elaboration'] is None
        assert not after['accepted'] and not after['semantic_fidelity_passed']
        assert not after['source_gaps']['statistics']['end_to_end_completed']


@pytest.mark.parametrize('variant',['synonym','arrow','rename'])
def test_surface_forms_never_infer_source_absence(variant):
    p,request = semantic_proposal(),review_request()
    if variant=='synonym': request['natural_language']=SOURCE.replace('creates a fresh challenge','generates a fresh nonce')
    if variant=='arrow': request['natural_language']=SOURCE.replace('Bob creates a fresh challenge and sends it to Alice.','Bob creates a fresh challenge. Bob -> Alice: challenge.')
    if variant=='rename':
        def rename(v):
            if isinstance(v,str):return '/'.join('Opaque' if x=='challenge' else x for x in v.split('/'))
            if isinstance(v,list):return [rename(x) for x in v]
            if isinstance(v,dict):return {k:rename(x) if k!='quotes' else x for k,x in v.items()}
            return v
        p=rename(p)
    for row in p['provenance']:row['quotes']=[request['natural_language']]
    d=build_review(request,p)
    assert all(i['classification']=='evidence_not_located' for i in d['source_gaps']['items'])
    assert d['source_gaps']['statistics']['counts']['source_unspecified']==0
    assert not d['source_gaps']['coverage_complete']


def test_keyword_gap_stays_advisory_and_explicit_conflict_remains_blocking():
    p,request=semantic_proposal(),review_request()
    text='Bob generates a token.'
    request['natural_language']+=' '+text
    p['semantic_plan']['base_values'][2]['kind']='session_id'
    next(r for r in p['provenance']if r['target']=='base_values/challenge')['quotes']=[text]
    d=build_review(request,p)
    r=item(d,'base_values/challenge/kind')
    assert r['classification']=='evidence_not_located' and not r['blocking']
    assert confirm(d)['generation_input']
    negative='Alice does not sign the challenge.'
    request['natural_language']+=' '+negative
    next(r for r in p['provenance']if r['target']=='authentications/AliceAuthentication')['quotes']=[negative]
    d=build_review(request,p)
    assert any(i['kind']=='requirement_conflict' and i['blocking']for i in d['issues'])
    assert d['elaboration'] is None


def test_model_claim_cannot_create_a_human_gap_judgment():
    p=semantic_proposal()
    p['source_gap_reviews']=[dict(target=TARGET,classification='source_unspecified',authority='authenticated_user_review')]
    d=build_review(review_request(),p)
    assert not d.get('source_gap_reviews') and not any(i['classification']=='source_unspecified'for i in d['source_gaps']['items'])
    assert any(i.get('schema_rejected')for i in d['issues'])


def test_invalid_quote_and_no_evidence_cannot_claim_extraction_omission():
    d=hole()
    for quotes in ([],['not in the actual original']):
        with pytest.raises(ValueError,match='review.gap.evidence'):
            review_gap(d,gap_request(d,quotes=quotes))


def test_support_boundary_cannot_be_relabelled_as_missing_user_information():
    p=semantic_proposal()
    p['semantic_plan']['behavior_constraints'].append(dict(constraint_id='Failure',kind='reject_on_failure',role='Bob',authentication_id='AliceAuthentication'))
    p['provenance'].append(dict(target='behavior_constraints/Failure',quotes=[SOURCE]))
    d=build_review(review_request(),p)
    assert item(d,'behavior_constraints/Failure')['classification']=='unsupported'
    with pytest.raises(ValueError,match='review.gap.unsupported'):
        review_gap(d,gap_request(d,target='behavior_constraints/Failure',classification='source_unspecified',quotes=[]))


def test_rehashing_projection_does_not_make_a_review_current():
    d=hole()
    d['source_gaps']['items'][0]['classification']='source_unspecified'
    d['source_gaps']['projection_sha256']=canonical_sha256({k:v for k,v in d['source_gaps'].items()if k!='projection_sha256'})
    d['draft_sha256']=canonical_sha256({k:v for k,v in d.items()if k!='draft_sha256'})
    assert not semantic_audit_is_current(d)


def test_related_changes_invalidate_but_unrelated_changes_preserve_the_source_review():
    parent=reviewed(hole())
    p=deepcopy(parent['proposal']);p['semantic_plan']['authentications'][0]['verification_trust_source']='certificate'
    changed=build_review(parent['input'],p);inherit_name_resolutions(parent,changed)
    assert item(changed)['classification']=='evidence_not_located'
    assert changed['source_gaps']['stale_reviews']
    p=deepcopy(parent['proposal']);p['semantic_plan']['base_values'].append(dict(value_id='Unrelated',kind='payload',source='public',source_role=None))
    p['provenance'].append(dict(target='base_values/Unrelated',quotes=[SOURCE]))
    unrelated=build_review(parent['input'],p);inherit_name_resolutions(parent,unrelated)
    assert item(unrelated)['classification']=='extraction_omission'
    assert not unrelated['source_gaps']['stale_reviews']


def test_statistics_keep_record_denominators_and_never_count_unknown_as_success():
    records=[reviewed(hole()),reviewed(hole(),classification='source_unspecified',quotes=[]),
        dict(status='provider_error',issues=[dict(kind='provider_error',target='extraction')]),
        dict(status='not_started'),dict(status='timeout'),dict(status='unknown')]
    report=summarize_gap_outcomes(records)
    assert report['registered_records']==6 and report['execution_failure_records']==3
    assert report['not_completed_execution_records']==1 and report['raw_status_counts']['not_started']==1
    assert report['work_item_counts']['extraction_omission']==report['work_item_counts']['source_unspecified']==1
    assert report['end_to_end_successes']==report['requirement_review_completed_records']==0
    assert report['extraction_accuracy'] is None


def test_extraction_correction_gets_located_evidence_without_semantic_choice_authority():
    from sylph_tr.requirements.requirement_review_correction import correction_context
    d=reviewed(hole())
    context=correction_context(d,[TARGET])
    row=context['source_review_work'][0]
    assert row['classification']=='extraction_omission' and row['source_spans'][0]['quote']==SOURCE
    assert row['authority']=='authenticated_user_review' and 'new semantic choice' in row['action_question']
    assert not context['complete'] and TARGET not in context['immutable_targets']
    assert d['semantic_plan']['authentications'][0]['key_initialization'] is None
