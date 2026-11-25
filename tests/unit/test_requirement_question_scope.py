"""Source-symbol and typed-question controls; no language model or hidden data."""
from copy import deepcopy
import pytest

from sylph_tr.requirements.structured_requirement_review import build_review, review_model_contract, resolve_review
from sylph_tr.requirements.review_source_evidence import relation_evidence_review
from unit.test_structured_requirement_review import semantic_proposal, review_request, SOURCE


def scoped_question(**extra):
    return dict(target='base_values/challenge', kind='needs_clarification',
        question='Is the value a nonce or a challenge?', quotes=[SOURCE],
        affected_fields=['base_values/challenge/kind'], prerequisites=['base_values/challenge/source'],
        category='extraction_uncertainty', parent_target=None, **extra)


@pytest.mark.parametrize('role,quote', [('S', "A packet's arrival is sent to C."), ('A', 'A packet is sent to C.')])
def test_protocol_symbols_do_not_match_possessives_or_articles(role, quote):
    source=f'Roles {role} and C participate. '+quote
    r=relation_evidence_review('messages/M',dict(sender=role,receiver='C'),[dict(quote=quote)],source_text=source)
    assert 'sender' in r['missing_concepts']
    assert not r['source_entailment_proved']


def test_explicit_role_alias_is_source_bound_not_a_guessed_identity():
    source='A client C and a server S participate. The server sends a receipt to the client.'
    quote='The server sends a receipt to the client.'
    r=relation_evidence_review('messages/M',dict(sender='S',receiver='C'),[dict(quote=quote)],source_text=source)
    assert r['missing_concepts']==[]
    assert any(m['basis']=='source_bound_role_alias' for m in r['matched_concepts'])
    ambiguous='A client C and another client D and a server S participate. '+quote
    bad=relation_evidence_review('messages/M',dict(sender='S',receiver='C'),[dict(quote=quote)],source_text=ambiguous)
    assert 'receiver' in bad['missing_concepts']


@pytest.mark.parametrize('sentence,status',[
    ('The server does not send a receipt to the client.','contradicted'),
    ('The server sends a receipt to the client only if it accepts.','scope_requires_review'),
    ('The client sends a receipt to the server.','contradicted')])
def test_aliases_preserve_negative_conditional_and_direction_checks(sentence,status):
    source='A client C and a server S participate. '+sentence
    r=relation_evidence_review('messages/M',dict(sender='S',receiver='C'),[dict(quote=sentence)],source_text=source)
    assert r['status']==status and not r['source_entailment_proved']


def test_kind_question_preserves_known_source_and_owner_through_full_review():
    p=semantic_proposal(); p['issues']=[scoped_question()]
    d=build_review(review_request(),p)
    assert not any(i['code']=='review.schema_invalid' for i in d['issues'])
    projected=[i['target'] for i in d['issues'] if i['code']=='review.unresolved_choice']
    assert projected==['base_values/challenge/kind']
    issue=next(i for i in d['issues'] if i['code']=='review.model_question')
    assert issue['question_scope']['prerequisite_binding_sha256']
    assert issue['question_scope']['affected_fields']==['base_values/challenge/kind']
    assert not d['accepted'] and d['elaboration'] is None


@pytest.mark.parametrize('change', ['unrelated','unknown','partial','cycle'])
def test_malformed_question_scopes_never_silence_the_question(change):
    p=semantic_proposal();q=scoped_question()
    if change=='unrelated':q['affected_fields']=['threat_assumptions']
    if change=='unknown':q['prerequisites']=['base_values/Missing/source']
    if change=='partial':del q['category']
    if change=='cycle':q['parent_target']=q['target']
    p['issues']=[q];d=build_review(review_request(),p)
    assert any(i['code']=='review.question_scope_invalid' and i['blocking'] for i in d['issues'])
    assert d['elaboration'] is None and not d['accepted']


def test_new_model_contract_requests_typed_scope_but_legacy_questions_remain_readable():
    contract=review_model_contract('SignedChallenge')['properties']['issues']['items']
    assert {'affected_fields','prerequisites','category','parent_target'} <= set(contract['required'])
    p=semantic_proposal();q=scoped_question()
    for key in ('affected_fields','prerequisites','category','parent_target'):q.pop(key)
    p['issues']=[q];d=build_review(review_request(),p)
    issue=next(i for i in d['issues'] if i['code']=='review.model_question')
    assert issue['question_scope']['mode']=='legacy_conservative'
    assert any(i['target']=='base_values/challenge/source' and i['blocking'] for i in d['issues'])


@pytest.mark.parametrize('prefix,unsupported',[('',True),('Alice does not generate a fresh symmetric key K. ',False)])
def test_fresh_symmetric_key_has_an_explicit_support_boundary(prefix,unsupported):
    p=semantic_proposal()
    sentence='Alice generates a fresh symmetric key K.' if unsupported else prefix
    req={**review_request(),'natural_language':SOURCE+' '+sentence}
    p['semantic_plan']['base_values'].append(dict(value_id='K',kind=None,source='fresh',source_role='Alice'))
    p['provenance'].append(dict(target='base_values/K',quotes=[sentence]))
    d=build_review(req,p)
    found=[i for i in d['issues'] if i['code']=='review.fresh_symmetric_key_unsupported']
    assert bool(found)==unsupported
    if unsupported:
        assert found[0]['kind']=='unsupported_semantics' and found[0]['target']=='base_values/K/kind'
        assert d['semantic_plan']['base_values'][-1]['kind'] is None
        assert not d['accepted'] and d['elaboration'] is None


def test_typed_question_dismissal_invalidates_when_prerequisites_change():
    p=semantic_proposal();p['issues']=[scoped_question()]
    d=build_review(review_request(),p)
    issue=next(i for i in d['issues'] if i['code']=='review.model_question')
    resolved=resolve_review(d,dict(draft_sha256=d['draft_sha256'],confirmed=True,patches=[],
        issue_decisions=[dict(issue_id=issue['issue_id'],decision='dismiss_as_model_error',reason='The source explicitly states challenge.')]))
    changed=deepcopy(p)
    # Locate by ID rather than depending on fixture ordering.
    next(v for v in changed['semantic_plan']['base_values'] if v['value_id']=='challenge')['source']='received'
    with pytest.raises(ValueError,match='stale.*question|question.*stale'):
        build_review(review_request(),changed,issue_decisions=resolved['issue_decisions'])


def test_question_parent_is_linked_without_dismissing_either_question():
    p=semantic_proposal();parent=scoped_question()
    child=dict(target='base_values/challenge/source',kind='needs_clarification',question='Review source after type.',
        quotes=[SOURCE],affected_fields=['base_values/challenge/source'],prerequisites=['base_values/challenge/kind'],
        category='semantic_choice',parent_target='base_values/challenge')
    p['issues']=[parent,child];d=build_review(review_request(),p)
    questions=[i for i in d['issues'] if i['code']=='review.model_question']
    assert len(questions)==2 and all(i['blocking'] for i in questions)
    assert questions[1]['question_scope']['parent_issue_id']==questions[0]['issue_id']
