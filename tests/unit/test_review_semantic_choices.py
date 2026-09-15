from copy import deepcopy
import pytest
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.structured_requirement_review import build_review, resolve_review
from unit.test_structured_requirement_review import semantic_proposal, review_request, SOURCE


def proposal():
    p = semantic_proposal()
    p['semantic_plan']['authentications'][0]['key_initialization'] = 'repeatable'
    return p


@pytest.mark.parametrize('omitted', [False, True])
def test_initialization_unknown_cannot_select_a_default_by_omission(omitted):
    p = proposal()
    if omitted: p['semantic_plan']['authentications'][0].pop('key_initialization')
    else: p['semantic_plan']['authentications'][0]['key_initialization'] = None
    d = build_review(review_request(), p)
    assert d['semantic_plan']['authentications'][0]['key_initialization'] is None
    assert any(i['target'].endswith('/key_initialization') for i in d['issues'])
    field = next(f for f in d['editable_fields'] if f['target'].endswith('/key_initialization'))
    assert field['allowed_values'] == ['repeatable','at_most_once']
    r = resolve_review(d, dict(draft_sha256=d['draft_sha256'],confirmed=True,patches=[]))
    assert r['generation_input'] is None


def test_single_key_name_omitted_or_null_is_deterministic_not_a_user_design_question():
    p = proposal()
    p['semantic_plan']['authentications'][0].pop('key_pair_id',None)
    a = build_review(review_request(),p)
    p['semantic_plan']['authentications'][0]['key_pair_id'] = None
    b = build_review(review_request(),p)
    assert a['semantic_plan'] == b['semantic_plan']
    assert isinstance(a['semantic_plan']['authentications'][0]['key_pair_id'],str)
    assert not any(i['target'].endswith('/key_pair_id') for i in a['issues'])
    assert any(s['target'].endswith('/key_pair_id') and not s['semantic_decision'] for s in a['derived_symbols'])


def test_multiple_authentications_cannot_implicitly_choose_key_reuse_or_split():
    p=proposal()
    row=p['semantic_plan']['authentications'][0]
    row.pop('key_pair_id',None)
    other=deepcopy(row); other.update(authentication_id='Second',evidence_ref='sig2',verified_ref='verify2')
    p['semantic_plan']['authentications'].append(other)
    p['provenance'].append(dict(target='authentications/Second',quotes=[SOURCE]))
    d=build_review(review_request(),p)
    assert all(r.get('key_pair_id') is None for r in d['semantic_plan']['authentications'])
    assert any(i['target'].endswith('/key_pair_id') for i in d['issues'])


@pytest.mark.parametrize('suffix', ['', '/kind'])
def test_filled_goal_under_unresolved_question_is_not_usable_as_a_chosen_goal(suffix):
    p=proposal()
    target='security_intents/InjectiveAgreement'+suffix
    p['issues']=[dict(target=target,kind='needs_clarification',question='Which strength should be used?',quotes=[SOURCE])]
    d=build_review(review_request(),p)
    issue=next(i for i in d['issues'] if i['code']=='review.unresolved_choice')
    assert issue['target']=='security_intents/InjectiveAgreement/kind'
    assert issue['proposed_value']=='injective_agreement'
    assert issue['effective_value'] is None
    r=resolve_review(d,dict(draft_sha256=d['draft_sha256'],confirmed=True,patches=[]))
    assert r['generation_input'] is None
    assert r['elaboration'] is None
    # A bound, explicit review decision can dismiss the model question, not host type checks.
    r=resolve_review(d,dict(draft_sha256=d['draft_sha256'],confirmed=True,patches=[],
        issue_decisions=[dict(issue_id=canonical_sha256(p['issues'][0]),decision='dismiss_as_model_error',reason='The source explicitly requests injective agreement.')]))
    assert r['generation_input'] is not None


def test_unknown_goal_is_not_filled_by_host_and_no_question_means_no_overlap_diagnostic():
    p=proposal()
    assert not any(i['code']=='review.unresolved_choice' for i in build_review(review_request(),p)['issues'])
    p['semantic_plan']['security_intents'][0]['kind']=None
    d=build_review(review_request(),p)
    assert d['semantic_plan']['security_intents'][0]['kind'] is None
    assert any(i['target'].endswith('/kind') for i in d['issues'])


def test_derived_key_name_avoids_collisions_and_does_not_change_existing_bindings():
    p=proposal()
    row=p['semantic_plan']['authentications'][0]
    row['key_pair_id']=None
    p['semantic_plan']['base_values'].append(dict(value_id='AliceAuthenticationKeyPair',kind='payload',source='public',source_role=None))
    p['provenance'].append(dict(target='base_values/AliceAuthenticationKeyPair',quotes=[SOURCE]))
    a=build_review(review_request(),p)
    b=build_review(review_request(),p)
    assert a['semantic_plan']==b['semantic_plan']
    assert a['semantic_plan']['authentications'][0]['key_pair_id']=='AliceAuthenticationKeyPair2'
    assert a['semantic_plan']['messages']==p['semantic_plan']['messages']
