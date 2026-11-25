"""Partial review uses real validators and immutable in-memory public drafts."""
from copy import deepcopy

import pytest

from sylph_tr.requirements.structured_requirement_review import build_review
from sylph_tr.runtime.api.runtime_clarification import prepare_requirement_clarification
from unit.test_structured_requirement_review import semantic_proposal, review_request, SOURCE
from unit.test_review_correction_flow import runtime_with_parent, patch_row


def test_message_step_is_diagnosed_as_wrong_reference_kind_not_missing_data():
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0]['message_ref'] = 'ChallengeMessage'
    draft = build_review(review_request(), proposal)
    issue = next(i for i in draft['issues'] if i['code'] == 'review.reference_kind')
    assert issue['path'] == 'authentications/AliceAuthentication/message_ref'
    assert '消息步骤' in issue['question']
    assert draft['summary']['objects'] >= 10
    assert not draft['ready_to_resolve']
    fields = {f['target']: f for f in draft['editable_fields']}
    choices = fields[issue['path']]['allowed_values']
    assert 'auth_transcript' in choices and 'ChallengeMessage' not in choices


def test_independent_reference_errors_are_reported_together():
    proposal = semantic_proposal()
    proposal['semantic_plan']['messages'][0]['fields'] = ['missing_nonce']
    proposal['semantic_plan']['authentications'][0]['message_ref'] = 'ChallengeMessage'
    draft = build_review(review_request(), proposal)
    paths = {i['path'] for i in draft['issues'] if i['authority'] == 'host_diagnostic'}
    assert {'messages/ChallengeMessage/fields','authentications/AliceAuthentication/message_ref'} <= paths


def test_ambiguous_rows_remain_visible_with_nonsemantic_display_ids():
    proposal = semantic_proposal()
    proposal['semantic_plan']['roles'].append(deepcopy(proposal['semantic_plan']['roles'][0]))
    draft = build_review(review_request(), proposal)
    rows = draft['sections']['participants']['rows']
    assert len(rows) == 3
    assert len({r['id'] for r in rows}) == 3
    assert any(r.get('display_only') for r in rows)
    assert not draft['ready_to_resolve']
    assert draft['semantic_plan'] == proposal['semantic_plan']


def test_parseable_invalid_row_is_preserved_without_becoming_compilable():
    from integration.test_review_provenance_transport import inline_proposal
    from sylph_tr.requirements.structured_requirement_review import decode_review_model_response
    proposal = inline_proposal()
    proposal['semantic_plan']['roles'][0]['role_id'] = None
    proposal['semantic_plan']['roles'][0]['untrusted_extra'] = 'not an authority'
    decoded = decode_review_model_response(proposal, 'SignedChallenge')
    draft = build_review(review_request(), decoded)
    assert len(draft['sections']['participants']['rows']) == 2
    assert draft['semantic_plan']['roles'][0]['untrusted_extra'] == 'not an authority'
    assert draft['sections']['interaction']['rows']
    assert draft['status'] == 'extraction_invalid' and not draft['ready_to_resolve']


def test_rejected_output_remains_readable_but_is_not_a_semantic_plan():
    import json
    runtime, _ = runtime_with_parent()
    invalid = {'wrong_envelope': 'readable diagnostic material only'}
    runtime._call_generation_chat = lambda **kw: {'choices':[{'finish_reason':'stop','message':{'content':json.dumps(invalid)}}]}
    draft = prepare_requirement_clarification(runtime, review_request())
    assert json.loads(draft['untrusted_raw_output']['text']) == invalid
    assert draft['semantic_plan'] == {} and not draft['ready_to_resolve']


def test_only_derived_name_questions_get_an_auditable_host_disposition():
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0]['verified_ref'] = None
    target = 'authentications/AliceAuthentication/verified_ref'
    proposal['issues'] = [dict(target=target, kind='needs_clarification', question='Name this internal witness?', quotes=[SOURCE]),
        dict(target='states', kind='unsupported_semantics', question='Can linear state remain pending?', quotes=[SOURCE])]
    draft = build_review(review_request(), proposal)
    assert not any(i['target'] == target for i in draft['issues'])
    assert draft['host_issue_resolutions'][0]['basis'] == 'host_derived_symbol'
    assert len(draft['proposal']['issues']) == 2  # raw questions never erased
    assert any(i['reported_kind'] == 'unsupported_semantics' and i['blocking']
               for i in draft['issues'] if i['authority'] == 'model_proposal')
    # Name assignment must NOT infer the downstream goal binding.
    assert draft['semantic_plan']['security_intents'] == proposal['semantic_plan']['security_intents']


def test_derived_question_does_not_reappear_during_confirmation():
    from sylph_tr.requirements.structured_requirement_review import resolve_review
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0]['evidence_ref'] = None
    proposal['issues'] = [dict(target='authentications/AliceAuthentication/evidence_ref', kind='needs_clarification',
                               question='Name this internal output?', quotes=[SOURCE])]
    # No automatic rewriting of semantic consumers: manually point this fixture
    # at the deterministic fresh name without reserving it as a dangling name.
    proposal['semantic_plan']['messages'][1]['fields'] = ['auth_transcript']
    for constraint in proposal['semantic_plan']['behavior_constraints']:
        if constraint.get('constraint_id') == 'AuthenticationMessageReceive':
            constraint['receive_fields'] = ['auth_transcript']
    for group in proposal['semantic_plan']['atomic_groups']:
        for operation in group['operations']:
            if operation['kind']=='sign_registered': operation['ref']='AliceAuthentication_Evidence'
    draft = build_review(review_request(), proposal)
    result = resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))
    assert not any(i.get('code') == 'review.model_question' for i in result['issues'])


def test_name_resolution_survives_unrelated_local_save_but_not_changed_operation():
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0]['evidence_ref'] = None
    proposal['issues'] = [dict(target='authentications/AliceAuthentication/evidence_ref', kind='needs_clarification',
                               question='Name this internal output?', quotes=[SOURCE])]
    runtime, parent = runtime_with_parent(proposal)
    child = prepare_requirement_clarification(runtime, dict(intent='patch_structured_review',
        clarification_id=parent['clarification_id'], draft_sha256=parent['draft_sha256'],
        patches=[patch_row('messages/ChallengeMessage/fields', ['challenge', 'alice_id'])]))
    assert child['host_issue_resolutions']
    assert not any(i.get('code') == 'review.model_question' for i in child['issues'])


def test_revision_preserves_unchanged_confirmations_and_marks_changed_dependencies():
    from sylph_tr.requirements.structured_requirement_review import resolve_review, inherit_name_resolutions
    parent = build_review(review_request(), semantic_proposal())
    confirmed = resolve_review(parent, dict(draft_sha256=parent['draft_sha256'],confirmed=True,patches=[]))
    proposal = deepcopy(confirmed['proposal'])
    proposal['semantic_plan']['transcripts'][0]['components'] = ['challenge']
    child = build_review(review_request(), proposal)
    inherit_name_resolutions(confirmed, child)
    rows = {r['id']:r for s in child['sections'].values() for r in s['rows']}
    assert rows['roles/Alice']['review_status'] == 'user_confirmed_unchanged'
    assert rows['transcripts/auth_transcript']['review_status'] == 'needs_reconfirmation'
    assert rows['authentications/AliceAuthentication']['review_status'] == 'needs_reconfirmation'
    assert rows['security_intents/InjectiveAgreement']['review_status'] == 'needs_reconfirmation'
    assert not child['accepted'] and child.get('generation_input') is None


def test_recheck_recognizes_preexisting_host_derived_symbol_audit():
    from sylph_tr.requirements.structured_requirement_review import inherit_name_resolutions
    proposal = semantic_proposal()
    target = 'authentications/AliceAuthentication/verified_ref'
    proposal['semantic_plan']['authentications'][0]['verified_ref'] = None
    proposal['issues'] = [dict(target=target,kind='needs_clarification',question='Name witness?',quotes=[SOURCE])]
    derived = build_review(review_request(), proposal)
    # A historical authenticated host record has a name audit but no disposition.
    parent = build_review(review_request(), derived['proposal'])
    parent['derived_symbols'] = derived['derived_symbols']
    child = build_review(review_request(), parent['proposal'])
    inherit_name_resolutions(parent, child)
    assert not any(i['target'] == target for i in child['issues'])
    assert child['host_issue_resolutions'][0]['symbol'] == derived['semantic_plan']['authentications'][0]['verified_ref']


def test_correction_context_contains_related_values_not_the_entire_protocol():
    from unit.test_review_correction_flow import correct
    runtime, parent = runtime_with_parent()
    seen = []
    correct(runtime, parent, [patch_row('authentications/AliceAuthentication/message_ref', 'auth_transcript')], seen=seen)
    import json
    context = json.loads(seen[0]['messages'][-1]['content'])
    assert 'immutable_relations' not in context
    assert 'transcripts/auth_transcript' in context['dependency_context']['related_objects']
    assert context['dependency_context']['complete'] is False  # conservative structural scope, not whole execution graph
    assert context['parent_draft_sha256'] == parent['draft_sha256']
    assert 'ChallengeMessage' not in context['editable_fields'][0]['allowed_values']


def test_manual_local_save_rechecks_without_a_model_or_confirming_the_draft():
    proposal = semantic_proposal()
    proposal['semantic_plan']['messages'][0]['fields'] = ['not_declared']
    runtime, parent = runtime_with_parent(proposal)
    runtime._call_generation_chat = lambda **kw: pytest.fail('manual save must not invoke a model')
    child = prepare_requirement_clarification(runtime, dict(intent='patch_structured_review',
        clarification_id=parent['clarification_id'], draft_sha256=parent['draft_sha256'],
        patches=[patch_row('messages/ChallengeMessage/fields', ['challenge'])]))
    assert child['status'] == 'needs_outline_confirmation', child['issues']
    assert child['parent_draft_sha256'] == parent['draft_sha256']
    assert child['semantic_plan']['messages'][0]['fields'] == ['challenge']
    assert runtime._contract_store.load_clarification(parent['clarification_id'], 'draft') == parent
    assert child['correction_audit'][0]['origin'] == 'user_edit_proposal'
    assert not child['accepted'] and child.get('generation_input') is None


@pytest.mark.parametrize('fault', ['stale', 'no_evidence', 'out_of_scope'])
def test_manual_save_fails_closed_and_preserves_parent(fault):
    runtime, parent = runtime_with_parent()
    patch = patch_row('messages/ChallengeMessage/fields', ['challenge'])
    if fault == 'no_evidence': patch['source_quotes'] = []
    if fault == 'out_of_scope': patch['target'] = 'roles/Alice/role_id'
    request = dict(intent='patch_structured_review', clarification_id=parent['clarification_id'],
        draft_sha256='0'*64 if fault == 'stale' else parent['draft_sha256'], patches=[patch])
    if fault == 'stale':
        with pytest.raises(ValueError): prepare_requirement_clarification(runtime, request)
    else:
        child = prepare_requirement_clarification(runtime, request)
        assert child['correction_failed'] and not child['ready_to_resolve']
        assert child['parent_draft_sha256'] == parent['draft_sha256']
    assert runtime._contract_store.load_clarification(parent['clarification_id'], 'draft') == parent


def test_public_bob_signature_case_retains_every_claim_and_never_infers_goal_link():
    from sylph_tr.requirements.structured_requirement_review import IDS
    source = ('Alice creates nonce and sends it to Bob. Bob signs SignedPayload containing nonce, AliceId, BobId and SessionContext. '
        'Bob returns SignedPayload and SignatureValue. Alice verifies using an initially trusted Bob public key before accepting. '
        'PendingAlice is linear and retained on failure. The ordinary signature does not reveal its message. '
        'BobSigningKeyPair initializes at most once. Identities and SessionContext are public. '
        'Require executability and noninjective authentication of Bob to Alice on those four fields. '
        'Assume a Dolev-Yao network without key compromise and symbolic signatures.')
    plan = dict(schema_version='sylph-tr.requirement-semantic-plan/3.0',protocol_id='BobChallenge',
        shared_keys=[],behavior_constraints=[],atomic_groups=[],
        roles=[{'role_id':'Alice'},{'role_id':'Bob'}],
        base_values=[dict(value_id=i,kind='agent' if i.endswith('Id') else 'payload',source='public',source_role=None)
                     for i in ['AliceId','BobId','SessionContext']] + [dict(value_id='nonce',kind='nonce',source='fresh',source_role='Alice')],
        transcripts=[dict(transcript_id='SignedPayload',components=['nonce','AliceId','BobId','SessionContext'])],
        authentications=[dict(authentication_id='BobSignature',kind='signature',producer_role='Bob',verifier_role='Alice',
            message_ref='BobToAlice',evidence_ref='SignatureValue',verified_ref=None,verification_trust_source='initial',
            key_pair_id='BobSigningKeyPair',key_initialization='at_most_once')],
        dh_exchanges=[],hash_bindings=[],
        messages=[dict(message_id='AliceToBob',sender='Alice',receiver='Bob',fields=['nonce']),
                  dict(message_id='BobToAlice',sender='Bob',receiver='Alice',fields=['SignedPayload','SignatureValue'])],
        states=[dict(state_id='PendingAlice',owner='Alice',access_roles=['Alice'],lifecycle='linear',initial=False,
                     fields=['nonce','AliceId','BobId','SessionContext'])],
        security_intents=[dict(goal_id='Executable',kind='exists_trace'),dict(goal_id='BobAgreement',kind='noninjective_agreement',
            agreement_fields=['nonce','AliceId','BobId','SessionContext'],verified_ref=None)],
        threat_assumptions=['Dolev-Yao without key compromise'],modeling_abstractions=['Symbolic signatures'])
    questions = [dict(target=target,kind=kind,question=question,quotes=[source]) for target,kind,question in [
        ('authentications/BobSignature/verified_ref','needs_clarification','Name the internal witness?'),
        ('states/PendingAlice','unsupported_semantics','Can a failed attempt retain linear state?'),
        ('messages/BobToAlice','unsupported_semantics','Can a message list express non-revealing signing?'),
        ('authentications/BobSignature/key_initialization','needs_clarification','How often is the key initialized?')]]
    provenance = [dict(target=f'{g}/{r[IDS[g]]}',quotes=[source]) for g in IDS for r in plan.get(g,[])]
    provenance += [dict(target=g,quotes=[source]) for g in ['threat_assumptions','modeling_abstractions']]
    draft = build_review(dict(natural_language=source,protocol_id='BobChallenge',task_mode='synthesize_new'),
        dict(review_version='sylph-tr.structured-requirement-review/1.0',semantic_plan=plan,provenance=provenance,issues=questions))
    assert draft['semantic_plan']['authentications'][0]['verified_ref'] == 'BobSignature_Verified'
    assert draft['semantic_plan']['security_intents'][1]['verified_ref'] is None
    # Four concrete choices overlap unresolved questions: the three lifecycle
    # fields of PendingAlice and the explicit key-initialization policy.
    assert draft['summary']['objects'] == 13
    assert draft['summary']['direct_errors'] == 1
    assert draft['summary']['unknowns'] >= 5  # current contracts also ask for source scope
    assert draft['summary']['model_questions'] == 3
    assert {i['target'] for i in draft['issues'] if i['code']=='review.unresolved_choice'} == {
        'states/PendingAlice/lifecycle', 'states/PendingAlice/initial', 'states/PendingAlice/access_roles',
        'authentications/BobSignature/key_initialization'}
    assert draft['sections']['interaction']['rows'][1]['value']['fields'] == ['SignedPayload','SignatureValue']
    assert not any(i['kind'] == 'unsupported_semantics' for i in draft['issues'])
    assert len(draft['proposal']['issues']) == 4
    assert not draft['ready_to_resolve']
