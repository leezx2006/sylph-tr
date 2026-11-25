"""Public in-memory regressions for review addressing and partial recovery."""
from copy import deepcopy
import json

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.review_semantic_audit import attach_semantic_audit
from sylph_tr.requirements.structured_requirement_review import (
    IDS, build_review, decode_review_model_response, resolve_review,
)
from unit.test_structured_requirement_review import SOURCE, review_request, semantic_proposal


def model_question(target):
    return dict(target=target, kind='needs_clarification', question='Please check this relation.', quotes=[SOURCE])


def test_unique_bare_issue_and_provenance_ids_normalize_without_changing_plan():
    proposal = semantic_proposal()
    proposal['issues'] = [model_question('AliceAuthentication')]
    proposal['provenance'][0]['target'] = 'Alice'
    original = deepcopy(proposal)
    draft = build_review(review_request(), proposal)
    assert draft['status'] == 'needs_outline_confirmation'
    assert draft['proposal']['issues'][0]['target'] == 'authentications/AliceAuthentication'
    assert draft['proposal']['provenance'][0]['target'] == 'roles/Alice'
    assert draft['semantic_plan'] == original['semantic_plan']
    assert proposal == original
    assert {(row['before'], row['after']) for row in draft['address_normalizations']} == {
        ('AliceAuthentication', 'authentications/AliceAuthentication'), ('Alice', 'roles/Alice')}
    assert build_review(review_request(), proposal) == draft


@pytest.mark.parametrize('target,code', [('unknown', 'review.address_unknown'),
                                       ('another/roles/Alice', 'review.address_unknown')])
def test_unknown_or_foreign_target_keeps_partial_view_but_blocks_confirmation(target, code):
    proposal = semantic_proposal()
    proposal['issues'] = [model_question(target)]
    draft = build_review(review_request(), proposal)
    assert draft['status'] == 'extraction_invalid' and not draft['ready_to_resolve']
    assert draft['sections']['participants']['rows'][0]['id'] == 'roles/Alice'
    assert draft['provenance']['roles/Alice']['source_spans']
    issue = next(i for i in draft['issues'] if i.get('code') == code)
    assert issue['path'] == 'issues/0/target'
    assert issue['recovery'] == 'correct_reference'
    with pytest.raises(ValueError, match='extraction_invalid'):
        resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))


def test_cross_category_bare_id_is_ambiguous_not_arbitrarily_resolved():
    proposal = semantic_proposal()
    proposal['semantic_plan']['messages'][0]['message_id'] = 'AliceAuthentication'
    proposal['provenance'] = [{**p, 'target': p['target'].replace('messages/ChallengeMessage', 'messages/AliceAuthentication')}
                              for p in proposal['provenance']]
    proposal['issues'] = [model_question('AliceAuthentication')]
    draft = build_review(review_request(), proposal)
    assert any(i.get('code') == 'review.address_ambiguous' for i in draft['issues'])
    assert draft['proposal']['issues'][0]['target'] == 'AliceAuthentication'
    assert not draft['ready_to_resolve']


def test_duplicate_row_id_is_rejected_without_hiding_other_categories():
    proposal = semantic_proposal()
    proposal['semantic_plan']['messages'].append(deepcopy(proposal['semantic_plan']['messages'][0]))
    draft = build_review(review_request(), proposal)
    issue = next(i for i in draft['issues'] if i.get('code') == 'review.duplicate_id')
    assert issue['path'] == 'messages/2/message_id'
    assert draft['sections']['participants']['rows']
    assert draft['sections']['interaction']['status'] == 'invalid'
    assert not draft['ready_to_resolve']


def test_bad_quote_does_not_discard_unrelated_valid_provenance():
    proposal = semantic_proposal()
    proposal['provenance'][0]['quotes'] = ['invented quote']
    draft = build_review(review_request(), proposal)
    assert 'roles/Alice' not in draft['provenance']
    assert draft['provenance']['roles/Bob']['source_spans']
    assert any(i.get('code') == 'review.source_quote_invalid' and i['path'] == 'provenance/0/quotes'
               for i in draft['issues'])
    assert not draft['ready_to_resolve']


def test_internal_authentication_names_are_fresh_but_trust_is_not_invented():
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    auth = plan['authentications'][0]
    auth.update(evidence_ref=None, verified_ref=None, verification_trust_source=None,
                key_pair_id=None, key_initialization=None)
    # Occupy likely host names, including a dangling reference: do not capture it.
    plan['base_values'].append(dict(value_id='AliceAuthentication_Evidence', kind='payload', source='public', source_role=None))
    proposal['provenance'].append(dict(target='base_values/AliceAuthentication_Evidence', quotes=[SOURCE]))
    plan['messages'][1]['fields'] = ['AliceAuthentication_Evidence2']
    original = deepcopy(proposal)
    draft = build_review(review_request(), proposal)
    result = draft['semantic_plan']['authentications'][0]
    assert result['evidence_ref'] == 'AliceAuthentication_Evidence3'
    assert result['verified_ref'] == 'AliceAuthentication_Verified'
    assert result['verification_trust_source'] is None
    # A single signing relation has a host-named key identity; initialization
    # and trust remain semantic decisions and must not be invented.
    assert result['key_pair_id'] == 'AliceAuthenticationKeyPair'
    assert result['key_initialization'] is None
    assert {s['target'] for s in draft['derived_symbols']} == {
        'authentications/AliceAuthentication/evidence_ref',
        'authentications/AliceAuthentication/verified_ref',
        'authentications/AliceAuthentication/key_pair_id'}
    assert any(i['kind'] == 'extraction_invalid' for i in draft['issues'])  # dangling consumer still rejected
    assert proposal == original
    assert build_review(review_request(), proposal) == draft


def test_unresolved_operation_does_not_allocate_authentication_names():
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0].update(producer_role=None, evidence_ref=None, verified_ref=None)
    draft = build_review(review_request(), proposal)
    assert draft['semantic_plan']['authentications'][0]['evidence_ref'] is None
    assert draft.get('derived_symbols', []) == []


def test_pending_user_supplement_is_not_confirmed_until_bound_user_confirmation():
    proposal = semantic_proposal()
    target = 'transcripts/auth_transcript'
    proposal['provenance'] = [p for p in proposal['provenance'] if p['target'] != target]
    supplements = [dict(target=target, supplement_text='Bind both identities and the challenge.',
                        quotes=['Bind both identities and the challenge.'])]
    draft = build_review(review_request(), proposal, supplement_proposals=supplements)
    assert draft['provenance'][target]['origin'] == 'user_supplement_proposal'
    assert draft['provenance'][target]['review_status'] == 'proposed'
    assert not draft['accepted'] and not draft['semantic_fidelity_passed']
    result = resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))
    assert result['status'] == 'resolved_requires_fidelity_review'
    assert result['provenance'][target]['review_status'] == 'user_confirmed'
    assert not result['accepted'] and not result['semantic_fidelity_passed']


def test_forged_supplement_quote_cannot_supply_missing_relation_provenance():
    proposal = semantic_proposal()
    target = 'transcripts/auth_transcript'
    proposal['provenance'] = [p for p in proposal['provenance'] if p['target'] != target]
    draft = build_review(review_request(), proposal, supplement_proposals=[
        dict(target=target, supplement_text='Only this text was supplied.', quotes=['invented'])])
    assert not draft['ready_to_resolve']
    assert target not in draft['provenance']


def test_historical_diagnostic_policy_is_readable_but_needs_revalidation():
    draft = build_review(review_request(), semantic_proposal())
    draft['diagnostic_policy_version'] = 'sylph-tr.review-diagnostics/2.0'
    draft['draft_sha256'] = canonical_sha256({k: v for k, v in draft.items() if k != 'draft_sha256'})
    with pytest.raises(ValueError, match='needs_revalidation'):
        resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))


@pytest.mark.parametrize('change', ['bad_role_type', 'null_authentications', 'null_issues', 'bad_supplement_target'])
def test_malformed_shape_is_a_local_diagnostic_not_a_host_exception(change):
    proposal = semantic_proposal()
    supplements = []
    if change == 'bad_role_type':
        proposal['semantic_plan']['authentications'][0]['producer_role'] = []
    if change == 'null_authentications':
        proposal['semantic_plan']['authentications'] = None
    if change == 'null_issues':
        proposal['issues'] = None
    if change == 'bad_supplement_target':
        supplements = [dict(target=[], supplement_text='Text', quotes=['Text'])]
    draft = build_review(review_request(), proposal, supplement_proposals=supplements)
    assert draft['status'] == 'extraction_invalid' and not draft['ready_to_resolve']
    assert draft['sections']['participants']['rows']


def test_normalizing_an_address_does_not_discard_explicit_user_issue_decision():
    proposal = semantic_proposal()
    question = model_question('AliceAuthentication')
    proposal['issues'] = [question]
    decision = dict(issue_id=canonical_sha256(question), decision='dismiss_as_model_error', reason='Checked against source.')
    draft = build_review(review_request(), proposal, issue_decisions=[decision])
    assert draft['issues'] == []
    assert draft['issue_decisions'][0]['issue_id'] != decision['issue_id']
    result = resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))
    assert result['status'] == 'resolved_requires_fidelity_review'
    assert not result['accepted']


def test_known_canonical_target_and_symbols_are_noop_on_second_review():
    proposal = semantic_proposal()
    proposal['issues'] = [model_question('authentications/AliceAuthentication')]
    draft = build_review(review_request(), proposal)
    assert draft['proposal'] == proposal
    assert draft['address_normalizations'] == [] and draft['derived_symbols'] == []


def test_structural_success_never_claims_source_entailment_for_wrong_returned_fields():
    proposal = semantic_proposal()
    proposal['semantic_plan']['messages'][1]['fields'] = ['challenge']
    # Keep the intentionally wrong source interpretation structurally coherent;
    # a stale receive pattern would test a different, earlier rejection.
    for constraint in proposal['semantic_plan']['behavior_constraints']:
        if constraint.get('constraint_id') == 'AuthenticationMessageReceive':
            constraint['receive_fields'] = ['challenge']
    draft = build_review(review_request(), proposal)
    result = resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))
    assert result['status'] == 'resolved_requires_fidelity_review'
    assert result['relation_mapping']['source_entailment_proved'] is False
    assert not result['accepted'] and not result['semantic_fidelity_passed']


def test_duplicate_wire_ids_reach_local_diagnostics_instead_of_losing_the_draft():
    proposal = semantic_proposal()
    citations = {p['target']: p['quotes'] for p in proposal.pop('provenance')}
    for group, identity in IDS.items():
        for row in proposal['semantic_plan'].get(group, []):
            row['source_quotes'] = citations[f'{group}/{row[identity]}']
    proposal['assumption_quotes'] = {group: citations[group] for group in ('threat_assumptions', 'modeling_abstractions')}
    proposal['semantic_plan']['messages'].append(deepcopy(proposal['semantic_plan']['messages'][0]))
    decoded = decode_review_model_response(proposal, 'SignedChallenge')
    draft = build_review(review_request(), decoded)
    assert not draft['ready_to_resolve']
    assert any(i['code'] == 'review.duplicate_id' for i in draft['issues'])
    assert draft['sections']['participants']['rows'][0]['id'] == 'roles/Alice'


def test_pending_supplement_is_part_of_draft_identity():
    proposal = semantic_proposal()
    supplements = [dict(target='transcripts/auth_transcript', supplement_text='A user clarification.', quotes=['A user clarification.'])]
    draft = build_review(review_request(), proposal, supplement_proposals=supplements)
    draft['supplement_proposals'][0]['supplement_text'] = 'Tampered after review.'
    with pytest.raises(ValueError, match='review.binding'):
        resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))


def test_review_payload_is_equal_after_json_store_roundtrip():
    draft = build_review(review_request(), semantic_proposal())
    assert json.loads(json.dumps(draft)) == draft


def test_duplicate_provenance_addresses_are_not_silently_coalesced():
    proposal = semantic_proposal()
    proposal['provenance'].append(dict(target='Alice', quotes=[SOURCE]))
    draft = build_review(review_request(), proposal)
    assert not draft['ready_to_resolve']
    assert any(i['code'] == 'review.provenance_duplicate' for i in draft['issues'])


def test_unrelated_trust_hole_survives_host_output_name_allocation():
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0].update(evidence_ref=None, verified_ref=None, verification_trust_source=None)
    # No attempt is made to guess which existing consumers should be rewritten.
    draft = build_review(review_request(), proposal)
    hole = next(i for i in draft['issues'] if i['target'] == 'authentications/AliceAuthentication/verification_trust_source')
    assert hole['kind'] == 'needs_clarification'
    assert not any(i['kind'] == 'needs_clarification' and i['target'].endswith(('/evidence_ref', '/verified_ref'))
                   for i in draft['issues'])


def test_supplemented_new_row_does_not_promote_existing_rows_from_a_group_audit():
    proposal = semantic_proposal()
    proposal['semantic_plan']['transcripts'].append(dict(transcript_id='identity_pair', components=['alice_id', 'bob_id']))
    draft = build_review(review_request(), proposal, supplement_proposals=[dict(
        target='transcripts/identity_pair', supplement_text='Bind the two identities.', quotes=['Bind the two identities.'])])
    draft['correction_audit'] = [dict(target='transcripts', origin='supplement_proposal',
        evidence_targets=['transcripts/identity_pair'], review_status='proposed')]
    draft['draft_sha256'] = canonical_sha256({k: v for k, v in draft.items() if k != 'draft_sha256'})
    with pytest.raises(ValueError, match='needs_revalidation'):
        resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))
    # Trusted in-memory host-fixture publication, not a client reauthentication.
    attach_semantic_audit(draft)
    draft['draft_sha256'] = canonical_sha256({k: v for k, v in draft.items() if k != 'draft_sha256'})
    result = resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))
    assert result['status'] == 'resolved_requires_fidelity_review'
    assert result['provenance']['transcripts/auth_transcript']['origin'] == 'model_proposal'
    assert result['provenance']['transcripts/identity_pair']['origin'] == 'user_supplement'
    assert result['inherited_user_targets'] == ['transcripts/identity_pair']
    assert result['proposed_edits_confirmed'] == draft['correction_audit']


def test_superseded_supplement_audit_cannot_answer_a_current_question_or_claim_provenance():
    proposal = semantic_proposal()
    target = 'authentications/AliceAuthentication/verification_trust_source'
    proposal['issues'] = [model_question(target)]
    draft = build_review(review_request(), proposal)  # Current registered value has original-source evidence.
    draft['correction_audit'] = [dict(target=target, value='initial', origin='supplement_proposal', review_status='proposed')]
    draft['draft_sha256'] = canonical_sha256({k: v for k, v in draft.items() if k != 'draft_sha256'})
    with pytest.raises(ValueError, match='needs_revalidation'):
        resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))
    # The original assertions below still exercise the current host-bound audit.
    attach_semantic_audit(draft)
    draft['draft_sha256'] = canonical_sha256({k: v for k, v in draft.items() if k != 'draft_sha256'})
    result = resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))
    assert result['status'] == 'needs_clarification'
    assert result['generation_input'] is None
    assert target not in result['inherited_user_targets'] and target not in result['provenance']
    assert result['issues'][0]['authority'] == 'model_proposal'
