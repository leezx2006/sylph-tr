"""Malformed schema nodes cannot hide independent known-field diagnostics.

All fixtures are public and local. A diagnostic projection is never an
elaborator input, a repaired proposal, or authority to generate a protocol.
"""
from copy import deepcopy

import pytest

import sylph_tr.requirements.structured_requirement_review as review
from unit.test_structured_requirement_review import semantic_proposal, review_request


def rejected(proposal, monkeypatch):
    before = deepcopy(proposal)
    monkeypatch.setattr(review, 'elaborate_requirement_semantic_plan',
                        lambda *_args, **_kwargs: pytest.fail('schema-rejected input reached the complete elaborator'))
    draft = review.build_review(review_request(), proposal)
    assert proposal == before
    assert draft['proposal'] == before
    assert not draft['accepted'] and not draft['semantic_fidelity_passed']
    assert draft.get('elaboration') is None and draft.get('generation_input') is None
    return draft


@pytest.mark.parametrize('fault', ['unsupported_network', 'unknown_envelope_field', 'unknown_row_field',
                                 'missing_unrelated_field', 'bad_container', 'bad_enum'])
def test_schema_rejection_does_not_hide_a_known_fresh_kind_error(monkeypatch, fault):
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['base_values'][2]['kind'] = 'payload'
    if fault == 'unsupported_network':
        plan['threat_model'] = dict(network='passive_only', compromises=[])
    if fault == 'unknown_envelope_field':
        proposal['private_evaluator_hint'] = 'Never an allowed public semantic input.'
    if fault == 'unknown_row_field':
        plan['base_values'][2]['private_type_override'] = {'kind': 'Nonce'}
    if fault == 'missing_unrelated_field':
        plan['base_values'][2].pop('source_role')
    if fault == 'bad_container':
        plan['messages'][0]['fields'] = {'private_network_data': 'malformed'}
    if fault == 'bad_enum':
        plan['states'][0]['lifecycle'] = 'magically_shared'
    draft = rejected(proposal, monkeypatch)
    codes = {issue['code'] for issue in draft['issues']}
    assert 'requirement_plan.invalid_fresh_kind' in codes
    assert codes & {'review.schema_invalid', 'requirement_plan.threat_unsupported'}
    assert draft['status'] == 'extraction_invalid' and not draft['ready_to_resolve']


@pytest.mark.parametrize('invalid_member', [None, 'not_an_object', 7, ['not_a_relation']])
def test_malformed_collection_rows_do_not_hide_independent_known_relations(monkeypatch, invalid_member):
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['messages'].insert(0, invalid_member)
    plan['messages'][-1]['fields'] = ['verified_auth']
    plan['transcripts'][0]['components'].append('never_declared')
    draft = rejected(proposal, monkeypatch)
    assert {issue['code'] for issue in draft['issues']} >= {
        'review.schema_invalid', 'requirement_plan.local_evidence_on_wire', 'review.reference_unknown'}


def test_invalid_list_member_blocks_only_that_member_not_other_local_evidence(monkeypatch):
    proposal = semantic_proposal()
    proposal['semantic_plan']['messages'][0]['fields'] = [{'private_oracle_ref': 'not_a_value'}, 'verified_auth']
    draft = rejected(proposal, monkeypatch)
    assert any(i['code'] == 'requirement_plan.local_evidence_on_wire' for i in draft['issues'])
    assert not any(i['code'] == 'requirement_plan.message_fields' for i in draft['issues'])


@pytest.mark.parametrize('fault', ['missing_kind', 'invalid_kind_type', 'invalid_kind_enum'])
def test_unavailable_type_does_not_invent_a_dependent_fresh_type_error(monkeypatch, fault):
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    if fault == 'missing_kind':
        plan['base_values'][2].pop('kind')
    elif fault == 'invalid_kind_type':
        plan['base_values'][2]['kind'] = {'kind': 'Nonce'}
    else:
        plan['base_values'][2]['kind'] = 'unregistered_type'
    plan['messages'][0]['fields'] = ['verified_auth']
    draft = rejected(proposal, monkeypatch)
    assert any(i['code'] == 'requirement_plan.local_evidence_on_wire' for i in draft['issues'])
    assert not any(i['code'] == 'requirement_plan.invalid_fresh_kind' for i in draft['issues'])


@pytest.mark.parametrize('container', [None, {}, 'not_an_array', 7])
def test_unavailable_declaration_collection_does_not_claim_a_reference_typo(monkeypatch, container):
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['authentications'] = container
    plan['base_values'][2]['kind'] = 'payload'
    draft = rejected(proposal, monkeypatch)
    assert any(i['code'] == 'requirement_plan.invalid_fresh_kind' for i in draft['issues'])
    assert not any(i['code'] == 'review.reference_unknown' and 'verified_auth' in i['question'] for i in draft['issues'])
    assert not any(i['code'] == 'requirement_plan.local_evidence_on_wire' for i in draft['issues'])


def test_same_bad_node_keeps_known_operands_and_ignores_private_override(monkeypatch):
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['authentications'][0].pop('verification_trust_source')
    plan['authentications'][0]['verifier_role'] = 'Alice'
    plan['authentications'][0]['private_evaluator_override'] = {'verifier_role': 'Bob'}
    draft = rejected(proposal, monkeypatch)
    assert any(i['code'] == 'requirement_plan.authentication_roles' for i in draft['issues'])
    assert draft['semantic_plan']['authentications'][0]['private_evaluator_override'] == {'verifier_role': 'Bob'}


def test_several_independent_errors_are_returned_together(monkeypatch):
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['base_values'][2]['kind'] = 'payload'
    plan['messages'][0].update(sender='Bob', receiver='Bob', fields=['verified_auth'])
    plan['transcripts'][0]['components'].append('never_declared')
    plan['states'][0]['initial'] = {'truthy_is_not_boolean': True}
    draft = rejected(proposal, monkeypatch)
    assert {i['code'] for i in draft['issues']} >= {
        'review.schema_invalid', 'requirement_plan.invalid_fresh_kind', 'requirement_plan.message',
        'requirement_plan.local_evidence_on_wire', 'review.reference_unknown'}


@pytest.mark.parametrize('container', [None, [], 'not_an_object', 7])
def test_invalid_semantic_plan_container_is_rejected_without_internal_failure(monkeypatch, container):
    proposal = semantic_proposal()
    proposal['semantic_plan'] = container
    draft = rejected(proposal, monkeypatch)
    assert draft['status'] == 'extraction_invalid'
    assert any(i['code'] == 'review.schema_invalid' for i in draft['issues'])


@pytest.mark.parametrize('field,container', [('provenance', None), ('provenance', {}), ('issues', None), ('issues', 7)])
def test_bad_metadata_container_does_not_hide_semantics(monkeypatch, field, container):
    proposal = semantic_proposal()
    proposal[field] = container
    proposal['semantic_plan']['base_values'][2]['kind'] = 'payload'
    draft = rejected(proposal, monkeypatch)
    assert any(i['code'] == 'requirement_plan.invalid_fresh_kind' for i in draft['issues'])


def test_unknown_role_namespace_does_not_hide_a_provably_unknown_data_reference(monkeypatch):
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['roles'] = {'Alice': 'not a role collection'}
    plan['transcripts'][0]['components'].append('never_declared')
    draft = rejected(proposal, monkeypatch)
    references = [i for i in draft['issues'] if i['code'] == 'review.reference_unknown']
    assert any('never_declared' in i['question'] for i in references)
    assert not any('Alice' in i['question'] or 'Bob' in i['question'] for i in references)


def test_unknown_output_namespace_does_not_hide_a_provably_unknown_role(monkeypatch):
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['authentications'][0]['verified_ref'] = {'private_ref': 'unusable'}
    plan['messages'][0]['sender'] = 'Ghost'
    plan['transcripts'][0]['components'].append('maybe_the_unknown_output')
    draft = rejected(proposal, monkeypatch)
    references = [i for i in draft['issues'] if i['code'] == 'review.reference_unknown']
    assert any('Ghost' in i['question'] for i in references)
    assert not any('maybe_the_unknown_output' in i['question'] for i in references)


def test_known_key_policy_conflict_is_reported_despite_an_unrelated_bad_field(monkeypatch):
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    other = deepcopy(plan['authentications'][0])
    other.update(authentication_id='SecondAuthentication', evidence_ref='second_signature',
                 verified_ref='second_verified', key_initialization='at_most_once')
    plan['authentications'].append(other)
    plan['states'][0]['initial'] = {'not_a_boolean': False}
    draft = rejected(proposal, monkeypatch)
    assert any(i['code'] == 'requirement_plan.key_initialization_conflict' for i in draft['issues'])


def test_known_dependency_cycle_is_reported_in_a_schema_rejected_proposal(monkeypatch):
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['pairs'] = [dict(output_ref='cyclic_pair', left_ref='cyclic_hash', right_ref='challenge')]
    plan['hash_bindings'] = [dict(binding_id='CyclicHash', output_ref='cyclic_hash', input_ref='cyclic_pair')]
    proposal['private_evaluator_hint'] = True
    draft = rejected(proposal, monkeypatch)
    assert any(i['code'] == 'requirement_plan.derived_dependency' for i in draft['issues'])


def test_schema_rejection_keeps_duplicate_id_diagnostics(monkeypatch):
    proposal = semantic_proposal()
    proposal['semantic_plan']['roles'].append(dict(role_id='Alice'))
    proposal['private_evaluator_hint'] = True
    draft = rejected(proposal, monkeypatch)
    assert any(i['code'] == 'review.duplicate_id' for i in draft['issues'])


def test_bounded_schema_display_does_not_truncate_independent_semantic_checks(monkeypatch):
    proposal = semantic_proposal()
    for index in range(20):
        proposal[f'unknown_private_field_{index}'] = None
    proposal['semantic_plan']['base_values'][2]['kind'] = 'payload'
    draft = rejected(proposal, monkeypatch)
    assert any(i['code'] == 'requirement_plan.invalid_fresh_kind' for i in draft['issues'])


def test_valid_original_input_still_uses_the_complete_elaborator(monkeypatch):
    proposal, calls = semantic_proposal(), []
    original = review.elaborate_requirement_semantic_plan

    def capture(plan, **kwargs):
        calls.append(deepcopy(plan))
        return original(plan, **kwargs)

    monkeypatch.setattr(review, 'elaborate_requirement_semantic_plan', capture)
    draft = review.build_review(review_request(), proposal)
    result = review.resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))
    assert result['status'] == 'resolved_requires_fidelity_review'
    assert calls == [proposal['semantic_plan'], proposal['semantic_plan']]
    assert not result['accepted'] and not result['semantic_fidelity_passed']


@pytest.mark.parametrize('container', [None, 'not_an_array'])
def test_rejected_schema_never_advertises_witness_choices_from_unchecked_relations(monkeypatch, container):
    proposal = semantic_proposal()
    plan = proposal['semantic_plan']
    plan['authentications'] = container
    plan['security_intents'][0]['verified_ref'] = 'challenge'
    monkeypatch.setattr(review, 'verification_candidates',
        lambda *_args, **_kwargs: pytest.fail('schema-rejected relations reached witness-choice analysis'))
    draft = rejected(proposal, monkeypatch)
    assert any(i['code'] == 'requirement_plan.goal_guard' for i in draft['issues'])
    controls = [item for item in draft['review_items'] if item.get('control') == 'verification_relation']
    assert controls and all(item['candidates'] == [] for item in controls)


def test_rejected_child_cannot_inherit_witness_choices_or_confirmation_authority(monkeypatch):
    parent = review.build_review(review_request(), semantic_proposal())
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'] = None
    proposal['semantic_plan']['security_intents'][0]['verified_ref'] = 'challenge'
    child = rejected(proposal, monkeypatch)
    before = deepcopy(child)
    monkeypatch.setattr(review, 'verification_candidates',
        lambda *_args, **_kwargs: pytest.fail('rejected child reached inherited witness-choice analysis'))
    review.inherit_name_resolutions(parent, child)
    assert child == before


def test_previous_schema_short_circuit_diagnostic_policy_requires_revalidation():
    from sylph_tr.hashing import canonical_sha256
    draft = review.build_review(review_request(), semantic_proposal())
    assert draft['diagnostic_policy_version'] == 'sylph-tr.review-diagnostics/19.0'
    draft['diagnostic_policy_version'] = 'sylph-tr.review-diagnostics/10.0'
    draft['draft_sha256'] = canonical_sha256({k: v for k, v in draft.items() if k != 'draft_sha256'})
    with pytest.raises(ValueError, match='needs_revalidation'):
        review.resolve_review(draft, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))


@pytest.mark.parametrize('schema_rejected', [False, True])
def test_unknown_data_declaration_cannot_prove_a_same_named_message_is_wrong_kind(monkeypatch, schema_rejected):
    proposal = semantic_proposal()
    proposal['semantic_plan']['base_values'].append(dict(value_id=None, kind='payload', source='public', source_role=None))
    proposal['semantic_plan']['authentications'][0]['message_ref'] = 'ChallengeMessage'
    if schema_rejected:
        proposal['private_evaluator_hint'] = True
        draft = rejected(proposal, monkeypatch)
    else:
        draft = review.build_review(review_request(), proposal)
    assert not any(i['code'] == 'review.reference_kind' for i in draft['issues'])
    assert not draft['ready_to_resolve']


@pytest.mark.parametrize('kind', ['exists_trace', None, 'not_a_supported_goal'])
def test_unknown_or_different_goal_kind_does_not_authorize_branch_specific_operands(monkeypatch, kind):
    proposal = semantic_proposal()
    proposal['semantic_plan']['security_intents'] = [dict(goal_id='Goal', kind=kind,
        secret_ref='not_declared', agreement_fields=[], verified_ref='challenge')]
    proposal['private_evaluator_hint'] = True
    draft = rejected(proposal, monkeypatch)
    assert not any(i['code'] in ('review.reference_unknown', 'requirement_plan.goal_guard', 'requirement_plan.agreement_fields')
                   and i['target'].startswith('security_intents/Goal') for i in draft['issues'])


def test_known_secrecy_branch_still_checks_its_reference_despite_a_foreign_field(monkeypatch):
    proposal = semantic_proposal()
    proposal['semantic_plan']['security_intents'] = [dict(goal_id='Secret', kind='secrecy',
        secret_ref='not_declared', verified_ref='challenge')]
    draft = rejected(proposal, monkeypatch)
    assert any(i['code'] == 'review.reference_unknown' and i['target'] == 'security_intents/Secret/secret_ref'
               for i in draft['issues'])


def test_schema_valid_null_goal_kind_does_not_guess_a_branch_from_operand_presence(monkeypatch):
    proposal = semantic_proposal()
    proposal['semantic_plan']['security_intents'] = [dict(goal_id='Goal', kind=None, secret_ref='not_declared',
        observer_role=None, scope=None, session_ref=None, trigger_kind=None, trigger_ref=None,
        data_refs=[], compromise_exceptions=[])]
    monkeypatch.setattr(review, 'elaborate_requirement_semantic_plan',
                        lambda *_args, **_kwargs: pytest.fail('unknown goal kind reached full elaboration'))
    draft = review.build_review(review_request(), proposal)
    assert not any(i['code'] == 'review.schema_invalid' for i in draft['issues'])
    assert not any(i['code'] == 'review.reference_unknown' and i['target'] == 'security_intents/Goal/secret_ref'
                   for i in draft['issues'])
    assert not draft['ready_to_resolve']


@pytest.mark.parametrize('group,field,code', [
    ('transcripts', 'components', 'requirement_plan.transcript'),
    ('messages', 'fields', 'requirement_plan.message_fields'),
    ('states', 'fields', 'requirement_plan.state_fields'),
])
@pytest.mark.parametrize('bad_member', [None, {'private_ref': 'not_a_value'}, 7])
def test_a_malformed_array_member_cannot_hide_other_known_duplicate_references(monkeypatch, group, field, code, bad_member):
    proposal = semantic_proposal()
    proposal['semantic_plan'][group][0][field] = ['challenge', 'challenge', bad_member]
    proposal['private_evaluator_hint'] = True
    draft = rejected(proposal, monkeypatch)
    assert any(i['code'] == code for i in draft['issues'])


def test_unknown_correspondence_member_cannot_hide_known_array_length_mismatch(monkeypatch):
    proposal = semantic_proposal()
    goal = proposal['semantic_plan']['security_intents'][0]
    goal['agreement_fields'] = ['challenge']
    goal['received_agreement_fields'] = ['challenge', None]
    proposal['private_evaluator_hint'] = True
    draft = rejected(proposal, monkeypatch)
    assert any(i['code'] == 'requirement_plan.agreement_correspondence' for i in draft['issues'])
