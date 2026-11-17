"""Explicit source-session correspondence must survive ambiguous edge cases.

All source interpretations, confirmations and candidates are synthetic fixtures.
Static correspondence is neither independent source review nor a protocol proof.
"""
from copy import deepcopy

import pytest

from sylph_tr.generation.planning.semantic_action_plan import project_semantic_action_plan_to_protocol_dsl
from sylph_tr.requirements.layer1_bundle import _statement_coverage, _unclassified_spans
from unit._session_source_fixture import specified
from unit.test_layer1_alignment import field, reseal
from unit.test_source_session_alignment import check, fact, inputs


def seal_structure(bundle):
    bundle['coverage']['statements'] = _statement_coverage(bundle['structure'])
    bundle['coverage']['unclassified_spans'] = _unclassified_spans(
        bundle['structure'], bundle['source_documents'])
    reseal(bundle)


def copy_source_object(bundle, old_id, new_id):
    original = next(row for row in bundle['structure']['objects'] if row['id'] == old_id)
    result = deepcopy(original)
    result['id'] = new_id
    bundle['structure']['objects'].append(result)
    return result


def add_source_fact(bundle, module, row, *, first=False):
    rows = bundle['structure']['modules'][module]['facts']
    if first:
        rows.insert(0, row)
    else:
        rows.append(row)
    statement = next(row for row in bundle['structure']['statements']
                     if row['id'] == 'session_definition_statement')
    statement['fact_ids'].append(row['id'])


def add_other_session(bundle):
    copy_source_object(bundle, 'session', 'other_session')
    declaration = deepcopy(fact(bundle, 'session_definition'))
    declaration['id'] = 'other_session_definition'
    declaration['fields']['session'] = specified('other_session')
    for name in ('identity_values', 'creation_facts', 'participants'):
        declaration['fields'][name] = {'status': 'not_stated', 'value': None, 'question': ''}
    add_source_fact(bundle, 'participants', declaration)


@pytest.mark.parametrize('phase', ['environment', 'actions'])
@pytest.mark.parametrize('target', ['actor', 'participants'])
def test_source_role_aliases_are_not_inferred_from_names_or_alias_strings(phase, target):
    bundle, env, plan = inputs()
    alias = copy_source_object(bundle, 'requester', 'requester_alias')
    alias['aliases'].append('requester')
    if target == 'actor':
        fact(bundle, 'create_session_nonce')['fields']['actor'] = specified('requester_alias')
    else:
        fact(bundle, 'session_definition')['fields']['participants'] = specified(['requester_alias', 'responder'])
    seal_structure(bundle)

    report = check(bundle, env, plan, phase)

    assert not report['has_definite_conflicts'], report['diagnostics']
    assert report['status'] == 'needs_review'
    assert next(row for row in report['objects'] if row['id'] == 'requester_alias')['status'] == 'unmapped'
    fact_id = 'create_session_nonce' if target == 'actor' else 'session_definition'
    assert field(report, fact_id, target)['status'] == 'pending'
    if target == 'actor':
        assert field(report, 'session_definition', 'creation_facts')['status'] == 'pending'
    assert not report['semantic_fidelity_passed']


@pytest.mark.parametrize('phase', ['environment', 'actions'])
@pytest.mark.parametrize('target', ['identity', 'creation'])
def test_same_named_identity_or_creation_from_another_session_is_not_matched(phase, target):
    bundle, env, plan = inputs()
    add_other_session(bundle)
    if target == 'identity':
        next(row for row in bundle['structure']['objects'] if row['id'] == 'nonce')['scope'] = specified('other_session')
    else:
        fact(bundle, 'create_session_nonce')['fields']['scope'] = specified('other_session')
    seal_structure(bundle)

    report = check(bundle, env, plan, phase)

    assert not report['has_definite_conflicts'], report['diagnostics']
    assert field(report, 'session_definition', 'creation_facts')['status'] == 'pending'
    assert field(report, 'create_session_nonce', 'primitive')['status'] == 'pending'
    if target == 'identity':
        assert field(report, 'session_definition', 'identity_values')['status'] == 'pending'
    else:
        assert field(report, 'session_definition', 'identity_values')['status'] == 'matched'
    assert not report['semantic_fidelity_passed']


@pytest.mark.parametrize('phase', ['environment', 'actions'])
@pytest.mark.parametrize('conflicting_first', [False, True])
def test_every_declaration_of_the_same_session_is_checked(phase, conflicting_first):
    bundle, env, plan = inputs()
    conflicting = deepcopy(fact(bundle, 'session_definition'))
    conflicting['id'] = 'second_session_definition'
    conflicting['fields']['identity_values'] = specified(['operation'])
    add_source_fact(bundle, 'participants', conflicting, first=conflicting_first)
    seal_structure(bundle)

    report = check(bundle, env, plan, phase)

    assert field(report, 'session_definition', 'identity_values')['status'] == 'matched'
    assert field(report, 'second_session_definition', 'identity_values')['status'] == 'mismatch'
    assert report['has_definite_conflicts']
    assert any(row.get('fact_ids') == ['second_session_definition']
               and row.get('field') == 'identity_values' for row in report['diagnostics'])
    assert not report['semantic_fidelity_passed']


@pytest.mark.parametrize('conflicting_first', [False, True])
def test_all_witnesses_for_one_source_session_are_checked_before_actions(conflicting_first):
    bundle, env, plan = inputs()
    companion = deepcopy(next(row for row in env['values'] if row['id'] == 'nonce'))
    companion['id'] = 'companion_nonce'
    env['values'].append(companion)
    conflicting = deepcopy(env['security_goals'][-1])
    conflicting['id'] = 'OtherSessionCompletion'
    conflicting['execution_witness']['session_ref'] = 'companion_nonce'
    if conflicting_first:
        env['security_goals'].insert(1, conflicting)
    else:
        env['security_goals'].append(conflicting)

    # Both references are well-typed environment values. The source declaration
    # still names only nonce, so the later witness cannot be silently ignored.
    report = check(bundle, env, plan, 'environment')

    assert field(report, 'session_definition', 'identity_values')['status'] == 'mismatch'
    diagnostic = next(row for row in report['diagnostics']
                      if row.get('fact_ids') == ['session_definition'] and row.get('field') == 'identity_values')
    assert diagnostic['expected'] == ['nonce']
    assert diagnostic['actual'] == ['companion_nonce', 'nonce']
    assert {row['pointer'] for row in diagnostic['output_locations']} == {
        '/security_goals/1/execution_witness/session_ref',
        '/security_goals/2/execution_witness/session_ref'}
    assert report['has_definite_conflicts']


def test_multiple_overlap_counts_for_the_same_identity_remain_legitimate_goals():
    bundle, env, plan = inputs()
    larger = deepcopy(env['security_goals'][-1])
    larger['id'] = 'FourSessionCompletion'
    larger['execution_witness']['session_count'] = 4
    env['security_goals'].append(larger)

    report = check(bundle, env, plan)

    assert report['session_execution_status'] == 'projection_validated'
    assert not report['has_definite_conflicts'], report['diagnostics']
    for name in ('session', 'identity_values', 'creation_facts', 'participants'):
        assert field(report, 'session_definition', name)['status'] == 'matched'
    assert len(field(report, 'session_definition', 'identity_values')['output_locations']) == 2
    assert not report['semantic_fidelity_passed']


def test_declared_but_unused_candidate_role_does_not_join_the_session_trace():
    bundle, env, plan = inputs()
    env['roles'].append({'id': 'observer', 'initial_values': []})

    projection = project_semantic_action_plan_to_protocol_dsl(plan, env)
    dsl = projection['protocol_dsl']
    assert 'observer' in {row['id'] for row in dsl['roles']}
    assert 'observer' not in {row['role'] for row in dsl['transitions'] if row['id'] in dsl['honest_trace']}
    report = check(bundle, env, plan)

    assert field(report, 'session_definition', 'participants')['status'] == 'matched'
    assert not report['has_definite_conflicts'], report['diagnostics']
    assert not report['semantic_fidelity_passed']


@pytest.mark.parametrize('variant', ['unspecified', 'noncanonical'])
def test_unknown_or_noncanonical_creation_primitive_is_not_guessed_as_fresh(variant):
    bundle, env, plan = inputs()
    fact(bundle, 'create_session_nonce')['fields']['primitive'] = (
        {'status': 'not_stated', 'value': None, 'question': ''}
        if variant == 'unspecified' else specified('generate_random_nonce'))
    seal_structure(bundle)

    report = check(bundle, env, plan)

    assert not report['has_definite_conflicts'], report['diagnostics']
    assert field(report, 'create_session_nonce', 'primitive')['status'] == 'pending'
    assert field(report, 'session_definition', 'creation_facts')['status'] == 'pending'
    assert not report['semantic_fidelity_passed']


def test_canonical_fresh_cannot_discard_an_explicit_nonempty_input_list():
    bundle, env, plan = inputs()
    fact(bundle, 'create_session_nonce')['fields']['inputs'] = specified(['operation'])
    seal_structure(bundle)

    report = check(bundle, env, plan)

    assert field(report, 'create_session_nonce', 'inputs')['status'] == 'mismatch'
    assert field(report, 'session_definition', 'creation_facts')['status'] == 'pending'
    diagnostic = next(row for row in report['diagnostics']
                      if row.get('fact_ids') == ['create_session_nonce'] and row.get('field') == 'inputs')
    assert diagnostic['expected'] == ['operation'] and diagnostic['actual'] == []
    assert report['has_definite_conflicts']


def test_single_native_fresh_does_not_certify_a_multi_output_source_operation():
    bundle, env, plan = inputs()
    fact(bundle, 'create_session_nonce')['fields']['outputs'] = specified(['nonce', 'operation'])
    seal_structure(bundle)

    report = check(bundle, env, plan)

    assert not report['has_definite_conflicts'], report['diagnostics']
    assert field(report, 'create_session_nonce', 'outputs')['status'] == 'pending'
    assert field(report, 'session_definition', 'creation_facts')['status'] == 'pending'


@pytest.mark.parametrize('variant', ['empty', 'multiple'])
def test_creation_list_must_not_be_accepted_vacuously_or_from_its_first_entry(variant):
    bundle, env, plan = inputs()
    refs = []
    if variant == 'multiple':
        second = deepcopy(fact(bundle, 'create_session_nonce'))
        second['id'] = 'create_additional_session_value'
        second['fields']['outputs'] = specified(['operation'])
        add_source_fact(bundle, 'cryptography', second)
        refs = ['create_session_nonce', 'create_additional_session_value']
    fact(bundle, 'session_definition')['fields']['creation_facts'] = specified(refs)
    seal_structure(bundle)

    report = check(bundle, env, plan)

    assert not report['has_definite_conflicts'], report['diagnostics']
    assert field(report, 'session_definition', 'creation_facts')['status'] == 'pending'
    assert not report['semantic_fidelity_passed']


def test_creation_uses_actual_honest_schedule_and_keeps_original_action_location():
    bundle, env, plan = inputs()
    plan['steps'] = [plan['steps'][1], plan['steps'][0], plan['steps'][2]]
    assert plan['steps'][0]['step_id'] == 'IssueReceipt'

    projection = project_semantic_action_plan_to_protocol_dsl(plan, env)
    assert projection['typed_action_ir']['deterministic_schedule']['reordered'] is True
    assert projection['protocol_dsl']['honest_trace'] == ['Request', 'IssueReceipt', 'AcceptReceipt']
    report = check(bundle, env, plan)

    assert report['session_execution_status'] == 'projection_validated'
    assert not report['has_definite_conflicts'], report['diagnostics']
    assert field(report, 'session_definition', 'creation_facts')['status'] == 'matched'
    assert field(report, 'session_definition', 'participants')['status'] == 'matched'
    assert {'artifact': 'semantic_action_plan', 'pointer': '/steps/1/operations/0/kind'} in field(
        report, 'create_session_nonce', 'primitive')['output_locations']
    assert not report['semantic_fidelity_passed']
