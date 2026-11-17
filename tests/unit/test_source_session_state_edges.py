"""Session-state correspondence remains conservative at declaration boundaries.

All additions and changed source interpretations below are synthetic test data.
They neither amend the original protocol nor provide independent source review.
"""
from copy import deepcopy

import pytest

from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import text_sha256
from unit._session_source_fixture import specified
from unit.test_layer1_alignment import field
from unit.test_source_session_alignment import check, fact
from unit.test_source_session_alignment_edges import add_other_session, copy_source_object, seal_structure
from unit.test_source_session_execution import inputs
from unit.test_source_session_state import network_identity


def synthetic_clause(bundle, text):
    original = bundle['source_documents'][0]['text']
    updated = original + '\n' + text
    bundle['source_documents'][0]['text'] = updated
    bundle['binding']['source_sha256'] = text_sha256(updated)
    bundle['structure']['source_versions']['original'] = text_sha256(updated)
    return {'document_id': 'original', 'kind': 'model_interpretation', 'spans': [
        {'start': len(original) + 1, 'end': len(updated), 'quote': text}]}


@pytest.mark.parametrize('source_field,wanted', [
    ('owner', 'responder'),
    ('contents', ['nonce']),
])
@pytest.mark.parametrize('conflicting_first', [False, True])
def test_one_conflicting_state_declaration_prevents_access_scope_promotion(source_field, wanted, conflicting_first):
    bundle, env, plan = inputs()
    second = deepcopy(fact(bundle, 'pending_state'))
    second['id'] = 'second_pending_state'
    second['source']['kind'] = 'model_interpretation'
    second['fields'][source_field] = specified(wanted)
    rows = bundle['structure']['modules']['state_and_threat']['state_facts']
    if conflicting_first:
        rows.insert(0, second)
    else:
        rows.append(second)
    next(row for row in bundle['structure']['statements']
         if row['id'] == 'state_and_threat_statement')['fact_ids'].append(second['id'])
    seal_structure(bundle)

    report = check(bundle, env, plan)

    assert field(report, 'pending_state', source_field)['status'] == 'matched'
    assert field(report, 'second_pending_state', source_field)['status'] == 'mismatch'
    assert report['has_definite_conflicts']
    assert field(report, 'pending_access', 'execution_scope')['status'] != 'matched'
    assert not report['semantic_fidelity_passed']


def conditional_state_fact(bundle, fact_id):
    alternatives = (
        ('pending records belong to requester', 'pending records belong to responder')
        if fact_id == 'pending_state'
        else ('requester consumes pending records', 'responder consumes pending records'))
    source = synthetic_clause(bundle, 'Synthetic alternative: either ' + alternatives[0] + ' or ' + alternatives[1] + '.')
    target = fact(bundle, fact_id)
    target['source'] = deepcopy(source)
    target['fields']['owner' if fact_id == 'pending_state' else 'actor'] = specified('responder')
    for statement in bundle['structure']['statements']:
        statement['fact_ids'] = [ref for ref in statement['fact_ids'] if ref != fact_id]
    statement_id = 'synthetic_state_alternative_statement'
    bundle['structure']['statements'].append({
        'id': statement_id, 'source': deepcopy(source), 'fact_ids': [fact_id],
        'status': 'mapped', 'note': 'Synthetic unselected source interpretation only.'})
    bundle['structure']['logic_groups'].append({
        'id': 'synthetic_state_choice', 'operator': 'exactly_one',
        'alternatives': [
            {'id': 'requester_state_choice', 'text': alternatives[0], 'object_ids': ['requester', 'pending']},
            {'id': 'responder_state_choice', 'text': alternatives[1], 'object_ids': ['responder', 'pending']}],
        'statement_ids': [statement_id], 'source': deepcopy(source)})
    seal_structure(bundle)


@pytest.mark.parametrize('phase', ['environment', 'actions'])
@pytest.mark.parametrize('fact_id', ['pending_state', 'pending_access'])
def test_unselected_state_or_access_alternative_is_not_an_unconditional_requirement(phase, fact_id):
    bundle, env, plan = inputs()
    conditional_state_fact(bundle, fact_id)

    report = check(bundle, env, plan, phase)

    assert not report['has_definite_conflicts'], report['diagnostics']
    name = 'owner' if fact_id == 'pending_state' else 'actor'
    assert field(report, fact_id, name)['status'] == 'pending'
    assert field(report, 'pending_access', 'execution_scope')['status'] == 'pending'
    assert report['logic_groups'][0]['output_status'] == 'pending'
    assert not report['semantic_fidelity_passed']


@pytest.mark.parametrize('variant', ['state_scope', 'state_alias', 'actor_alias'])
def test_another_sessions_state_or_role_is_not_unified_by_a_shared_name(variant):
    bundle, env, plan = inputs()
    add_other_session(bundle)
    fact(bundle, 'other_session_definition')['source']['kind'] = 'model_interpretation'
    next(row for row in bundle['structure']['objects']
         if row['id'] == 'other_session')['source']['kind'] = 'model_interpretation'
    if variant == 'state_scope':
        obj = next(row for row in bundle['structure']['objects'] if row['id'] == 'pending')
        obj['scope'] = specified('other_session')
        obj['source']['kind'] = 'model_interpretation'
    elif variant == 'state_alias':
        alias = copy_source_object(bundle, 'pending', 'other_pending')
        alias['scope'] = specified('other_session')
        alias['aliases'].append('pending')
        alias['source']['kind'] = 'model_interpretation'
        for fact_id in ('pending_state', 'pending_access'):
            fact(bundle, fact_id)['fields']['state'] = specified('other_pending')
            fact(bundle, fact_id)['source']['kind'] = 'model_interpretation'
    else:
        alias = copy_source_object(bundle, 'requester', 'other_requester')
        alias['scope'] = specified('other_session')
        alias['aliases'].append('requester')
        alias['source']['kind'] = 'model_interpretation'
        env['roles'].append({'id': 'other_requester', 'initial_values': []})
        fact(bundle, 'pending_access')['fields']['actor'] = specified('other_requester')
        fact(bundle, 'pending_access')['source']['kind'] = 'model_interpretation'
    seal_structure(bundle)

    report = check(bundle, env, plan)

    assert not report['has_definite_conflicts'], report['diagnostics']
    assert field(report, 'pending_access', 'execution_scope')['status'] == 'pending'
    if variant == 'actor_alias':
        assert field(report, 'pending_access', 'actor')['status'] == 'pending'
    else:
        assert field(report, 'pending_state', 'scope')['status'] == 'pending'
    assert not report['semantic_fidelity_passed']


@pytest.mark.parametrize('phase', ['environment', 'actions'])
@pytest.mark.parametrize('variant', ['omitted', 'candidate_alias'])
def test_explicit_state_in_a_bound_source_session_cannot_disappear_from_the_candidate(phase, variant):
    bundle, env, plan = inputs()
    if variant == 'omitted':
        env['states'] = []
        for step in plan['steps']:
            step['operations'] = [op for op in step['operations']
                                  if op['kind'] not in {'create_state', 'consume_state'}]
        network_identity(env)
    else:
        env['states'][0]['id'] = 'renamed_pending'
        for step in plan['steps']:
            for op in step['operations']:
                if op.get('state_id') == 'pending':
                    op['state_id'] = 'renamed_pending'
        obj = next(row for row in bundle['structure']['objects'] if row['id'] == 'pending')
        obj['aliases'].append('renamed_pending')
        obj['source']['kind'] = 'model_interpretation'
        seal_structure(bundle)
    assert compile_semantic_action_plan(plan, env)['compiled_protocol']['dsl_validation']['passed']

    report = check(bundle, env, plan, phase)

    assert report['has_definite_conflicts'], report
    assert any(row.get('expected') == 'pending' and row.get('actual') is None
               and 'pending_state' in row.get('fact_ids', []) for row in report['diagnostics'])
    assert next(row for row in report['objects'] if row['id'] == 'pending')['status'] == 'unmapped'
    assert field(report, 'pending_access', 'execution_scope')['status'] != 'matched'
    assert not report['semantic_fidelity_passed']


def test_persistent_session_state_read_preserves_real_rule_persistence():
    bundle, env, plan = inputs()
    source = synthetic_clause(bundle,
        'Synthetic alternative fixture: pending records are persistent resources and requester reads them; '
        'this replaces the base fixture linear-state interpretation for this test only.')
    state = fact(bundle, 'pending_state')
    access = fact(bundle, 'pending_access')
    state['source'] = deepcopy(source)
    access['source'] = deepcopy(source)
    state['fields']['lifecycle'] = specified('persistent')
    access['fields']['access'] = specified('read')
    env['states'][0]['persistent'] = True
    plan['steps'][2]['operations'][0]['kind'] = 'read_persistent_state'
    seal_structure(bundle)

    compiled = compile_semantic_action_plan(plan, env)
    assert compiled['compiled_protocol']['dsl_validation']['passed']
    dsl = compiled['protocol_dsl']
    assert next(row for row in dsl['states'] if row['id'] == 'pending')['persistent'] is True
    rule = next(row for row in compiled['compiled_protocol']['rule_ast']['units']
                if row.get('name') == 'Step_AcceptReceipt')
    premise = next(row for row in rule['premises'] if row['name'] == 'State_pending')
    assert premise['persistent'] is True
    lifecycle = compiled['typed_action_ir']['state_lifecycle']['pending']
    assert lifecycle['consume_count'] == 0 and lifecycle['available_at_end'] is True

    report = check(bundle, env, plan)

    assert not report['has_definite_conflicts'], report['diagnostics']
    assert field(report, 'pending_state', 'lifecycle')['status'] == 'matched'
    assert field(report, 'pending_state', 'scope')['status'] == 'matched'
    assert field(report, 'pending_access', 'access')['status'] == 'matched'
    assert field(report, 'pending_access', 'execution_scope')['status'] == 'matched'
    assert field(report, 'pending_state', 'initialization')['status'] == 'pending'
    assert not report['semantic_fidelity_passed'] and not report['security_verified']
