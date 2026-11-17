"""Source session declarations constrain native candidates without certifying fidelity.

All source interpretations, review confirmations and candidates are synthetic.
These tests do not provide an independent review or a protocol proof.
"""
from copy import deepcopy

import pytest

from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.requirements.layer1_alignment import check_layer1_environment_facts, check_layer2_alignment
from sylph_tr.requirements.layer1_schema import iter_facts
from unit._session_source_fixture import specified
from unit.test_layer1_alignment import field, reseal
from unit.test_native_session_witness import witness, with_goal
from unit.test_session_witness_binding import unbound_step
from unit.test_source_session_execution import inputs, source_witness


def fact(bundle, fact_id):
    return next(row for _, _, row in iter_facts(bundle['structure']) if row['id'] == fact_id)


def check(bundle, env, plan, phase='actions'):
    if phase == 'environment':
        return check_layer1_environment_facts(bundle, requirement_environment=env)
    return check_layer2_alignment(bundle, requirement_environment=env, semantic_action_plan=plan)


def conditional_creation(bundle, *, include_session=False):
    from sylph_tr.hashing import text_sha256
    from sylph_tr.requirements.layer1_bundle import _statement_coverage, _unclassified_spans
    original = bundle['source_documents'][0]['text']
    clause = '\nEither requester creates the session nonce or responder creates the session nonce.'
    updated = original + clause
    bundle['source_documents'][0]['text'] = updated
    bundle['binding']['source_sha256'] = text_sha256(updated)
    bundle['structure']['source_versions']['original'] = text_sha256(updated)
    source = {'document_id': 'original', 'kind': 'original_explicit', 'spans': [
        {'start': len(original)+1, 'end': len(updated), 'quote': clause[1:]}]}
    row = next(s for s in bundle['structure']['statements'] if s['id'] == 'session_definition_statement')
    if include_session:
        row['source'] = deepcopy(source)
    else:
        row['fact_ids'] = ['session_definition']
        row = {'id': 'creation_alternative', 'source': deepcopy(source),
               'fact_ids': ['create_session_nonce'], 'status': 'mapped', 'note': 'Synthetic unresolved alternative.'}
        bundle['structure']['statements'].append(row)
    bundle['structure']['logic_groups'] = [{'id': 'creation_choice', 'operator': 'exactly_one',
        'alternatives': [{'id': 'requester_choice', 'text': 'requester creates the session nonce', 'object_ids': ['requester', 'nonce']},
                         {'id': 'responder_choice', 'text': 'responder creates the session nonce', 'object_ids': ['responder', 'nonce']}],
        'statement_ids': [row['id']], 'source': deepcopy(source)}]
    bundle['coverage']['statements'] = _statement_coverage(bundle['structure'])
    bundle['coverage']['unclassified_spans'] = _unclassified_spans(bundle['structure'], bundle['source_documents'])
    reseal(bundle)


def test_explicit_source_binding_tracks_actual_creation_and_all_honest_participants():
    bundle, env, plan = inputs()
    originals = deepcopy((bundle, env, plan))
    report = check(bundle, env, plan)
    assert report['schema_version'] == 'sylph-tr.layer1-output-alignment/1.2'
    for name in ('session', 'identity_values', 'creation_facts', 'participants'):
        assert field(report, 'session_definition', name)['status'] == 'matched', (name, report)
    creation = field(report, 'create_session_nonce', 'primitive')
    assert creation['status'] == 'matched'
    assert {'artifact': 'semantic_action_plan', 'pointer': '/steps/0/operations/0/kind'} in creation['output_locations']
    assert report['session_execution_status'] == 'projection_validated'
    assert sum(row['status'] == 'scope_unresolved' for row in report['objects']) == 11
    assert field(report, 'create_session_nonce', 'scope')['status'] == 'pending'
    assert report['status'] == 'needs_review' and not report['has_definite_conflicts']
    assert report['semantic_fidelity_passed'] is False and report['security_verified'] is False
    assert (bundle, env, plan) == originals


def test_environment_preflight_does_not_claim_actions_or_participating_trace():
    bundle, env, plan = inputs()
    report = check(bundle, env, plan, 'environment')
    assert report['schema_version'] == 'sylph-tr.layer1-environment-facts/1.1'
    assert field(report, 'session_definition', 'identity_values')['status'] == 'matched'
    assert field(report, 'session_definition', 'creation_facts')['status'] == 'pending'
    assert field(report, 'session_definition', 'participants')['status'] == 'pending'
    assert report['session_execution_status'] == 'environment_only'


@pytest.mark.parametrize('phase', ['environment', 'actions'])
@pytest.mark.parametrize('source_ref', ['undeclared_session', 'nonce'])
def test_source_reference_must_name_an_existing_session_object(phase, source_ref):
    bundle, env, plan = inputs()
    env['security_goals'][-1]['execution_witness']['source_session_ref'] = source_ref
    report = check(bundle, env, plan, phase)
    assert report['has_definite_conflicts']
    diagnostic = next(d for d in report['diagnostics'] if d['code'] == 'layer1.output_source_session_unmapped')
    assert diagnostic['actual'] == source_ref
    assert diagnostic['fact_ids'] == [] and diagnostic['source'] is None
    assert diagnostic['output_locations'] == [{'artifact': 'requirement_environment',
        'pointer': '/security_goals/1/execution_witness/source_session_ref'}]


@pytest.mark.parametrize('phase', ['environment', 'actions'])
def test_explicit_identity_disagreement_is_not_hidden_by_an_executable_witness(phase):
    bundle, env, plan = inputs()
    fact(bundle, 'session_definition')['fields']['identity_values'] = specified(['operation'])
    reseal(bundle)
    assert compile_semantic_action_plan(plan, env)['compiled_protocol']['dsl_validation']['passed']
    report = check(bundle, env, plan, phase)
    assert field(report, 'session_definition', 'identity_values')['status'] == 'mismatch'
    assert report['has_definite_conflicts']


@pytest.mark.parametrize('phase', ['environment', 'actions'])
def test_source_creation_actor_conflicts_are_located_even_before_actions_exist(phase):
    bundle, env, plan = inputs()
    next(v for v in env['values'] if v['id'] == 'nonce')['creator'] = 'responder'
    report = check(bundle, env, plan, phase)
    assert field(report, 'create_session_nonce', 'actor')['status'] == 'mismatch'
    diagnostic = next(d for d in report['diagnostics'] if d.get('fact_ids') == ['create_session_nonce'])
    assert diagnostic['expected'] == 'requester' and diagnostic['actual'] == 'responder'
    assert diagnostic['source']['spans']
    assert any(loc['pointer'].endswith('/creator') for loc in diagnostic['output_locations'])


def test_participants_are_compared_to_roles_in_the_validated_honest_trace():
    bundle, env, plan = inputs()
    fact(bundle, 'session_definition')['fields']['participants'] = specified(['requester'])
    reseal(bundle)
    report = check(bundle, env, plan)
    assert field(report, 'session_definition', 'participants')['status'] == 'mismatch'
    assert report['has_definite_conflicts']


@pytest.mark.parametrize('include_session', [False, True])
def test_unselected_creation_alternatives_cannot_become_unconditional_conflicts(include_session):
    bundle, env, plan = inputs()
    fact(bundle, 'create_session_nonce')['fields']['actor'] = specified('responder')
    conditional_creation(bundle, include_session=include_session)
    report = check(bundle, env, plan)
    assert not report['has_definite_conflicts']
    assert field(report, 'session_definition', 'creation_facts')['status'] == 'pending'
    assert field(report, 'create_session_nonce', 'actor')['status'] == 'pending'
    assert report['logic_groups'][0]['output_status'] == 'pending'


@pytest.mark.parametrize('name', ['session', 'identity_values', 'creation_facts', 'participants'])
def test_unknown_source_fields_are_never_filled_from_the_candidate(name):
    bundle, env, plan = inputs()
    fact(bundle, 'session_definition')['fields'][name] = {
        'status': 'not_stated', 'value': None, 'question': ''}
    reseal(bundle)
    report = check(bundle, env, plan)
    assert not report['has_definite_conflicts']
    assert field(report, 'session_definition', name)['status'] == 'pending'


def test_a_scalar_witness_does_not_flatten_a_composite_source_identity():
    bundle, env, plan = inputs()
    fact(bundle, 'session_definition')['fields']['identity_values'] = specified(['nonce', 'operation'])
    reseal(bundle)
    report = check(bundle, env, plan)
    assert field(report, 'session_definition', 'identity_values')['status'] == 'pending'
    assert field(report, 'session_definition', 'creation_facts')['status'] == 'pending'
    assert not report['has_definite_conflicts']


def test_unmapped_source_alias_is_not_guessed_or_declared_a_definite_identity_conflict():
    bundle, env, plan = inputs()
    original = next(row for row in bundle['structure']['objects'] if row['id'] == 'nonce')
    alias = deepcopy(original); alias['id'] = 'nonce_alias'
    bundle['structure']['objects'].append(alias)
    fact(bundle, 'session_definition')['fields']['identity_values'] = specified(['nonce_alias'])
    reseal(bundle)
    report = check(bundle, env, plan)
    assert field(report, 'session_definition', 'identity_values')['status'] == 'pending'
    assert not report['has_definite_conflicts']


@pytest.mark.parametrize('mutation', ['missing_fresh', 'duplicate_fresh', 'unbound_step'])
def test_invalid_execution_cannot_certify_source_creation_or_participants(mutation):
    bundle, env, plan = inputs()
    if mutation == 'missing_fresh':
        plan['steps'][0]['operations'].pop(0)
    elif mutation == 'duplicate_fresh':
        plan['steps'][0]['operations'].insert(1, deepcopy(plan['steps'][0]['operations'][0]))
    else:
        raw_env, plan = unbound_step()
        env = with_goal(raw_env, source_witness())
    report = check(bundle, env, plan)
    assert report['session_execution_status'] == 'not_wellformed_session_unchecked'
    assert field(report, 'session_definition', 'creation_facts')['status'] == 'pending'
    assert field(report, 'session_definition', 'participants')['status'] == 'pending'


def test_legacy_witness_does_not_infer_a_source_session_link_from_matching_nonce():
    bundle, env, plan = inputs()
    env['security_goals'][-1]['execution_witness'] = witness()
    report = check(bundle, env, plan)
    assert all(field(report, 'session_definition', name)['status'] == 'pending'
               for name in ('session', 'identity_values', 'creation_facts', 'participants'))
    assert not report['has_definite_conflicts']
