"""Native state carrying must agree with explicitly linked source sessions.

These are machine-authored development cases, not independent source reviews.
"""
from copy import deepcopy

import pytest

from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from unit._session_source_fixture import specified
from unit.test_layer1_alignment import field, reseal
from unit.test_source_session_alignment import check, conditional_creation, fact
from unit.test_source_session_execution import inputs


def network_identity(env):
    next(m for m in env['messages'] if m['id'] == 'receipt_message')['fields'].append('nonce')


@pytest.mark.parametrize('phase', ['environment', 'actions'])
@pytest.mark.parametrize('mutation,name', [('owner', 'owner'), ('omit_operation', 'contents'), ('network_nonce', 'contents')])
def test_compilable_state_drift_is_rejected_against_explicit_source_fields(phase, mutation, name):
    bundle, env, plan = inputs()
    state = env['states'][0]
    if mutation == 'owner':
        state['owner'] = 'responder'
    elif mutation == 'omit_operation':
        state['fields'] = ['nonce']
    else:
        state['fields'] = ['operation']
        network_identity(env)
    compiled = compile_semantic_action_plan(plan, env)
    assert compiled['compiled_protocol']['dsl_validation']['passed']
    report = check(bundle, env, plan, phase)
    assert field(report, 'pending_state', name)['status'] == 'mismatch'
    assert report['has_definite_conflicts']
    assert not report['semantic_fidelity_passed'] and not report['security_verified']


def test_network_identity_cannot_substitute_for_identity_in_consumed_state():
    bundle, env, plan = inputs()
    env['states'][0]['fields'] = ['operation']
    network_identity(env)
    compiled = compile_semantic_action_plan(plan, env)
    transitions = {t['id']: t for t in compiled['protocol_dsl']['transitions']}
    assert transitions['Request']['post_state']['arguments'] == [
        {'kind': 'public_constant', 'value': 'operation', 'type': 'message'}]
    assert transitions['AcceptReceipt']['pre_state']['arguments'] == [
        {'kind': 'public_constant', 'value': 'operation', 'type': 'message'}]
    report = check(bundle, env, plan)
    assert report['has_definite_conflicts']
    assert field(report, 'pending_state', 'contents')['status'] == 'mismatch'
    assert field(report, 'pending_access', 'execution_scope')['status'] != 'matched'


def test_valid_native_state_edges_locate_creation_and_consumption_without_certifying_source():
    bundle, env, plan = inputs()
    original = deepcopy((bundle, env, plan))
    report = check(bundle, env, plan)
    for name in ('state', 'owner', 'contents', 'lifecycle', 'initial', 'scope'):
        assert field(report, 'pending_state', name)['status'] == 'matched', (name, report)
    scope = field(report, 'pending_state', 'scope')
    assert {'artifact': 'semantic_action_plan', 'pointer': '/steps/0/operations/1'} in scope['output_locations']
    assert {'artifact': 'semantic_action_plan', 'pointer': '/steps/2/operations/0'} in scope['output_locations']
    for name in ('state', 'actor', 'access', 'execution_scope'):
        assert field(report, 'pending_access', name)['status'] == 'matched', name
    for name in ('branch', 'repeat_condition'):
        assert field(report, 'pending_access', name)['status'] == 'pending'
    assert field(report, 'pending_state', 'initialization')['status'] == 'pending'
    assert report['status'] == 'needs_review' and not report['has_definite_conflicts']
    assert not report['semantic_fidelity_passed'] and not report['security_verified']
    assert (bundle, env, plan) == original


def test_environment_only_does_not_establish_state_execution_or_session_scope():
    bundle, env, plan = inputs()
    report = check(bundle, env, plan, 'environment')
    assert not report['has_definite_conflicts']
    for fid, name in [('pending_state', 'scope'), ('pending_access', 'access'), ('pending_access', 'execution_scope')]:
        assert field(report, fid, name)['status'] == 'pending'


def test_compilable_plan_without_declared_consumption_is_a_source_conflict():
    bundle, env, plan = inputs()
    plan['steps'][0]['operations'].pop(1)
    plan['steps'][2]['operations'].pop(0)
    network_identity(env)
    assert compile_semantic_action_plan(plan, env)['compiled_protocol']['dsl_validation']['passed']
    report = check(bundle, env, plan)
    assert field(report, 'pending_access', 'access')['status'] == 'mismatch'
    assert field(report, 'pending_access', 'access')['output_locations'] == [
        {'artifact': 'semantic_action_plan', 'pointer': '/steps/0'},
        {'artifact': 'semantic_action_plan', 'pointer': '/steps/2'}]
    assert report['has_definite_conflicts']


def test_explicit_state_access_actor_is_compared_to_actual_consumer():
    bundle, env, plan = inputs()
    fact(bundle, 'pending_access')['fields']['actor'] = specified('responder')
    reseal(bundle)
    report = check(bundle, env, plan)
    assert field(report, 'pending_access', 'actor')['status'] == 'mismatch'
    assert report['has_definite_conflicts']


@pytest.mark.parametrize('missing', ['contents', 'scope'])
def test_unknown_state_definition_does_not_become_a_session_scope_claim(missing):
    bundle, env, plan = inputs()
    fact(bundle, 'pending_state')['fields'][missing] = {'status': 'not_stated', 'value': None, 'question': ''}
    reseal(bundle)
    report = check(bundle, env, plan)
    assert not report['has_definite_conflicts']
    assert field(report, 'pending_state', missing)['status'] == 'pending'
    assert field(report, 'pending_access', 'execution_scope')['status'] == 'pending'


def test_conditional_session_declaration_does_not_authorize_state_scope_matching():
    bundle, env, plan = inputs()
    conditional_creation(bundle, include_session=True)
    report = check(bundle, env, plan)
    assert not report['has_definite_conflicts']
    assert field(report, 'pending_state', 'scope')['status'] == 'pending'
    assert field(report, 'pending_access', 'execution_scope')['status'] == 'pending'


def test_legacy_witness_does_not_infer_state_source_session_from_shared_names():
    bundle, env, plan = inputs()
    witness = env['security_goals'][-1]['execution_witness']
    witness['schema_version'] = 'sylph-tr.execution-witness/1.0'
    witness.pop('source_session_ref')
    report = check(bundle, env, plan)
    assert not report['has_definite_conflicts']
    assert field(report, 'pending_state', 'scope')['status'] == 'pending'
    assert field(report, 'pending_access', 'access')['status'] == 'pending'


@pytest.mark.parametrize('name,value', [('branch', 'signature_verification_failed'), ('repeat_condition', 'retry_budget_exhausted')])
def test_unresolved_conditional_access_is_not_required_on_unconditional_trace(name, value):
    bundle, env, plan = inputs()
    fact(bundle, 'pending_access')['fields'][name] = specified(value)
    reseal(bundle)
    plan['steps'][0]['operations'].pop(1)
    plan['steps'][2]['operations'].pop(0)
    network_identity(env)
    assert compile_semantic_action_plan(plan, env)['compiled_protocol']['dsl_validation']['passed']
    report = check(bundle, env, plan)
    assert not report['has_definite_conflicts']
    for pending in ('access', 'execution_scope', name):
        assert field(report, 'pending_access', pending)['status'] == 'pending'


def test_missing_actor_step_targets_whole_action_plan_for_repair(tmp_path):
    from sylph_tr.runtime.workflow.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
    from unit.test_source_session_alignment_edges import copy_source_object, seal_structure

    bundle, env, plan = inputs()
    role = copy_source_object(bundle, 'requester', 'archiver')
    role['scope'] = specified('protocol')
    fact(bundle, 'pending_access')['fields']['actor'] = specified('archiver')
    seal_structure(bundle)
    env['roles'].append({'id': 'archiver', 'initial_values': []})
    env['states'][0]['access_roles'].append('archiver')
    plan['steps'][0]['operations'].pop(1)
    plan['steps'][2]['operations'].pop(0)
    network_identity(env)
    assert compile_semantic_action_plan(plan, env)['compiled_protocol']['dsl_validation']['passed']
    result = run_semantic_action_pipeline(run_id='missing-actor', layer1_output=bundle,
        requirement_environment=env, semantic_action_plan=plan,
        config=SemanticActionPipelineConfig(tamarin='missing-test-only-prover', artifact_dir=tmp_path))
    assert result['status'] == 'semantic_action_rejected'
    assert result['diagnostic']['path'] == 'steps'
    assert field(result['layer1_output_alignment'], 'pending_access', 'access')['output_locations'] == [
        {'artifact': 'semantic_action_plan', 'pointer': '/steps'}]
    assert not (tmp_path/'missing-actor/model.spthy').exists()
