"""Explicit source-session links must survive the native witness without weakening it.

The source interpretation, confirmation and all candidates are development fixtures.
No test certifies independent source fidelity or a target protocol proof.
"""
from copy import deepcopy

import pytest

from sylph_tr.compiler.execution_witness import execution_witness_contract, validate_execution_witness
from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.requirements.requirement_semantic_plan import requirement_semantic_plan_contract, elaborate_requirement_semantic_plan
from sylph_tr.runtime.providers.structured_plan_transport import compile_structured_plan_schema, validate_structured_plan_response
from unit._session_source_fixture import session_handoff
from unit.test_native_session_witness import inputs as candidate_inputs, witness, with_goal
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan


def source_witness(source_session='session'):
    return {**witness(), 'schema_version': 'sylph-tr.execution-witness/1.1',
            'source_session_ref': source_session}


def inputs():
    env, plan = candidate_inputs()
    return session_handoff(), with_goal(env, source_witness()), plan


def test_source_session_witness_is_closed_and_legacy_contract_stays_opt_in():
    spec = source_witness()
    assert validate_execution_witness(spec) == spec
    assert validate_json_schema(spec, execution_witness_contract(include_source_binding=True))['passed']
    assert not validate_json_schema(spec, execution_witness_contract())['passed']
    legacy = witness()
    assert validate_execution_witness(legacy) == legacy
    assert validate_json_schema(legacy, execution_witness_contract())['passed']


@pytest.mark.parametrize('mutation', ['missing', 'empty', 'invalid_id', 'wrong_type', 'legacy_relabel', 'extra_field'])
def test_malformed_source_binding_is_rejected_before_projection(mutation):
    spec = source_witness()
    validate_execution_witness(spec)
    if mutation == 'missing':
        spec.pop('source_session_ref')
    elif mutation == 'empty':
        spec['source_session_ref'] = ''
    elif mutation == 'invalid_id':
        spec['source_session_ref'] = 'session/guess'
    elif mutation == 'wrong_type':
        spec['source_session_ref'] = ['session']
    elif mutation == 'legacy_relabel':
        spec['schema_version'] = 'sylph-tr.execution-witness/1.0'
    else:
        spec['source_fidelity_verified'] = True
    with pytest.raises(ValueError):
        validate_execution_witness(spec)


def test_bound_source_reference_preserves_actual_rules_and_every_witness_formula():
    env, plan = candidate_inputs()
    old = compile_semantic_action_plan(plan, with_goal(env))
    current = compile_semantic_action_plan(plan, with_goal(env, source_witness()))
    assert current['protocol_dsl']['transitions'] == old['protocol_dsl']['transitions']
    prop = next(p for p in current['protocol_dsl']['security_properties'] if p['id'] == 'ConcurrentCompletion')
    assert prop['execution_witness']['source_session_ref'] == 'session'
    old_props = {p['id']: p['formula_ast'] for p in old['compiled_protocol']['property_ast']['properties']}
    new_props = {p['id']: p['formula_ast'] for p in current['compiled_protocol']['property_ast']['properties']}
    assert new_props == old_props
    assert set(new_props) == {'HostDerivedExecutability', 'ReceiptInjectiveAgreement', 'ConcurrentCompletion'}


def test_requirement_plan_and_structured_provider_transport_keep_source_session_reference():
    plan = signed_challenge_requirement_plan()
    for intent in plan['security_intents']:
        intent.pop('claimant_role', None)
        intent.pop('verifier_role', None)
    original = elaborate_requirement_semantic_plan(plan, source_text='Synthetic source-session transport fixture.')
    key = next(k['id'] for k in original['requirement_environment']['keys'] if k['kind'] == 'signing_private')
    spec = {**source_witness(), 'session_ref': 'challenge', 'single_setup_keys': [key]}
    plan['security_intents'].append({'goal_id': 'ConcurrentCompletion', 'kind': 'exists_trace', 'execution_witness': spec})
    contract = requirement_semantic_plan_contract(plan['protocol_id'])
    assert validate_json_schema(plan, contract)['passed']
    wire = compile_structured_plan_schema(contract)
    assert validate_structured_plan_response(contract, wire, {'result': plan}) == plan
    env = elaborate_requirement_semantic_plan(plan, source_text='Synthetic source-session transport fixture.')['requirement_environment']
    assert next(g for g in env['security_goals'] if g['id'] == 'ConcurrentCompletion')['execution_witness'] == spec
