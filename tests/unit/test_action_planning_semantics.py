"""Planning admission is neither source causality nor a security verdict.

Fixtures are hand-authored. SyntheticKernel is explicitly an offline transport
double; no provider, Tamarin experiment or security proof runs in these tests.
"""
from copy import deepcopy
import json

import pytest

from fixtures.action_planning import late_running, public_input_cycle, explicit_key_with_unrelated_pair
from unit.test_semantic_signature_key_identity import two_signatures_fixture
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, validate_requirement_environment, SemanticActionError
from sylph_tr.compiler.protocol_dsl import validate_protocol_dsl, protocol_dsl_contract
from sylph_tr.compiler.semantic_action_policy import ACTION_PLANNING_POLICY_VERSION
from sylph_tr.generation.planning.source_atomic_plan import propose_source_atomic_plan
from sylph_tr.generation.signature_operator_search import synthesize_signature_operator_graph
from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.canonical_kernel_bridge import check_canonical_kernel, verify_report_binding
from kernel_double import SyntheticKernel


def _offline_check(env, plan, projection):
    return check_canonical_kernel(projection, env, plan, kernel=SyntheticKernel())


def test_existing_late_running_keeps_actual_behavior_and_original_property():
    env, plan = late_running()
    before = deepcopy((env, plan))
    result = compile_semantic_action_plan(plan, env)
    assert (env, plan) == before
    assert result['protocol_dsl']['task_mode'] == 'model_existing'
    assert result['protocol_dsl']['honest_trace'] == ['BobChallenge', 'AliceResponse', 'BobAccept', 'AliceLateRunning']
    assert result['typed_action_ir']['security_goals'] == env['security_goals']
    assert result['typed_action_ir']['planning_policy_version'] == ACTION_PLANNING_POLICY_VERSION
    assert result['typed_action_ir']['deterministic_schedule']['goal_order_policy'] == 'preserve_source_behavior'
    model = result['compiled_protocol']['model_spthy']
    # Goal remains a universal earlier-Running requirement; no repair or
    # restriction invents Running before the actual source Commit transition.
    assert 'lemma InjectiveAgreement:' in model and '#i < #j' in model
    assert 'Step_AliceLateRunning' in model and 'Step_BobAccept' in model
    report = _offline_check(env, plan, result)
    assert report['status'] == 'passed', report['diagnostics']
    assert report['protocol_security_proved'] is False
    assert report['full_refinement_proved'] is False


def test_synthesis_goal_screen_does_not_rewrite_an_existing_source():
    env, plan = late_running()
    env['source_semantics']['task_mode'] = 'synthesize_new'
    before = deepcopy(plan)
    with pytest.raises(SemanticActionError, match='plan.cyclic_step_dependencies'):
        compile_semantic_action_plan(plan, env)
    assert plan == before


def test_dsl_analysis_mode_preserves_validation_and_does_not_leak_to_synthesis():
    env, plan = late_running()
    dsl = compile_semantic_action_plan(plan, env)['protocol_dsl']
    assert validate_protocol_dsl(dsl)['passed']
    for mode in ('synthesize_new', None):
        changed = deepcopy(dsl)
        if mode is None: changed.pop('task_mode')
        else: changed['task_mode'] = mode
        assert 'dsl.property.event_order' in {r['code'] for r in validate_protocol_dsl(changed)['violations']}
    for invalid in ([], {}, 'unknown'):
        changed = deepcopy(dsl); changed['task_mode'] = invalid
        assert 'dsl.task_mode' in {r['code'] for r in validate_protocol_dsl(changed)['violations']}
    import jsonschema
    jsonschema.validate(dsl, protocol_dsl_contract())


def test_public_dy_inputs_do_not_require_circular_honest_sends():
    env, plan = public_input_cycle()
    before = deepcopy((env, plan))
    result = compile_semantic_action_plan(plan, env)
    assert (env, plan) == before
    schedule = result['typed_action_ir']['deterministic_schedule']
    assert not any(e['reference'] in {'PublicAB', 'PublicBA'} and e['kind'] == 'message_send_before_receive' for e in schedule['edges'])
    assert {r['message_id'] for r in schedule['network_inputs'] if r['source'] == 'public_attacker_input'} == {'PublicAB', 'PublicBA'}
    assert "In('bob_id')" in result['compiled_protocol']['model_spthy']
    report = _offline_check(env, plan, result)
    assert report['status'] == 'passed', report['diagnostics']
    assert report['protocol_security_proved'] is False


def test_independent_public_rule_order_preserves_message_and_goal_meaning():
    env, plan = public_input_cycle()
    first = compile_semantic_action_plan(plan, env)
    plan['steps'][-2:] = reversed(plan['steps'][-2:])
    second = compile_semantic_action_plan(plan, env)
    def effects(projection):
        return {t['id']:{field:t[field] for field in ('role','receive','send','emitted_actions')}
                for t in projection['protocol_dsl']['transitions']}
    assert effects(first) == effects(second)
    assert first['typed_action_ir']['security_goals'] == second['typed_action_ir']['security_goals']
    assert _offline_check(env, plan, second)['passed']


@pytest.mark.parametrize('ref', ['challenge', 'alice_signature'])
def test_unknown_secret_or_signature_input_is_not_made_public(ref):
    env, plan = public_input_cycle()
    for msg in env['messages']:
        if msg['id'] in {'PublicAB', 'PublicBA'}:
            msg['fields'] = [ref]; msg['receive_fields'] = [ref]
    # Author a DIFFERENT source variant, then freeze it before checking.
    for row in env['source_semantics']['behavior_constraints']:
        if row.get('message_id') in {'PublicAB', 'PublicBA'} and row.get('direction') == 'receive_message':
            row['receive_fields'] = [ref]
    with pytest.raises(SemanticActionError, match='plan.cyclic_step_dependencies'):
        compile_semantic_action_plan(plan, env)


@pytest.mark.parametrize('mutation', ['omit_send', 'direction', 'receive_binding', 'guard', 'state_edge', 'atomic_boundary'])
def test_analysis_keeps_source_constraints_strict(mutation):
    env, plan = public_input_cycle()
    if mutation == 'omit_send':
        plan['steps'][-1]['operations'] = [o for o in plan['steps'][-1]['operations'] if o['kind'] != 'send_message']
    elif mutation == 'direction':
        plan['steps'][-1]['role'] = 'Alice'
    elif mutation == 'receive_binding':
        next(m for m in env['messages'] if m['id'] == 'PublicBA')['receive_fields'] = ['alice_id']
    elif mutation == 'guard':
        plan['steps'][2]['operations'] = [o for o in plan['steps'][2]['operations'] if o['kind'] != 'verify_registered_signature']
    elif mutation == 'state_edge':
        plan['steps'][0]['operations'] = [o for o in plan['steps'][0]['operations'] if o['kind'] != 'create_state']
    else:
        op = plan['steps'][-1]['operations'].pop(1)
        plan['steps'].append(dict(step_id='SplitOutput', role='Bob', operations=[op, {'kind':'terminate'}]))
    with pytest.raises((SemanticActionError, ValueError)):
        compile_semantic_action_plan(plan, env)


@pytest.mark.parametrize('shared', [False, True])
def test_atomic_planner_preserves_requested_key_reuse_and_separation(shared):
    env, _ = two_signatures_fixture(shared)
    plan = propose_source_atomic_plan(validate_requirement_environment(env))
    before = deepcopy(env)
    result = compile_semantic_action_plan(plan, env)
    assert env == before
    keys = {o['output_ref']:o['key_ref'] for s in plan['steps'] for o in s['operations'] if o['kind'] == 'sign_registered'}
    assert keys['alice_signature'] == 'AliceAuthenticationSigningPrivateKey'
    assert keys['second_signature'] == ('AliceAuthenticationSigningPrivateKey' if shared else 'SecondAuthenticationSigningPrivateKey')
    assert result['compiled_protocol']['local_derivability']['passed']


def test_real_search_entry_uses_explicit_key_despite_unrelated_pair():
    env, _ = explicit_key_with_unrelated_pair()
    before = deepcopy(env)
    result = synthesize_signature_operator_graph(env, max_candidates=1)
    assert result['supported'], result
    assert env == before
    plan = result['semantic_action_plan']
    assert {o['key_ref'] for s in plan['steps'] for o in s['operations'] if o['kind'] == 'sign_registered'} == {'alice_sk'}
    assert result['proof_authority'] == 'none'
    assert compile_semantic_action_plan(plan, env)['compiled_protocol']['local_derivability']['passed']


def test_signature_key_choice_survives_declaration_order_and_internal_renaming():
    env, _ = explicit_key_with_unrelated_pair()
    first = propose_source_atomic_plan(validate_requirement_environment(env))
    renaming={'alice_sk':'ChosenPrivate','alice_pk':'ChosenPublic','other_sk':'UnrelatedPrivate','other_pk':'UnrelatedPublic'}
    def rename(value):
        if isinstance(value,dict):return {renaming.get(k,k):rename(v) for k,v in value.items()}
        if isinstance(value,list):return [rename(v) for v in value]
        return renaming.get(value,value) if isinstance(value,str) else value
    changed=rename(env); changed['keys'].reverse()
    second = propose_source_atomic_plan(validate_requirement_environment(changed))
    assert rename(first)==second
    assert compile_semantic_action_plan(second,changed)['compiled_protocol']['local_derivability']['passed']


@pytest.mark.parametrize('mutation', ['unknown_identity', 'wrong_owner', 'ambiguous', 'wrong_pair'])
def test_invalid_key_declarations_do_not_become_plannable(mutation):
    env, _ = explicit_key_with_unrelated_pair()
    if mutation == 'unknown_identity': env['values'][4]['type']['key_ref'] = 'missing'
    elif mutation == 'wrong_owner': env['keys'][0]['owner'] = 'Bob'
    elif mutation == 'ambiguous': env['values'][4]['type'].pop('key_ref')
    else: env['keys'][1]['paired_with'] = 'other_pk'
    result = synthesize_signature_operator_graph(env, max_candidates=1)
    assert result['supported'] is False and result['proof_authority'] == 'none'


@pytest.mark.parametrize('field', ['planning_policy', 'task_mode', 'source_mode', 'source_binding'])
def test_rehashed_policy_or_mode_changes_do_not_reuse_report(field):
    env, plan = public_input_cycle()
    projection = compile_semantic_action_plan(plan, env)
    report = _offline_check(env, plan, projection)
    assert report['passed'], report['diagnostics']
    # Actual JSON save/restore first; no Python-only tuple identity assumptions.
    env, plan, projection, report = json.loads(json.dumps([env, plan, projection, report]))
    if field == 'planning_policy':
        ir = projection['typed_action_ir']; ir['planning_policy_version'] = 'sylph-tr.action-planning/1.0'
        ir['typed_action_ir_sha256'] = canonical_sha256({k:v for k,v in ir.items() if k != 'typed_action_ir_sha256'})
    elif field == 'task_mode': projection['protocol_dsl']['task_mode'] = 'synthesize_new'
    elif field == 'source_mode': env['source_semantics']['task_mode'] = 'synthesize_new'
    else: next(m for m in env['messages'] if m['id'] == 'PublicBA')['receive_fields'] = ['alice_id']
    assert len(canonical_sha256(projection)) == 64
    with pytest.raises(ValueError): verify_report_binding(report, projection, env, plan)
    rechecked = _offline_check(env, plan, projection)
    assert rechecked['passed'] is False


def test_unchanged_restored_candidate_rechecks_without_acquiring_security_authority():
    env, plan = public_input_cycle()
    first = compile_semantic_action_plan(plan, env)
    report = _offline_check(env, plan, first)
    env, plan = json.loads(json.dumps([env, plan]))
    second = compile_semantic_action_plan(plan, env)
    assert canonical_sha256(first) == canonical_sha256(second)
    verify_report_binding(report, second, env, plan)
    assert report['protocol_security_proved'] is False and report['kernel_authority'] == 'test_double'
