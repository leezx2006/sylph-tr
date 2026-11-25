"""Adversarial source/actual-model checks; no model or prover substitutes."""
from copy import deepcopy

import pytest

from current_requirements import current_import_fixture, source_message_occurrences
from unit.test_semantic_action_plan import base_environment, base_plan
from unit.test_canonical_kernel_bridge import rebind_source_metadata
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
from sylph_tr.requirements.semantic_action_environment import validate_canonical_requirement_environment
from sylph_tr.requirements.source_semantics import check_source_behavior
from sylph_tr.verification.canonical_source_obligations import check_source_obligations, BridgeRejected


def fixture():
    env = current_import_fixture(base_environment(), 'Explicit signed challenge source.')
    return env, base_plan()


@pytest.mark.parametrize('direction', ['send_message', 'receive_message'])
def test_a_declared_message_occurrence_cannot_disappear(direction):
    env, actions = fixture()
    # Removing an existing send may also break derivability. A separate public
    # occurrence isolates source completeness from those unrelated checks.
    env['messages'].append(dict(id='PublicNotice', sender='Alice', receiver='Bob', fields=['alice_id'], receive_fields=['alice_id']))
    rows = source_message_occurrences(env['messages'][-1:])
    env['source_semantics']['behavior_constraints'].extend(rows)
    other = 'receive_message' if direction == 'send_message' else 'send_message'
    actions['steps'].append(dict(step_id='OtherNoticeEnd', role='Bob' if other == 'receive_message' else 'Alice',
        operations=[dict(kind=other, message_id='PublicNotice'), dict(kind='terminate')]))
    from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
    with pytest.raises(SemanticActionError, match='requirement_plan.message_coverage'):
        check_source_behavior(actions['steps'], validate_requirement_environment(env))


def test_same_message_cannot_be_sent_twice_to_satisfy_coverage():
    env, actions = fixture()
    actions['steps'].append(dict(step_id='ReplayPublicSourceSend', role='Alice', operations=[
        dict(kind='send_message', message_id='ChallengeMessage'), dict(kind='terminate')]))
    # Inspect the source gate directly, to isolate inventory checking from the
    # earlier sender/scope checks which also reject this malformed candidate.
    from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
    with pytest.raises(SemanticActionError, match='message_coverage'):
        check_source_behavior(actions['steps'], validate_requirement_environment(env))


def test_independent_source_gate_rejects_omission_even_when_all_hashes_are_rebound():
    env, actions = fixture()
    projection = compile_semantic_action_plan(actions, env)
    env['messages'].append(dict(id='ExtraSourceDelivery', sender='Alice', receiver='Bob', fields=['alice_id'], receive_fields=['alice_id']))
    env['source_semantics']['behavior_constraints'].extend(source_message_occurrences(env['messages'][-1:]))
    rebind_source_metadata(env, actions, projection)
    with pytest.raises(BridgeRejected, match='actual source actions omit'):
        check_source_obligations(projection, env, actions)


def test_independent_source_gate_rejects_a_comparison_moved_to_an_unrelated_rule():
    env, actions = fixture()
    env['source_semantics']['behavior_constraints'].append(dict(constraint_id='DeclaredAcceptanceCheck', kind='compare',
        role='Bob', left_ref='alice_id', right_ref='bob_id', acceptance_id='BobAcceptance', input_message_id=None))
    comparison = dict(kind='compare_bound_field', left_ref='alice_id', right_ref='bob_id')
    actions['steps'][-1]['operations'].insert(-2, comparison)
    env['source_semantics']['atomic_groups'][-1]['operations'].append(dict(kind='compare_bound_field',ref='DeclaredAcceptanceCheck'))
    projection = compile_semantic_action_plan(actions, env)
    # This tests faithful rule correspondence, not executability of this public
    # equality or a cryptographic security claim.
    check_source_obligations(projection, env, actions)
    broken = deepcopy(actions)
    broken['steps'][-1]['operations'].remove(comparison)
    broken['steps'].append(dict(step_id='DetachedComparison', role='Bob', operations=[comparison, dict(kind='terminate')]))
    weak = deepcopy(env); weak.pop('source_semantics')
    candidate = compile_semantic_action_plan(broken, weak)
    rebind_source_metadata(env, broken, candidate)
    with pytest.raises(BridgeRejected, match='acceptance lacks its source comparison'):
        check_source_obligations(candidate, env, broken)


def test_existing_plaintext_leak_is_preserved_and_cannot_be_omitted():
    from integration.test_frozen_document_model_workflow import frozen_payload
    payload = frozen_payload()
    env, actions = payload['requirement_environment'], payload['fixed_semantic_action_plan']
    env['messages'].append(dict(id='PlaintextLeak', sender='Alice', receiver='Bob', fields=['secret'], receive_fields=[]))
    env['source_semantics']['behavior_constraints'].extend(r for r in source_message_occurrences(env['messages'][-1:])
                                                           if r['direction'] == 'send_message')
    env['states'].append(dict(id='LeakContinuation', owner='Alice', access_roles=['Alice'],
                             persistent=False, initial=False, fields=['secret']))
    actions['steps'][0]['operations'].append(dict(kind='create_state', state_id='LeakContinuation'))
    actions['steps'].insert(1, dict(step_id='SourcePlaintextLeak', role='Alice', operations=[
        dict(kind='consume_state', state_id='LeakContinuation'), dict(kind='send_message', message_id='PlaintextLeak'),
        dict(kind='terminate')]))
    from current_requirements import source_atomic_groups
    env['source_semantics']['atomic_groups']=source_atomic_groups(actions)
    faithful = compile_semantic_action_plan(actions, env)
    rule = next(r for r in faithful['compiled_protocol']['codegen_units'] if r.get('name') == 'Step_SourcePlaintextLeak')
    assert any(f['name'] == 'Out' and f['arguments'] == ['secret'] for f in rule['conclusions'])
    assert not any(op['kind'].startswith('verify_') for step in faithful['typed_action_ir']['transitions'] for op in step['operations'])
    repaired = deepcopy(actions)
    repaired['steps'][1]['operations'].pop(1)
    with pytest.raises(SemanticActionError, match='message_coverage'):
        compile_semantic_action_plan(repaired, env)


def comparison_fixture():
    env, actions = fixture()
    env['values'].append(dict(id='received_challenge', type={'kind': 'Challenge'}, creator='Alice', public=False))
    env['roles'][0]['initial_values'] = ['received_challenge']
    env['messages'][1]['fields'].append('received_challenge')
    env['messages'][1]['receive_fields'].append('received_challenge')
    next(r for r in env['source_semantics']['behavior_constraints'] if r.get('message_id') == 'AuthenticationMessage'
         and r.get('direction') == 'receive_message')['receive_fields'].append('received_challenge')
    env['source_semantics']['behavior_constraints'].append(dict(constraint_id='CheckSessionEcho', kind='compare', role='Bob',
        left_ref='challenge', right_ref='received_challenge', acceptance_id='BobAcceptance', input_message_id='AuthenticationMessage'))
    actions['steps'][-1]['operations'].insert(-2, dict(kind='compare_bound_field', left_ref='challenge', right_ref='received_challenge'))
    env['source_semantics']['atomic_groups'][-1]['operations'].append(dict(kind='compare_bound_field',ref='CheckSessionEcho'))
    return env, actions


def test_comparison_is_an_actual_equality_on_the_accepting_rule():
    env, actions = comparison_fixture()
    result = compile_semantic_action_plan(actions, env)
    rule = next(r for r in result['compiled_protocol']['codegen_units'] if r.get('name') == 'Step_BobAccept')
    assert any(a['name'] == 'Eq' and a['arguments'] == ['challenge', 'received_challenge'] for a in rule['actions'])


def test_comparison_on_a_different_path_does_not_guard_acceptance():
    env, actions = comparison_fixture()
    valid = compile_semantic_action_plan(actions, env)
    steps = deepcopy(valid['typed_action_ir']['transitions'])
    comparison = next(op for op in steps[-1]['operations'] if op['kind'] == 'compare_bound_field')
    steps[-1]['operations'].remove(comparison)
    steps.append(dict(step_id='UnrelatedCheck', role='Bob', operations=[comparison]))
    from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
    with pytest.raises(SemanticActionError, match='comparison_not_on_acceptance_path'):
        check_source_behavior(steps, validate_requirement_environment(env))


def test_existing_acceptance_cannot_gain_an_unrelated_declared_comparison():
    env, actions = comparison_fixture()
    env['source_semantics']['task_mode'] = 'model_existing'
    next(r for r in env['source_semantics']['behavior_constraints'] if r['kind'] == 'compare')['acceptance_id'] = None
    with pytest.raises(SemanticActionError, match='unrelated comparison cannot strengthen'):
        compile_semantic_action_plan(actions, env)


@pytest.mark.parametrize('carry_echo', [True, False])
def test_comparison_can_precede_acceptance_through_a_real_linear_frame(carry_echo):
    env, actions = comparison_fixture()
    fields = ['challenge', 'received_challenge', 'alice_signature']
    env['states'].append(dict(id='CheckedEcho', owner='Bob', access_roles=['Bob'], persistent=False, initial=False, fields=fields))
    bob = actions['steps'].pop(); ops = bob['operations']
    compare = next(op for op in ops if op['kind'] == 'compare_bound_field')
    actions['steps'].extend([
        dict(step_id='BobCheck', role='Bob', operations=ops[:2] + [compare, dict(kind='create_state', state_id='CheckedEcho')]),
        dict(step_id='BobAccept', role='Bob', operations=[dict(kind='consume_state', state_id='CheckedEcho')] +
             [op for op in ops[2:] if op['kind'] != 'compare_bound_field']),
    ])
    from current_requirements import source_atomic_groups
    env['source_semantics']['atomic_groups'] = source_atomic_groups(actions,[r for r in env['source_semantics']['behavior_constraints'] if r['kind']=='compare'])
    result = compile_semantic_action_plan(actions, env)
    assert any(r.get('name') == 'Step_BobCheck' for r in result['compiled_protocol']['codegen_units'])
    if not carry_echo:
        # Keep candidate order unchanged; only remove the value-carrying link.
        env['states'][-1]['fields'].remove('received_challenge')
        from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
        with pytest.raises(SemanticActionError, match='comparison_not_on_acceptance_path'):
            check_source_behavior(result['typed_action_ir']['transitions'], validate_requirement_environment(env))


@pytest.mark.parametrize('kind', ['optional', 'conditional'])
def test_branch_message_is_retained_and_has_separate_strict_profile_boundary(kind):
    env, actions = comparison_fixture()
    target = next(r for r in env['source_semantics']['behavior_constraints']
                  if r.get('message_id') == 'AuthenticationMessage' and r.get('direction') == 'send_message')
    if kind == 'conditional':
        # A sender-local explicit public equality; no inferred identity check.
        env['source_semantics']['behavior_constraints'].append(dict(constraint_id='AliceGuard', kind='compare', role='Alice',
            left_ref='alice_id', right_ref='bob_id', acceptance_id=None, input_message_id=None))
        target.update(occurrence=kind, guard_id='AliceGuard')
        actions['steps'][1]['operations'].insert(-1, dict(kind='compare_bound_field', left_ref='alice_id', right_ref='bob_id'))
        env['source_semantics']['atomic_groups'][1]['operations'].append(dict(kind='compare_bound_field',ref='AliceGuard'))
    else:
        target.update(occurrence=kind)
    result = compile_semantic_action_plan(actions, env)
    assert any(op.get('message_id') == 'AuthenticationMessage' and op['kind'] == 'send_message'
               for step in result['typed_action_ir']['transitions'] for op in step['operations'])
    # Extended initial inputs already make this fragment unsupported; inspect
    # the supported signature baseline separately for optional branch policy.
    plain, plan = fixture()
    next(r for r in plain['source_semantics']['behavior_constraints'] if r['kind'] == 'message_occurrence')['occurrence'] = 'optional'
    projection = compile_semantic_action_plan(plan, plain)
    with pytest.raises(BridgeRejected, match='optional/conditional occurrences'):
        check_source_obligations(projection, plain, plan)


def test_old_semantics_do_not_acquire_new_confirmation_by_normalization():
    env, _ = fixture()
    old = deepcopy(env)
    old['source_semantics']['schema_version'] = 'sylph-tr.source-semantics/1.0'
    old['source_semantics']['behavior_constraints'] = old['source_semantics']['behavior_constraints'][:1]
    original = deepcopy(old)
    with pytest.raises(SemanticActionError, match='explicit_semantics_required'):
        validate_canonical_requirement_environment(old, source_text='Explicit signed challenge source.')
    assert old == original


def test_current_version_without_value_origin_is_still_unreviewed():
    env, _ = fixture()
    next(v for v in env['values'] if v['id'] == 'challenge').pop('source')
    original = deepcopy(env)
    with pytest.raises(SemanticActionError, match='values.*source'):
        validate_canonical_requirement_environment(env, source_text='Explicit signed challenge source.')
    assert env == original
