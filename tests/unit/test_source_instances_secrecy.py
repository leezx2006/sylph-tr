"""Inspect actual initialization rules and independently chosen goal subjects."""
from copy import deepcopy

import pytest

from current_requirements import current_import_fixture, source_message_occurrences
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan
from unit.test_source_semantics import mac_requirements, mac_actions
from unit.test_semantic_action_plan import base_environment, base_plan, dh_secret_fixture
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan


def env_for(plan):
    return elaborate_requirement_semantic_plan(plan, source_text='Explicit source policies and secrecy observations.')['requirement_environment']


@pytest.mark.parametrize('policy,scope', [('at_most_once', 'global'), ('repeatable', 'transition')])
def test_shared_instance_policy_reaches_the_actual_tamarin_rules(policy, scope):
    source = mac_requirements()
    source['shared_keys'][0].update(initialization=policy, instance_scope=scope)
    result = compile_semantic_action_plan(mac_actions(source), env_for(source))
    units = result['compiled_protocol']['codegen_units']
    setup = next(r for r in units if r.get('name') == 'SetupShared_K1')
    assert setup['premises'][0]['name'] == 'Fr'
    restriction = next((r for r in units if r.get('name') == 'UniqueRegistration_K1'), None)
    assert (restriction is not None) == (policy == 'at_most_once')
    if restriction:
        formula = restriction['formula']['body']
        assert formula['right'] == {'kind': 'equality', 'left': '#i', 'right': '#j', 'operator': '='}
        assert all(e['fact']['name'] == 'Registered_K1' for e in formula['left']['operands'])
    # Both MAC operations select the same fact namespace; source-global policy
    # constrains its actual instances, instead of assuming owner equality.
    for name in ('Step_AliceResponse', 'Step_BobAccept'):
        rule = next(r for r in units if r.get('name') == name)
        assert any(p['name'] == 'Shared_K1' and p['arguments'][-1] == 'key_K1' for p in rule['premises'])


def test_unknown_or_session_key_scope_is_not_filled_with_a_global_assumption():
    source = mac_requirements(); original = deepcopy(source)
    source['shared_keys'][0].pop('initialization')
    with pytest.raises(SemanticActionError): env_for(source)
    source = original; source['shared_keys'][0]['instance_scope'] = 'session'
    with pytest.raises(SemanticActionError, match='semantics_unsupported'): env_for(source)


@pytest.mark.parametrize('policy', ['repeatable', 'at_most_once'])
def test_initial_linear_state_reset_policy_is_not_inferred_from_linearity(policy):
    env = current_import_fixture(base_environment(), 'Source initial challenge, with explicit reset policy.')
    env['values'][2].update(creator=None, public=True, source='public')
    state = env['states'][0]; state.update(initial=True, initialization=policy, initialization_scope='global', session_ref=None)
    actions = base_plan(); actions['steps'][0]['operations'] = [dict(kind='send_message', message_id='ChallengeMessage')]
    from current_requirements import source_atomic_groups
    env['source_semantics']['atomic_groups'] = source_atomic_groups(actions)
    result = compile_semantic_action_plan(actions, env)
    units = result['compiled_protocol']['codegen_units']
    setup = next(r for r in units if r.get('name') == 'SetupState_PendingChallenge')
    assert setup['premises'] == [] and not setup['conclusions'][0]['persistent']
    assert any(r.get('name') == 'UniqueInitialization_PendingChallenge' for r in units) == (policy == 'at_most_once')
    assert result['typed_action_ir']['state_lifecycle']['PendingChallenge']['runtime_replenishable'] == (policy == 'repeatable')


@pytest.mark.parametrize('missing', ['initialization_scope', 'session_ref'])
def test_initial_state_has_no_implicit_global_or_session_scope(missing):
    env = current_import_fixture(base_environment(), 'Explicit initial state scope.')
    env['states'][0].update(initial=True, initialization='at_most_once', initialization_scope='global', session_ref=None)
    env['states'][0].pop(missing)
    before = deepcopy(env)
    with pytest.raises(SemanticActionError, match='state_initialization_unknown'):
        compile_semantic_action_plan(base_plan(), env)
    assert env == before


def test_session_initializer_is_not_lowered_as_a_global_once_assumption():
    env = current_import_fixture(base_environment(), 'One initializer per session, not one globally.')
    env['states'][0].update(initial=True, initialization='at_most_once', initialization_scope='session', session_ref='challenge')
    before = deepcopy(env)
    with pytest.raises(SemanticActionError, match='semantics_unsupported'):
        compile_semantic_action_plan(base_plan(), env)
    assert env == before


def secrecy_fixture():
    source = signed_challenge_requirement_plan()
    source['security_intents'].append(dict(goal_id='ChallengeSecrecy', kind='secrecy', secret_ref='challenge',
        observer_role='Bob', scope='session', session_ref='challenge', trigger_kind='fresh_value',
        trigger_ref='challenge', data_refs=['challenge'], compromise_exceptions=[]))
    actions = base_plan()
    for step in actions['steps']:
        for op in step['operations']:
            if op.get('key_ref') == 'alice_sk': op['key_ref'] = 'AliceAuthenticationSigningPrivateKey'
            if op.get('key_ref') == 'alice_pk': op['key_ref'] = 'AliceAuthenticationVerificationKey'
            if op.get('event_id') == 'AliceRunning': op['event_id'] = 'InjectiveAgreementRunning'
            if op.get('event_id') == 'BobCommit': op['event_id'] = 'InjectiveAgreementCommit'
    actions['steps'][0]['operations'].insert(1, dict(kind='emit_secret', event_id='ChallengeSecrecySecret'))
    from current_requirements import source_atomic_groups
    source['atomic_groups'] = source_atomic_groups(actions)
    return source, actions


def test_secrecy_goal_fixes_observer_scope_and_trigger_in_actual_model():
    source, actions = secrecy_fixture(); env = env_for(source)
    result = compile_semantic_action_plan(actions, env)
    events = [r for r in env['events'] if r['kind'] == 'secret']
    assert events[0]['emitter_roles'] == ['Bob']
    rule = next(r for r in result['compiled_protocol']['codegen_units'] if r.get('name') == 'Step_BobChallenge')
    assert any(a['name'] == 'Event_ChallengeSecrecySecret' and a['arguments'] == ['~challenge'] for a in rule['actions'])
    assert env['source_semantics']['secrecy_contexts'][0]['session_ref'] == 'challenge'


def test_same_ref_observed_in_a_different_rule_does_not_redefine_secrecy_goal():
    source, actions = secrecy_fixture(); env = env_for(source)
    event = actions['steps'][0]['operations'].pop(1)
    actions['steps'][1]['operations'].insert(1, event)
    with pytest.raises(SemanticActionError, match='event.wrong_emitter_role'):
        compile_semantic_action_plan(actions, env)


def test_later_same_role_acceptance_cannot_replace_generation_time_secrecy():
    source, actions = secrecy_fixture(); env = env_for(source)
    event = actions['steps'][0]['operations'].pop(1)
    actions['steps'][-1]['operations'].insert(-2, event)
    # Even the original value carried by a legitimate linear continuation
    # cannot justify changing the condition from generation to acceptance.
    with pytest.raises(SemanticActionError, match='secrecy_observation_binding'):
        compile_semantic_action_plan(actions, env)


@pytest.mark.parametrize('field', ['observer_role', 'scope', 'session_ref', 'trigger_kind', 'data_refs', 'compromise_exceptions'])
def test_missing_secrecy_context_never_acquires_defaults(field):
    source, _ = secrecy_fixture(); source['security_intents'][-1].pop(field)
    with pytest.raises(SemanticActionError, match='goal_context_unknown'): env_for(source)


def test_existing_unauthenticated_dh_is_not_repaired_to_authenticated_dh():
    env, actions = dh_secret_fixture(authenticate_peer_share=False)
    # This authored import chooses both roles' derived-key observations. It
    # deliberately keeps the unsafe protocol and requests analysis, not proof.
    event = next(e for e in env['events'] if e['kind'] == 'secret')
    event.update(id='SessionSecrecySecret', emitter_roles=['Alice'])
    next(o for o in actions['steps'][-1]['operations'] if o['kind'] == 'emit_secret')['event_id'] = 'SessionSecrecySecret'
    for message in env['messages']:
        message['receive_fields'] = list(message['fields'])
    env['source_semantics'] = dict(schema_version='sylph-tr.source-semantics/2.0',
        task_mode='model_existing', goal_contexts=[], behavior_constraints=source_message_occurrences(env['messages']),
        secrecy_contexts=[dict(goal_id='SessionSecrecy', observer_role='Alice', scope='global', session_ref=None,
            trigger_kind='derive_session_key', trigger_ref='session_key', data_refs=['session_key'], compromise_exceptions=[])])
    result = compile_semantic_action_plan(actions, env)
    assert any(op['kind'] == 'emit_secret' for t in result['typed_action_ir']['transitions'] for op in t['operations'])
    assert not any(op['kind'].startswith('verify_') for t in result['typed_action_ir']['transitions'] for op in t['operations'])
    env['source_semantics']['task_mode'] = 'synthesize_new'
    with pytest.raises(SemanticActionError, match='secret_without_authenticated_peer_share'):
        compile_semantic_action_plan(actions, env)
