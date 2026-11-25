"""Hand-authored current source models; not provider or fidelity evidence.

Each variant authors its source declarations once. Tests mutate the candidate
afterward without regenerating those declarations to bless a broken action.
"""
from current_requirements import current_import_fixture, source_atomic_groups, source_message_occurrences
from unit.test_semantic_action_plan import base_environment, base_plan


def signed_fixture():
    return current_import_fixture(base_environment(), 'Explicit development signed challenge model.'), base_plan()


def _declare(env, plan):
    source = env['source_semantics']
    source['behavior_constraints'] = [r for r in source['behavior_constraints'] if r['kind'] != 'message_occurrence'] + source_message_occurrences(env['messages'])
    source['atomic_groups'] = source_atomic_groups(plan)


def public_input_cycle():
    env, plan = signed_fixture()
    env['source_semantics']['task_mode'] = 'model_existing'
    env['messages'] += [
        dict(id='PublicAB', sender='Alice', receiver='Bob', fields=['alice_id'], receive_fields=['alice_id']),
        dict(id='PublicBA', sender='Bob', receiver='Alice', fields=['bob_id'], receive_fields=['bob_id'])]
    plan['steps'] += [
        dict(step_id='AlicePublic', role='Alice', operations=[
            dict(kind='receive_message', message_id='PublicBA'), dict(kind='send_message', message_id='PublicAB'), dict(kind='terminate')]),
        dict(step_id='BobPublic', role='Bob', operations=[
            dict(kind='receive_message', message_id='PublicAB'), dict(kind='send_message', message_id='PublicBA'), dict(kind='terminate')])]
    _declare(env, plan)
    return env, plan


def late_running():
    env, plan = signed_fixture()
    env['source_semantics']['task_mode'] = 'model_existing'
    env['states'].append(dict(id='AlicePending', owner='Alice', access_roles=['Alice'], persistent=False,
                             initial=False, fields=['challenge', 'auth_transcript']))
    env['values'].append(dict(id='receipt_nonce', type={'kind':'Challenge'}, creator='Bob', public=False, source='fresh'))
    env['messages'].append(dict(id='Receipt', sender='Bob', receiver='Alice', fields=['receipt_nonce'], receive_fields=['receipt_nonce']))
    plan['steps'][1]['operations'] = [op for op in plan['steps'][1]['operations'] if op['kind'] != 'emit_running'] + [dict(kind='create_state', state_id='AlicePending')]
    plan['steps'][2]['operations'][-1:-1] = [dict(kind='fresh_value', value_ref='receipt_nonce'), dict(kind='send_message', message_id='Receipt')]
    plan['steps'].append(dict(step_id='AliceLateRunning', role='Alice', operations=[
        dict(kind='receive_message', message_id='Receipt'), dict(kind='consume_state', state_id='AlicePending'),
        dict(kind='emit_running', event_id='AliceRunning'), dict(kind='terminate')]))
    _declare(env, plan)
    return env, plan


def explicit_key_with_unrelated_pair():
    env, plan = signed_fixture()
    env['values'][4]['type']['key_ref'] = 'alice_sk'
    env['keys'][1]['paired_with'] = 'alice_sk'
    env['keys'] += [
        dict(id='other_sk', kind='signing_private', owner='Alice', owners=[], trust_source='initial', initialization='repeatable'),
        dict(id='other_pk', kind='verification_public', owner='Alice', owners=[], trust_source='registered', paired_with='other_sk')]
    return env, plan
