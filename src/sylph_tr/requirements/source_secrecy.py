"""Independent secrecy subjects and bounded observation selectors."""
from sylph_tr.requirements.source_semantics import fail


CONTEXT_FIELDS = {'goal_id', 'observer_role', 'scope', 'session_ref', 'trigger_kind',
                  'trigger_ref', 'data_refs', 'compromise_exceptions'}


def validate_secrecy_contexts(rows, env):
    goals = {g['id']: g for g in env['security_goals'] if g['kind'] == 'secrecy'}
    values = {v['id']: v for v in env['values']}
    messages = {m['id']: m for m in env['messages']}
    states = {s['id']: s for s in env['states']}
    roles = {r['id']: r for r in env['roles']}
    seen = set()
    for row in rows:
        if (not isinstance(row, dict) or set(row) != CONTEXT_FIELDS
                or any(not isinstance(row[k], str) for k in ('goal_id', 'observer_role', 'scope', 'trigger_kind', 'trigger_ref'))
                or row['session_ref'] is not None and not isinstance(row['session_ref'], str)
                or row.get('goal_id') not in goals or row['goal_id'] in seen):
            fail('goal_context_unknown', 'security_intents', 'one complete context per secrecy goal required')
        goal = goals[row['goal_id']]; path = 'security_intents/' + row['goal_id']; secret = goal['secret_ref']
        seen.add(row['goal_id'])
        if row['observer_role'] not in roles or row['scope'] not in {'global', 'session'}:
            fail('goal_context_conflict', path, 'secrecy observer/scope must be explicit')
        data = row['data_refs']
        if (not isinstance(data, list) or not data or any(not isinstance(r, str) or r not in values for r in data)
                or len(set(data)) != len(data) or secret not in data):
            fail('goal_context_conflict', path, 'observation must carry the secret and all explicit corresponding data')
        # A share is an explicit observation argument, not proof of a unique
        # session or of authenticated DH. Its actual derivation is checked later.
        if row['scope'] == 'global' and row['session_ref'] is not None or row['scope'] == 'session' and (
                row['session_ref'] not in data or values[row['session_ref']]['type']['kind'] not in {'Nonce', 'Challenge', 'SessionId', 'DhShare'}):
            fail('goal_context_conflict', path, 'session observation needs its explicit session value; global scope must explicitly use null')
        if row['compromise_exceptions'] != []:
            fail('semantics_unsupported', path, 'per-secrecy compromise exception formulas need a separate checked profile; no exception is inferred from reveal timing')
        trigger, ref = row['trigger_kind'], row['trigger_ref']
        if trigger == 'initial_value':
            fail('semantics_unsupported', path, 'a bare initial value cannot anchor one observation point; source receive/state/derivation occurrences are needed')
        if trigger in {'fresh_value', 'decrypt_owned', 'decrypt_shared', 'derive_session_key', 'initial_value'}:
            valid = ref == secret
            if trigger == 'fresh_value': valid &= values[secret]['creator'] == row['observer_role'] and values[secret]['type']['kind'] in {'Nonce', 'Challenge', 'SessionId'}
            if trigger == 'initial_value': valid &= secret in roles[row['observer_role']]['initial_values']
        elif trigger == 'receive_message':
            message = messages.get(ref, {})
            valid = message.get('receiver') == row['observer_role'] and secret in message.get('receive_fields', [])
        elif trigger in {'consume_state', 'read_persistent_state'}:
            state = states.get(ref, {})
            valid = row['observer_role'] in state.get('access_roles', []) and secret in state.get('fields', [])
        else:
            valid = False
        event = next((e for e in env['events'] if e['id'] == goal.get('secret_event',row['goal_id'] + 'Secret')), {})
        if not valid or event.get('emitter_roles') != [row['observer_role']] or event.get('arguments') != data:
            fail('goal_context_conflict', path, 'trigger/event differs from independent secrecy observation context')
    if seen != set(goals):
        fail('goal_context_unknown', 'security_intents', 'every secrecy goal needs an independent complete context')
