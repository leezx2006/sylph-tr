"""Finite source occurrences and value-carrying acceptance guards.

This checks source operations, not planner-supplied audits. A declaration names
one static occurrence, not a guarantee that the network delivers it or that its
rule executes. Optional/conditional paths keep their operations in the model.
Only equality-guarded branches are supported; arbitrary failure/else paths are
retained by review and rejected rather than translated into success-only rules.
"""
from collections import Counter

from sylph_tr.requirements.source_semantics import fail


def validate_occurrences(constraints, messages):
    inventory = Counter()
    for identifier, row in constraints.items():
        path = 'behavior_constraints/' + identifier
        if row['kind'] == 'compare':
            target = row['acceptance_id']
            if target is not None and (constraints.get(target, {}).get('kind') != 'accept'
                    or constraints[target]['role'] != row['role']):
                fail('behavior_conflict', path, 'comparison must name an existing acceptance of the same role')
            message_id = row['input_message_id']
            if message_id is not None:
                message = messages.get(message_id, {})
                if (message.get('receiver') != row['role'] or
                        not {row['left_ref'], row['right_ref']} & set(message.get('receive_fields', []))):
                    fail('behavior_conflict', path, 'comparison input must name the actual received field and occurrence')
        if row['kind'] != 'message_occurrence':
            continue
        if row['direction'] == 'receive_message' and row['occurrence'] == 'conditional':
            fail('semantics_unsupported', path, 'receive-then-test branches require a separate observation/acceptance occurrence; only guarded sends are supported in this subset')
        inventory[row['message_id'], row['direction']] += 1
        if row['direction'] == 'send_message' and row['receive_fields']:
            fail('behavior_conflict', path, 'sender occurrences do not declare receiver-local bindings')
        if row['direction'] == 'receive_message' and len(row['receive_fields']) != len(messages[row['message_id']]['fields']):
            fail('behavior_conflict', path, 'one explicit receiver field per wire position required')
        guard = constraints.get(row['guard_id'], {})
        if row['occurrence'] == 'conditional':
            if guard.get('kind') != 'compare' or guard['role'] != row['role']:
                fail('behavior_conflict', path, 'conditional occurrence needs an explicit same-role comparison guard')
        elif row['guard_id'] is not None:
            fail('behavior_conflict', path, 'unconditional/optional occurrences cannot silently acquire a condition')
    if any(count != 1 for count in inventory.values()):
        fail('behavior_conflict', 'behavior_constraints', 'one declaration per message direction; repeated source messages need distinct occurrence IDs')
    if {mid for mid, _ in inventory} != set(messages):
        fail('message_coverage_unknown', 'behavior_constraints', 'every message needs explicit send/receive occurrence declarations; missing directions have no implicit behavior')
    if any((mid, 'send_message') not in inventory for mid, direction in inventory if direction == 'receive_message'):
        fail('semantics_unsupported', 'behavior_constraints', 'receive-only external interfaces need a separate input profile; the host cannot invent an honest send')


def check_occurrences_and_guards(steps, env):
    rows = env.normalized['source_semantics']['behavior_constraints']
    constraints = {r['constraint_id']: r for r in rows}
    declared = {(r['message_id'], r['direction']): r for r in rows if r['kind'] == 'message_occurrence'}
    actual = Counter((op['message_id'], op['kind']) for s in steps for op in s['operations']
                     if op['kind'] in {'send_message', 'receive_message'})
    if actual != Counter({selector: 1 for selector in declared}):
        fail('message_coverage', 'behavior_constraints',
             'actual message occurrence inventory differs from the source (omission, duplication or undeclared direction)')

    comparisons = [r for r in rows if r['kind'] == 'compare']
    secrets = env.normalized['source_semantics']['secrecy_contexts']
    for row in secrets:
        goal = next(g for g in env.normalized['security_goals'] if g['id']==row['goal_id'])
        event_id = goal.get('secret_event', row['goal_id'] + 'Secret')
        selector = {'fresh_value': 'value_ref', 'receive_message': 'message_id',
                    'decrypt_owned': 'output_ref', 'decrypt_shared': 'output_ref', 'derive_session_key': 'output_ref',
                    'consume_state': 'state_id', 'read_persistent_state': 'state_id'}
        triggers = [(i, j) for i, step in enumerate(steps) if step['role'] == row['observer_role']
                    for j, op in enumerate(step['operations'])
                    if op['kind'] == row['trigger_kind'] and op.get(selector.get(op['kind'])) == row['trigger_ref']]
        emissions = [(i, j) for i, step in enumerate(steps) for j, op in enumerate(step['operations'])
                     if op['kind'] == 'emit_secret' and op['event_id'] == event_id]
        if len(triggers) != 1 or len(emissions) != 1 or triggers[0][0] != emissions[0][0] or triggers[0][1] >= emissions[0][1]:
            fail('secrecy_observation_binding', 'security_intents/' + row['goal_id'],
                 'secrecy needs one trigger and one observation in the same atomic transition; moving to a later acceptance changes its condition')
    # Least fixed point: an invariant is earned from every producer, never
    # assumed from a cycle or inherited from the last scheduled producer.
    frames = {}
    producer_count = sum(op['kind'] == 'create_state' for step in steps for op in step['operations'])
    bound = (producer_count + 1) * (len(comparisons) + len(secrets) + len(env.messages) + 1) + 1
    for _ in range(bound):
        updated = _binding_pass(steps, env, frames, strict=False)
        if updated == frames:
            _binding_pass(steps, env, frames, strict=True)
            return
        frames = updated
    fail('semantics_unsupported', 'behavior_constraints', 'state binding invariants did not converge')


def _binding_pass(steps, env, incoming_frames, *, strict):
    """Must-origin/guard analysis. Each read instantiates fresh binding tokens.

    Facts may have arbitrarily many runtime instances. Static producer facts
    carry only evidence common to ALL creation sites. A successful guard is
    transported only when its complete operand tuple is in that same fact.
    """
    rows = env.normalized['source_semantics']['behavior_constraints']
    constraints = {r['constraint_id']: r for r in rows}
    declared = {(r['message_id'], r['direction']): r for r in rows if r['kind'] == 'message_occurrence'}
    comparisons = [r for r in rows if r['kind'] == 'compare']
    secrets = env.normalized['source_semantics']['secrecy_contexts']
    producers = {sid: [(si, oi) for si, step in enumerate(steps) for oi, op in enumerate(step['operations'])
                       if op['kind'] == 'create_state' and op['state_id'] == sid] for sid in env.states}
    frames = {}
    witnessed = set()
    for si, step in enumerate(steps):
        public = set(env.public_values)
        bindings = {ref: ('public', ref) for ref in public}
        bindings.update({ref: ('initial', si, ref) for ref in env.initial_values[step['role']] if ref not in public})
        origins, guards, observations = {}, {}, {}

        def observed_values(row):
            return tuple(bindings.get(ref) for ref in row['data_refs'])

        for row in secrets:
            if row['observer_role'] == step['role'] and row['trigger_kind'] == 'initial_value':
                initial = observed_values(row)
                if None not in initial:
                    observations[row['goal_id']] = initial

        def current(row):
            return tuple(bindings.get(row[key]) for key in ('left_ref', 'right_ref'))

        def available(identifier):
            pair = current(constraints[identifier])
            return None not in pair and guards.get(identifier) == pair

        for oi, op in enumerate(step['operations']):
            kind = op['kind']
            if kind in {'consume_state', 'read_persistent_state'}:
                state_id = op['state_id']; state = env.states[state_id]
                # Read tokens identify this occurrence, not a previous read or
                # the compiler's representative producer execution.
                for ref in state['fields']:
                    if ref not in public:
                        bindings[ref] = ('state_read', si, oi, ref)
                sites = producers[state_id]
                saved = [incoming_frames.get(site) for site in sites]
                if not state['initial'] and sites and all(frame is not None for frame in saved):
                    fields = set(state['fields']) | public
                    for ref in fields:
                        candidates = {frame[1].get(frame[0].get(ref)) for frame in saved}
                        if len(candidates) == 1 and None not in candidates:
                            origins[bindings[ref]] = next(iter(candidates))
                    for row in comparisons:
                        identifier = row['constraint_id']
                        refs = (row['left_ref'], row['right_ref'])
                        if (set(refs) <= fields and all(frame[2].get(identifier) ==
                                tuple(frame[0].get(ref) for ref in refs) and
                                None not in tuple(frame[0].get(ref) for ref in refs) for frame in saved)):
                            guards[identifier] = current(row)
                    for row in secrets:
                        if (set(row['data_refs']) <= fields and all(frame[3].get(row['goal_id']) ==
                                tuple(frame[0].get(ref) for ref in row['data_refs']) and
                                None not in tuple(frame[0].get(ref) for ref in row['data_refs']) for frame in saved)):
                            observations[row['goal_id']] = observed_values(row)
            elif kind == 'receive_message':
                for ref in env.messages[op['message_id']]['receive_fields']:
                    if ref not in public:
                        bindings[ref] = ('receive', si, oi, ref)
                    origins[bindings[ref]] = op['message_id']
            elif kind == 'fresh_value':
                bindings[op['value_ref']] = ('fresh', si, oi, op['value_ref'])
            elif 'output_ref' in op:
                bindings[op['output_ref']] = ('output', si, oi, op['output_ref'])

            for row in secrets:
                selector = {'fresh_value': 'value_ref', 'receive_message': 'message_id',
                            'decrypt_owned': 'output_ref', 'decrypt_shared': 'output_ref', 'derive_session_key': 'output_ref',
                            'consume_state': 'state_id', 'read_persistent_state': 'state_id'}
                if row['observer_role'] != step['role']:
                    continue
                if kind == row['trigger_kind'] and op.get(selector.get(kind)) == row['trigger_ref']:
                    values = observed_values(row)
                    if None not in values:
                        observations[row['goal_id']] = values

            if kind == 'compare_bound_field':
                for row in comparisons:
                    if (row['role'] != step['role'] or
                            {op['left_ref'], op['right_ref']} != {row['left_ref'], row['right_ref']}):
                        continue
                    pair = current(row)
                    if strict and None in pair:
                        fail('comparison_binding', 'behavior_constraints/' + row['constraint_id'], 'comparison operands have no actual local binding')
                    origin_ok = row['input_message_id'] is None or row['input_message_id'] in {origins.get(t) for t in pair}
                    if strict and not origin_ok:
                        fail('comparison_binding', 'behavior_constraints/' + row['constraint_id'], 'comparison used a different received occurrence')
                    if None not in pair and origin_ok:
                        guards[row['constraint_id']] = pair
                        witnessed.add(row['constraint_id'])
                    else:
                        guards.pop(row['constraint_id'], None)
            if kind == 'create_state':
                state = env.states[op['state_id']]
                fields = set(state['fields']) | public
                carried = {ref: token for ref, token in bindings.items() if ref in fields}
                frames[si, oi] = (carried,
                    {token: source for token, source in origins.items() if token in carried.values()},
                    {identifier: pair for identifier, pair in guards.items()
                     if {constraints[identifier]['left_ref'], constraints[identifier]['right_ref']} <= fields and available(identifier)},
                    {row['goal_id']: observations[row['goal_id']] for row in secrets
                     if row['goal_id'] in observations and set(row['data_refs']) <= fields
                     and observations[row['goal_id']] == observed_values(row)})
            if strict and kind == 'emit_secret':
                for row in secrets:
                    goal = next(g for g in env.security_goals if g['id']==row['goal_id'])
                    if op['event_id'] == goal.get('secret_event',row['goal_id'] + 'Secret') and (
                            row['observer_role'] != step['role'] or None in observed_values(row)
                            or observations.get(row['goal_id']) != observed_values(row)):
                        fail('secrecy_observation_binding', 'security_intents/' + row['goal_id'],
                             'secret event moved from its source trigger or replaced the observed secret/session/data instances')
            if strict and kind == 'emit_commit':
                goals = {g['id'] for g in env.security_goals if g.get('commit_event') == op['event_id']}
                acceptances = {r['constraint_id'] for r in rows if r['kind'] == 'accept' and r['goal_id'] in goals}
                if env.normalized['source_semantics'].get('task_mode') == 'model_existing':
                    local_pairs = [{o['left_ref'], o['right_ref']} for o in step['operations'] if o['kind'] == 'compare_bound_field']
                    for row in comparisons:
                        if row['role'] == step['role'] and row['acceptance_id'] not in acceptances and (
                                available(row['constraint_id']) or {row['left_ref'], row['right_ref']} in local_pairs):
                            fail('behavior_conflict', 'behavior_constraints/' + row['constraint_id'],
                                 'an unrelated comparison cannot strengthen this source acceptance, including checks later in the same atomic rule')
                for row in comparisons:
                    if row['acceptance_id'] in acceptances and not available(row['constraint_id']):
                        fail('comparison_not_on_acceptance_path', 'behavior_constraints/' + row['constraint_id'],
                             'acceptance lacks its declared comparison on the same input instances through an actual value-carrying continuation; '
                             + 'required role=' + row['role'] + ', operands=' + row['left_ref'] + ',' + row['right_ref']
                             + ', input=' + str(row['input_message_id']) + ', acceptance=' + str(row['acceptance_id']))
            if kind in {'send_message', 'receive_message'}:
                row = declared[op['message_id'], kind]
                if row['role'] != step['role']:
                    fail('message_coverage', 'behavior_constraints/' + row['constraint_id'], 'message direction/role differs')
                if strict and row['occurrence'] == 'conditional' and not available(row['guard_id']):
                    fail('message_guard', 'behavior_constraints/' + row['constraint_id'], 'conditional message lacks its source guard on the same input instances')
    if strict and witnessed != {r['constraint_id'] for r in comparisons}:
        fail('behavior_conflict', 'behavior_constraints', 'candidate omitted a source comparison')
    return frames
