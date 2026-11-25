"""Explicit key, goal and finite behaviour contracts, without NLP authority.

The source plan declares these choices. Neither an action planner nor a selected
verification witness may supply missing goal participants or session scope.
Local ordering means source-operation precedence within one atomic transition;
state ordering additionally requires an actual noninitial linear state edge.
Failure branches remain unsupported. Explicit hash-derived MAC keys are local
values and never acquire a pre-shared registration rule.
"""
from copy import deepcopy
from graphlib import TopologicalSorter, CycleError
import re

from sylph_tr.domain.semantic_types import SemanticActionError

VERSION = 'sylph-tr.source-semantics/3.0'
PREVIOUS_VERSION = 'sylph-tr.source-semantics/2.0'
LEGACY_VERSION = 'sylph-tr.source-semantics/1.0'
AGREEMENT_KINDS = {'injective_agreement', 'noninjective_agreement', 'session_key_consistency'}
OP_REFS = {'send_message': 'message_id', 'receive_message': 'message_id',
           'create_state': 'state_id', 'consume_state': 'state_id',
           'verify_authentication': 'output_ref', 'accept': 'event_id'}


def fail(code, path, message):
    raise SemanticActionError('requirement_plan.' + code, path, message)


def validate_source_task_mode(source, task_mode):
    """Existing-protocol imports may not disable preservation by omission."""
    bound_mode = source.get('task_mode')
    if bound_mode != task_mode and (bound_mode is not None or task_mode == 'model_existing'):
        raise SemanticActionError('requirement.task_mode_binding', 'source_semantics.task_mode',
            'explicit matching task mode required for existing-protocol analysis; re-review missing or changed bindings')


def _object_schema(fields):
    return dict(type='object', additionalProperties=False, properties=fields, required=list(fields))


def declaration_schemas():
    """Closed shapes shared by extraction, partial review and import checks."""
    obj = _object_schema
    ident = {'type': 'string', 'pattern': '^[A-Za-z][A-Za-z0-9_]*$'}
    refs = {'type': 'array', 'items': ident, 'uniqueItems': True, 'minItems': 1}
    initial = obj(dict(key_id=ident, owners={**refs, 'minItems': 2, 'maxItems': 2},
                       kind={'const': 'initial'}, initialization={'type': 'string', 'enum': ['repeatable', 'at_most_once']},
                       instance_scope={'type': 'string', 'enum': ['global', 'transition', 'session']}))
    derived = obj(dict(key_id=ident, owners={**refs, 'minItems': 2, 'maxItems': 2},
                       kind={'const': 'derived'}, derivation_ref=ident))
    ordering = dict(constraint_id=ident, role=ident,
        first_kind={'type': 'string', 'enum': sorted(OP_REFS)}, first_ref=ident,
        then_kind={'type': 'string', 'enum': sorted(OP_REFS)}, then_ref=ident)
    local = obj(dict(ordering, kind={'const': 'local_order'}))
    causal = obj(dict(ordering, kind={'const': 'state_order'}, state_id=ident))
    accept = obj(dict(constraint_id=ident, kind={'const': 'accept'}, role=ident,
        goal_id=ident, state_id=ident, state_access={'type': 'string', 'enum': ['consume_state', 'read_persistent_state']},
        verified_refs=refs, condition={'const': 'all_verified'}))
    reject = obj(dict(constraint_id=ident, kind={'const': 'reject_on_failure'}, role=ident,
        authentication_id=ident))
    nullable = {'anyOf': [ident, {'type': 'null'}]}
    comparison = obj(dict(constraint_id=ident, kind={'const': 'compare'}, role=ident,
        left_ref=ident, right_ref=ident, acceptance_id=nullable, input_message_id=nullable))
    message = obj(dict(constraint_id=ident, kind={'const': 'message_occurrence'}, role=ident,
        message_id=ident, direction={'type': 'string', 'enum': ['send_message', 'receive_message']},
        occurrence={'type': 'string', 'enum': ['required', 'optional', 'conditional']}, guard_id=nullable,
        receive_fields={'type': 'array', 'items': ident, 'uniqueItems': True}))
    return {'shared_keys': {'type': 'array', 'items': {'anyOf': [initial, derived]}},
            'behavior_constraints': {'type': 'array', 'items': {'anyOf': [local, causal, accept, reject, comparison, message]}}}


def extend_plan_schema(schema):
    """Extend the single public requirement language, including partial views."""
    ident = {'type': 'string', 'pattern': '^[A-Za-z][A-Za-z0-9_]*$'}
    schema['properties'].update(declaration_schemas())
    schema['required'].extend(['shared_keys', 'behavior_constraints'])
    from sylph_tr.requirements.atomic_behavior import atomic_schema
    from sylph_tr.requirements.value_initialization import initialization_schema
    schema['properties']['atomic_groups'] = atomic_schema(ident)
    schema['required'].append('atomic_groups')
    schema['properties']['base_values']['items']['properties']['initialization'] = initialization_schema(ident)
    schema['properties']['states']['items']['properties']['initialization'] = {
        'type': 'string', 'enum': ['repeatable', 'at_most_once'],
        'description': 'Required for initial states: source-declared reset policy, never inferred from linearity.'}
    schema['properties']['states']['items']['properties'].update(
        initialization_scope={'type': 'string', 'enum': ['global', 'session']},
        session_ref={'anyOf': [ident, {'type': 'null'}]})
    mac = schema['properties']['authentications']['items']['anyOf'][1]
    for field in ('shared_key_id', 'verification_key_id'):
        mac['properties'][field] = {**ident, 'description': 'Explicit source key identity; never infer reuse or separation from the participants.'}
        mac['required'].append(field)
    aead = schema['properties']['authentications']['items']['anyOf'][2]
    for field in ('shared_key_id', 'verification_key_id'):
        aead['properties'][field] = deepcopy(mac['properties'][field])
        aead['required'].append(field)
    goal = schema['properties']['security_intents']['items']['anyOf'][2]
    from sylph_tr.requirements.authentication_exceptions import authentication_exception_schema
    goal['properties']['authentication_exceptions'] = authentication_exception_schema(ident)
    for field in ('claimant_role', 'verifier_role', 'session_ref', 'acceptance_id'):
        goal['properties'][field] = {**ident, 'description': 'Independent source goal context, not inferred from verified_ref.'}
        goal['required'].append(field)
    secrecy = schema['properties']['security_intents']['items']['anyOf'][1]
    secrecy_fields = dict(observer_role=ident, scope={'type': 'string', 'enum': ['global', 'session']},
        session_ref={'anyOf': [ident, {'type': 'null'}]},
        trigger_kind={'type': 'string', 'enum': ['fresh_value', 'receive_message', 'decrypt_owned', 'decrypt_shared', 'derive_session_key', 'consume_state', 'read_persistent_state', 'initial_value']},
        trigger_ref=ident, data_refs={'type': 'array', 'items': ident, 'minItems': 1, 'uniqueItems': True},
        compromise_exceptions={'type': 'array', 'items': ident})
    secrecy['properties'].update(secrecy_fields)
    secrecy['required'].extend(secrecy_fields)
    return schema


def declared_shared_keys(plan, role_set):
    keys, seen = [], set()
    if not isinstance(plan.get('shared_keys'), list):
        fail('source_semantics_unknown', 'shared_keys', 'explicit shared-key declarations are required')
    for i, row in enumerate(plan.get('shared_keys', [])):
        path = f'shared_keys/{i}'
        if not isinstance(row, dict) or set(row) != ({'key_id', 'owners', 'kind', 'derivation_ref'} if row.get('kind') == 'derived' else {'key_id', 'owners', 'kind', 'initialization', 'instance_scope'}):
            fail('shared_key_identity', path, 'closed shared-key declaration required')
        if (not isinstance(row.get('key_id'), str) or re.fullmatch('[A-Za-z][A-Za-z0-9_]*', row['key_id']) is None
                or not isinstance(row.get('owners'), list) or any(not isinstance(o, str) for o in row['owners'])):
            fail('shared_key_identity', path, 'explicit key identifier and declared owners required')
        key_id, owners = row['key_id'], row['owners']
        if key_id in seen or len(owners) != 2 or len(set(owners)) != 2 or not set(owners) <= role_set:
            fail('shared_key_identity', path, 'unique key identity and two distinct declared owners required')
        seen.add(key_id)
        if row.get('kind') == 'derived':
            ref=row['derivation_ref']
            if not isinstance(ref,str) or ref not in {h.get('output_ref') for h in plan.get('hash_bindings',[]) if isinstance(h,dict)}:
                fail('semantics_unsupported', path, 'derived MAC keys require an explicit hash binding output; no pre-shared fallback')
            keys.append(dict(id=key_id,kind='shared',owner=None,owners=sorted(owners),trust_source='derived',derivation_ref=ref))
            continue
        if row.get('kind')!='initial':fail('semantics_unsupported',path,'unsupported shared-key origin')
        if row['instance_scope'] == 'session':
            fail('semantics_unsupported', path, 'session-bound shared-key registration needs an instance-carrying key-state profile; it cannot be approximated by global registration')
        if (row['initialization'], row['instance_scope']) not in {('at_most_once', 'global'), ('repeatable', 'transition')}:
            fail('shared_key_identity', path, 'global fixed reuse needs explicit at_most_once registration; repeatable registration needs explicit per-transition selection')
        keys.append(dict(id=key_id, kind='shared', owner=None, owners=sorted(owners), trust_source='initial',
                         initialization=row['initialization'], instance_scope=row['instance_scope']))
    return keys


def build_source_semantics(plan, environment):
    contexts = [{key: deepcopy(row[key]) for key in
                 ('goal_id', 'claimant_role', 'verifier_role', 'session_ref', 'acceptance_id')}
                for row in plan['security_intents'] if row['kind'] in AGREEMENT_KINDS]
    for context, intent in zip(contexts, (r for r in plan['security_intents'] if r['kind'] in AGREEMENT_KINDS)):
        if 'authentication_exceptions' in intent:
            context['authentication_exceptions'] = deepcopy(intent['authentication_exceptions'])
        acceptance = next((r for r in plan['behavior_constraints'] if r.get('constraint_id') == intent['acceptance_id']), {})
        auths = environment.get('semantic_relations', {}).get('authentications', {})
        if any((auths.get(ref, {}).get('producer_role'), auths.get(ref, {}).get('verifier_role'))
               != (intent['claimant_role'], intent['verifier_role'])
               for ref in acceptance.get('verified_refs', [])):
            # The public source already declares this selected witness. Keep
            # it explicit when additional parties' checks join the condition;
            # extra checks never supply or overwrite the goal participants.
            context['subject_verified_ref'] = intent['verified_ref']
    secrecy = [{key: deepcopy(row[key]) for key in ('goal_id', 'observer_role', 'scope', 'session_ref',
                'trigger_kind', 'trigger_ref', 'data_refs', 'compromise_exceptions')}
               for row in plan['security_intents'] if row['kind'] == 'secrecy']
    result = dict(schema_version=VERSION, goal_contexts=contexts, secrecy_contexts=secrecy,
                  behavior_constraints=deepcopy(plan['behavior_constraints']))
    if plan['schema_version'] == 'sylph-tr.requirement-semantic-plan/2.0':
        result['schema_version'] = PREVIOUS_VERSION
    else:
        result['atomic_groups'] = deepcopy(plan['atomic_groups'])
    return validate_source_semantics(result, environment)


def validate_source_semantics(raw, env):
    """Recheck imports/recovery independently of the source-plan elaborator."""
    if (not isinstance(raw, dict) or not {'schema_version', 'goal_contexts', 'behavior_constraints'} <= set(raw)
            or set(raw) - {'schema_version', 'goal_contexts', 'secrecy_contexts', 'behavior_constraints', 'task_mode','atomic_groups'} or raw['schema_version'] not in {VERSION, PREVIOUS_VERSION, LEGACY_VERSION}
            or 'task_mode' in raw and raw['task_mode'] not in {'model_existing', 'synthesize_new'}):
        fail('source_semantics_unknown', 'source_semantics', 'explicit current source semantics required')
    # Reuse only the closed shape definitions; all semantic checks below run on
    # the received environment and never reconstruct an expected environment.
    from sylph_tr.domain.json_schema import validate_json_schema
    shape = declaration_schemas()['behavior_constraints']
    if raw['schema_version'] == LEGACY_VERSION:
        shape = deepcopy(shape)
        comparison = shape['items']['anyOf'][4]
        for field in ('acceptance_id', 'input_message_id'):
            comparison['properties'].pop(field); comparison['required'].remove(field)
    if not validate_json_schema(raw['behavior_constraints'], shape)['passed'] or not isinstance(raw['goal_contexts'], list):
        fail('source_semantics_unknown', 'source_semantics', 'malformed source behaviour or goal contexts')
    roles = {r['id'] for r in env['roles']}
    values = {r['id']: r for r in env['values']}
    states = {r['id']: r for r in env['states']}
    goals = {r['id']: r for r in env['security_goals']}
    events = {r['id']: r for r in env['events']}
    auths = env.get('semantic_relations', {}).get('authentications', {})
    messages = {r['id']: r for r in env['messages']}
    constraints, graph = {}, {}
    for row in raw['behavior_constraints']:
        key, kind = row['constraint_id'], row['kind']
        path = 'behavior_constraints/' + key
        if key in constraints or row['role'] not in roles:
            fail('behavior_conflict', path, 'duplicate constraint or undeclared role')
        constraints[key] = row
        if kind == 'reject_on_failure':
            fail('semantics_unsupported', path, 'verification-failure branches cannot be represented by a success-only verification rule')
        if kind == 'compare':
            if (row['left_ref'] not in values or row['right_ref'] not in values
                    or values[row['left_ref']]['type'] != values[row['right_ref']]['type']):
                fail('behavior_conflict', path, 'comparison needs explicit same-typed source values')
        elif kind == 'message_occurrence':
            message = messages.get(row['message_id'], {})
            endpoint = 'sender' if row['direction'] == 'send_message' else 'receiver'
            if message.get(endpoint) != row['role']:
                fail('behavior_conflict', path, 'message occurrence must preserve its declared direction and endpoint')
        elif kind == 'accept':
            goal, state = goals.get(row['goal_id']), states.get(row['state_id'])
            if (not goal or goal['kind'] not in AGREEMENT_KINDS or not state
                    or row['role'] not in state['access_roles']
                    or state['persistent'] != (row['state_access'] == 'read_persistent_state')):
                fail('behavior_conflict', path, 'acceptance must preserve the explicitly declared consume/read policy and session state')
            commit = events[goal['commit_event']]
            if commit['emitter_roles'] != [row['role']] or commit['guard_verified'] != row['verified_refs']:
                fail('behavior_conflict', path, 'acceptance conditions differ from the declared commit evidence')
        else:
            for prefix in ('first', 'then'):
                op, ref = row[prefix + '_kind'], row[prefix + '_ref']
                if op in ('send_message', 'receive_message'):
                    target = messages.get(ref, {})
                    valid = target.get('sender' if op == 'send_message' else 'receiver') == row['role']
                elif op in ('create_state', 'consume_state'):
                    valid = ref in states and row['role'] in states[ref]['access_roles']
                elif op == 'verify_authentication':
                    valid = auths.get(ref, {}).get('verifier_role') == row['role']
                else:
                    target = goals.get(ref, {})
                    valid = target.get('commit_event') in events and events[target['commit_event']]['emitter_roles'] == [row['role']]
                if not valid:
                    fail('behavior_conflict', path, 'operation selector does not name the declared role operation')
            first, then = (row['role'], row['first_kind'], row['first_ref']), (row['role'], row['then_kind'], row['then_ref'])
            graph.setdefault(then, set()).add(first)
            if kind == 'state_order':
                state = states.get(row['state_id'], {})
                if state.get('persistent', True) or state.get('initial', True) or state.get('owner') != row['role']:
                    fail('behavior_conflict', path, 'state ordering requires an owned noninitial linear state')
            if row['first_kind'] == 'accept' and row['then_kind'] == 'verify_authentication':
                goal = goals[row['first_ref']]
                if row['then_ref'] in events[goal['commit_event']]['guard_verified']:
                    fail('semantics_unsupported', path, 'accept-before-verification cannot inherit a verification-gated commit')
    try:
        TopologicalSorter(graph).prepare()
    except CycleError:
        fail('behavior_conflict', 'behavior_constraints', 'cyclic source operation order')
    if raw['schema_version'] == VERSION:
        from sylph_tr.requirements.atomic_behavior import validate_atomic_declarations
        validate_atomic_declarations(raw.get('atomic_groups'),env)
    if raw['schema_version'] in {VERSION,PREVIOUS_VERSION}:
        if not isinstance(raw.get('secrecy_contexts'), list):
            fail('goal_context_unknown', 'source_semantics', 'current source semantics require an explicit secrecy context collection')
        from sylph_tr.requirements.source_behavior import validate_occurrences
        validate_occurrences(constraints, messages)
        for message in env['messages']:
            declaration = next((r for r in constraints.values() if r['kind'] == 'message_occurrence'
                                and r['message_id'] == message['id'] and r['direction'] == 'receive_message'), None)
            expected = declaration['receive_fields'] if declaration else []
            if message.get('receive_fields') != expected:
                fail('receive_pattern_unknown', 'messages/' + message['id'], 'receiver observations must be explicitly bound to the source occurrence, without implicit literal matching')
        from sylph_tr.requirements.source_secrecy import validate_secrecy_contexts
        validate_secrecy_contexts(raw['secrecy_contexts'], env)
        from sylph_tr.requirements.derived_shared_keys import check_derived_key_environment
        from sylph_tr.domain.semantic_types import parse_semantic_type
        check_derived_key_environment(env['keys'],{v['id']:parse_semantic_type(v['type'],path='values/'+v['id']) for v in env['values']},
            env.get('semantic_relations',{}).get('hash_bindings',{}))
        for key in env['keys']:
            if key['kind'] == 'shared' and not key.get('derivation_ref') and (key.get('initialization'), key.get('instance_scope')) not in {
                    ('at_most_once', 'global'), ('repeatable', 'transition'), ('repeatable', 'association')}:
                fail('shared_key_identity', 'keys/' + key['id'], 'explicit supported registration and instance scope required')
        for state in env['states']:
            if state['initial'] and state.get('initialization') not in {'repeatable', 'at_most_once'}:
                fail('state_initialization_unknown', 'states/' + state['id'], 'initial linear/persistent state needs a source initialization policy')
            if state['initial'] and ('initialization_scope' not in state or 'session_ref' not in state):
                fail('state_initialization_unknown', 'states/' + state['id'], 'initialization scope/session must be explicit, not inferred from the state fields')
            if state['initial'] and state['initialization_scope'] == 'session':
                fail('semantics_unsupported', 'states/' + state['id'], 'per-session initialization needs an explicit session-instance setup profile; it cannot be weakened to a global initializer')
            if state['initial'] and (state['initialization_scope'] not in {'global', 'association'} or state['session_ref'] is not None):
                fail('behavior_conflict', 'states/' + state['id'], 'supported global initialization must explicitly use a null session_ref')
    if env.get('shared_associations') or any(k.get('instance_scope') == 'association' for k in env['keys']) or any(s.get('initialization_scope') == 'association' for s in env['states']):
        from sylph_tr.requirements.association_instances import validate_association_environment
        validate_association_environment(env)
    seen = set()
    for row in raw['goal_contexts']:
        fields = {'goal_id', 'claimant_role', 'verifier_role', 'session_ref', 'acceptance_id'}
        if (not isinstance(row, dict) or not fields <= set(row) <= fields | {'authentication_exceptions', 'subject_verified_ref'}
                or any(not isinstance(row[k], str) for k in fields)
                or 'subject_verified_ref' in row and not isinstance(row['subject_verified_ref'], str)):
            fail('goal_context_unknown', 'security_intents', 'complete independent goal participants, session and acceptance required')
        goal_id = row['goal_id']; goal = goals.get(goal_id, {})
        path = 'security_intents/' + goal_id
        if goal_id in seen or goal.get('kind') not in AGREEMENT_KINDS:
            fail('goal_context_conflict', path, 'unknown or duplicate goal context')
        if ('authentication_exceptions' in row) != ('authentication_exceptions' in goal) or row.get('authentication_exceptions') != goal.get('authentication_exceptions'):
            fail('goal_context_conflict', path, 'goal exceptions must exactly preserve their independent source declaration')
        if 'authentication_exceptions' in row and raw['schema_version'] != VERSION:
            fail('semantics_unsupported', path, 'explicit authentication exceptions require the current source contract')
        seen.add(goal_id)
        running, commit = events[goal['running_event']], events[goal['commit_event']]
        acceptance = constraints.get(row['acceptance_id'], {})
        state = states.get(acceptance.get('state_id'), {})
        session = values.get(row['session_ref'], {})
        # A declared DH share may locate an agreement subject. This adds no
        # freshness, uniqueness, peer authentication or refinement conclusion.
        if (running['emitter_roles'] != [row['claimant_role']] or commit['emitter_roles'] != [row['verifier_role']]
                or row['claimant_role'] == row['verifier_role'] or acceptance.get('kind') != 'accept'
                or acceptance.get('goal_id') != goal_id or acceptance.get('role') != row['verifier_role']
                or row['session_ref'] not in state.get('fields', [])
                or row['session_ref'] not in running['arguments']
                or session.get('type', {}).get('kind') not in {'SessionId', 'Nonce', 'Challenge', 'DhShare'}):
            fail('goal_context_conflict', path, 'goal subject/session differs from independent source context or acceptance')
        subject = row.get('subject_verified_ref')
        if subject is not None:
            if raw['schema_version'] != VERSION:
                fail('semantics_unsupported', path, 'joint acceptance subjects require current explicit source semantics')
            if subject not in commit['guard_verified']:
                fail('goal_context_conflict', path, 'declared subject verification must remain a required acceptance guard')
            auth = auths.get(subject, {})
            if (auth.get('producer_role'), auth.get('verifier_role')) != (row['claimant_role'], row['verifier_role']):
                fail('goal_context_conflict', path, 'selected verification cannot redefine the independent goal participants')
        for ref in commit['guard_verified']:
            auth = auths.get(ref, {})
            if auth.get('verifier_role') != row['verifier_role'] or subject is None and auth.get('producer_role') != row['claimant_role']:
                fail('goal_context_conflict', path, 'every extra required verification must belong to the accepting verifier; the goal subject remains independent')
    if seen != {k for k, g in goals.items() if g['kind'] in AGREEMENT_KINDS}:
        fail('goal_context_unknown', 'security_intents', 'every agreement goal needs its own explicit context')
    from sylph_tr.requirements.authentication_exceptions import validate_authentication_exceptions
    validate_authentication_exceptions(env)
    return deepcopy(raw)


def check_source_behavior(steps, env):
    """Check actual local actions/state edges, never just a model schedule."""
    source = env.normalized.get('source_semantics')
    if source is None:
        return {'mode': 'legacy_structural_only', 'checked': []}
    rows = source['behavior_constraints']; checked = []
    if source['schema_version'] in {VERSION,PREVIOUS_VERSION}:
        from sylph_tr.requirements.source_behavior import check_occurrences_and_guards
        check_occurrences_and_guards(steps, env)
    comparisons = {(r['role'], frozenset((r['left_ref'], r['right_ref']))) for r in rows if r['kind'] == 'compare'}
    if source.get('task_mode') == 'model_existing':
        for step in steps:
            for op in step['operations']:
                if op['kind'] == 'compare_bound_field' and (step['role'], frozenset((op['left_ref'], op['right_ref']))) not in comparisons:
                    fail('semantics_unsupported', 'behavior_constraints', 'existing-protocol modeling cannot add an undeclared equality/binding check')
    def state_reaches(role, origins, target, carried):
        # Only actual linear facts carrying the same source values establish
        # cross-rule precedence. The scheduler's role ordering is insufficient.
        edges = {}
        for state_id, state in env.states.items():
            if state['persistent'] or state['initial'] or not carried <= set(state['fields']): continue
            producers = [i for i, s in enumerate(steps) if s['role'] == role and any(
                o['kind'] == 'create_state' and o['state_id'] == state_id for o in s['operations'])]
            consumers = [i for i, s in enumerate(steps) if s['role'] == role and any(
                o['kind'] == 'consume_state' and o['state_id'] == state_id for o in s['operations'])]
            if len(producers) == len(consumers) == 1:
                edges.setdefault(producers[0], set()).add(consumers[0])
        frontier, visited = set(origins), set()
        while frontier:
            if target in frontier: return True
            visited.update(frontier)
            frontier = set().union(*(edges.get(i, set()) for i in frontier), set()) - visited
        return False
    def locations(role, kind, ref):
        result = []
        for i, step in enumerate(steps):
            if step['role'] != role: continue
            for j, op in enumerate(step['operations']):
                actual = ('verify_authentication' if op['kind'] in {'verify_mac', 'verify_registered_signature', 'verify_shared_ciphertext'}
                          else 'accept' if op['kind'] == 'emit_commit' else op['kind'])
                wanted = (next(g['commit_event'] for g in env.security_goals if g['id'] == ref)
                          if kind == 'accept' else ref)
                if actual == kind and op.get(OP_REFS[kind]) == wanted: result.append((i, j))
        return result
    for row in rows:
        path = 'behavior_constraints/' + row['constraint_id']
        if row['kind'] == 'compare':
            if not any(s['role'] == row['role'] and any(o['kind'] == 'compare_bound_field'
                    and frozenset((o['left_ref'], o['right_ref'])) == frozenset((row['left_ref'], row['right_ref'])) for o in s['operations']) for s in steps):
                fail('behavior_conflict', path, 'candidate omitted the source comparison')
        elif row['kind'] == 'message_occurrence':
            # Full occurrence/instance checks ran above, including guards.
            pass
        elif row['kind'] == 'accept':
            points = locations(row['role'], 'accept', row['goal_id'])
            if len(points) != 1:
                fail('behavior_conflict', path, 'one source acceptance point is required')
            i, j = points[0]
            before = steps[i]['operations'][:j]
            consumed = [k for k, step in enumerate(steps) if step['role'] == row['role'] and any(
                op['kind'] == row['state_access'] and op['state_id'] == row['state_id']
                for op in (before if k == i else step['operations']))]
            if not state_reaches(row['role'], consumed, i, set(env.states[row['state_id']]['fields'])):
                fail('behavior_conflict', path, 'acceptance must causally follow consumption of its source session state via actual value-carrying linear facts')
            if any(not any(op['kind'] in {'verify_mac', 'verify_registered_signature', 'verify_shared_ciphertext'} and op['output_ref'] == ref for op in before)
                   for ref in row['verified_refs']):
                fail('behavior_conflict', path, 'the finite acceptance subset requires each verification locally before acceptance')
            actual = {op['output_ref'] for op in steps[i]['operations'] if op['kind'] in {'verify_mac', 'verify_registered_signature', 'verify_shared_ciphertext'}}
            if actual != set(row['verified_refs']):
                fail('behavior_conflict', path, 'extra successful verifications in an atomic acceptance rule would strengthen the declared condition')
        else:
            left = locations(row['role'], row['first_kind'], row['first_ref'])
            right = locations(row['role'], row['then_kind'], row['then_ref'])
            if len(left) != 1 or len(right) != 1:
                fail('behavior_conflict', path, 'operation selectors must identify unique actual operations')
            a, b = left[0], right[0]
            if row['kind'] == 'local_order':
                valid = a[0] == b[0] and a[1] < b[1]
            else:
                state = row['state_id']
                valid = a[0] != b[0] and any(op['kind'] == 'create_state' and op['state_id'] == state for op in steps[a[0]]['operations']) and any(
                    op['kind'] == 'consume_state' and op['state_id'] == state for op in steps[b[0]]['operations'])
            if not valid:
                fail('behavior_conflict', path, 'candidate actions do not preserve the declared local order or actual linear state edge')
        checked.append(row['constraint_id'])
    from sylph_tr.requirements.atomic_behavior import check_atomic_groups
    check_atomic_groups(steps,source)
    return dict(mode='explicit_source_constraints', checked=checked, proof_authority='none')
