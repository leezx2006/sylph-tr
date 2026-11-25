"""Independent concrete action-plan and actual-surface interpreters for experiments.

Neither interpreter imports compiler lowering or a canonical witness. The target
reader shares the finite surface parser, which remains a stated trusted input.
This is bounded concrete execution evidence, not a DSL refinement theorem or an
implementation of the complete official Tamarin semantics.
"""
from copy import deepcopy
from dataclasses import dataclass, field
import json

from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.tamarin_surface_parser import parse_surface_term, parse_tamarin_surface


class ExecutionRejected(ValueError):
    """A disabled semantic operation, with a stable reason and operation kind.

    Unclassified failures stay unsupported; prose alone is never an oracle.
    """
    def __init__(self, message, *, code='unsupported', operation=None):
        super().__init__(message)
        self.code, self.operation = code, operation


def term(value):
    """Restore immutable terms after JSON round trips."""
    return tuple(term(v) if isinstance(v, (tuple, list)) else v for v in value)


def normal(t):
    t = term(t)
    tag = t[0]
    if tag in {'pub', 'fresh', 'var', 'true'}:
        return t
    args = tuple(normal(v) for v in t[1:])
    if tag in {'fst', 'snd'} and args[0][0] == 'pair':
        return args[0][1 if tag == 'fst' else 2]
    if tag == 'verify' and args[0][0] == 'sign' and args[2][0] == 'pk':
        if args[0][1] == args[1] and args[0][2] == args[2][1]:
            return ('true',)
    if tag not in {'pair', 'pk', 'sign', 'verify', 'fst', 'snd'}:
        raise ExecutionRejected('unsupported term constructor: ' + str(tag))
    return (tag, *args)


def pack(values):
    if not values:
        raise ExecutionRejected('empty message/transcript')
    result = values[-1]
    for value in reversed(values[:-1]):
        result = ('pair', value, result)
    return normal(result)


def unpack(value, length):
    value = normal(value)
    result = []
    for _ in range(length - 1):
        if value[0] != 'pair':
            raise ExecutionRejected('received message has the wrong tuple shape',
                                    code='input_binding', operation='receive_message')
        result.append(value[1]); value = value[2]
    return [*result, value]


def derivable(value, known):
    """Ground signing/pairing deduction, with no signature/key destructors."""
    closure = set()

    def learn(t):
        t = normal(t)
        if t in closure:
            return
        closure.add(t)
        if t[0] == 'pair':
            learn(t[1]); learn(t[2])

    for item in known:
        learn(item)

    def derive(t):
        t = normal(t)
        if t in closure or t[0] in {'pub', 'true'}:
            return True
        if t[0] in {'fresh', 'var'}:
            return False
        return all(derive(child) for child in t[1:])

    return derive(value)


def _key(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


@dataclass
class World:
    linear: list = field(default_factory=list)
    persistent: list = field(default_factory=list)
    knowledge: list = field(default_factory=list)
    used: set = field(default_factory=set)
    observations: list = field(default_factory=list)

    def snapshot(self):
        return {'linear': sorted(self.linear, key=_key),
                'persistent': sorted(self.persistent, key=_key),
                'knowledge': sorted(self.knowledge, key=_key),
                'used': sorted(self.used), 'observations': deepcopy(self.observations)}


def _new_names(world, names):
    if (any(type(n) is not int or n < 0 for n in names) or len(names) != len(set(names))
            or any(n in world.used for n in names)):
        raise ExecutionRejected('fresh name reused or invalid', code='fresh_collision', operation='fresh')
    world.used.update(names)


def _put(values, reference, value):
    value = normal(value)
    if reference in values and values[reference] != value:
        raise ExecutionRejected('conflicting bindings for ' + reference,
                                code='input_binding', operation='receive_message')
    values[reference] = value


def _observe(name, arguments):
    return (name, tuple(normal(v) for v in arguments))


class ActionExecutor:
    """Execute original atomic operations in their original order."""
    def __init__(self, environment, plan):
        self.env = deepcopy(environment)
        self.steps = {s['step_id']: s for s in plan['steps']}
        self.keys = {k['id']: k for k in environment['keys']}
        self.messages = {m['id']: m for m in environment['messages']}
        self.states = {s['id']: s for s in environment['states']}
        self.events = {e['id']: e for e in environment['events']}
        self.world = World()

    def execute(self, choice):
        before = self.world
        after = deepcopy(before)
        if choice['kind'] == 'attacker_fresh':
            _new_names(after, [choice['name']])
            after.knowledge.append(('fresh', choice['name']))
            after.observations.append([]); self.world = after
            return after
        if choice['kind'] == 'registration':
            kid, name = choice['key_id'], choice['fresh'][0]
            key = self.keys[kid]
            if key['kind'] != 'signing_private' or key.get('initialization') != 'repeatable':
                raise ExecutionRejected('unsupported key registration')
            _new_names(after, [name])
            owner, private = ('pub', key['owner']), ('fresh', name)
            after.persistent.extend([('Ltk_' + kid, (owner, private)),
                                     ('Pk_' + kid, (owner, ('pk', private)))])
            after.knowledge.append(('pk', private))
            after.observations.append([]); self.world = after
            return after
        step = self.steps[choice['step_id']]
        values = {v['id']: ('pub', v['id']) for v in self.env['values'] if v['public']}
        fresh_refs = [o['value_ref'] for o in step['operations'] if o['kind'] == 'fresh_value']
        names = choice.get('fresh', [])
        if len(names) != len(fresh_refs):
            raise ExecutionRejected('fresh assignment length differs')
        _new_names(after, names)
        fresh = dict(zip(fresh_refs, names))
        available_linear = list(before.linear)
        produced, outputs, observations, verified = [], [], [], set()
        input_index = 0

        def key_material(kid, public=False):
            key = self.keys[kid]
            if public:
                candidates = [k['id'] for k in self.keys.values()
                              if k['kind'] == 'signing_private' and k['owner'] == key['owner']]
                kid = key.get('paired_with') or (candidates[0] if len(candidates) == 1 else None)
                if kid is None:
                    raise ExecutionRejected('ambiguous verification key')
            elif key['owner'] != step['role']:
                raise ExecutionRejected('private key not owned by actor')
            selected = choice.get('key_material', {}).get(kid)
            name = ('Pk_' if public else 'Ltk_') + kid
            matches = [args[-1] for sig, args in before.persistent if sig == name
                       and args[0] == ('pub', key['owner'])
                       and (selected is None or args[-1] ==
                            (('pk', ('fresh', selected)) if public else ('fresh', selected)))]
            if not matches:
                raise ExecutionRejected('registered key unavailable', code='key_unavailable', operation='key_lookup')
            return matches[0]

        for op in step['operations']:
            kind = op['kind']
            if kind == 'fresh_value':
                declaration = next(v for v in self.env['values'] if v['id'] == op['value_ref'])
                if declaration['creator'] != step['role']:
                    raise ExecutionRejected('wrong fresh creator')
                _put(values, op['value_ref'], ('fresh', fresh[op['value_ref']]))
            elif kind == 'consume_state':
                state = self.states[op['state_id']]
                if step['role'] not in state['access_roles']:
                    raise ExecutionRejected('state access denied')
                selectors = {k: normal(v) for k, v in choice.get('state_values', {}).items()}
                found = next((f for f in available_linear if f[0] == 'State_' + op['state_id']
                              and f[1][0] == ('pub', state['owner'])
                              and all(ref not in selectors or selectors[ref] == value
                                      for ref, value in zip(state['fields'], f[1][1:]))), None)
                if found is None:
                    raise ExecutionRejected('linear state unavailable', code='state_unavailable', operation='state_access')
                available_linear.remove(found)
                for ref, value in zip(state['fields'], found[1][1:]):
                    _put(values, ref, value)
            elif kind == 'receive_message':
                message = self.messages[op['message_id']]
                if message['receiver'] != step['role']:
                    raise ExecutionRejected('wrong receiver')
                try:
                    incoming = normal(choice['inputs'][input_index])
                except (KeyError, IndexError) as exc:
                    raise ExecutionRejected('missing input') from exc
                input_index += 1
                if not derivable(incoming, before.knowledge):
                    raise ExecutionRejected('input is not adversary derivable', code='input_derivability', operation='receive_message')
                fields = message.get('receive_fields', message['fields'])
                for ref, value in zip(fields, unpack(incoming, len(fields))):
                    _put(values, ref, value)
            elif kind in {'build_transcript', 'bind_identity', 'bind_context'}:
                refs = op['components'] if kind == 'build_transcript' else [
                    op['transcript_ref'], op['identity_ref' if kind == 'bind_identity' else 'context_ref']]
                values[op['output_ref']] = pack([values[ref] for ref in refs])
            elif kind == 'sign_registered':
                values[op['output_ref']] = normal(('sign', values[op['message_ref']],
                                                  key_material(op['key_ref'])))
            elif kind == 'verify_registered_signature':
                result = normal(('verify', values[op['signature_ref']], values[op['message_ref']],
                                 key_material(op['key_ref'], public=True)))
                if result != ('true',):
                    raise ExecutionRejected('signature verification failed', code='signature_guard', operation='verify_registered_signature')
                values[op['output_ref']] = result; verified.add(op['output_ref'])
            elif kind == 'compare_bound_field':
                if normal(values[op['left_ref']]) != normal(values[op['right_ref']]):
                    raise ExecutionRejected('field comparison failed', code='comparison_guard', operation='compare_bound_field')
            elif kind == 'create_state':
                state = self.states[op['state_id']]
                if step['role'] not in state['access_roles'] or state['persistent'] or state['initial']:
                    raise ExecutionRejected('unsupported state creation')
                produced.append(('State_' + op['state_id'],
                                 (('pub', state['owner']), *[values[ref] for ref in state['fields']])))
            elif kind == 'send_message':
                message = self.messages[op['message_id']]
                if message['sender'] != step['role']:
                    raise ExecutionRejected('wrong sender')
                outputs.append(pack([values[ref] for ref in message['fields']]))
            elif kind in {'emit_running', 'emit_commit', 'emit_secret'}:
                event = self.events[op['event_id']]
                if not set(event['guard_verified']) <= verified:
                    raise ExecutionRejected('event emitted before verification')
                observations.append(_observe('Event_' + op['event_id'], [values[r] for r in event['arguments']]))
            elif kind != 'terminate':
                raise ExecutionRejected('unsupported source operation: ' + kind)
        after.linear = available_linear + produced
        if input_index != len(choice.get('inputs', [])):
            raise ExecutionRejected('extra source input')
        after.knowledge.extend(outputs)
        after.observations.append(sorted(observations, key=_key))
        self.world = after
        return after


def _pattern(node, aliases):
    kind = node['kind']
    if kind in {'variable', 'fresh_variable'}:
        return aliases.get(node['name'], ('var', node['name']))
    if kind == 'public_name':
        return ('pub', node['surface'][1:-1])
    if kind == 'builtin_constant' and node['name'] == 'true':
        return ('true',)
    if kind == 'tuple':
        args = [_pattern(a, aliases) for a in node['arguments']]
        result = args[-1]
        for item in reversed(args[:-1]):
            result = ('pair', item, result)
        return result
    if kind == 'application' and node['symbol'] in {'pk', 'sign', 'verify', 'fst', 'snd'}:
        return (node['symbol'], *[_pattern(a, aliases) for a in node['arguments']])
    raise ExecutionRejected('unsupported target term: ' + kind)


def _instantiate(pattern, substitution):
    if pattern[0] == 'var':
        if pattern[1] not in substitution:
            raise ExecutionRejected('unbound target binder: ' + pattern[1])
        return substitution[pattern[1]]
    if pattern[0] in {'pub', 'fresh', 'true'}:
        return pattern
    return normal((pattern[0], *[_instantiate(a, substitution) for a in pattern[1:]]))


def _unify(pattern, value, substitution):
    trial = dict(substitution)

    def visit(p, v):
        if p[0] == 'var':
            if p[1] in trial:
                return trial[p[1]] == v
            trial[p[1]] = v; return True
        if p[0] != v[0] or len(p) != len(v):
            return False
        if p[0] in {'pub', 'fresh', 'true'}:
            return p == v
        return all(visit(a, b) for a, b in zip(p[1:], v[1:]))

    return trial if visit(pattern, normal(value)) else None


class SurfaceExecutor:
    """Execute the actual parsed rule surface; never read the action plan."""
    def __init__(self, model):
        parsed = parse_tamarin_surface(model)
        self.rules = {}
        for rule in parsed['rules']:
            aliases = {}
            for binding in rule['let_bindings']:
                aliases[binding['name']] = _pattern(parse_surface_term(binding['term']), aliases)
            self.rules[rule['name']] = {section: [
                (f['name'], f['persistent'], tuple(_pattern(parse_surface_term(t), aliases)
                                                 for t in f['arguments'])) for f in rule[section]]
                for section in ('premises', 'actions', 'conclusions')}
        self.world = World()

    def execute(self, choice):
        before, after = self.world, deepcopy(self.world)
        if choice['kind'] == 'attacker_fresh':
            _new_names(after, [choice['name']])
            after.knowledge.append(('fresh', choice['name']))
            after.observations.append([]); self.world = after
            return after
        rule_name = ('SetupLtk_' + choice['key_id'] if choice['kind'] == 'registration'
                     else 'Step_' + choice['step_id'])
        if rule_name not in self.rules:
            raise ExecutionRejected('target rule unavailable: ' + rule_name)
        rule, substitution = self.rules[rule_name], {}
        fresh_facts = [f for f in rule['premises'] if f[0] == 'Fr']
        names = choice.get('fresh', [])
        if len(names) != len(fresh_facts):
            raise ExecutionRejected('target fresh vector differs')
        _new_names(after, names)
        for (_, _, args), name in zip(fresh_facts, names):
            if len(args) != 1 or args[0][0] != 'var':
                raise ExecutionRejected('invalid target fresh binder')
            substitution[args[0][1]] = ('fresh', name)
        available_linear = list(before.linear)
        state_values = [normal(v) for v in choice.get('state_values', {}).values()]

        def match_fact(pattern, actual, trial):
            name, _, args = pattern
            if name != actual[0] or len(args) != len(actual[1]):
                return None
            trial = dict(trial)
            for p, v in zip(args, actual[1]):
                trial = _unify(p, v, trial)
                if trial is None:
                    return None
            return trial

        # Match store facts before In, independently of textual premise order.
        for f in rule['premises']:
            if f[0] in {'Fr', 'In'}:
                continue
            available = before.persistent if f[1] else available_linear
            chosen = None
            for candidate in available:
                kid = f[0][4:] if f[0].startswith('Ltk_') else f[0][3:] if f[0].startswith('Pk_') else None
                selected = choice.get('key_material', {}).get(kid)
                if selected is not None and candidate[0] == f[0]:
                    wanted = ('fresh', selected)
                    if f[0].startswith('Pk_'):
                        wanted = ('pk', wanted)
                    if candidate[1][-1] != wanted:
                        continue
                if f[0].startswith('State_') and state_values and not all(v in candidate[1] for v in state_values):
                    continue
                trial = match_fact(f, candidate, substitution)
                if trial is not None:
                    chosen, substitution = candidate, trial; break
            if chosen is None:
                kind = 'state' if f[0].startswith('State_') else 'key' if f[0].startswith(('Ltk_', 'Pk_')) else None
                raise ExecutionRejected('target store premise unavailable: ' + f[0],
                    code=kind + '_unavailable' if kind else 'unsupported',
                    operation='state_access' if kind == 'state' else 'key_lookup' if kind else None)
            if not f[1]:
                available_linear.remove(chosen)
        incoming = iter(choice.get('inputs', []))
        for name, _, args in rule['premises']:
            if name != 'In':
                continue
            try:
                value = normal(next(incoming))
            except StopIteration as exc:
                raise ExecutionRejected('target input missing') from exc
            if not derivable(value, before.knowledge):
                raise ExecutionRejected('target input not derivable', code='input_derivability', operation='receive_message')
            substitution = _unify(args[0], value, substitution)
            if substitution is None:
                raise ExecutionRejected('target input does not match', code='input_binding', operation='receive_message')
        if next(incoming, None) is not None:
            raise ExecutionRejected('extra target input')
        observations = []
        for name, _, args in rule['actions']:
            values = tuple(_instantiate(p, substitution) for p in args)
            if name == 'Eq' and (len(values) != 2 or values[0] != values[1]):
                signature = any(p[0] == 'verify' for p in args)
                raise ExecutionRejected('target equality guard failed',
                    code='signature_guard' if signature else 'comparison_guard',
                    operation='verify_registered_signature' if signature else 'compare_bound_field')
            if name.startswith('Event_') and not name.startswith('Event_HostStepReached_'):
                observations.append(_observe(name, values))
        after.linear = available_linear
        for name, persistent, args in rule['conclusions']:
            values = tuple(_instantiate(p, substitution) for p in args)
            if name == 'Out':
                after.knowledge.append(values[0])
            else:
                (after.persistent if persistent else after.linear).append((name, values))
        after.observations.append(sorted(observations, key=_key))
        self.world = after
        return after


class InvalidSchedule(ValueError):
    pass


def validate_schedule(environment, plan, schedule):
    """Validate experiment requests independently of target availability.

    Missing target rules are an unsupported representation, not invalid source
    requests and not a semantic refusal. Bounds protect this finite harness.
    """
    steps = {s['step_id']: s for s in plan['steps']}
    private = {k['id'] for k in environment['keys'] if k['kind'] == 'signing_private'}
    values = {v['id'] for v in environment['values']}
    if not isinstance(schedule, list) or not 0 < len(schedule) <= 4096:
        raise InvalidSchedule('schedule must contain 1..4096 requests')
    remaining = 100000

    def name(value):
        return type(value) is int and value >= 0

    def ground(value, depth=0):
        nonlocal remaining
        remaining -= 1
        if remaining < 0 or depth > 64 or not isinstance(value, (list, tuple)) or not value:
            raise InvalidSchedule('invalid or excessive ground term')
        tag = value[0]
        arities = {'pub': 1, 'fresh': 1, 'true': 0, 'pair': 2, 'pk': 1,
                   'sign': 2, 'verify': 3, 'fst': 1, 'snd': 1}
        if not isinstance(tag, str) or tag not in arities or len(value) != arities[tag] + 1:
            raise InvalidSchedule('unknown term or wrong constructor arity')
        if tag == 'fresh':
            if not name(value[1]): raise InvalidSchedule('invalid fresh identity')
        elif tag == 'pub':
            if type(value[1]) not in (str, int): raise InvalidSchedule('invalid public atom')
        else:
            for child in value[1:]: ground(child, depth + 1)

    for index, choice in enumerate(schedule):
        if not isinstance(choice, dict): raise InvalidSchedule(f'request {index} must be an object')
        kind = choice.get('kind')
        if kind == 'attacker_fresh':
            if set(choice) != {'kind', 'name'} or not name(choice['name']):
                raise InvalidSchedule(f'invalid attacker fresh request {index}')
            continue
        if kind == 'registration':
            if (set(choice) != {'kind', 'key_id', 'fresh'} or not isinstance(choice['key_id'], str)
                    or choice['key_id'] not in private):
                raise InvalidSchedule(f'invalid registration reference {index}')
            count = 1
        elif kind == 'action':
            if not {'kind', 'step_id', 'inputs', 'fresh'} <= set(choice) or set(choice) - {
                    'kind', 'step_id', 'inputs', 'fresh', 'key_material', 'state_values'}:
                raise InvalidSchedule(f'missing or unknown action fields at {index}')
            if not isinstance(choice['step_id'], str) or choice['step_id'] not in steps:
                raise InvalidSchedule(f'unknown action reference at {index}')
            operations = steps[choice['step_id']]['operations']
            count = sum(op['kind'] == 'fresh_value' for op in operations)
            inputs = choice['inputs']
            if not isinstance(inputs, list) or len(inputs) != sum(op['kind'] == 'receive_message' for op in operations):
                raise InvalidSchedule(f'input vector differs from source interface at {index}')
            for item in inputs: ground(item)
            selectors = choice.get('key_material', {})
            if not isinstance(selectors, dict) or any(k not in private or not name(v) for k, v in selectors.items()):
                raise InvalidSchedule(f'invalid key instance selector at {index}')
            selectors = choice.get('state_values', {})
            if not isinstance(selectors, dict) or any(k not in values for k in selectors):
                raise InvalidSchedule(f'invalid state field selector at {index}')
            for item in selectors.values(): ground(item)
        else:
            raise InvalidSchedule(f'unknown request kind at {index}')
        fresh = choice.get('fresh')
        if not isinstance(fresh, list) or len(fresh) != count or any(not name(n) for n in fresh):
            raise InvalidSchedule(f'fresh vector differs from source interface at {index}')


def _execute_observed(executor, choice):
    before = executor.world.snapshot()
    result = {'status': 'enabled', 'request_sha256': canonical_sha256(choice),
              'step_id': choice.get('step_id'), 'before': before}
    try:
        executor.execute(choice)
    except ExecutionRejected as exc:
        result.update(status='semantic_rejected' if exc.code != 'unsupported' else 'unsupported',
                      code=exc.code, operation=exc.operation, message=str(exc))
    except (KeyError, TypeError, IndexError, ValueError, RuntimeError) as exc:
        result.update(status='harness_error', code=type(exc).__name__, message=str(exc))
    result['after'] = executor.world.snapshot()
    result['atomic'] = result['status'] == 'enabled' or result['after'] == before
    if not result['atomic']:
        result.update(status='harness_error', code='partial_commit_on_failure')
    return result


def compare_schedule(environment, plan, model, schedule):
    """Compare typed outcomes, bound requests and atomic state/event prefixes."""
    base = {'matched': False, 'completed': False, 'prefixes': [], 'schedule': deepcopy(schedule),
            'protocol_steps_executed': 0, 'nonempty_execution': False, 'errors': {}}
    try:
        validate_schedule(environment, plan, schedule)
    except InvalidSchedule as exc:
        return {**base, 'status': 'invalid_schedule', 'errors': {'schedule': str(exc)}}
    try:
        source, target = ActionExecutor(environment, plan), SurfaceExecutor(model)
    except ExecutionRejected as exc:
        return {**base, 'status': 'unsupported', 'errors': {'initialization': str(exc)}}
    except (ValueError, KeyError, TypeError, IndexError, RuntimeError) as exc:
        return {**base, 'status': 'harness_error', 'errors': {'initialization': str(exc)}}
    for index, choice in enumerate(schedule):
        outcomes = {'source': _execute_observed(source, choice), 'target': _execute_observed(target, choice)}
        a, b = outcomes['source'], outcomes['target']
        states = {'source': source.world.snapshot(), 'target': target.world.snapshot()}
        errors = {name: row.get('message', row.get('code')) for name, row in outcomes.items() if row['status'] != 'enabled'}
        if errors:
            statuses = {a['status'], b['status']}
            same_rejection = (statuses == {'semantic_rejected'} and
                all(a.get(k) == b.get(k) for k in ('code', 'operation', 'request_sha256', 'step_id', 'before', 'after')))
            status = 'harness_error' if 'harness_error' in statuses else 'unsupported' if 'unsupported' in statuses else (
                'semantic_rejected' if same_rejection else 'divergence')
            return {**base, **states, 'matched': same_rejection, 'status': status,
                    'failed_step': index, 'errors': errors, 'outcomes': outcomes}
        same = states['source'] == states['target']
        base['prefixes'].append({'index': index, 'choice': deepcopy(choice), 'matched': same,
                                 **states, 'outcomes': outcomes})
        if not same:
            return {**base, **states, 'status': 'divergence', 'failed_step': index,
                    'outcomes': outcomes, 'difference': 'world_or_event_mismatch'}
        base['protocol_steps_executed'] += int(choice['kind'] == 'action')
        base['nonempty_execution'] = base['protocol_steps_executed'] > 0
    return {**base, 'matched': True, 'completed': True, 'status': 'enabled',
            'source': source.world.snapshot(), 'target': target.world.snapshot()}


def minimize_counterexample(environment, plan, model, schedule, *, max_checks=64):
    """Bounded deletion minimization preserving the observed discrepancy kind.

    This operates on concrete counterexamples, not on proof or safety claims.
    """
    if type(max_checks) is not int or max_checks < 1:
        raise ValueError('max_checks must be a positive integer')
    initial = compare_schedule(environment, plan, model, schedule)
    if initial['status'] != 'divergence':
        return {'status': 'not_a_counterexample', 'checks': 1, 'schedule': deepcopy(schedule), 'replay': initial}
    def signature(row):
        return (row['status'], row.get('difference'), tuple((name, value['status'], value.get('code'), value.get('operation'))
            for name, value in sorted(row.get('outcomes', {}).items())))
    wanted, current, replay, checks = signature(initial), deepcopy(schedule), initial, 1
    index = 0
    while index < len(current) and checks < max_checks:
        trial = current[:index] + current[index + 1:]
        observed = compare_schedule(environment, plan, model, trial)
        checks += 1
        if signature(observed) == wanted:
            current, replay, index = trial, observed, 0
        else:
            index += 1
    return {'status': 'counterexample', 'checks': checks, 'original_steps': len(schedule),
            'schedule': current, 'replay': replay,
            'minimality': 'deletion_1_minimal' if index == len(current) else 'budget_limited'}


TRACE_SCENARIOS = ('sequential-one', 'sequential-two', 'concurrent-two', 'concurrent-three',
                   'replay', 'cross-session', 'wrong-key-instance', 'attacker-stuck-projection')


def build_schedule(environment, plan, model, *, driver, scenario):
    """Produce inputs from one endpoint's actual outputs, then replay on both.

    The driver is a witness producer, not an oracle for protocol safety. Expected
    completion/rejection is fixed by the scenario, not inferred from this run.
    """
    if driver not in {'source', 'target'} or scenario not in TRACE_SCENARIOS:
        raise ValueError('unknown trace driver/scenario')
    executor = ActionExecutor(environment, plan) if driver == 'source' else SurfaceExecutor(model)
    steps = list(plan['steps'])
    challenge = next(s for s in steps if any(o['kind'] == 'send_message' for o in s['operations'])
                     and any(o['kind'] == 'fresh_value' for o in s['operations']))
    response = next(s for s in steps if any(o['kind'] == 'sign_registered' for o in s['operations']))
    accept = next(s for s in steps if any(o['kind'] == 'emit_commit' for o in s['operations']))
    fresh_ref = next(o['value_ref'] for o in challenge['operations'] if o['kind'] == 'fresh_value')
    private_keys = [k['id'] for k in environment['keys'] if k['kind'] == 'signing_private']
    key_material = {kid: 1000 + i for i, kid in enumerate(private_keys)}
    schedule, messages = [], {}

    def append(choice, *, expected_last_failure=False):
        schedule.append(deepcopy(choice))
        old = len(executor.world.knowledge)
        try:
            executor.execute(choice)
        except ExecutionRejected:
            if expected_last_failure:
                return []
            raise
        return executor.world.knowledge[old:]

    for kid, name in key_material.items():
        append({'kind': 'registration', 'key_id': kid, 'fresh': [name]})
    if scenario == 'wrong-key-instance':
        append({'kind': 'registration', 'key_id': private_keys[0], 'fresh': [1100]})
    sessions = 3 if scenario == 'concurrent-three' else 2 if scenario in {
        'sequential-two', 'concurrent-two', 'cross-session'} else 1

    def run_step(step, session, *, expected_failure=False):
        incoming = []
        for op in step['operations']:
            if op['kind'] == 'receive_message':
                other_session = 1 if scenario == 'cross-session' and step is accept and session == 0 else session
                incoming.append(messages[(other_session, op['message_id'])])
        if scenario == 'attacker-stuck-projection' and step is response:
            incoming[0] = ('fst', ('pk', ('pub', 'outside_protocol_name')))
        choice = {'kind': 'action', 'step_id': step['step_id'], 'inputs': incoming,
                  'fresh': [2000 + session] if step is challenge else [],
                  'key_material': dict(key_material)}
        if step is accept:
            choice['state_values'] = {fresh_ref: ('fresh', 2000 + session)}
            if scenario == 'wrong-key-instance':
                choice['key_material'][private_keys[0]] = 1100
        outputs = append(choice, expected_last_failure=expected_failure)
        sent = [o['message_id'] for o in step['operations'] if o['kind'] == 'send_message']
        if len(outputs) != len(sent) and not expected_failure:
            raise ExecutionRejected('driver output inventory differs from source interface')
        for name, output in zip(sent, outputs):
            messages[(session, name)] = output

    if scenario in {'concurrent-two', 'concurrent-three', 'cross-session'}:
        for step in (challenge, response):
            for session in range(sessions):
                run_step(step, session)
        for session in reversed(range(sessions)) if scenario != 'cross-session' else [0]:
            run_step(accept, session, expected_failure=scenario == 'cross-session')
    else:
        for session in range(sessions):
            for step in (challenge, response, accept):
                run_step(step, session, expected_failure=step is accept and scenario in {
                    'wrong-key-instance', 'attacker-stuck-projection'})
        if scenario == 'replay':
            append(schedule[-1], expected_last_failure=True)
    return schedule
