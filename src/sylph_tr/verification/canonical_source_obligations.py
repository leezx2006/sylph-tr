"""Independent finite source/actual-rule obligations for the canonical bridge.

No compiler, planner, renderer or supplied 'passed' field is called to obtain an
expected candidate. The rule parser and the existing finite event checker are
shared trusted dependencies; neither proves full Tamarin trace refinement.
"""
from collections import Counter
from copy import deepcopy
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.verification.event_compilation import check_event_compilation
from sylph_tr.verification.tamarin_surface_parser import crosscheck_codegen_surface, parse_surface_term, TamarinSurfaceError
from sylph_tr.verification.canonical_formula_surface import actual_units, normalize_formula

PROFILE = 'signature-mac-state-reveal/4.1'
SUPPORTED = frozenset({'fresh_value', 'receive_message', 'send_message', 'build_transcript',
    'bind_identity', 'bind_context', 'sign_registered', 'verify_registered_signature',
    'create_state', 'consume_state', 'read_persistent_state', 'emit_running', 'emit_commit', 'emit_secret',
    'compare_bound_field', 'compute_mac', 'verify_mac', 'terminate'})
_FIELDS = {
    'fresh_value': {'kind', 'value_ref'}, 'receive_message': {'kind', 'message_id'},
    'send_message': {'kind', 'message_id'}, 'build_transcript': {'kind', 'output_ref', 'components'},
    'bind_identity': {'kind', 'output_ref', 'transcript_ref', 'identity_ref'},
    'bind_context': {'kind', 'output_ref', 'transcript_ref', 'context_ref'},
    'sign_registered': {'kind', 'key_ref', 'message_ref', 'output_ref'},
    'verify_registered_signature': {'kind', 'key_ref', 'message_ref', 'signature_ref', 'output_ref'},
    'compute_mac': {'kind', 'key_ref', 'message_ref', 'output_ref'},
    'verify_mac': {'kind', 'key_ref', 'message_ref', 'mac_ref', 'output_ref'},
    'create_state': {'kind', 'state_id'}, 'consume_state': {'kind', 'state_id'},
    'read_persistent_state': {'kind', 'state_id'},
    'emit_running': {'kind', 'event_id'}, 'emit_commit': {'kind', 'event_id'},
    'emit_secret': {'kind', 'event_id'}, 'compare_bound_field': {'kind', 'left_ref', 'right_ref'},
    'terminate': {'kind'},
}


def _premise_order(operations):
    index = 0
    while index < len(operations) and operations[index]['kind'] in {'receive_message', 'consume_state', 'read_persistent_state'}:
        index += 1
    return [op for op in operations[:index] if op['kind'] == 'receive_message'] + [
        op for op in operations[:index] if op['kind'] in {'consume_state', 'read_persistent_state'}] + operations[index:]


class BridgeRejected(ValueError):
    def __init__(self, code, detail, *, unsupported=False):
        self.code, self.detail, self.unsupported = code, detail, unsupported
        super().__init__(detail)


def require(condition, code, detail):
    if not condition:
        raise BridgeRejected(code, detail)


def _counter(rows):
    return Counter(canonical_sha256(row) for row in rows)


def _plain_fact(row):
    return {k: row[k] for k in ('name', 'arguments', 'persistent')}


def _and(rows):
    return rows[0] if len(rows) == 1 else {'kind': 'and', 'operands': rows}


def _event(name, arguments, time):
    return {'kind': 'action', 'fact': {'name': 'Event_' + name, 'arguments': arguments, 'persistent': False}, 'timepoint': '#' + time}


def _quantifier(kind, refs, times, body):
    names = list(dict.fromkeys(ref for ref in refs if not ref.startswith("'")))
    return {'kind': 'quantifier', 'quantifier': kind, 'variables': [
        *[{'name': name, 'sort': 'message'} for name in names],
        *[{'name': name, 'sort': 'time'} for name in times]], 'body': body}


def _check_properties(env, steps, compiled, interfaces):
    from sylph_tr.acceptance.host_contracts import validate_compiled_property_document
    validate_compiled_property_document(compiled['property_ast'])
    properties = compiled['property_ast']['properties']
    lemmas = {u['name']: u for u in compiled['codegen_units'] if u['kind'] == 'lemma'}
    wanted_ids = {'HostDerivedExecutability', *[g['id'] for g in env.security_goals if g['kind'] != 'exists_trace']}
    require(set(lemmas) == wanted_ids and {p['id'] for p in properties} == wanted_ids and len(properties) == len(wanted_ids),
        'property.inventory', 'goals/coverage were removed, duplicated or added')
    from sylph_tr.compiler.symbols import source_variable_symbols
    symbols = source_variable_symbols(env.values)
    def ref(value): return "'" + value + "'" if value in env.public_values else symbols.get(value,value)
    def require_formula(name, kind, formula):
        prop = next(p for p in properties if p['id'] == name)
        quantifier = 'exists-trace' if kind == 'exists_trace' else 'all-traces'
        require(prop['kind'] == kind and prop['trace_quantifier'] == quantifier and lemmas[name]['trace_quantifier'] == quantifier
            and normalize_formula(prop['formula_ast']) == normalize_formula(formula)
            and normalize_formula(lemmas[name]['formula']) == normalize_formula(formula),
            'property.formula', 'actual property/lemma does not express the frozen goal: ' + name)
    times = [chr(ord('i')+i) if i <= 17 else 'i' + str(i+1) for i in range(len(steps))]
    observations, names = [], []
    for step, time in zip(steps, times):
        refs = [ref(r) for r in sorted(r for r in interfaces[step['step_id']] if sum(r in v for v in interfaces.values()) > 1)]
        names.extend(refs)
        observations.append(_event('HostStepReached_' + step['step_id'], refs, time))
    observations.extend({'kind': 'order', 'left': '#' + a, 'right': '#' + b, 'operator': '<'} for a, b in zip(times, times[1:]))
    require_formula('HostDerivedExecutability', 'exists_trace', _quantifier('exists', names, times, _and(observations)))
    for goal in env.security_goals:
        if goal['kind'] == 'exists_trace': continue
        running, commit = env.events[goal['running_event']], env.events[goal['commit_event']]
        if running['arguments'] != commit['arguments']:
            raise BridgeRejected('profile.event_correspondence', 'different event field vectors require explicit correspondence profile', unsupported=True)
        producers = [[step['step_id'] for step in steps if any(op.get('event_id') == eid for op in step['operations'])] for eid in (goal['running_event'], goal['commit_event'])]
        require(all(len(p) == 1 for p in producers), 'property.event_producer', 'goal event requires one actual source producer')
        args = [ref(r) for r in commit['arguments']]
        first, last = 'i', 'i' if producers[0] == producers[1] else 'j'
        right = [_event(goal['running_event'], args, first)]
        if first != last: right.append({'kind': 'order', 'left': '#i', 'right': '#j', 'operator': '<'})
        if goal['kind'] == 'injective_agreement':
            duplicate = _and([_event(goal['commit_event'], args, 'i2'),
                {'kind': 'not', 'operand': {'kind': 'equality', 'left': '#' + last, 'right': '#i2', 'operator': '='}}])
            right.append({'kind': 'not', 'operand': _quantifier('exists', [], ['i2'], duplicate)})
        witness = _and(right)
        if first != last: witness = _quantifier('exists', [], ['i'], witness)
        require_formula(goal['id'], goal['kind'], _quantifier('all', args, [last], {
            'kind': 'implies', 'left': _event(goal['commit_event'], args, last), 'right': witness}))


def _source_condition_paths(source, env, steps):
    """Independent operation-position check, without compiler evidence frames.

    Walk backwards from the use. Every fact read must co-carry the required
    observations, and EVERY producer must have the desired history. Persistent
    reads select one fact instance; they do not inherit another read's bindings.
    Cyclic evidence without a source is rejected. Actual rule Eq/fact
    inventories are checked separately below, independently of this analysis.
    """
    rows = {r['constraint_id']: r for r in source['behavior_constraints']}
    def points(role, predicate):
        return [(i, j) for i, s in enumerate(steps) if s['role'] == role
                for j, op in enumerate(s['operations']) if predicate(op)]
    def rebinds(op, refs):
        if op['kind'] == 'receive_message':
            message = env.messages[op['message_id']]
            return bool(refs & set(message.get('receive_fields', message['fields'])))
        if op['kind'] in {'consume_state', 'read_persistent_state'}:
            return bool(refs & set(env.states[op['state_id']]['fields']))
        return op.get('value_ref') in refs or op.get('output_ref') in refs
    def connected(role, start, target, fields):
        dynamic = fields - env.public_values
        memo, active = {}, set()
        def follows(here):
            if here in memo: return memo[here]
            if here in active: return False
            active.add(here)
            result = scan(here)
            active.remove(here); memo[here] = result
            return result
        def scan(here):
            i, j = here
            if steps[i]['role'] != role: return False
            for k in range(j - 1, -1, -1):
                if (i, k) == start: return True
                op = steps[i]['operations'][k]
                if op['kind'] in {'consume_state', 'read_persistent_state'}:
                    state = env.states[op['state_id']]
                    if not state['initial'] and dynamic <= set(state['fields']):
                        producers = [(pi, pj) for pi, step in enumerate(steps) for pj, producer in enumerate(step['operations'])
                                     if producer['kind'] == 'create_state' and producer['state_id'] == state['id']]
                        if producers and all(follows(p) for p in producers): return True
                if rebinds(op, dynamic): return False
            return False
        return follows(target)
    for row in rows.values():
        if row['kind'] != 'compare': continue
        comparisons = points(row['role'], lambda o: o['kind'] == 'compare_bound_field'
            and {o['left_ref'], o['right_ref']} == {row['left_ref'], row['right_ref']})
        require(len(comparisons) == 1, 'source.comparison_occurrence', 'source comparison needs one unambiguous actual occurrence')
        fields = {row['left_ref'], row['right_ref']}
        if source.get('task_mode') == 'model_existing':
            for other in rows.values():
                if other['kind'] != 'accept' or other['role'] != row['role'] or other['constraint_id'] == row['acceptance_id']:
                    continue
                goal = next(g for g in env.security_goals if g['id'] == other['goal_id'])
                unrelated = points(row['role'], lambda o: o['kind'] == 'emit_commit' and o['event_id'] == goal['commit_event'])
                require(all(comparisons[0][0] != target[0] and not connected(row['role'], comparisons[0], target, fields)
                            for target in unrelated), 'source.acceptance_condition',
                        'an unrelated source comparison strengthens an existing acceptance')
        if row['input_message_id'] is not None:
            inputs = points(row['role'], lambda o: o['kind'] == 'receive_message' and o['message_id'] == row['input_message_id'])
            observed = fields & set(env.messages[row['input_message_id']]['receive_fields'])
            require(len(inputs) == 1 and connected(row['role'], inputs[0], comparisons[0], observed),
                'source.comparison_input', 'comparison lost its designated input occurrence')
        if row['acceptance_id'] is None: continue
        acceptance = rows[row['acceptance_id']]
        goal = next(g for g in env.security_goals if g['id'] == acceptance['goal_id'])
        targets = points(row['role'], lambda o: o['kind'] == 'emit_commit' and o['event_id'] == goal['commit_event'])
        require(len(targets) == 1 and connected(row['role'], comparisons[0], targets[0], fields),
            'source.acceptance_guard', 'acceptance lacks its source comparison on the same carried input instances')


def check_source_obligations(projection, raw_environment, plan):
    env = validate_requirement_environment(raw_environment)
    from sylph_tr.compiler.symbols import source_variable_symbols
    symbols = source_variable_symbols(env.values)
    relations = env.semantic_relations or {}
    if any('authentication_exceptions' in goal for goal in env.security_goals):
        raise BridgeRejected('profile.authentication_exceptions', 'goal disclosure alternatives need their own checked property-transfer profile', unsupported=True)
    if env.normalized.get('shared_associations'):
        raise BridgeRejected('profile.shared_association_instances', 'state-bound association instances require their own checked source/target profile', unsupported=True)
    if any(rows for category, rows in relations.items() if category not in {'transcripts', 'authentications'}):
        raise BridgeRejected('profile.semantic_relation', 'nonempty extended semantic relations need a separate checked profile', unsupported=True)
    transcripts = relations.get('transcripts', {})
    authentications = relations.get('authentications', {})
    if any(row['kind'] not in {'signature','mac'} for row in authentications.values()):
        raise BridgeRejected('profile.authentication_relation', 'this profile discharges only signature and MAC authentication relations', unsupported=True)
    if any(row['kind']=='mac' and row.get('key_ref')!=row.get('verification_key_ref',row.get('key_ref')) for row in authentications.values()):
        raise BridgeRejected('profile.mac_key_contrast', 'source-declared generation/verification key mismatch requires a separate profile; it is not evidence of incorrect target generation', unsupported=True)
    require(projection.get('schema_version') == 'sylph-tr.semantic-action-dsl-projection/1.0',
        'projection.version', 'unknown canonical projection version')
    require(plan.get('schema_version') == 'sylph-tr.semantic-action-plan/1.0',
        'plan.version', 'unknown action plan version')
    require(set(plan) == {'schema_version', 'protocol_id', 'steps'}, 'plan.fields', 'closed source action plan required')
    if (any(row.kind not in {'Agent', 'Nonce', 'Challenge', 'Transcript', 'Signature', 'Mac', 'Verified', 'Payload', 'Request', 'SessionId'} for row in env.values.values())
            or any(key['kind'] not in {'signing_private', 'verification_public', 'shared'} for key in env.keys.values())
            or any(state['initial'] for state in env.states.values())
            or any(env.values[ref].kind == 'Verified' for state in env.states.values() for ref in state['fields'])
            or any(env.initial_values.values())
            or any('argument_correspondence' in goal or goal['kind'] not in {'injective_agreement', 'noninjective_agreement', 'exists_trace'} for goal in env.security_goals)):
        raise BridgeRejected('profile.construct', 'initial knowledge/state or extended crypto/goal requires a separate profile', unsupported=True)
    threat = env.normalized.get('threat_model', {})
    if (threat.get('network') != 'active_dolev_yao'
            or any(row['timing'] != 'any_time' or env.keys[row['key_id']]['kind'] not in {'signing_private','shared'}
                   for row in threat.get('compromises', []))):
        raise BridgeRejected('profile.threat', 'only explicit active Dolev-Yao and unrestricted declared signing/shared-key disclosure are supported; timing is never discarded', unsupported=True)
    if any(key.get('initialization') != 'repeatable' for key in env.keys.values() if key['kind'] == 'signing_private'):
        raise BridgeRejected('profile.initialization', 'explicit repeatable signing registration is required by this profile', unsupported=True)
    shared_keys={kid:key for kid,key in env.keys.items() if key['kind']=='shared'}
    if any(key.get('trust_source')!='initial' or key.get('initialization')!='at_most_once'
           or key.get('instance_scope')!='global' for key in shared_keys.values()):
        raise BridgeRejected('profile.shared_initialization', 'shared keys require an explicit global at_most_once initial setup in this profile', unsupported=True)
    steps = plan.get('steps')
    require(isinstance(steps, list) and 0 < len(steps) <= 64, 'plan.steps', 'bounded nonempty source steps required')
    source_steps = {}
    for step in steps:
        require(isinstance(step, Mapping) and set(step) == {'step_id', 'role', 'operations'}, 'plan.step', 'closed source step required')
        require(step['role'] in env.roles and step['step_id'] not in source_steps, 'plan.role', 'unknown role or duplicate source step')
        require(isinstance(step['operations'], list) and len(step['operations']) <= 128, 'plan.operations', 'bounded operations required')
        if any(not isinstance(op, Mapping) or op.get('kind') not in SUPPORTED for op in step['operations']):
            raise BridgeRejected('profile.operation', 'an actual source operation is outside the declared signature fragment', unsupported=True)
        for op in step['operations']:
            if op['kind'] == 'verify_registered_signature' and 'public_key_ref' in op:
                raise BridgeRejected('profile.advertised_key', 'advertised key pinning needs its own profile', unsupported=True)
            require(set(op) == _FIELDS[op['kind']], 'plan.operation_fields', 'missing or unknown source operation fields')
        require(all(op['kind'] != 'terminate' or index == len(step['operations'])-1 for index, op in enumerate(step['operations'])),
            'plan.termination', 'termination cannot be followed by another source operation')
        source_steps[step['step_id']] = step
    source = env.normalized.get('source_semantics', {})
    if source.get('schema_version') in {'sylph-tr.source-semantics/2.0','sylph-tr.source-semantics/3.0'}:
        occurrences = [r for r in source['behavior_constraints'] if r['kind'] == 'message_occurrence']
        expected = Counter((r['message_id'], r['direction'], r['role']) for r in occurrences)
        observed = Counter((op['message_id'], op['kind'], step['role']) for step in steps for op in step['operations']
                           if op['kind'] in {'send_message', 'receive_message'})
        require(expected == observed, 'source.message_occurrences', 'actual source actions omit, duplicate or change declared message occurrences')
        if any(r['occurrence'] != 'required' for r in occurrences):
            raise BridgeRejected('profile.message_branch', 'optional/conditional occurrences need a separate executability/refinement profile', unsupported=True)
        _source_condition_paths(source, env, steps)
    ir = projection['typed_action_ir']
    from sylph_tr.compiler.semantic_action_policy import ACTION_PLANNING_POLICY_VERSION
    require(ir.get('planning_policy_version') == ACTION_PLANNING_POLICY_VERSION,
        'ir.planning_policy', 'historical planning policy requires current reanalysis')
    require(projection['protocol_dsl'].get('task_mode') == source.get('task_mode'),
        'source.task_mode', 'DSL task mode is not bound to the actual source contract')
    require(ir.get('schema_version') == 'sylph-tr.typed-action-ir/1.0' and ir.get('protocol_id') == env.protocol_id == plan.get('protocol_id'),
        'ir.version', 'source/IR protocol or version mismatch')
    require(ir.get('requirement_sha256') == canonical_sha256(env.normalized), 'ir.environment', 'IR is not bound to the actual environment')
    require(ir.get('typed_action_ir_sha256') == canonical_sha256({k: v for k, v in ir.items() if k != 'typed_action_ir_sha256'}), 'ir.hash', 'actual IR bytes differ from identity')
    require(ir.get('model_semantic_action_plan_sha256') == canonical_sha256(plan), 'ir.source_plan', 'IR source-plan identity differs from actual input')
    transitions = ir['transitions']
    scheduled = {**dict(plan), 'steps': [{field: t[field] for field in ('step_id', 'role', 'operations')} for t in transitions]}
    require(ir.get('semantic_action_plan_sha256') == canonical_sha256(scheduled), 'ir.scheduled_plan', 'IR scheduled-plan digest differs from actual operations')
    require(ir.get('requirement_events') == dict(env.events) and ir.get('security_goals') == list(env.security_goals),
        'ir.requirements', 'IR events/goals contradict frozen environment')
    require(len(transitions) == len(source_steps) and {t['step_id'] for t in transitions} == set(source_steps),
        'ir.steps', 'split/added/removed transitions require a separate checked profile')
    for transition in transitions:
        step = source_steps[transition['step_id']]
        require(transition['role'] == step['role'] and _premise_order(transition['operations']) == _premise_order(step['operations']),
            'ir.operations', 'IR changed a source role or operation')
    compiled = deepcopy(projection['compiled_protocol'])
    mapping = compiled.get('surface_mapping')
    if mapping is not None:
        require(isinstance(mapping, dict) and mapping.get('environment_sha256') == canonical_sha256(env.normalized)
                and mapping.get('source_plan_sha256') == canonical_sha256(plan),
                'model.mapping_binding', 'surface mapping is bound to a different actual source')
    try:
        units, actual_surface = actual_units(compiled, env.protocol_id)
    except TamarinSurfaceError as exc:
        # No parsed representation means no semantic-deviation conclusion.
        # This says nothing about acceptance by the official Tamarin parser.
        raise BridgeRejected('surface.unparsed_representation', str(exc), unsupported=True) from exc
    if 'codegen_units' in compiled:
        # Even a coordinated replacement of generated units cannot change the
        # independently parsed meaning used below.
        raw_units = actual_units({k:v for k,v in compiled.items() if k != 'surface_mapping'}, env.protocol_id)[0] if mapping else units
        require(normalize_formula(compiled['codegen_units']) in [normalize_formula(units), normalize_formula(raw_units)],
                'model.units', 'generator metadata differs from actual model declarations')
    compiled['codegen_units'] = units
    compiled['tamarin_plan'] = {'builtins': ['signing'] if any(k['kind']=='signing_private' for k in env.keys.values()) else [],
        'functions': [{'name':'mac','arity':2}] if any(r['kind']=='mac' for r in authentications.values()) else []}
    require(actual_surface['crypto_declarations'] == compiled['tamarin_plan'], 'model.crypto_declarations',
            'actual builtin/equational declarations differ from the frozen supported source')
    surface = crosscheck_codegen_surface(compiled)
    require(len(surface['rules']) <= 128, 'model.size', 'rule limit exceeded')
    rules = {rule['name']: rule for rule in units if rule['kind'] == 'rule'}
    require(len(rules) == len(surface['rules']), 'model.duplicate_rule', 'duplicate actual rules')
    checked = check_event_compilation(env, {'steps': transitions}, compiled)
    require(checked['passed'], 'source.event_compilation', str(checked['violations']))
    restrictions = [u for u in compiled['codegen_units'] if u.get('kind') == 'restriction']
    require(len(restrictions)==1+len(shared_keys) and {u.get('name') for u in restrictions} ==
        {'Equality',*['UniqueRegistration_'+kid for kid in shared_keys]}, 'model.restriction', 'additional or missing restriction is not authorized')
    for kid,key in shared_keys.items():
        owners=['owner'+str(i) for i in range(len(key['owners']))]
        def registered(time):return {'kind':'action','fact':{'name':'Registered_'+kid,'arguments':owners,'persistent':False},'timepoint':'#'+time}
        formula=_quantifier('all',owners,['i','j'],{'kind':'implies','left':_and([registered('i'),registered('j')]),
            'right':{'kind':'equality','left':'#i','right':'#j','operator':'='}})
        actual=next(u for u in restrictions if u['name']=='UniqueRegistration_'+kid)
        require(normalize_formula(actual['formula'])==normalize_formula(formula),'source.registration_policy',
            'actual uniqueness restriction must preserve all declared owners and identical registration timestamps')
    allowed_rules = set()
    obligations = [{'kind': 'semantic_relation', 'category': category, 'output_ref': ref,
        'declaration': deepcopy(declaration)} for category in ('transcripts', 'authentications')
        for ref, declaration in sorted(relations.get(category, {}).items())]
    interfaces = {}
    available_states, state_creates, state_consumes = set(), Counter(), Counter()
    emitted_events, sent_messages = [], set()
    constructed_transcripts = set()
    authentication_coverage = {ref: set() for ref in authentications}
    terminal_count = 0
    for step in transitions:
        refs = set()
        for op in step['operations']:
            if op['kind'] in {'send_message', 'receive_message'}:
                message = env.messages[op['message_id']]
                refs.update(message.get('receive_fields', message['fields']) if op['kind'] == 'receive_message' else message['fields'])
            if op['kind'] in {'create_state', 'consume_state', 'read_persistent_state'}: refs.update(env.states[op['state_id']]['fields'])
        interfaces[step['step_id']] = refs - env.public_values
    # Exact registration rules, including owned persistent key facts and public
    # key publication. A source key is not an unbound public atom.
    for key_id, key in env.keys.items():
        if key['kind'] != 'signing_private':
            continue
        name = 'SetupLtk_' + key_id
        allowed_rules.add(name)
        owner = "'" + key['owner'] + "'"
        rule = rules.get(name)
        fresh = [f for f in (rule or {}).get('premises', []) if f['name'] == 'Fr']
        require(len(fresh) == 1 and len(fresh[0]['arguments']) == 1 and fresh[0]['arguments'][0].startswith('~'),
            'source.key_registration', 'registration needs one actual fresh key binder')
        private = fresh[0]['arguments'][0]
        wanted = {'premises': [{'name': 'Fr', 'arguments': [private], 'persistent': False}],
            'actions': [{'name': 'Registered_' + key_id, 'arguments': [owner], 'persistent': False}],
            'conclusions': [{'name': 'Ltk_' + key_id, 'arguments': [owner, private], 'persistent': True},
                {'name': 'Pk_' + key_id, 'arguments': [owner, 'pk(' + private + ')'], 'persistent': True},
                {'name': 'Out', 'arguments': ['pk(' + private + ')'], 'persistent': False}]}
        rule = rules.get(name)
        require(rule is not None and rule['let_bindings'] == [] and all(
            _counter([_plain_fact(f) for f in rule[section]]) == _counter(facts) for section, facts in wanted.items()),
            'source.key_registration', 'actual key setup differs from owner, fresh source, persistence or publication')
        obligations.append({'kind': 'key_registration', 'key_id': key_id, 'owner': key['owner'], 'rule': name})
    for key_id,key in shared_keys.items():
        name='SetupShared_'+key_id;allowed_rules.add(name);rule=rules.get(name)
        fresh=[f for f in (rule or {}).get('premises',[]) if f['name']=='Fr']
        require(len(fresh)==1 and len(fresh[0]['arguments'])==1 and fresh[0]['arguments'][0].startswith('~'),
            'source.shared_registration','shared setup must freshly bind exactly one key')
        owners=["'"+owner+"'" for owner in key['owners']];material=fresh[0]['arguments'][0]
        wanted={'premises':[{'name':'Fr','arguments':[material],'persistent':False}],
            'actions':[{'name':'Registered_'+key_id,'arguments':owners,'persistent':False}],
            'conclusions':[{'name':'Shared_'+key_id,'arguments':[*owners,material],'persistent':True}]}
        require(rule is not None and rule['let_bindings']==[] and all(
            _counter([_plain_fact(f) for f in rule[section]])==_counter(facts) for section,facts in wanted.items()),
            'source.shared_registration','shared setup changed owners, key origin, persistence, registration event or outputs')
        obligations.append({'kind':'shared_key_registration','key_id':key_id,'owners':key['owners'],
            'initialization':'at_most_once','instance_scope':'global','rule':name})
    # Reconstruct the adversary's disclosure transitions from the validated
    # source threat contract, not the compiler's capability or rule metadata.
    # The private key instance must be the very same persistent premise value.
    for capability in threat['compromises']:
        key_id = capability['key_id']
        key = env.keys[key_id]
        name = 'Compromise_' + capability['id']
        allowed_rules.add(name)
        rule = rules.get(name)
        require(rule is not None, 'source.compromise_missing', 'declared key disclosure has no actual rule')
        premises = rule['premises']
        owners=key['owners'] if key['kind']=='shared' else [key['owner']]
        prefix='Shared_' if key['kind']=='shared' else 'Ltk_'
        require(len(premises) == 1 and len(premises[0]['arguments']) == len(owners)+1,
            'source.compromise_premise', 'disclosure needs one owned persistent private-key premise')
        private = premises[0]['arguments'][-1]
        import re
        require(re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*', private) is not None
            and private not in env.values and private not in symbols.values(),
            'source.compromise_binding', 'disclosure must bind a key instance, not a public atom or source value')
        owner_terms=["'"+owner+"'" for owner in owners]
        wanted = {'premises': [{'name':prefix + key_id,'arguments':[*owner_terms,private],'persistent':True}],
            'actions': [{'name':'Reveal_' + key_id,'arguments':owner_terms,'persistent':False}],
            'conclusions': [{'name':'Out','arguments':[private],'persistent':False}]}
        require(rule['let_bindings'] == [] and all(_counter([_plain_fact(f) for f in rule[section]]) == _counter(facts)
            for section, facts in wanted.items()), 'source.compromise_inventory',
            'actual disclosure changed key identity, owner, persistence, event, output or enabling conditions')
        obligations.append({'kind':'reveal_long_term_key','capability_id':capability['id'],
            'key_id':key_id,'owner':key['owner'],'owners':owners,'timing':'any_time','rule':name,
            'source_capability_sha256':canonical_sha256(capability)})
    for step in transitions:
        name = 'Step_' + step['step_id']
        allowed_rules.add(name)
        require(name in rules, 'source.rule', 'source transition has no actual rule')
        rule, expected = rules[name], {'premises': [], 'actions': [], 'conclusions': []}
        fresh = {op['value_ref'] for op in step['operations'] if op['kind'] == 'fresh_value'}
        scope, verified = set(env.public_values), set()
        created_here, equality, bound_here = set(), {}, set()
        declared = {row['name'] for row in rule['let_bindings']}
        key_bindings = {}
        def key_variable(fact_name,arity=2):
            candidates = [f for f in rule['premises'] if f['name'] == fact_name]
            require(len(candidates) == 1 and len(candidates[0]['arguments']) == arity, 'source.key_binding', 'one actual persistent key binding required')
            name = candidates[0]['arguments'][-1]
            import re
            require(re.fullmatch('[A-Za-z][A-Za-z0-9_]*', name) is not None and name not in env.values
                and name not in symbols.values()
                and (name not in key_bindings or key_bindings[name] == fact_name), 'source.key_capture', 'key binder captures source data or a different key')
            key_bindings[name] = fact_name
            return name
        def representative(ref):
            while ref in equality:
                ref = equality[ref]
            return ref
        def bind(ref):
            require(ref not in scope, 'source.duplicate_binding', 'a source computation overwrites an existing local observation')
            scope.add(ref)
            bound_here.add(ref)
        def value(ref):
            require(ref in env.values, 'source.value', 'unknown source reference')
            return "'" + ref + "'" if ref in env.public_values else '~' + symbols.get(ref,ref) if ref in fresh else symbols.get(ref,ref)
        def fact(section, fact_name, args, persistent=False, *, shared=False):
            candidate = {'name': fact_name, 'arguments': args, 'persistent': persistent}
            # Only a registered persistent key premise is shared across local
            # computations. Every source state/event/guard occurrence counts.
            if not shared or candidate not in expected[section]:
                expected[section].append(candidate)
        for index, op in enumerate(step['operations']):
            kind = op['kind']
            if kind == 'fresh_value':
                ref = op['value_ref']
                require(next(v.get('source') for v in env.normalized['values'] if v['id'] == ref) in {None, 'fresh'},
                    'source.fresh_origin', 'fresh generation replaced a declared received/initial value')
                require(env.value_creators[ref] == step['role'] and env.values[ref].kind in {'Nonce', 'Challenge', 'SessionId'} and ref not in scope, 'source.fresh', 'fresh owner/type/scope differs')
                bind(ref)
                fact('premises', 'Fr', [value(ref)])
            elif kind in {'receive_message', 'send_message'}:
                message = env.messages[op['message_id']]
                if kind == 'receive_message':
                    message = {**message, 'fields': message.get('receive_fields', message['fields'])}
                require(step['role'] == message['receiver' if kind == 'receive_message' else 'sender'], 'source.message_role', 'message role differs')
                if kind == 'receive_message':
                    # Independently check the actual source fields and attacker
                    # declaration; do not trust compiler scheduling metadata.
                    public_input = (threat['network'] == 'active_dolev_yao' and bool(message['fields'])
                                    and set(message['fields']) <= env.public_values)
                    require(op['message_id'] in sent_messages or public_input,
                        'source.message_not_sent', 'input requires an earlier source send or independently public attacker input')
                    if set(message['fields']) & bound_here:
                        raise BridgeRejected('profile.rebound_network_value', 'overlapping dynamic network/local observations need a separate evidence profile', unsupported=True)
                    scope.update(message['fields'])
                    bound_here.update(message['fields'])
                else:
                    require(set(message['fields']) <= scope, 'source.send_scope', 'message includes an unavailable field')
                    sent_messages.add(op['message_id'])
                args = [value(ref) for ref in message['fields']]
                packed = args[0] if len(args) == 1 else '<' + ', '.join(args) + '>'
                fact('premises' if kind == 'receive_message' else 'conclusions', 'In' if kind == 'receive_message' else 'Out', [packed])
            elif kind in {'create_state', 'consume_state', 'read_persistent_state'}:
                state = env.states[op['state_id']]
                require(step['role'] in state['access_roles'], 'source.state_role', 'state access is not declared')
                if kind in {'consume_state', 'read_persistent_state'}:
                    require(state['persistent'] is (kind == 'read_persistent_state'),
                        'source.state_persistence', 'persistent state must be read, and linear state must be consumed')
                    require(op['state_id'] not in created_here and op['state_id'] in available_states,
                        'source.state_lifecycle', 'state must be available from a distinct earlier transition')
                    if (set(state['fields']) & scope) - env.public_values:
                        raise BridgeRejected('profile.overlapping_state_observation', 'dynamic state/network overlap needs explicit supported correspondence', unsupported=True)
                    if kind == 'consume_state':
                        available_states.remove(op['state_id'])
                        state_consumes[op['state_id']] += 1
                        require(state_consumes[op['state_id']] == 1, 'source.state_lifecycle', 'a declared linear continuation is consumed more than once')
                    scope.update(state['fields'])
                    bound_here.update(state['fields'])
                else:
                    require(set(state['fields']) <= scope, 'source.state_scope', 'state carries unavailable values')
                    require(op['state_id'] not in available_states, 'source.state_lifecycle', 'a declared state already exists')
                    available_states.add(op['state_id'])
                    created_here.add(op['state_id'])
                    state_creates[op['state_id']] += 1
                fact('conclusions' if kind == 'create_state' else 'premises', 'State_' + op['state_id'],
                    ["'" + state['owner'] + "'", *[value(ref) for ref in state['fields']]], state['persistent'])
            elif kind in {'build_transcript', 'bind_identity', 'bind_context'}:
                refs = op['components'] if kind == 'build_transcript' else [op['transcript_ref'], op['identity_ref' if kind == 'bind_identity' else 'context_ref']]
                require(set(refs) <= scope, 'source.derivation', 'transcript input is unavailable')
                require(len(refs) >= 2, 'source.transcript_arity', 'a transcript needs at least two ordered components')
                if kind != 'build_transcript':
                    require(env.values[op['transcript_ref']].kind == 'Transcript', 'source.binding_type', 'binding prefix must be a Transcript')
                    require(env.values[refs[1]].kind in ({'Agent'} if kind == 'bind_identity' else {'Request', 'Payload', 'SessionId'}),
                        'source.binding_type', 'binding operand category differs from the declared operation')
                    require(op['output_ref'] in transcripts, 'source.transcript_relation', 'binding requires an explicit frozen ordered relation')
                if op['output_ref'] in transcripts:
                    require(list(transcripts[op['output_ref']]) == refs, 'source.transcript_relation', 'actual ordered transcript components contradict the frozen relation')
                    constructed_transcripts.add(op['output_ref'])
                require(env.values[op['output_ref']].kind == 'Transcript', 'source.transcript_type', 'transcript output has a different declared type')
                bind(op['output_ref'])
            elif kind == 'sign_registered':
                key = env.keys[op['key_ref']]
                require(key['kind'] == 'signing_private' and key['owner'] == step['role'] and op['message_ref'] in scope, 'source.signing_role', 'signing ownership or message scope differs')
                signature = env.values[op['output_ref']]
                require(signature.kind == 'Signature' and signature.signer == step['role'] and signature.message_type == env.values[op['message_ref']]
                    and signature.key_ref in (None, op['key_ref']), 'source.signature_type', 'signature type/message/key identity differs')
                for verified_ref, relation in authentications.items():
                    if relation['evidence_ref'] == op['output_ref']:
                        require(relation['producer_role'] == step['role'] and representative(relation['message_ref']) == representative(op['message_ref']),
                            'source.authentication_relation', 'actual signature producer/message contradict the frozen authentication relation')
                        authentication_coverage[verified_ref].add('producer')
                fact('premises', 'Ltk_' + op['key_ref'], ["'" + key['owner'] + "'", key_variable('Ltk_' + op['key_ref'])], True, shared=True)
                bind(op['output_ref'])
            elif kind == 'verify_registered_signature':
                key = env.keys[op['key_ref']]
                private = key.get('paired_with')
                matches = [k for k, row in env.keys.items() if row['kind'] == 'signing_private' and row['owner'] == key['owner']]
                private = private or (matches[0] if len(matches) == 1 else None)
                require(private is not None and key['kind'] == 'verification_public' and key['trust_source'] in {'registered', 'initial', 'certificate'}, 'source.verification_key', 'verification key pair/trust is ambiguous')
                require({op['message_ref'], op['signature_ref']} <= scope, 'source.verify_scope', 'verification input is unavailable')
                signature, verified_type = env.values[op['signature_ref']], env.values[op['output_ref']]
                require(signature.kind == 'Signature' and signature.signer == key['owner'] and signature.key_ref in (None, private)
                    and signature.message_type == env.values[op['message_ref']] and verified_type.kind == 'Verified'
                    and verified_type.message_type == env.values[op['message_ref']], 'source.verification_type', 'verification signature/key/output types differ')
                relation = authentications.get(op['output_ref'])
                if relation is not None:
                    require(relation['verifier_role'] == step['role'] and relation['evidence_ref'] == op['signature_ref']
                        and representative(relation['message_ref']) == representative(op['message_ref']),
                        'source.authentication_relation', 'actual verifier/evidence/message contradict the frozen authentication relation')
                    authentication_coverage[op['output_ref']].add('verifier')
                fact('premises', 'Pk_' + private, ["'" + key['owner'] + "'", key_variable('Pk_' + private)], True, shared=True)
                fact('actions', 'Eq', [op['output_ref'], 'true'])
                if 'public_key_ref' in op:
                    raise BridgeRejected('profile.advertised_key', 'advertised key pinning needs its own profile', unsupported=True)
                bind(op['output_ref'])
                verified.add(op['output_ref'])
            elif kind in {'compute_mac','verify_mac'}:
                key=env.keys[op['key_ref']]
                require(key['kind']=='shared' and step['role'] in key['owners'] and op['message_ref'] in scope,
                    'source.mac_role','MAC operation requires an owned shared key and available message')
                material=key_variable('Shared_'+op['key_ref'],len(key['owners'])+1)
                fact('premises','Shared_'+op['key_ref'],[*["'"+r+"'" for r in key['owners']],material],True,shared=True)
                evidence_ref=op['output_ref'] if kind=='compute_mac' else op['mac_ref']
                evidence=env.values[evidence_ref]
                require(evidence.kind=='Mac' and set(evidence.owners)==set(key['owners'])
                    and evidence.key_ref==op['key_ref'] and evidence.message_type==env.values[op['message_ref']],
                    'source.mac_type','MAC evidence owner, key identity or message type differs')
                if kind=='compute_mac':
                    for verified_ref,relation in authentications.items():
                        if relation['evidence_ref']==op['output_ref']:
                            require(relation['kind']=='mac' and relation['producer_role']==step['role']
                                and relation['key_ref']==op['key_ref']
                                and representative(relation['message_ref'])==representative(op['message_ref']),
                                'source.authentication_relation','MAC production contradicts its source relation')
                            authentication_coverage[verified_ref].add('producer')
                else:
                    require(op['mac_ref'] in scope and env.values[op['output_ref']].kind=='Verified'
                        and env.values[op['output_ref']].message_type==env.values[op['message_ref']],
                        'source.mac_verification_type','MAC verification input/output is unavailable or differently typed')
                    relation=authentications.get(op['output_ref'])
                    require(relation is not None and relation['kind']=='mac' and relation['verifier_role']==step['role']
                        and relation['verification_key_ref']==op['key_ref'] and relation['evidence_ref']==op['mac_ref']
                        and representative(relation['message_ref'])==representative(op['message_ref']),
                        'source.authentication_relation','MAC verifier, key, evidence or message contradicts its source relation')
                    authentication_coverage[op['output_ref']].add('verifier')
                    fact('actions','Eq',[value(op['mac_ref']),'calculated_'+symbols.get(op['output_ref'],op['output_ref'])])
                    verified.add(op['output_ref'])
                bind(op['output_ref'])
            elif kind in {'emit_running', 'emit_commit', 'emit_secret'}:
                event = env.events[op['event_id']]
                require(event['kind'] == {'emit_running': 'running', 'emit_commit': 'commit', 'emit_secret': 'secret'}[kind], 'source.event_kind', 'event operation kind differs from declaration')
                require(set(event['arguments']) <= scope and step['role'] in event['emitter_roles'], 'source.event_scope', 'event fields/role differ')
                require(set(event['guard_verified']) <= verified, 'source.event_verified', 'event lacks actually successful local verification')
                fact('actions', 'Event_' + op['event_id'], [value(ref) for ref in event['arguments']])
                emitted_events.append(op['event_id'])
            elif kind == 'compare_bound_field':
                require({op['left_ref'], op['right_ref']} <= scope, 'source.compare_scope', 'comparison input unavailable')
                require(env.values[op['left_ref']] == env.values[op['right_ref']], 'source.compare_type', 'comparison types differ')
                fact('actions', 'Eq', [value(op['left_ref']), value(op['right_ref'])])
                left, right = representative(op['left_ref']), representative(op['right_ref'])
                if left != right:
                    equality[max(left, right)] = min(left, right)
            elif kind == 'terminate':
                require(all(env.states[sid]['persistent'] for sid in created_here),
                    'source.terminal_state_output', 'a terminal transition cannot create a linear continuation')
                terminal_count += 1
            obligations.append({'kind': kind, 'step_id': step['step_id'], 'operation_index': index,
                'role': step['role'], 'source_operation_sha256': canonical_sha256(op), 'rule': name})
        expected_aliases={symbols.get(op['output_ref'],op['output_ref']) for op in step['operations'] if 'output_ref' in op}
        expected_aliases.update('calculated_'+symbols.get(op['output_ref'],op['output_ref']) for op in step['operations'] if op['kind']=='verify_mac')
        require(declared == expected_aliases,
            'source.bindings', 'missing or extra target let binding')
        require(step.get('scope_out') == sorted(scope) and step.get('verified_evidence') == sorted(verified)
            and step.get('terminal') is any(op['kind'] == 'terminate' for op in step['operations']),
            'ir.scope', 'IR scope/verified evidence/termination contradict actual source operations')
        for section in expected:
            actual = [_plain_fact(f) for f in rule[section]]
            # Host completion markers are checked for exact step multiplicity;
            # they are not silently permitted arbitrary actions.
            if section == 'actions':
                markers = [f for f in actual if f['name'].startswith('Event_HostStepReached_')]
                require(len(markers) == 1 and markers[0]['name'] == 'Event_HostStepReached_' + step['step_id'] and not markers[0]['persistent'],
                    'source.completion_marker', 'step completion marker was removed, duplicated or changed')
                marker_refs = sorted(ref for ref in interfaces[step['step_id']] if sum(ref in values for values in interfaces.values()) > 1)
                require(markers[0]['arguments'] == [value(ref) for ref in marker_refs], 'source.completion_fields', 'completion witness dropped or changed a cross-transition interface')
                actual = [f for f in actual if f not in markers]
            require(_counter(actual) == _counter(expected[section]), 'source.fact_inventory', name + '.' + section + ' has extra, missing or altered facts')
    require(all(env.states[sid]['persistent'] for sid in available_states),
        'source.state_lifecycle', 'a created linear continuation remains unconsumed')
    require(terminal_count > 0, 'source.no_terminal', 'at least one actual source transition must terminate')
    if set(transcripts) != constructed_transcripts or any(rows != {'producer', 'verifier'} for rows in authentication_coverage.values()):
        raise BridgeRejected('profile.unrealized_relation', 'every frozen relation in this profile needs an actual checked construction or signature producer and verifier; unused declarations remain open', unsupported=True)
    lifecycle = {sid: {'persistent': state['persistent'], 'initial': False, 'create_count': state_creates[sid],
        'consume_count': state_consumes[sid], 'available_at_end': sid in available_states}
        for sid, state in env.states.items()}
    require(canonical_sha256(ir.get('state_lifecycle')) == canonical_sha256(lifecycle)
        and ir.get('emitted_events') == emitted_events, 'ir.lifecycle', 'IR lifecycle/event multiplicities differ from checked source occurrences')
    for goal in env.security_goals:
        if goal['kind'] in {'injective_agreement', 'noninjective_agreement'}:
            require(emitted_events.count(goal['running_event']) == emitted_events.count(goal['commit_event']) == 1,
                'source.event_multiplicity', 'agreement requires one actual source occurrence of each designated event')
    require(set(rules) == allowed_rules, 'source.extra_rule', 'an undeclared target rule changes protocol behavior')
    _check_properties(env, transitions, compiled, interfaces)
    source = env.normalized.get('source_semantics',{})
    if 'atomic_groups' in source:
        # Independently assign each actual operation to its source group and
        # require a bijection between nonempty rules and complete groups.
        owners, expected_counts = {}, Counter()
        for group in source['atomic_groups']:
            for op in group['operations']:
                token = (group['role'],op['kind'],op['ref'])
                require(token not in owners,'source.atomic_scope','ambiguous repeated source operation requires a distinct occurrence identity')
                owners[token] = group['group_id']; expected_counts[token] += 1
        from sylph_tr.requirements.atomic_behavior import ACTION_FIELDS
        actual_counts, groups_to_rules = Counter(), {}
        for step in transitions:
            groups = set()
            for op in step['operations']:
                if op['kind']=='terminate': continue
                if op['kind']=='compare_bound_field':
                    rows = [r for r in source['behavior_constraints'] if r['kind']=='compare' and r['role']==step['role']
                            and {r['left_ref'],r['right_ref']}=={op['left_ref'],op['right_ref']}]
                    require(len(rows)==1,'source.atomic_scope','comparison source identity is ambiguous')
                    ref = rows[0]['constraint_id']
                else: ref = op[ACTION_FIELDS[op['kind']]]
                token = (step['role'],op['kind'],ref)
                require(token in owners,'source.atomic_scope','actual operation has no source atomic occurrence')
                groups.add(owners[token]); actual_counts[token] += 1
            require(len(groups)<=1,'source.atomic_scope','one target rule merged independent source groups')
            for group in groups:
                require(group not in groups_to_rules,'source.atomic_scope','one source group was split across rules')
                groups_to_rules[group] = step['step_id']
        require(actual_counts==expected_counts,'source.atomic_scope','source atomic operation coverage differs')
    return env, surface, obligations, checked
