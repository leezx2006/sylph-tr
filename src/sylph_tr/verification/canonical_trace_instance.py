"""Concrete source executions and closed Lean instances for the trace core.

The finite scheduler is only a witness producer. It does not establish safety,
find every execution, or reinterpret target expressions as source answers.
Exported proof text has no authority until independently compiled by Lean.
"""
from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.canonical_trace_refinement import lean_trace_declarations


VERSION = 'sylph-tr.canonical-trace-instance/3.0'


class TraceInstanceRejected(ValueError):
    def __init__(self, code, detail):
        self.code = code
        super().__init__(code + ': ' + detail)


def _require(condition, code, detail):
    if not condition:
        raise TraceInstanceRejected(code, detail)


def _term_key(term):
    return json.dumps(term, sort_keys=True, separators=(',', ':'))


def _children(term):
    if term['kind'] == 'pair':
        return [term['left'], term['right']]
    return term.get('arguments', [])


def _ground(term, depth=0):
    if not isinstance(term, dict) or depth > 32:
        return False
    kind = term.get('kind')
    if kind == 'atom':
        return set(term) == {'kind', 'slot'} and type(term['slot']) is int and term['slot'] >= 0
    if kind == 'pair':
        return set(term) == {'kind', 'left', 'right'} and all(_ground(c, depth + 1) for c in _children(term))
    if kind in {'app1', 'app2', 'app3'}:
        return (set(term) == {'kind', 'symbol', 'arguments'} and type(term['symbol']) is int
                and term['symbol'] >= 0 and isinstance(term['arguments'], list)
                and len(term['arguments']) == int(kind[-1])
                and all(_ground(c, depth + 1) for c in term['arguments']))
    return False


def _instantiate(term, substitution):
    if term['kind'] == 'var':
        _require(term['binder'] in substitution, 'instance.unbound', 'rule variable has no ground assignment')
        return deepcopy(substitution[term['binder']])
    value = deepcopy(term)
    if term['kind'] == 'pair':
        value.update(left=_instantiate(term['left'], substitution), right=_instantiate(term['right'], substitution))
    elif 'arguments' in term:
        value['arguments'] = [_instantiate(c, substitution) for c in term['arguments']]
    return value


def _fact(fact, substitution):
    return {**deepcopy(fact), 'arguments': [_instantiate(term, substitution) for term in fact['arguments']]}


def _guard(guard, substitution):
    return {key: value if key == 'kind' else _instantiate(value, substitution) for key, value in guard.items()}


def _guard_holds(guard):
    if guard['kind'] == 'equal':
        return guard['left'] == guard['right']
    signature, public = guard['signature'], guard['public_key']
    return (signature['kind'] == 'app2' and signature['symbol'] == 1
            and public['kind'] == 'app1' and public['symbol'] == 0
            and signature['arguments'][0] == guard['message']
            and signature['arguments'][1] == public['arguments'][0])


def _knowledge_closure(knowledge):
    """Finite pair projections; signatures and public keys have no destructor."""
    rows = {}
    def visit(term, proof):
        key = _term_key(term)
        if key in rows:
            return
        rows[key] = (deepcopy(term), proof)
        if term['kind'] == 'pair':
            visit(term['left'], {'kind': 'left', 'premise': proof})
            visit(term['right'], {'kind': 'right', 'premise': proof})
    for index, term in enumerate(knowledge):
        visit(term, {'kind': 'known', 'index': index})
    return rows


def _derive(term, knowledge, public):
    known = _knowledge_closure(knowledge)
    def derive(value):
        key = _term_key(value)
        if key in known:
            return deepcopy(known[key][1])
        if value['kind'] == 'atom':
            return {'kind': 'publicAtom', 'name': value['slot']} if value['slot'] in public else None
        if value['kind'] not in {'pair', 'app1', 'app2', 'app3'}:
            return None
        children = [derive(child) for child in _children(value)]
        if any(child is None for child in children):
            return None
        return {'kind': value['kind'], 'children': children}
    return derive(term)


def _unify(pattern, value, substitution):
    result = deepcopy(substitution)
    def visit(left, right):
        if left['kind'] == 'var':
            binder = left['binder']
            if binder in result:
                return result[binder] == right
            result[binder] = deepcopy(right)
            return True
        if left['kind'] != right['kind']:
            return False
        if left['kind'] == 'atom':
            return left['slot'] == right['slot']
        if left.get('symbol') != right.get('symbol'):
            return False
        a, b = _children(left), _children(right)
        return len(a) == len(b) and all(visit(x, y) for x, y in zip(a, b))
    return result if visit(pattern, value) else None


def _match_fact(pattern, value, substitution):
    if pattern['signature'] != value['signature'] or len(pattern['arguments']) != len(value['arguments']):
        return None
    result = deepcopy(substitution)
    for left, right in zip(pattern['arguments'], value['arguments']):
        result = _unify(left, right, result)
        if result is None:
            break
    return result


def _rules(witness):
    trace = witness['trace_refinement']
    rules = trace['source_rules']
    _require(isinstance(rules, list) and 0 < len(rules) <= 128, 'instance.rules', 'bounded source rules required')
    _require(all(type(rule['rule_id']) is int for rule in rules)
             and len({rule['rule_id'] for rule in rules}) == len(rules), 'instance.rules', 'unique numeric rule identities required')
    public = trace['public_atoms']
    _require(all(type(name) is int and name >= 0 for name in public), 'instance.public', 'numeric public atoms required')
    return rules, public


def _initial():
    return {'linear': [], 'persistent': [], 'knowledge': [], 'used_names': []}


def _execute(rule, state, substitution, fresh, public):
    _require(all(type(key) is int and key >= 0 and _ground(term) for key, term in substitution.items()),
             'instance.ground', 'substitutions must map numeric binders to ground constructor terms')
    _require(len(fresh) == len(rule['fresh_binders']) and all(type(n) is int and n >= 0 for n in fresh)
             and len(set(fresh)) == len(fresh), 'instance.fresh', 'fresh vector must be distinct and match the binders')
    _require(all(name not in state['used_names'] and name not in public for name in fresh),
             'instance.fresh', 'fresh name is reused or publicly known initially')
    _require(all(substitution.get(binder) == {'kind': 'atom', 'slot': name}
                 for binder, name in zip(rule['fresh_binders'], fresh)),
             'instance.fresh_assignment', 'fresh name is not assigned to its declared binder')
    consumed = [_fact(fact, substitution) for fact in rule['linear_premises']]
    remainder = deepcopy(state['linear'])
    for fact in consumed:
        _require(fact in remainder, 'instance.linear', 'linear premise unavailable or already consumed')
        remainder.remove(fact)
    persistent = [_fact(fact, substitution) for fact in rule['persistent_premises']]
    _require(all(fact in state['persistent'] for fact in persistent),
             'instance.persistent', 'registered key or persistent source premise unavailable')
    guards = [_guard(guard, substitution) for guard in rule['guards']]
    _require(all(_guard_holds(guard) for guard in guards), 'instance.guard', 'equality or registered signature verification failed')
    inputs = [_instantiate(term, substitution) for term in rule['inputs']]
    derivations = [_derive(term, state['knowledge'], public) for term in inputs]
    _require(all(proof is not None for proof in derivations), 'instance.network', 'input is not derivable by the constructor adversary')
    outputs = [_instantiate(term, substitution) for term in rule['outputs']]
    events = [_fact(fact, substitution) for fact in rule['events']]
    after = {
        'linear': [_fact(fact, substitution) for fact in rule['linear_conclusions']] + remainder,
        'persistent': [_fact(fact, substitution) for fact in rule['persistent_conclusions']] + deepcopy(state['persistent']),
        'knowledge': outputs + deepcopy(state['knowledge']),
        'used_names': list(fresh) + list(state['used_names']),
    }
    return {'rule_id': rule['rule_id'], 'substitution': {str(key): deepcopy(value) for key, value in sorted(substitution.items())},
            'fresh_names': list(fresh), 'before': deepcopy(state), 'consumed': consumed,
            'remainder': remainder, 'persistent': persistent, 'inputs': inputs,
            'input_derivations': derivations, 'guards': guards, 'outputs': outputs,
            'events': events, 'after': after}


def execute_schedule(witness, steps):
    """Replay explicit ground assignments from the empty source state only."""
    rules, public = _rules(witness)
    _require(isinstance(steps, list) and 0 < len(steps) <= 64, 'instance.schedule', 'one to 64 source steps required')
    indexed = {rule['rule_id']: rule for rule in rules}
    state, rows = _initial(), []
    restricted={p['event_id'] for p in witness.get('bidirectional_refinement',{}).get('registration_policies',[])}
    for step in steps:
        _require(type(step.get('rule_id')) is int and step['rule_id'] in indexed,
                 'instance.rule', 'scheduled rule is absent from source projection')
        raw = step['substitution']
        _require(isinstance(raw, dict) and all(isinstance(key, str) and key.isdecimal()
                 and str(int(key)) == key for key in raw), 'instance.substitution', 'canonical numeric substitution keys required')
        substitution = {int(key): value for key, value in raw.items()}
        row = _execute(indexed[step['rule_id']], state, substitution, step['fresh_names'], public)
        for event in row['events']:
            if event['signature']['fact_id'] in restricted:
                _require(not any(old_event['signature']['fact_id']==event['signature']['fact_id']
                    and old_event['arguments']==event['arguments'] for prior in rows for old_event in prior['events']),
                    'instance.registration_policy','a declared at_most_once registration repeats at a distinct timestamp')
        rows.append(row)
        state = row['after']
    body = {'schema_version': VERSION, 'scope': 'one concrete constructor-MSR source execution; not protocol safety',
            'trace_witness_sha256': canonical_sha256(witness['trace_refinement']),
            'source_binding': deepcopy(witness.get('binding', {})), 'steps': rows,
            'trace': [row['events'] for row in rows], 'initial_state': _initial(), 'final_state': state,
            'nonempty': True, 'lean_checked': False, 'protocol_security_proved': False,
            'registration_policy_checked':True,'registration_policy_event_ids':sorted(restricted),
            'discharged_blockers': []}
    return {**body, 'execution_sha256': canonical_sha256(body)}


def construct_execution(witness, schedule=None):
    """Try one finite schedule; failure is neither impossibility nor insecurity."""
    rules, public = _rules(witness)
    ids = [rule['rule_id'] for rule in rules] if schedule is None else list(schedule)
    _require(0 < len(ids) <= 64 and all(type(rid) is int for rid in ids), 'instance.schedule', 'bounded numeric schedule required')
    indexed = {rule['rule_id']: rule for rule in rules}
    state, steps = _initial(), []
    for rid in ids:
        _require(rid in indexed, 'instance.rule', 'schedule refers to an absent source rule')
        rule = indexed[rid]
        start = max([*public, *state['used_names'], -1]) + 1
        fresh = list(range(start, start + len(rule['fresh_binders'])))
        initial = {binder: {'kind': 'atom', 'slot': name} for binder, name in zip(rule['fresh_binders'], fresh)}
        candidates = [initial]
        for key, available in [('persistent_premises', state['persistent']), ('linear_premises', state['linear'])]:
            for pattern in rule[key]:
                candidates = [match for prior in candidates for value in available
                              if (match := _match_fact(pattern, value, prior)) is not None]
                _require(len(candidates) <= 4096, 'instance.search_budget', 'finite premise matching budget exceeded')
        known = [term for term, _proof in _knowledge_closure(state['knowledge']).values()]
        known += [{'kind': 'atom', 'slot': name} for name in public]
        for pattern in rule['inputs']:
            updated = []
            for prior in candidates:
                choices = list(known)
                try:
                    assigned = _instantiate(pattern, prior)
                    if _derive(assigned, state['knowledge'], public) is not None:
                        choices.append(assigned)
                except TraceInstanceRejected:
                    pass
                updated.extend(match for value in choices if (match := _unify(pattern, value, prior)) is not None)
            candidates = updated
            _require(len(candidates) <= 4096, 'instance.search_budget', 'finite input matching budget exceeded')
        selected = None
        for substitution in candidates:
            try:
                selected = _execute(rule, state, substitution, fresh, public)
                break
            except TraceInstanceRejected:
                continue
        _require(selected is not None, 'instance.no_witness', 'finite schedule has no constructed valid next step; no completeness claim')
        steps.append({key: selected[key] for key in ('rule_id', 'substitution', 'fresh_names')})
        state = selected['after']
    return execute_schedule(witness, steps)


def _lean_term(term):
    from sylph_tr.verification.canonical_kernel_bridge import _lean_surface_term
    return _lean_surface_term(term)


def _seq(rows, render):
    return '[' + ', '.join(render(row) for row in rows) + ']'


def _lean_fact(fact):
    sig = fact['signature']
    return ('{signature := {name := ' + str(sig['fact_id']) + ', arity := ' + str(sig['arity'])
            + ', persistent := ' + str(sig['persistent']).lower() + ', kind := .' + sig['kind']
            + '}, arguments := ' + _seq(fact['arguments'], _lean_term) + '}')


def _lean_state(state):
    return ('{linear := ' + _seq(state['linear'], _lean_fact)
            + ', persistent := ' + _seq(state['persistent'], _lean_fact)
            + ', knowledge := ' + _seq(state['knowledge'], _lean_term)
            + ', usedNames := ' + _seq(state['used_names'], str) + '}')


def _dy_proof(proof):
    kind = proof['kind']
    if kind in {'known', 'publicAtom'}:
        return '.' + kind + ' (by decide)'
    if kind in {'left', 'right'}:
        return '.' + kind + ' (' + _dy_proof(proof['premise']) + ')'
    return '.' + kind + ' ' + ' '.join('(' + _dy_proof(child) + ')' for child in proof['children'])


def _fresh_proof(fresh):
    result = '.nil'
    for _ in reversed(fresh):
        result = '.cons (by rfl) (' + result + ')'
    return result


def _input_proof(rule, row, index):
    if not rule['inputs']:
        return '(by intro term member; change term ∈ [] at member; contradiction)'
    lines = ['(by', '      intro term member',
             '      change term ∈ ' + _seq(rule['inputs'], _lean_term) + ' at member',
             '      simp only [List.mem_cons, List.not_mem_nil, or_false] at member']
    if len(rule['inputs']) == 1:
        lines.append('      subst term')
        lines.append('      exact ' + _dy_proof(row['input_derivations'][0]))
    else:
        lines.append('      rcases member with ' + ' | '.join('rfl' for _ in rule['inputs']))
        for proof in row['input_derivations']:
            lines.append('      · exact ' + _dy_proof(proof))
    return '\n'.join(lines) + ')'


def render_trace_instance(witness, execution):
    """Render proof obligations; a successful Python replay is not a proof."""
    steps = [{key: row[key] for key in ('rule_id', 'substitution', 'fresh_names')} for row in execution['steps']]
    actual = execute_schedule(witness, steps)
    _require(actual == execution, 'instance.binding', 'execution record changed or belongs to another witness')
    rules, _public = _rules(witness)
    indexed = {rule['rule_id']: (index, rule) for index, rule in enumerate(rules)}
    text = ('import SylphTRFormal.CanonicalTraceV3\n\nopen SylphTRFormal CanonicalBridgeV1 CanonicalRefinementV2 CanonicalTraceV3\n'
            + lean_trace_declarations(witness, _lean_term)
            + '\ntheorem actualCorrespondence : checkB probeTraceSource probeTraceTarget = true := by decide\n'
            + 'theorem actualRegistrationChecks : probeRegistrations.all (registrationCheckB probeTraceSource) = true := by decide\n')
    text += '\ndef actualState0 : SourceState := ' + _lean_state(_initial()) + '\n'
    for i, row in enumerate(execution['steps']):
        rule_index, rule = indexed[row['rule_id']]
        text += f'\ndef actualRule{i} : SourceRule := probeTraceSource.get ⟨{rule_index}, by decide⟩\n'
        text += f'def actualRho{i} : Nat → SurfaceTerm\n'
        for key, term in row['substitution'].items():
            text += '  | ' + key + ' => ' + _lean_term(term) + '\n'
        text += '  | _ => .atom 0\n'
        text += f'def actualRemainder{i} : List (Fact SurfaceTerm) := ' + _seq(row['remainder'], _lean_fact) + '\n'
        text += f'def actualEvents{i} : List (Fact SurfaceTerm) := ' + _seq(row['events'], _lean_fact) + '\n'
        text += f'def actualState{i+1} : SourceState := ' + _lean_state(row['after']) + '\n'
        text += (f'theorem actualStep{i} : SourceStep probeTraceSource probeTracePublic actualState{i} actualEvents{i} actualState{i+1} := by\n'
                 f'  exact SourceStep.fire actualRule{i} actualRho{i} actualState{i} actualRemainder{i} '
                 + _seq(row['fresh_names'], str) + '\n'
                 + '    (by decide) (by decide) (by decide) (by decide)\n'
                 + '    ' + _input_proof(rule, row, i) + '\n'
                 + f'    (by intro binder; unfold actualRho{i}; split <;> rfl)\n'
                 + '    (' + _fresh_proof(row['fresh_names']) + ') (by decide) (by decide)\n')
    count = len(execution['steps'])
    text += '\ndef actualTrace : List (List (Fact SurfaceTerm)) := [' + ', '.join(f'actualEvents{i}' for i in range(count)) + ']\n'
    proof = f'SourceRun.nil actualState{count}'
    for i in reversed(range(count)):
        proof = f'SourceRun.cons actualStep{i} ({proof})'
    text += (f'theorem actualSourceRun : SourceRun probeTraceSource probeTracePublic (initialState SurfaceTerm) actualTrace actualState{count} :=\n  {proof}\n'
             f'theorem actualTargetRun : TargetRun probeTraceTarget probeTracePublic (initialState TamTerm) (encodeTrace actualTrace) (encodeState actualState{count}) :=\n'
             '  checked_finite_trace_simulation actualCorrespondence actualSourceRun\n'
             'theorem actualNonemptyExecution : ∃ targetTrace targetFinal, TargetRun probeTraceTarget probeTracePublic (initialState TamTerm) targetTrace targetFinal ∧ targetTrace ≠ [] :=\n'
             '  nonempty_execution_preserved actualCorrespondence actualSourceRun (by decide)\n'
             'theorem actualConditionalSafetyTransfer (property : List (List (Fact TamTerm)) → Prop)\n'
             '    (targetSafety : TargetSafe probeTraceTarget probeTracePublic property) :\n'
             '    SourceSafe probeTraceSource probeTracePublic (fun trace => property (encodeTrace trace)) :=\n'
             '  target_safety_transfers actualCorrespondence targetSafety\n'
             'theorem actualConditionalInjectiveTransfer (commit running : Nat)\n'
             '    (targetSafety : TargetSafe probeTraceTarget probeTracePublic (InjectiveAuthentication commit running)) :\n'
             '    SourceSafe probeTraceSource probeTracePublic (InjectiveAuthentication commit running) :=\n'
             '  target_injective_authentication_transfers actualCorrespondence targetSafety\n'
             'theorem actualRegisteredPairs (registration : Registration) (member : registration ∈ probeRegistrations)\n'
             f'    (fact : Fact SurfaceTerm) (present : fact ∈ actualState{count}.persistent)\n'
             '    (signature : fact.signature = registration.publicSig) :\n'
             f'    RegisteredPair registration probeTracePublic actualState{count} fact :=\n'
             '  checked_initial_registered_pair (List.all_eq_true.mp actualRegistrationChecks registration member)\n'
             '    actualSourceRun present signature\n'
             '#print axioms actualCorrespondence\n#print axioms actualSourceRun\n#print axioms actualTargetRun\n'
             '#print axioms actualNonemptyExecution\n#print axioms actualConditionalSafetyTransfer\n'
             '#print axioms actualConditionalInjectiveTransfer\n'
             '#print axioms actualRegistrationChecks\n#print axioms actualRegisteredPairs\n')
    # Bind concrete source authentication observations to the same encoded
    # target occurrence, preserving batch/slot, full signature and argument
    # order. These are observations of this execution, not universal security.
    for batch, row in enumerate(execution['steps']):
        for slot, event in enumerate(row['events']):
            name = event['signature']['name']
            if not name.startswith('Event_') or name.startswith('Event_HostStepReached_'):
                continue
            suffix = f'{batch}_{slot}'
            text += f'\ndef actualObservedEvent{suffix} : Fact SurfaceTerm := ' + _lean_fact(event) + '\n'
            text += (f'theorem actualSourceObservation{suffix} : eventAt actualTrace {batch} {slot} = some actualObservedEvent{suffix} := by decide\n'
                     f'theorem actualTargetObservation{suffix} : eventAt (encodeTrace actualTrace) {batch} {slot} = some (mapFact encode actualObservedEvent{suffix}) :=\n'
                     f'  (eventAt_corresponds actualTrace {batch} {slot} actualObservedEvent{suffix}).2 actualSourceObservation{suffix}\n'
                     f'#print axioms actualSourceObservation{suffix}\n#print axioms actualTargetObservation{suffix}\n')
    return text


def export_trace_instance(directory, witness, execution=None):
    """Write a reviewable proof request, never mark it compiled or accepted."""
    execution = construct_execution(witness) if execution is None else execution
    source = render_trace_instance(witness, execution)
    root = Path(directory)
    root.mkdir(parents=True, exist_ok=True)
    lean = root / 'ActualTraceRefinement.lean'
    record = root / 'actual-trace-instance.json'
    _require(not lean.exists() and not record.exists(), 'instance.output', 'instance artifacts already exist')
    lean.write_text(source, encoding='utf-8')
    material = {'schema_version': VERSION, 'execution': execution,
                'event_observations': [{'batch': batch, 'slot': slot,
                    'event_name': event['signature']['name'], 'fact_sha256': canonical_sha256(event)}
                    for batch, row in enumerate(execution['steps']) for slot, event in enumerate(row['events'])
                    if event['signature']['name'].startswith('Event_')
                    and not event['signature']['name'].startswith('Event_HostStepReached_')],
                'observation_scope': 'one concrete encoded-core execution; not source-DSL or official-Tamarin refinement',
                'source_binding': deepcopy(witness.get('binding', {})),
                'witness_sha256': canonical_sha256(witness), 'lean_source_sha256': text_sha256(source),
                'lean_file': lean.name, 'proof_status': 'not_compiled',
                'protocol_security_proved': False, 'discharged_blockers': []}
    record.write_text(json.dumps(material, ensure_ascii=False, indent=2), encoding='utf-8')
    return {'lean_path': str(lean), 'record_path': str(record), **material}
