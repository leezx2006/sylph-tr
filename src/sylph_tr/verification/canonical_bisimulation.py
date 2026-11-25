"""V4 signing-MSR evidence, independently extracted from source/actual facts.

The Python source evaluator and finite target parser remain trusted. In
particular this adapter is not a proof of the raw action DSL, its premise
reordering, or the official Tamarin implementation. V3 artifacts are retained.
"""
from copy import deepcopy
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.canonical_source_obligations import require
from sylph_tr.verification.canonical_trace_refinement import _source_completion_facts

VERSION = 'sylph-tr.canonical-bisimulation/4.0'
PROFILE = 'signing-mac-equational-msr/2.0'
REMAINING = [
    'raw_action_DSL_interpreter_and_pure_Lean_lowering',
    'intra_atomic_premise_reordering_and_context_lifetime',
    'official_Tamarin_parser_MSR_builtins_sorts_and_equations',
    'actual_property_AST_and_Tamarin_formula_interpretation',
    'Python_source_evaluator_and_actual_surface_parser_soundness',
    'actual_Tamarin_security_and_executability',
    'natural_language_fidelity',
]
_FACT_FIELDS = ('linear_premises', 'persistent_premises', 'linear_conclusions',
                'persistent_conclusions', 'events')


def _key(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'))


def _project(rule_id, facts):
    rule = {'rule_id': rule_id, **{name: [] for name in
            (*_FACT_FIELDS, 'fresh_binders', 'inputs', 'outputs', 'equalities')}}
    for occurrence in facts:
        if occurrence['rule'] != rule_id:
            continue
        signature, terms = occurrence['signature'], occurrence['arguments']
        name, position = signature['name'], occurrence['position']
        fact = {'signature': deepcopy(signature), 'arguments': deepcopy(terms)}
        if name == 'Fr':
            require(position == 'premise' and len(terms) == 1
                    and terms[0]['kind'] == 'var' and terms[0]['sort'] == 'fresh'
                    and not signature['persistent'], 'v4.fresh', 'one fresh binder required')
            rule['fresh_binders'].append(terms[0]['binder'])
        elif name in {'In', 'Out'}:
            require(len(terms) == 1 and not signature['persistent']
                    and position == ('premise' if name == 'In' else 'conclusion'),
                    'v4.network', 'invalid network occurrence')
            rule['inputs' if name == 'In' else 'outputs'].append(deepcopy(terms[0]))
        elif position == 'action':
            require(not signature['persistent'], 'v4.event', 'persistent event unsupported')
            rule['events'].append(fact)
            if name == 'Eq':
                require(len(terms) == 2, 'v4.equality', 'binary equality required')
                # Preserve the full equation, including nested verify terms.
                rule['equalities'].append(deepcopy(terms))
        else:
            require(position in {'premise', 'conclusion'}, 'v4.position', 'invalid position')
            field = ('persistent_' if signature['persistent'] else 'linear_')
            field += 'premises' if position == 'premise' else 'conclusions'
            rule[field].append(fact)
    # Facts within one MSR event batch have no relative time order. Canonical
    # inventory order retains occurrences, multiplicity and ordered arguments.
    for values in rule.values():
        if isinstance(values, list):
            values.sort(key=_key)
    require(len(rule['fresh_binders']) == len(set(rule['fresh_binders'])),
            'v4.fresh', 'duplicate fresh binder')
    return rule


def build_bisimulation(env, plan, transitions, witness):
    actual = witness['surface']['facts']
    source_rows = [*witness['local_refinement']['fact_obligations'],
                   *_source_completion_facts(env, transitions, witness)]
    indexed = {}
    for row in source_rows:
        index, fact = row['target_index'], row['source']
        require(type(index) is int and 0 <= index < len(actual),
                'v4.occurrence', 'invalid source occurrence index')
        if index in indexed:
            require(indexed[index] == fact and fact['position'] == 'premise'
                    and fact['signature']['persistent']
                    and fact['signature']['name'].startswith(('Ltk_', 'Pk_', 'Shared_')),
                    'v4.multiplicity', 'only identical persistent key premises may be shared')
        indexed[index] = deepcopy(fact)
    require(set(indexed) == set(range(len(actual))), 'v4.coverage', 'incomplete actual inventory')
    ids = witness['surface']['sealed_rules']
    require(ids and len(ids) == len(set(ids)), 'v4.rules', 'unique complete rules required')
    source = [_project(rid, list(indexed.values())) for rid in ids]
    target = [_project(rid, actual) for rid in ids]
    require(source == target, 'v4.correspondence', 'source and actual target rule inventories differ')
    raw_ids = [step['step_id'] for step in plan['steps']]
    scheduled_ids = [step['step_id'] for step in transitions]
    require(len(raw_ids) == len(scheduled_ids) == len(set(raw_ids))
            and set(raw_ids) == set(scheduled_ids),
            'v4.atomicity', 'split, merged, added or removed source blocks need a separate proof')
    registration_policies=[];shared_registrations=[]
    for kid,key in sorted(env.keys.items()):
        if key['kind']!='shared':continue
        found=[f['signature'] for f in actual if f['position']=='action' and f['signature']['name']=='Registered_'+kid]
        require(len(found)==1 and found[0]['arity']==len(key['owners']),
            'v4.registration_policy','unique source registration observation required')
        registration_policies.append({'key_id':kid,'event_id':found[0]['fact_id'],'event_name':found[0]['name'],
            'owners':list(key['owners']),'policy':key['initialization'],'scope':key['instance_scope']})
        setup=next(r for r in witness['rule_mapping'] if r['rule_name']=='SetupShared_'+kid)
        setup_source=next(r for r in source if r['rule_id']==setup['rule_id'])
        require(len(setup_source['fresh_binders'])==1,'v4.shared_origin','one shared registration binder required')
        shared_fact=next(f for f in setup_source['persistent_conclusions'] if f['signature']['name']=='Shared_'+kid)
        owners=[witness['public_atoms']["'"+owner+"'"] for owner in key['owners']]
        binder=setup_source['fresh_binders'][0]
        expected={'signature':shared_fact['signature'],'arguments':[*[{'kind':'atom','slot':o} for o in owners],{'kind':'var','binder':binder,'sort':'fresh'}]}
        producers=[(r,f) for r in source for f in r['persistent_conclusions'] if f['signature']['name']=='Shared_'+kid]
        require(producers and all(r['rule_id']==setup['rule_id'] and binder in r['fresh_binders'] and f==expected for r,f in producers),
            'v4.shared_origin','all actual shared-key producers must preserve fresh material and the ordered owner vector')
        shared_registrations.append({'key_id':kid,'setup_rule':setup['rule_id'],'binder':binder,'owners':owners,'signature':shared_fact['signature']})
    return {
        'schema_version': VERSION, 'profile': PROFILE,
        'source_rules': source, 'target_rules': target,
        'registration_policies':registration_policies,
        'shared_registrations':shared_registrations,
        'true_atom': witness['public_atoms'].get('true'),
        'atomic_inventory': {'raw_order': raw_ids, 'scheduled_order': scheduled_ids,
            'whole_blocks_only': True, 'intra_block_reordering_proved': False},
        'contract': {'functions': {'pk': 1, 'sign': 2, 'mac':2, 'verify': 3, 'true': 0,
                                   'pair': 2, 'fst': 1, 'snd': 1},
            'names': 'disjoint public/fresh; all public names available to the attacker',
            'equations': 'bottom-up signing and projection normal form, including irreducible fst/snd; MAC is a distinct free constructor',
            'registration_policy':'pairwise uniqueness of complete registered-owner vectors across event batches; same source and target restriction',
            'fact_matching': 'structural matching of normalized ground instances',
            'network': 'active deducibility channel with adversarial fresh allocation',
            'observation': 'complete event batches, multiplicity and ordered arguments',
            'sessions': None, 'trace_length': None,
            'source_endpoint': 'independently Python-evaluated atomic rule projection',
            'target_endpoint': 'independent signing-MSR core; official connection unproved'},
        'coverage': {'rules': len(ids), 'actual_occurrences': len(actual),
                     'source_occurrences': len(indexed)},
        'remaining': list(REMAINING), 'discharged_blockers': [],
    }


def bisimulation_summary(witness, *, passed=False, real=False, checked=False):
    value = witness['bidirectional_refinement']
    authority = bool(checked and passed and real)
    return {'schema_version': VERSION, 'profile': PROFILE,
        'checked': bool(checked), 'passed': bool(checked and passed), 'kernel_checked': authority,
        'layers': {'source_schedule_equivalence': False,
            'constructor_trace_equivalence': authority,
            'official_tamarin_trace_equivalence': False,
            'property_semantics_transfer': False, 'actual_surface_binding': False},
        'message_theory_equivalence': authority, 'attacker_deduction_equivalence': authority,
        'registration_policy_equivalence':authority,
        'registration_policies':deepcopy(value['registration_policies']),
        'shared_registration_origin':{'kernel_checked':authority,'count':len(value['shared_registrations']),
            'theorem':'SharedRegistrationV4.checked_initial_origin','key_secrecy_proved':False},
        'direction': 'source_core_iff_target_core',
        'theorem': 'RegistrationPolicyV4.restricted_reachable_trace_equivalence',
        'witness_sha256': canonical_sha256(value),
        'coverage': deepcopy(value['coverage']), 'contract': deepcopy(value['contract']),
        'actual_bytes_binding': 'Python checked; parser/evaluator remain trusted',
        'full_compiler_correctness_proved': False, 'protocol_security_proved': False,
        'discharged_blockers': [], 'remaining': list(REMAINING)}


def lean_bisimulation_declarations(witness, *, include_registration=True):
    value = witness['bidirectional_refinement']

    def seq(rows, render):
        return '[' + ', '.join(render(row) for row in rows) + ']'

    def term(node, target=False):
        kind = node['kind']
        if kind == 'var':
            require(type(node['binder']) is int and node['binder'] >= 0
                    and node['sort'] in {'message', 'fresh'}, 'v4.term', 'invalid variable')
            return ('.variable ' if target else '.var ') + str(node['binder']) + ' ' + {
                'message': '.msg', 'fresh': '.fresh'}[node['sort']]
        if kind == 'atom':
            require(type(node['slot']) is int and node['slot'] >= 0, 'v4.term', 'invalid name')
            if node['slot'] == value['true_atom']:
                return '.trueConst' if target else '.truth'
            return ('.publicConst ' if target else '.publicName ') + str(node['slot'])
        if kind == 'pair':
            return ('.tuple' if target else '.pair') + ' (' + term(node['left'], target) + ') (' + term(node['right'], target) + ')'
        symbols = {('app1', 0): ('pk', 1), ('app2', 1): ('sign', 2), ('app3', 2): ('verify', 3), ('app2',3):('mac',2)}
        signature = symbols.get((kind, node.get('symbol')))
        require(signature is not None and len(node['arguments']) == signature[1],
                'v4.signature', 'function or arity outside the actual signing signature')
        function = ('.' + kind + ' .' + signature[0]) if target else '.' + signature[0]
        return function + ' ' + ' '.join('(' + term(child, target) + ')' for child in node['arguments'])

    def fact(row, target):
        sig = row['signature']
        require(type(sig['fact_id']) is int and sig['fact_id'] >= 0
                and type(sig['arity']) is int and sig['arity'] >= 0
                and type(sig['persistent']) is bool and sig['kind'] in {'ordinary', 'fresh', 'input', 'output'},
                'v4.signature', 'invalid fact signature')
        return ('{ signature := {name := ' + str(sig['fact_id']) + ', arity := ' + str(sig['arity'])
                + ', persistent := ' + str(sig['persistent']).lower() + ', kind := .' + sig['kind']
                + '}, arguments := ' + seq(row['arguments'], lambda t: term(t, target)) + ' }')

    def rule(row, target):
        require(type(row['rule_id']) is int and row['rule_id'] >= 0, 'v4.rule', 'invalid rule id')
        fields = ['ruleId := ' + str(row['rule_id'])]
        for key in (*_FACT_FIELDS, 'fresh_binders', 'inputs', 'outputs', 'equalities'):
            lean_key = key.split('_')[0] + ''.join(part.title() for part in key.split('_')[1:])
            if key in _FACT_FIELDS:
                render = lambda f: fact(f, target)
            elif key == 'fresh_binders':
                def render(n):
                    require(type(n) is int and n >= 0, 'v4.binder', 'invalid fresh binder')
                    return str(n)
            elif key == 'equalities':
                render = lambda pair: '(' + term(pair[0], target) + ', ' + term(pair[1], target) + ')'
            else:
                render = lambda t: term(t, target)
            fields.append(lean_key + ' := ' + seq(row[key], render))
        return '{ ' + ', '.join(fields) + ' }'

    def shared_registration(row):
        sig=row['signature']
        return ('{setupRule := '+str(row['setup_rule'])+', binder := '+str(row['binder'])
            +', owners := '+seq(row['owners'],str)+', signature := {name := '+str(sig['fact_id'])
            +', arity := '+str(sig['arity'])+', persistent := true, kind := .ordinary}}')
    declarations = ('\ndef probeV4Source : List (CanonicalTraceV4.Rule MessageTheoryV4.Term) := '
            + seq(value['source_rules'], lambda r: rule(r, False))
            + '\ndef probeV4Target : List (CanonicalTraceV4.Rule MessageTheoryV4.TargetTerm) := '
            + seq(value['target_rules'], lambda r: rule(r, True)))
    # V5/V6 source-operation certificates reuse only the rule declarations and
    # establish their own registry obligations. Canonical V4 remains strict:
    # missing registration inventories are errors, never implicit empty lists.
    if include_registration:
        declarations += ('\ndef probeV4RegistrationIds : List Nat := '+seq(value['registration_policies'],lambda p:str(p['event_id']))
            + '\ndef probeV4SharedRegistrations : List SharedRegistrationV4.Registration := '+seq(value['shared_registrations'],shared_registration))
    return declarations + '\n'


def render_bisimulation_instance(witness):
    """Closed instance of the core theorem; output is an uncompiled request."""
    return ("import SylphTRFormal.PropertySemanticsV4\nimport SylphTRFormal.RegistrationPolicyV4\nimport SylphTRFormal.SharedRegistrationV4\n"
            "open SylphTRFormal\n"
            + lean_bisimulation_declarations(witness)
            + '\ntheorem actualV4Check : CanonicalTraceV4.checkB probeV4Source probeV4Target = true := by decide\n'
            + 'theorem actualV4SharedCheck : probeV4SharedRegistrations.all (SharedRegistrationV4.checkB probeV4Source) = true := by decide\n'
            + 'theorem actualV4SharedValid (r : SharedRegistrationV4.Registration) (member : r ∈ probeV4SharedRegistrations) : SharedRegistrationV4.Valid probeV4Source r :=\n'
            + '  SharedRegistrationV4.checkB_sound ((List.all_eq_true.mp actualV4SharedCheck) r member)\n'
            + 'theorem actualV4TraceEquivalence (trace : List (List (CanonicalTraceV4.Fact MessageTheoryV4.TargetTerm))) :\n'
            + '    (∃ after, CanonicalTraceV4.Run AdversaryV4.targetAlgebra probeV4Target (CanonicalTraceV4.initialState _) trace after) ↔\n'
            + '    ∃ sourceTrace after, CanonicalTraceV4.Run AdversaryV4.sourceAlgebra probeV4Source (CanonicalTraceV4.initialState _) sourceTrace after ∧\n'
            + '      CanonicalTraceV4.mapTrace MessageTheoryV4.encode sourceTrace = trace :=\n'
            + '  CanonicalTraceV4.reachable_trace_equivalence actualV4Check trace\n'
            + 'theorem actualV4RegistrationEquivalence (trace : List (List (CanonicalTraceV4.Fact MessageTheoryV4.TargetTerm))) :\n'
            + '    ((∃ after, CanonicalTraceV4.Run AdversaryV4.targetAlgebra probeV4Target (CanonicalTraceV4.initialState _) trace after) ∧\n'
            + '      RegistrationPolicyV4.UniqueRegistrations probeV4RegistrationIds trace) ↔\n'
            + '    ∃ sourceTrace after, CanonicalTraceV4.Run AdversaryV4.sourceAlgebra probeV4Source (CanonicalTraceV4.initialState _) sourceTrace after ∧\n'
            + '      RegistrationPolicyV4.UniqueRegistrations probeV4RegistrationIds sourceTrace ∧\n'
            + '      CanonicalTraceV4.mapTrace MessageTheoryV4.encode sourceTrace = trace :=\n'
            + '  RegistrationPolicyV4.restricted_reachable_trace_equivalence actualV4Check probeV4RegistrationIds trace\n'
            + '#print axioms actualV4Check\n#print axioms actualV4SharedCheck\n#print axioms actualV4SharedValid\n#print axioms actualV4TraceEquivalence\n#print axioms actualV4RegistrationEquivalence\n')


def export_bisimulation_instance(directory, witness):
    """Preserve older artifacts and never promote an export to proof authority."""
    source = render_bisimulation_instance(witness)
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    lean, record = directory / 'ActualBisimulationV4.lean', directory / 'bisimulation-v4.json'
    require(not lean.exists() and not record.exists(), 'v4.output', 'instance artifacts already exist')
    material = {'schema_version': VERSION, 'profile': PROFILE,
        'source_binding': deepcopy(witness.get('binding', {})),
        'witness_sha256': canonical_sha256(witness['bidirectional_refinement']),
        'lean_source_sha256': text_sha256(source), 'lean_file': lean.name,
        'proof_status': 'not_compiled', 'full_compiler_correctness_proved': False,
        'protocol_security_proved': False, 'discharged_blockers': [], 'remaining': list(REMAINING)}
    with lean.open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(source)
    with record.open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(json.dumps(material, ensure_ascii=False, indent=2) + '\n')
    return {'lean_path': str(lean), 'record_path': str(record), **material}
