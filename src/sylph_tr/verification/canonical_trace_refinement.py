"""Complete source-rule / actual-target inventory for the constructor MSR core.

The source side is independently evaluated by canonical_local_refinement, plus
host completion observations reconstructed from source interfaces. Target rules
are read from the parsed actual surface. Neither calls the generator. The
Python extraction and the connection to official Tamarin semantics remain TCB
and open refinement duties, respectively; this module grants no acceptance.
"""
from __future__ import annotations

from copy import deepcopy
import json

from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.canonical_source_obligations import require

VERSION = 'sylph-tr.canonical-trace-refinement/3.0'
PROFILE = 'signature-constructor-msr/1.0'
SCOPE = ('source-rule projection to constructor-MSR target encoding; arbitrary '
         'finite traces of that operational core, not official Tamarin traces')
REMAINING = [
    'source_DSL_to_operational_projection',
    'official_Tamarin_equational_and_builtin_semantics',
    'concrete_authentication_formula_transfer',
    'actual_Tamarin_security_and_executability',
    'natural_language_fidelity',
]
_LIST_FIELDS = ('linear_premises', 'persistent_premises', 'linear_conclusions',
                'persistent_conclusions', 'events', 'fresh_binders', 'inputs',
                'outputs', 'guards')
REGISTRATION_VERSION = 'sylph-tr.canonical-registration-provenance/1.0'


def _key(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=False)


def _source_completion_facts(env, transitions, witness):
    """Reconstruct host markers from source message/state interfaces.

    Expanded source computations come from independent source evaluation; the
    target expression is never used as the expected answer.
    """
    from sylph_tr.compiler.symbols import source_variable_symbols
    symbols = source_variable_symbols(env.values)
    interfaces = {}
    for step in transitions:
        refs = set()
        for op in step['operations']:
            if op['kind'] in {'send_message', 'receive_message'}:
                refs.update(env.messages[op['message_id']]['fields'])
            elif op['kind'] in {'create_state', 'consume_state', 'read_persistent_state'}:
                refs.update(env.states[op['state_id']]['fields'])
        interfaces[step['step_id']] = refs - env.public_values
    rules = {row['rule_name']: row for row in witness['rule_mapping']}
    facts = witness['surface']['facts']
    local_terms = witness['local_refinement']['term_obligations']
    result = []
    for step in transitions:
        rule = rules['Step_' + step['step_id']]
        name = 'Event_HostStepReached_' + step['step_id']
        targets = [(i, row) for i, row in enumerate(facts)
                   if row['rule'] == rule['rule_id'] and row['signature']['name'] == name]
        require(len(targets) == 1, 'trace.completion', 'one host observation per source step required')
        index, target = targets[0]
        refs = sorted(ref for ref in interfaces[step['step_id']]
                      if sum(ref in values for values in interfaces.values()) > 1)
        arguments = []
        for ref in refs:
            target_name = symbols.get(ref, ref)
            source = [row['source'] for row in local_terms
                      if witness['computations'][row['target_index']]['rule'] == rule['rule_id']
                      and witness['computations'][row['target_index']]['alias'] == target_name]
            if source:
                require(len(source) == 1, 'trace.completion_term', 'ambiguous source computation')
                arguments.append(deepcopy(source[0]))
            else:
                binders = [b for b in rule['binders'] if b['name'] == target_name]
                require(len(binders) == 1, 'trace.completion_binder', 'missing source interface binding')
                arguments.append({'kind': 'var', 'binder': binders[0]['binder_id'], 'sort': binders[0]['sort']})
        expected = {'rule': rule['rule_id'], 'position': 'action',
                    'signature': deepcopy(target['signature']), 'arguments': arguments}
        require(expected['signature']['arity'] == len(arguments)
                and expected['signature']['persistent'] is False
                and expected['signature']['kind'] == 'ordinary' and target == expected,
                'trace.completion_arguments', 'source completion observation differs from actual target')
        result.append({'source': expected, 'target_index': index, 'leaf': 'host_completion'})
    return result


def _rule_projection(rule_id, facts, atoms):
    rule = {'rule_id': rule_id, **{key: [] for key in _LIST_FIELDS}}
    for row in facts:
        if row['rule'] != rule_id:
            continue
        sig, args, position = row['signature'], deepcopy(row['arguments']), row['position']
        name = sig['name']
        fact = {'signature': deepcopy(sig), 'arguments': args}
        if name == 'Fr':
            require(position == 'premise' and not sig['persistent'] and len(args) == 1
                    and args[0]['kind'] == 'var' and args[0]['sort'] == 'fresh',
                    'trace.fresh', 'fresh premise must bind one fresh-sorted variable')
            rule['fresh_binders'].append(args[0]['binder'])
        elif name in {'In', 'Out'}:
            require(not sig['persistent'] and len(args) == 1
                    and position == ('premise' if name == 'In' else 'conclusion'),
                    'trace.network', 'network fact position/arity/persistence differs')
            rule['inputs' if name == 'In' else 'outputs'].append(args[0])
        elif position == 'action':
            require(not sig['persistent'], 'trace.action', 'persistent actions are unsupported')
            rule['events'].append(fact)
            if name == 'Eq':
                require(len(args) == 2, 'trace.guard', 'equality action must have two arguments')
                left, right = args
                if (left['kind'] == 'app3' and left['symbol'] == 2
                        and right == {'kind': 'atom', 'slot': atoms.get('true')}):
                    signature, message, public_key = left['arguments']
                    rule['guards'].append({'kind': 'verify', 'message': message,
                                           'signature': signature, 'public_key': public_key})
                else:
                    rule['guards'].append({'kind': 'equal', 'left': left, 'right': right})
        else:
            require(position in {'premise', 'conclusion'}, 'trace.position', 'unknown fact position')
            key = ('persistent_' if sig['persistent'] else 'linear_') + ('premises' if position == 'premise' else 'conclusions')
            rule[key].append(fact)
    for key in _LIST_FIELDS:
        rule[key].sort(key=_key)
    require(len(rule['fresh_binders']) == len(set(rule['fresh_binders'])),
            'trace.fresh_duplicate', 'one rule repeats a fresh binder')
    return rule


def build_registration_witness(env, witness, source_rules, target_rules):
    """Bind exact source key identities to all actual Pk producers.

    The invariant concerns the constructor core's persistent store, not key
    secrecy, signature origin, or the official Tamarin registration semantics.
    Source admission is responsible for the supplied declaration's authority.
    """
    registrations = []
    for key_id, key in sorted(env.keys.items()):
        if key['kind'] != 'signing_private':
            continue
        mappings = [r for r in witness['rule_mapping'] if r['rule_name'] == 'SetupLtk_' + key_id]
        require(len(mappings) == 1, 'registration.rule', 'exact source setup identity required')
        setup = mappings[0]['rule_id']
        source = [r for r in source_rules if r['rule_id'] == setup]
        require(len(source) == 1 and len(source[0]['fresh_binders']) == 1,
                'registration.fresh', 'one actual fresh registration binder required')
        signatures = []
        for name in ('Ltk_' + key_id, 'Pk_' + key_id):
            matches = { _key(f['signature']): f['signature'] for f in witness['surface']['facts']
                        if f['signature']['name'] == name }
            require(len(matches) == 1, 'registration.signature', 'one complete key fact signature required')
            sig = deepcopy(next(iter(matches.values())))
            require(sig['arity'] == 2 and sig['persistent'] is True and sig['kind'] == 'ordinary',
                    'registration.signature', 'key signature must be persistent ordinary arity two')
            signatures.append(sig)
        private_sig, public_sig = signatures
        require(private_sig['fact_id'] != public_sig['fact_id'],
                'registration.identity', 'private/public fact identities must be distinct')
        owner_name = "'" + key['owner'] + "'"
        require(owner_name in witness['public_atoms'], 'registration.owner', 'source owner atom missing')
        owner, binder = witness['public_atoms'][owner_name], source[0]['fresh_binders'][0]
        material = {'kind': 'var', 'binder': binder, 'sort': 'fresh'}
        private = {'signature': private_sig, 'arguments': [{'kind': 'atom', 'slot': owner}, material]}
        public = {'signature': public_sig, 'arguments': [{'kind': 'atom', 'slot': owner},
                  {'kind': 'app1', 'symbol': 0, 'arguments': [material]}]}
        for rules in (source_rules, target_rules):
            producers = [(rule, fact) for rule in rules for fact in rule['persistent_conclusions']
                         if fact['signature'] == public_sig]
            require(bool(producers) and all(rule['rule_id'] == setup and binder in rule['fresh_binders']
                    and fact == public and private in rule['persistent_conclusions'] for rule, fact in producers),
                    'registration.producer', 'every exact Pk producer must freshly register the same owner/material Ltk')
        registrations.append({'source_key_id': key_id, 'source_owner': key['owner'],
                              'setup_rule': setup, 'owner': owner, 'binder': binder,
                              'private_signature': private_sig, 'public_signature': public_sig})
    return {'schema_version': REGISTRATION_VERSION, 'registrations': registrations,
            'scope': 'initially reachable source constructor-core Pk has fresh material and a matching persistent Ltk',
            'discharged_blockers': []}


def build_trace_refinement(env, transitions, witness):
    """Build both sides independently, including every actual fact occurrence."""
    target_facts = witness['surface']['facts']
    source_rows = [*witness['local_refinement']['fact_obligations'],
                   *_source_completion_facts(env, transitions, witness)]
    source_by_index = {}
    for row in source_rows:
        index, source = row['target_index'], row['source']
        require(type(index) is int and 0 <= index < len(target_facts),
                'trace.index', 'invalid source occurrence index')
        if index in source_by_index:
            require(source == source_by_index[index] and source['position'] == 'premise'
                    and source['signature']['persistent'] is True
                    and source['signature']['name'].startswith(('Ltk_', 'Pk_', 'Shared_')),
                    'trace.occurrence_reuse', 'only identical persistent key premises may be shared')
        source_by_index[index] = deepcopy(source)
    require(set(source_by_index) == set(range(len(target_facts))),
            'trace.coverage', 'source trace inventory does not cover every actual target occurrence')
    ids = witness['surface']['sealed_rules']
    mapped_ids = [row['rule_id'] for row in witness['rule_mapping']]
    source_facts = list(source_by_index.values())
    require(ids and all(type(rid) is int and rid >= 0 for rid in ids + mapped_ids)
            and len(ids) == len(set(ids)) and len(mapped_ids) == len(set(mapped_ids))
            and set(ids) == set(mapped_ids)
            and all(type(row['rule']) is int and row['rule'] in ids for row in target_facts + source_facts),
            'trace.rules', 'complete nonempty rule inventory required')
    source_rules = [_rule_projection(rid, source_facts, witness['public_atoms']) for rid in ids]
    target_rules = [_rule_projection(rid, target_facts, witness['public_atoms']) for rid in ids]
    require(source_rules == target_rules, 'trace.rule_correspondence', 'independent source/target operational rules differ')
    registration = build_registration_witness(env, witness, source_rules, target_rules)
    return {'schema_version': VERSION, 'profile': PROFILE, 'scope': SCOPE,
            'registration_provenance': registration,
            'source_rules': source_rules, 'target_rules': target_rules,
            'public_atoms': sorted(witness['public_atoms'].values()),
            'coverage': {'source_rule_count': len(source_rules), 'target_rule_count': len(target_rules),
                         'actual_fact_count': len(target_facts), 'covered_fact_count': len(source_by_index),
                         'source_operation_obligations': len(witness['local_refinement']['fact_obligations']),
                         'host_observations': len(transitions)},
            'preconditions': {'source_projection': 'independently Python-reconstructed; not a proved DSL interpreter',
                              'simulation_direction': 'source_core_to_target_core',
                              'equational_semantics': 'free_constructors_with_top_level_verification_guards',
                              'network': deepcopy(env.normalized['threat_model']),
                              'registration': 'fresh registration; at_most_once policies are represented separately in the V4 restricted-trace layer',
                              'session_bound': None, 'trace_bound': None,
                              'bounds_scope': 'arbitrary finite executions of the constructor operational core only',
                              'official_Tamarin_connection': 'unproved'},
            'discharged_blockers': [], 'remaining': list(REMAINING)}


def trace_summary(witness, *, passed=False, real=False, checked=False):
    trace = witness['trace_refinement']
    authority = bool(passed and real and checked)
    return {'schema_version': VERSION, 'profile': PROFILE, 'scope': SCOPE,
            'checked': bool(checked), 'passed': bool(checked and passed),
            'kernel_checked': authority, 'all_traces_correspond': authority,
            'registration_provenance': {
                'schema_version': REGISTRATION_VERSION,
                'kernel_checked': authority,
                'registration_count': len(trace['registration_provenance']['registrations']),
                'witness_sha256': canonical_sha256(trace['registration_provenance']),
                'scope': trace['registration_provenance']['scope'],
                'typed_key_feature_discharged': False, 'discharged_blockers': []},
            'proof_form': 'runtime_checked_premise_for_constructor_trace_theorem',
            'closed_proof_artifact': False,
            'witness_sha256': canonical_sha256(trace),
            'coverage': deepcopy(trace['coverage']), 'preconditions': deepcopy(trace['preconditions']),
            'official_Tamarin_refinement': False, 'source_DSL_refinement': False,
            'protocol_security_proved': False, 'discharged_blockers': [], 'remaining': list(REMAINING)}


def lean_trace_declarations(witness, render_source_term):
    """Render independent source and target rule values using closed numerals."""
    def target_term(node):
        kind = node['kind']
        if kind == 'var':
            return '.var ' + str(node['binder']) + ' ' + {'message': '.msg', 'fresh': '.fresh'}[node['sort']]
        if kind == 'atom':
            return '.publicConst ' + str(node['slot'])
        if kind == 'pair':
            return '.pair (' + target_term(node['left']) + ') (' + target_term(node['right']) + ')'
        args = node['arguments']
        symbol = 3 * node['symbol'] + len(args) - 1
        if kind == 'app3':
            return f'.app2 {symbol} ({target_term(args[0])}) (.pair ({target_term(args[1])}) ({target_term(args[2])}))'
        return '.' + kind + ' ' + str(symbol) + ' ' + ' '.join('(' + target_term(arg) + ')' for arg in args)

    def seq(rows, render):
        return '[' + ', '.join(render(row) for row in rows) + ']'

    def fact(row, term):
        sig = row['signature']
        kind = {'ordinary': '.ordinary', 'fresh': '.fresh', 'input': '.input', 'output': '.output'}[sig['kind']]
        return ('{ signature := {name := ' + str(sig['fact_id']) + ', arity := ' + str(sig['arity'])
                + ', persistent := ' + str(sig['persistent']).lower() + ', kind := ' + kind
                + '}, arguments := ' + seq(row['arguments'], term) + ' }')

    def guard(row, term):
        keys = ('message', 'signature', 'public_key') if row['kind'] == 'verify' else ('left', 'right')
        return '.' + row['kind'] + ' ' + ' '.join('(' + term(row[key]) + ')' for key in keys)

    def rule(row, term):
        fields = [f"ruleId := {row['rule_id']}"]
        for key in _LIST_FIELDS:
            lean_key = key.split('_')[0] + ''.join(part.title() for part in key.split('_')[1:])
            render = str if key == 'fresh_binders' else (lambda x: guard(x, term)) if key == 'guards' else term if key in {'inputs', 'outputs'} else (lambda x: fact(x, term))
            fields.append(lean_key + ' := ' + seq(row[key], render))
        return '{ ' + ', '.join(fields) + ' }'

    def registration(row):
        def signature(sig):
            return ('{name := ' + str(sig['fact_id']) + ', arity := ' + str(sig['arity'])
                    + ', persistent := ' + str(sig['persistent']).lower() + ', kind := .'
                    + sig['kind'] + '}')
        return ('{setupRule := ' + str(row['setup_rule']) + ', owner := ' + str(row['owner'])
                + ', binder := ' + str(row['binder']) + ', privateSig := ' + signature(row['private_signature'])
                + ', publicSig := ' + signature(row['public_signature']) + '}')

    trace = witness['trace_refinement']
    return ('\ndef probeTraceSource : List CanonicalTraceV3.SourceRule := '
            + seq(trace['source_rules'], lambda row: rule(row, render_source_term))
            + '\ndef probeTraceTarget : List CanonicalTraceV3.TargetRule := '
            + seq(trace['target_rules'], lambda row: rule(row, target_term))
            + '\ndef probeTracePublic : List Nat := ' + seq(trace['public_atoms'], str)
            + '\ndef probeRegistrations : List CanonicalTraceV3.Registration := '
            + seq(trace['registration_provenance']['registrations'], registration) + '\n')
