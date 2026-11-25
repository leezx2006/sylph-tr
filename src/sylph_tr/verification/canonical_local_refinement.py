"""Independent source evaluation for the local refinement obligations.

Consumes a source plan already independently admitted by source_obligations,
and the parsed target's binder/atom tables. Never calls the compiler or reads
target let expressions to compute expected source terms.
"""
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.canonical_source_obligations import require, _premise_order

VERSION = 'sylph-tr.canonical-local-refinement/2.0'


def _pack(terms):
    assert terms
    node = terms[-1]
    for term in reversed(terms[:-1]):
        node = {'kind': 'pair', 'left': term, 'right': node}
    return node


def build_local_refinement(env, transitions, witness):
    atoms = witness['public_atoms']
    facts = witness['surface']['facts']
    rule_map = {row['rule_name']: row for row in witness['rule_mapping']}
    signatures = {row['signature']['name']: row['signature'] for row in facts}
    computations = witness['computations']
    rows, terms, used, state_access = [], [], set(), []

    def atom(name):
        require(name in atoms, 'refinement.atom', 'declared source atom missing from target table')
        return {'kind': 'atom', 'slot': atoms[name]}

    from sylph_tr.compiler.symbols import source_variable_symbols
    symbols = source_variable_symbols(env.values)
    def variable(rule, name):
        name = symbols.get(name,name)
        binding = next((row for row in rule['binders'] if row['name'] == name), None)
        require(binding is not None, 'refinement.binder', 'declared source binding missing from target premises: ' + name)
        return {'kind': 'var', 'binder': binding['binder_id'], 'sort': binding['sort']}

    key_bindings = {}
    def key_variable(rule, name, arity=2):
        candidates = [row for row in facts if row['rule'] == rule['rule_id']
                      and row['position'] == 'premise' and row['signature']['name'] == name]
        require(len(candidates) == 1 and len(candidates[0]['arguments']) == arity,
                'refinement.key_binding', 'one actual key premise required')
        term = candidates[0]['arguments'][-1]
        require(term.get('kind') == 'var', 'refinement.key_binding', 'source expression differs: key is not a bound variable')
        binding = next((b for b in rule['binders'] if b['binder_id'] == term['binder']), None)
        marker = (rule['rule_id'], term['binder'])
        require(binding is not None and binding['sort'] == term.get('sort') and binding['name'] not in env.values
                and binding['name'] not in symbols.values()
                and (marker not in key_bindings or key_bindings[marker] == name),
                'refinement.key_capture', 'key binder captures source data or a different key')
        key_bindings[marker] = name
        return term

    def fact(rule, position, name, arguments, persistent, leaf):
        sig = signatures.get(name)
        require(sig is not None and sig['arity'] == len(arguments) and sig['persistent'] is persistent,
                'refinement.signature', 'source fact header differs from actual target')
        expected = {'rule': rule['rule_id'], 'position': position, 'signature': deepcopy(sig), 'arguments': deepcopy(arguments)}
        candidates = [i for i, row in enumerate(facts) if row == expected]
        require(bool(candidates), 'refinement.fact', 'source expression differs from actual ' + name)
        # Persistent key premises may be shared by multiple source operations;
        # ordinary/state/action occurrences retain their multiplicity.
        chosen = next((i for i in candidates if i not in used), None)
        if chosen is None and persistent and position == 'premise' and name.startswith(('Ltk_', 'Pk_', 'Shared_')):
            chosen = candidates[0]
        require(chosen is not None, 'refinement.multiplicity', 'source occurrence reused a linear target fact')
        used.add(chosen)
        rows.append({'leaf': leaf, 'source': expected, 'target_index': chosen})

    def computation(rule, alias, expected, leaf):
        alias = symbols.get(alias,alias)
        candidates = [(i, row) for i, row in enumerate(computations) if row['rule'] == rule['rule_id'] and row['alias'] == alias]
        require(len(candidates) == 1 and candidates[0][1]['term'] == expected,
                'refinement.computation', 'source computation differs from actual target let expression')
        terms.append({'leaf': leaf, 'source': deepcopy(expected), 'target_index': candidates[0][0]})

    for kid, key in env.keys.items():
        if key['kind'] != 'signing_private':
            continue
        rule = rule_map['SetupLtk_' + kid]
        fresh = [row for row in facts if row['rule'] == rule['rule_id']
                 and row['position'] == 'premise' and row['signature']['name'] == 'Fr']
        require(len(fresh) == 1 and len(fresh[0]['arguments']) == 1,
                'refinement.key_registration', 'one fresh setup key required')
        owner, private = atom("'" + key['owner'] + "'"), fresh[0]['arguments'][0]
        require(private.get('kind') == 'var' and private.get('sort') == 'fresh',
                'refinement.key_registration', 'setup key must have fresh sort')
        public = {'kind': 'app1', 'symbol': 0, 'arguments': [private]}
        fact(rule, 'premise', 'Fr', [private], False, 'key_registration')
        fact(rule, 'action', 'Registered_' + kid, [owner], False, 'key_registration')
        fact(rule, 'conclusion', 'Ltk_' + kid, [owner, private], True, 'key_registration')
        fact(rule, 'conclusion', 'Pk_' + kid, [owner, public], True, 'key_registration')
        fact(rule, 'conclusion', 'Out', [public], False, 'key_publication')

    for kid,key in env.keys.items():
        if key['kind']!='shared':continue
        rule=rule_map['SetupShared_'+kid]
        fresh=[row for row in facts if row['rule']==rule['rule_id'] and row['position']=='premise' and row['signature']['name']=='Fr']
        require(len(fresh)==1 and len(fresh[0]['arguments'])==1,'refinement.shared_registration','one actual fresh shared-key binder required')
        material=fresh[0]['arguments'][0];owners=[atom("'"+r+"'") for r in key['owners']]
        require(material.get('kind')=='var' and material.get('sort')=='fresh','refinement.shared_registration','shared setup material must have fresh sort')
        fact(rule,'premise','Fr',[material],False,'shared_key_fresh_origin')
        fact(rule,'action','Registered_'+kid,owners,False,'shared_key_registration')
        fact(rule,'conclusion','Shared_'+kid,[*owners,material],True,'shared_key_owners')

    for capability in env.normalized['threat_model']['compromises']:
        kid = capability['key_id']
        key = env.keys[kid]
        rule = rule_map['Compromise_' + capability['id']]
        owners=[atom("'"+r+"'") for r in (key['owners'] if key['kind']=='shared' else [key['owner']])]
        prefix='Shared_' if key['kind']=='shared' else 'Ltk_'
        private = key_variable(rule, prefix + kid,len(owners)+1)
        fact(rule, 'premise', prefix + kid, [*owners, private], True, 'key_disclosure_binding')
        fact(rule, 'action', 'Reveal_' + kid, owners, False, 'key_disclosure_event')
        fact(rule, 'conclusion', 'Out', [private], False, 'key_disclosure_output')

    for step in transitions:
        rule = rule_map['Step_' + step['step_id']]
        values = {ref: atom("'" + ref + "'") for ref in env.public_values}
        for op in _premise_order(step['operations']):
            kind = op['kind']
            if kind == 'fresh_value':
                ref = op['value_ref']; values[ref] = variable(rule, ref)
                fact(rule, 'premise', 'Fr', [values[ref]], False, 'fresh_origin')
            elif kind in {'receive_message', 'consume_state', 'read_persistent_state'}:
                declaration = env.messages[op['message_id']] if kind == 'receive_message' else env.states[op['state_id']]
                if kind == 'receive_message':
                    declaration = {**declaration, 'fields': declaration.get('receive_fields', declaration['fields'])}
                for ref in declaration['fields']:
                    if ref not in values:
                        values[ref] = variable(rule, ref)
                payload = [values[ref] for ref in declaration['fields']]
                if kind == 'receive_message':
                    fact(rule, 'premise', 'In', [_pack(payload)], False, 'message_input')
                else:
                    state_access.append({'kind':kind, 'rule':rule['rule_id'], 'actor':step['role'],
                        'state_owner':declaration['owner'],
                        'persistent':declaration['persistent'],
                        'declared_access':step['role'] in declaration['access_roles'],
                        'owner_guard':step['role'] == declaration['owner']})
                    fact(rule, 'premise', 'State_' + op['state_id'], [atom("'" + declaration['owner'] + "'"), *payload],
                        declaration['persistent'], 'persistent_read' if declaration['persistent'] else 'linear_consume')
            elif kind in {'build_transcript', 'bind_identity', 'bind_context'}:
                refs = op['components'] if kind == 'build_transcript' else [op['transcript_ref'], op['identity_ref' if kind == 'bind_identity' else 'context_ref']]
                values[op['output_ref']] = _pack([values[ref] for ref in refs])
                computation(rule, op['output_ref'], values[op['output_ref']], 'ordered_payload')
            elif kind == 'sign_registered':
                kid = op['key_ref']; key = env.keys[kid]
                private = key_variable(rule, 'Ltk_' + kid)
                fact(rule, 'premise', 'Ltk_' + kid, [atom("'" + key['owner'] + "'"), private], True, 'signing_identity')
                values[op['output_ref']] = {'kind': 'app2', 'symbol': 1, 'arguments': [values[op['message_ref']], private]}
                computation(rule, op['output_ref'], values[op['output_ref']], 'signing_identity')
            elif kind == 'verify_registered_signature':
                key = env.keys[op['key_ref']]
                matches = [k for k, item in env.keys.items() if item['kind'] == 'signing_private' and item['owner'] == key['owner']]
                kid = key.get('paired_with') or (matches[0] if len(matches) == 1 else None)
                require(kid is not None, 'refinement.key_pair', 'ambiguous public key pairing')
                public = key_variable(rule, 'Pk_' + kid)
                fact(rule, 'premise', 'Pk_' + kid, [atom("'" + key['owner'] + "'"), public], True, 'verification_identity')
                values[op['output_ref']] = {'kind': 'app3', 'symbol': 2, 'arguments': [values[op['signature_ref']], values[op['message_ref']], public]}
                computation(rule, op['output_ref'], values[op['output_ref']], 'verification_identity')
                fact(rule, 'action', 'Eq', [values[op['output_ref']], atom('true')], False, 'verification_guard')
            elif kind in {'compute_mac','verify_mac'}:
                kid=op['key_ref'];key=env.keys[kid];owners=[atom("'"+r+"'") for r in key['owners']]
                material=key_variable(rule,'Shared_'+kid,len(owners)+1)
                fact(rule,'premise','Shared_'+kid,[*owners,material],True,'mac_key_ownership')
                expected={'kind':'app2','symbol':3,'arguments':[values[op['message_ref']],material]}
                if kind=='compute_mac':
                    values[op['output_ref']]=expected
                    computation(rule,op['output_ref'],expected,'mac_construction')
                else:
                    alias='calculated_'+symbols.get(op['output_ref'],op['output_ref'])
                    computation(rule,alias,expected,'mac_expected_value')
                    values[op['output_ref']]=atom("'verified'")
                    computation(rule,op['output_ref'],values[op['output_ref']],'mac_verified_marker')
                    fact(rule,'action','Eq',[values[op['mac_ref']],expected],False,'mac_verification_guard')
            elif kind == 'create_state':
                state = env.states[op['state_id']]
                state_access.append({'kind':kind, 'rule':rule['rule_id'], 'actor':step['role'],
                    'state_owner':state['owner'], 'persistent':state['persistent'],
                    'declared_access':step['role'] in state['access_roles'],
                    'owner_guard':step['role'] == state['owner']})
                fact(rule, 'conclusion', 'State_' + op['state_id'], [atom("'" + state['owner'] + "'"), *[values[ref] for ref in state['fields']]],
                    state['persistent'], 'persistent_create' if state['persistent'] else 'linear_create')
            elif kind == 'compare_bound_field':
                fact(rule, 'action', 'Eq', [values[op['left_ref']], values[op['right_ref']]], False, 'equality_guard')
            elif kind == 'send_message':
                fact(rule, 'conclusion', 'Out', [_pack([values[ref] for ref in env.messages[op['message_id']]['fields']])], False, 'message_output')
            elif kind in {'emit_running', 'emit_commit', 'emit_secret'}:
                event = env.events[op['event_id']]
                fact(rule, 'action', 'Event_' + op['event_id'], [values[ref] for ref in event['arguments']], False, 'event_observation')
            elif kind != 'terminate':
                require(False, 'refinement.operation', 'unhandled source operation')
    return {'schema_version': VERSION, 'fact_obligations': rows, 'term_obligations': terms,
            'scope': 'local symbolic substitution, registered constructors and owner-guarded frame correspondence; no MSR trace theorem',
            'preconditions': {'role_authorization':'independently Python-checked source permission',
                              'state_access':state_access, 'global_registration_origin':'unproved'},
            'proof_coverage': {'term_substitution':True, 'registered_constructor_verification':True,
                'linear_frame_encoding':True,
                'persistent_frame_encoding':True,
                'owner_guarded_consume':all(row['owner_guard'] for row in state_access if row['kind']=='consume_state'),
                'owner_guarded_read':all(row['owner_guard'] for row in state_access if row['kind']=='read_persistent_state'),
                'authorized_non_owner_access':False, 'MSR_trace_refinement':False},
            'source_leaf_counts': {kind: sum(row['leaf'] == kind for row in rows + terms)
                                   for kind in sorted({row['leaf'] for row in rows + terms})}}


def refinement_summary(witness, *, passed, real):
    local = witness['local_refinement']
    return {'schema_version': VERSION, 'mechanism_checked': True, 'passed': passed,
            'lean_checked': bool(passed and real), 'source_leaf_counts': local['source_leaf_counts'],
            'witness_sha256': canonical_sha256(local), 'scope': local['scope'],
            'preconditions':deepcopy(local['preconditions']), 'proof_coverage':deepcopy(local['proof_coverage']),
            'discharged_blockers': [],
            'remaining': ['global_key_registration_origin', 'cross_rule_state_substitutions',
                          'authorized_non_owner_state_access',
                          'MSR_trace_simulation', 'protocol_properties', 'natural_language_fidelity']}
