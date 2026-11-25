"""Offline, source-operation-to-MSR proof requests for complete signature blocks.

No gate calls this exporter and no acceptance blocker is discharged. The raw
plan operations, declaration identities and actual target are separate inputs.
Lean performs symbolic lowering; this module never computes expected terms.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.verification.canonical_bisimulation import lean_bisimulation_declarations
from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
from sylph_tr.verification.canonical_source_obligations import BridgeRejected, require
from sylph_tr.verification.checker_sources import source_manifest

ROOT = Path(__file__).resolve().parents[3]
VERSION = 'sylph-tr.source-atomic-lowering/1.0'
SUPPORTED = frozenset({'receive_message', 'build_transcript', 'bind_identity', 'bind_context',
    'sign_registered', 'verify_registered_signature', 'compare_bound_field',
    'emit_running', 'emit_commit', 'emit_secret', 'send_message', 'terminate'})
REMAINING = ['source_JSON_declaration_and_binder_mapping_soundness',
    'state_fresh_initialization_and_raw_schedule_refinement',
    'cross_block_context_and_reachable_key_provenance_composition',
    'official_Tamarin_semantics_and_actual_property_interpretation',
    'actual_protocol_security_and_independent_fidelity']


def _checker():
    files = source_manifest(ROOT)
    for name in ('formal/SylphTRFormal/SourceAtomicV5.lean',
                 'src/sylph_tr/verification/source_atomic_instance.py'):
        files[name] = hashlib.sha256((ROOT / name).read_bytes()).hexdigest()
    return dict(sorted(files.items()))


def prepare_source_atomic_instance(environment, plan, projection):
    """Encode whole original blocks; unsupported blocks are inventoried intact."""
    env = validate_requirement_environment(environment)
    lowered = lower_candidate(environment, plan, projection=projection)
    witness = lowered['witness']
    atoms, facts = witness['public_atoms'], witness['surface']['facts']
    refs = {name: index for index, name in enumerate(sorted(env.values))}
    key_ids = {name: index for index, name in enumerate(sorted(env.keys))}
    from sylph_tr.compiler.symbols import source_variable_symbols
    symbols = source_variable_symbols(env.values)

    def signature(name):
        signatures = [row['signature'] for row in facts if row['signature']['name'] == name]
        require(bool(signatures) and all(row == signatures[0] for row in signatures),
                'source_atomic.signature', 'missing or inconsistent actual signature: ' + name)
        return deepcopy(signatures[0])

    def atom(name):
        require(name in atoms, 'source_atomic.atom', 'source atom absent from actual table')
        return atoms[name]

    key_rows, private_ids = [], {}
    for name, key in sorted(env.keys.items()):
        if key['kind'] == 'signing_private':
            private_ids[name] = name
        elif key['kind'] == 'verification_public':
            candidates = [kid for kid, row in env.keys.items()
                          if row['kind'] == 'signing_private' and row['owner'] == key['owner']]
            private_ids[name] = key.get('paired_with') or (candidates[0] if len(candidates) == 1 else None)
        else:
            raise BridgeRejected('source_atomic.key_kind', 'only signing declarations are covered', unsupported=True)
        private = private_ids[name]
        require(private in env.keys, 'source_atomic.key_pair', 'exact private-key identity required')
        key_rows.append({'reference': key_ids[name], 'source_key_ref': name,
            'owner': atom("'" + key['owner'] + "'"), 'identity': key_ids[private],
            'public_key': key['kind'] == 'verification_public',
            'signature': signature(('Pk_' if key['kind'] == 'verification_public' else 'Ltk_') + private)})

    # Source interface declarations determine host observations. No local
    # expected expression or compiled let body is used to calculate a value.
    interfaces = {}
    for step in plan['steps']:
        fields = set()
        for op in step['operations']:
            if op['kind'] in {'send_message', 'receive_message'}:
                fields.update(env.messages[op['message_id']]['fields'])
            elif op['kind'] in {'create_state', 'consume_state'}:
                fields.update(env.states[op['state_id']]['fields'])
        interfaces[step['step_id']] = fields - env.public_values

    rules = {row['rule_name']: row for row in witness['rule_mapping']}
    programs, boundaries = [], []
    for step in plan['steps']:
        kinds = {op['kind'] for op in step['operations']}
        outside = sorted(kinds - SUPPORTED)
        if outside or not kinds & {'sign_registered', 'verify_registered_signature'}:
            boundaries.append({'step_id': step['step_id'], 'operations_sha256': canonical_sha256(step['operations']),
                'operation_count': len(step['operations']), 'uncovered_operations': outside,
                'reason': 'whole block outside stateless signature scope; no partial extraction'})
            continue
        rule = rules['Step_' + step['step_id']]
        bound = set(env.public_values)

        def binder(ref):
            found = [row for row in rule['binders'] if row['name'] == symbols.get(ref, ref)]
            require(len(found) == 1 and found[0]['sort'] == 'message',
                    'source_atomic.binder', 'exact message binding required: ' + ref)
            return found[0]['binder_id']

        def key_binder(key_ref):
            key = next(row for row in key_rows if row['source_key_ref'] == key_ref)
            candidates = [row for row in facts if row['rule'] == rule['rule_id']
                and row['position'] == 'premise' and row['signature'] == key['signature']]
            require(len(candidates) == 1 and len(candidates[0]['arguments']) == 2,
                    'source_atomic.key_binding', 'one exact registered key premise required')
            material = candidates[0]['arguments'][1]
            require(material.get('kind') == 'var' and material.get('sort') == 'message',
                    'source_atomic.key_binding', 'key material must be a message binder')
            return material['binder']

        def value_refs(names):
            require(all(ref in bound for ref in names), 'source_atomic.source_scope',
                    'source use precedes its binding; original operations are not reordered')
            return [refs[ref] for ref in names]

        ops = []
        for raw in step['operations']:
            kind = raw['kind']
            if kind == 'receive_message':
                message = env.messages[raw['message_id']]
                names = message.get('receive_fields', message['fields'])
                fields = [[refs[ref], binder(ref) if ref not in bound else 0] for ref in names]
                bound.update(names)
                ops.append({'kind': 'receive', 'receiver': atom("'" + message['receiver'] + "'"), 'fields': fields})
            elif kind in {'build_transcript', 'bind_identity', 'bind_context'}:
                names = raw['components'] if kind == 'build_transcript' else [raw['transcript_ref'],
                    raw['identity_ref' if kind == 'bind_identity' else 'context_ref']]
                ops.append({'kind': 'build', 'fields': value_refs(names), 'output': refs[raw['output_ref']]})
                bound.add(raw['output_ref'])
            elif kind in {'sign_registered', 'verify_registered_signature'}:
                names = [raw['message_ref']]
                if kind == 'verify_registered_signature':
                    names.append(raw['signature_ref'])
                value_refs(names)
                op = {'kind': 'sign' if kind == 'sign_registered' else 'verify',
                    'key_ref': key_ids[raw['key_ref']], 'binder': key_binder(raw['key_ref']),
                    'message': refs[raw['message_ref']], 'output': refs[raw['output_ref']]}
                if kind == 'verify_registered_signature':
                    op['signature'] = refs[raw['signature_ref']]
                ops.append(op)
                bound.add(raw['output_ref'])
            elif kind == 'compare_bound_field':
                left, right = value_refs([raw['left_ref'], raw['right_ref']])
                ops.append({'kind': 'compare', 'left': left, 'right': right})
            elif kind.startswith('emit_'):
                event = env.events[raw['event_id']]
                ops.append({'kind': 'emit', 'signature': signature('Event_' + raw['event_id']),
                        'fields': value_refs(event['arguments']), 'verified': value_refs(event.get('guard_verified', []))})
            elif kind == 'send_message':
                message = env.messages[raw['message_id']]
                ops.append({'kind': 'send', 'sender': atom("'" + message['sender'] + "'"), 'fields': value_refs(message['fields'])})
            else:
                require(kind == 'terminate', 'source_atomic.operation', 'unhandled source operation')
                ops.append({'kind': 'terminate'})
        shared = sorted(ref for ref in interfaces[step['step_id']]
                        if sum(ref in names for names in interfaces.values()) > 1)
        programs.append({'step_id': step['step_id'], 'rule_id': rule['rule_id'],
            'actor': atom("'" + step['role'] + "'"), 'keys': deepcopy(key_rows),
            'equality': signature('Eq'),
            'public_values': [[refs[name], atom("'" + name + "'")] for name in sorted(env.public_values)],
            'operations': ops, 'completion': signature('Event_HostStepReached_' + step['step_id']),
            'completion_fields': value_refs(shared), 'source_operation_count': len(step['operations']),
            'source_operations_sha256': canonical_sha256(step['operations'])})
    if not programs:
        raise BridgeRejected('source_atomic.no_blocks', 'no complete stateless signature block', unsupported=True)
    value = {'schema_version': VERSION,
        'binding': {'environment_sha256': canonical_sha256(env.normalized), 'plan_sha256': canonical_sha256(plan),
            'typed_ir_sha256': canonical_sha256(projection['typed_action_ir']),
            'model_sha256': text_sha256(projection['compiled_protocol']['model_spthy']),
            'checker_files': _checker()},
        'value_references': refs, 'key_references': key_ids, 'programs': programs,
        'boundaries': boundaries,
        'actual_target': {'target_rules': deepcopy(witness['bidirectional_refinement']['target_rules']),
            'true_atom': witness['bidirectional_refinement']['true_atom']},
        'registration': 'existing V3 reachable Pk invariant; not composed with these blocks',
        'scope': 'whole original stateless signature blocks; arbitrary ground substitution and explicit boundary prerequisites; event-batch permutation only',
        'remaining': list(REMAINING), 'discharged_blockers': [],
        'full_source_DSL_refinement_proved': False, 'official_Tamarin_refinement_proved': False,
        'protocol_security_proved': False, 'proof_authority': 'none'}
    return value


def verify_source_atomic_binding(value, environment, plan, projection):
    require(value == prepare_source_atomic_instance(environment, plan, projection),
            'source_atomic.binding', 'stale or changed source, program, target, identity or scope')
    return True


def _nat(value):
    require(type(value) is int and value >= 0, 'source_atomic.natural', 'nonnegative integer required')
    return str(value)


def _seq(values, render):
    return '[' + ', '.join(render(value) for value in values) + ']'


def _sig(value):
    require(type(value['persistent']) is bool and value['kind'] in {'ordinary', 'fresh', 'input', 'output'},
            'source_atomic.signature', 'invalid fact header')
    return ('{name := ' + _nat(value['fact_id']) + ', arity := ' + _nat(value['arity'])
        + ', persistent := ' + str(value['persistent']).lower() + ', kind := .' + value['kind'] + '}')


def _op(op):
    kind = op['kind']
    if kind == 'receive':
        return '.receive ' + _nat(op['receiver']) + ' ' + _seq(op['fields'], lambda pair: '(' + _nat(pair[0]) + ', ' + _nat(pair[1]) + ')')
    if kind in {'build', 'send'}:
        return '.' + kind + ' ' + _nat(op['output'] if kind == 'build' else op['sender']) + ' ' + _seq(op['fields'], _nat)
    if kind in {'sign', 'verify'}:
        fields = ['key_ref', 'binder'] + (['signature'] if kind == 'verify' else []) + ['message', 'output']
        return '.' + kind + ' ' + ' '.join(_nat(op[field]) for field in fields)
    if kind == 'compare':
        return '.compare ' + _nat(op['left']) + ' ' + _nat(op['right'])
    if kind == 'emit':
        return '.emit (' + _sig(op['signature']) + ') ' + _seq(op['fields'], _nat) + ' ' + _seq(op['verified'], _nat)
    require(kind == 'terminate', 'source_atomic.operation', 'unsupported encoded operation')
    return '.terminate'


def _program(program):
    def key(row):
        require(type(row['public_key']) is bool, 'source_atomic.key', 'key kind must be Boolean')
        return ('{reference := ' + _nat(row['reference']) + ', owner := ' + _nat(row['owner'])
            + ', identity := ' + _nat(row['identity']) + ', publicKey := ' + str(row['public_key']).lower()
            + ', signature := ' + _sig(row['signature']) + '}')
    return ('{ruleId := ' + _nat(program['rule_id']) + ', actor := ' + _nat(program['actor'])
        + ', keys := ' + _seq(program['keys'], key) + ', equality := ' + _sig(program['equality'])
        + ', publicValues := ' + _seq(program['public_values'], lambda pair: '(' + _nat(pair[0]) + ', ' + _nat(pair[1]) + ')')
        + ', operations := ' + _seq(program['operations'], _op)
        + ', completion := ' + _sig(program['completion'])
        + ', completionFields := ' + _seq(program['completion_fields'], _nat) + '}')


def render_source_atomic_instance(value):
    require(value['binding']['checker_files'] == _checker(), 'source_atomic.source_changed',
            'source changed after the proof request was prepared')
    # Render the actual target alone. Never use the old Python-computed source
    # terms as the expected answer to the new source interpreter.
    target = {**value['actual_target'], 'source_rules': []}
    declarations = lean_bisimulation_declarations({'bidirectional_refinement': target}, include_registration=False)
    declarations = declarations[declarations.index('\ndef probeV4Target'):]
    # Recheck current proof bodies in every concrete export. A previously built
    # SourceAtomicV5.olean cannot stand in for changed source. Only the existing
    # pinned base construction module is imported.
    modules = (('MessageTheoryV4', 'SylphTRFormal.TamarinConstruction'),
        ('AdversaryV4', 'SylphTRFormal.MessageTheoryV4'),
        ('CanonicalTraceV4', 'SylphTRFormal.AdversaryV4'),
        ('SourceAtomicV5', 'SylphTRFormal.CanonicalTraceV4'))
    bodies = []
    for module, dependency in modules:
        body = (ROOT / 'formal/SylphTRFormal' / (module + '.lean')).read_text(encoding='utf-8')
        prefix = 'import ' + dependency + '\n'
        require(body.startswith(prefix), 'source_atomic.module', 'unexpected proof-module dependency')
        bodies.append(body[len(prefix):])
    source = ('import SylphTRFormal.TamarinConstruction\n' + '\n'.join(bodies)
        + '\nopen SylphTRFormal\n' + declarations
        + '\ndef actualSourceRules := probeV4Target.map (CanonicalTraceV4.mapRule MessageTheoryV4.decode)\n')
    for index, program in enumerate(value['programs']):
        matches = [i for i, row in enumerate(target['target_rules']) if row['rule_id'] == program['rule_id']]
        require(len(matches) == 1, 'source_atomic.rule', 'exact actual target rule required')
        source += '\ndef sourceProgram' + str(index) + ' : SourceAtomicV5.Program := ' + _program(program) + '\n'
        actual = 'actualSourceRules[' + str(matches[0]) + "]'(by decide)"
        actual_target = 'probeV4Target[' + str(matches[0]) + "]'(by decide)"
        source += ('theorem actualSourceCheck' + str(index) + ' : SourceAtomicV5.checkB sourceProgram' + str(index)
            + ' (' + actual + ') = true := by decide\n'
            + 'theorem actualSourceSimulation' + str(index)
            + ' (execution : SourceAtomicV5.Execution sourceProgram' + str(index) + ' valuation before events after) :\n'
            + '    ∃ targetEvents targetAfter, CanonicalTraceV4.Step AdversaryV4.targetAlgebra probeV4Target\n'
            + '      (CanonicalTraceV4.mapState MessageTheoryV4.encode before) targetEvents targetAfter ∧\n'
            + '      (events.map (CanonicalTraceV4.mapFact MessageTheoryV4.encode)).Perm targetEvents ∧\n'
            + '      SourceAtomicV5.SameWorld (CanonicalTraceV4.mapState MessageTheoryV4.encode after) targetAfter :=\n'
            + '  SourceAtomicV5.checked_execution_in_candidate actualSourceCheck' + str(index)
            + ' (by decide : ' + actual_target + ' ∈ probeV4Target) execution\n'
            + '#print axioms actualSourceCheck' + str(index) + '\n#print axioms actualSourceSimulation' + str(index) + '\n')
    require(value['binding']['checker_files'] == _checker(), 'source_atomic.source_changed',
            'source changed while the proof request was rendered')
    return source


def render_source_atomic_rejection(value):
    """Closed rejection certificate for the first complete selected block.

    Used independently of a failed attempted positive theorem, whose error
    recovery diagnostics can contain sorryAx. No simulation follows from false.
    """
    rendered = render_source_atomic_instance(value)
    prefix, marker, _ = rendered.partition('\ntheorem actualSourceCheck0 ')
    require(bool(marker), 'source_atomic.rejection', 'missing first concrete source program')
    program = value['programs'][0]
    indices = [i for i, row in enumerate(value['actual_target']['target_rules'])
               if row['rule_id'] == program['rule_id']]
    require(len(indices) == 1, 'source_atomic.rule', 'exact target required for rejection')
    actual = 'actualSourceRules[' + str(indices[0]) + "]'(by decide)"
    return (prefix + '\ntheorem actualSourceRejection0 : SourceAtomicV5.checkB sourceProgram0 ('
        + actual + ') = false := by decide\n#print axioms actualSourceRejection0\n')


def export_source_atomic_instance(directory, environment, plan, projection):
    value = prepare_source_atomic_instance(environment, plan, projection)
    source = render_source_atomic_instance(value)
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=True)
    names = ('ActualSourceAtomicV5.lean', 'source-atomic-request.json', 'source-atomic-inputs.json', 'actual-model.spthy')
    require(not any((directory / name).exists() for name in names),
            'source_atomic.output', 'preserve existing source proof artifacts')
    request = {'schema_version': VERSION, 'witness': value, 'witness_sha256': canonical_sha256(value),
        'lean_source_sha256': text_sha256(source), 'lean_file': names[0],
        'model_file': names[3],
        'model_utf8_bytes_sha256': hashlib.sha256(projection['compiled_protocol']['model_spthy'].encode('utf-8')).hexdigest(),
        'proof_status': 'not_compiled', 'proof_authority': 'none', 'discharged_blockers': []}
    with (directory / names[0]).open('x', encoding='utf-8', newline='\n') as stream:
        stream.write(source)
    with (directory / names[3]).open('xb') as stream:
        stream.write(projection['compiled_protocol']['model_spthy'].encode('utf-8'))
    for name, document in ((names[1], request), (names[2], {
            'environment': environment, 'plan': plan, 'projection': projection})):
        with (directory / name).open('x', encoding='utf-8', newline='\n') as stream:
            json.dump(document, stream, ensure_ascii=False, indent=2)
            stream.write('\n')
    return {'lean_path': str(directory / names[0]), 'request_path': str(directory / names[1]), **request}
