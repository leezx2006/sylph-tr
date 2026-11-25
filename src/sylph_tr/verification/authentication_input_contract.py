"""Independent ordered-reference checks for the V6 source-program export.

This does not call a planner, compiler, lowerer, or exporter to obtain expected
answers.  Named fields come from the supplied declarations/plan; numeric fields
come from the already exported actual source programs.  Lean proves that the
accepted reference relation preserves their runtime evaluation, not that Python
read JSON correctly or that a protocol is secure.
"""
from __future__ import annotations

import json
import re

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.verification.proof_input_json import ProofInputError

VERSION = 'sylph-tr.authentication-input-contract/1.0'


def _require(condition, code, detail):
    if not condition:
        raise ProofInputError('authentication_input.' + code, detail)


def _map(declarations, references, label):
    _require(type(references) is dict, 'map_type', label + ' must be an object')
    _require(set(references) == set(declarations), 'map_domain', label + ' declaration domain differs')
    _require(all(type(v) is int and v >= 0 for v in references.values()),
             'map_type', label + ' contains a non-natural reference')
    _require(len(set(references.values())) == len(references), 'map_collision', label + ' aliases declarations')
    return dict(references)


def _same(left, right, label):
    # Python equality identifies True and 1. Certificates must not do so.
    _require(canonical_sha256(left) == canonical_sha256(right), 'mismatch', label + ' differs')


def _unique(rows, field, label):
    _require(type(rows) is list and all(type(row) is dict and type(row.get(field)) is str for row in rows),
             'structure', label + ' requires identified rows')
    result = {row[field]: row for row in rows}
    _require(len(result) == len(rows), 'duplicate', label + ' has duplicate identifiers')
    return result


def prepare_contract(environment, plan, request):
    """Check actual exported declarations and ordered fields against inputs.

    Known unrepresented source operations are recorded as unsupported; there is
    no claim that this certificate covers JSON parsing or all source semantics.
    A mismatch in a represented operation is rejected, never omitted.
    """
    env = validate_requirement_environment(environment)
    _require(type(plan) is dict and type(request) is dict, 'structure', 'plan and request must be objects')
    _same(plan.get('protocol_id'), env.protocol_id, 'plan protocol')
    values = _map(env.values, request.get('value_references'), 'values')
    keys = _map(env.keys, request.get('key_references'), 'keys')
    states = _map(env.states, request.get('state_references'), 'states')
    atoms = request.get('public_atoms')
    _require(type(atoms) is dict and all(type(v) is int and v >= 0 for v in atoms.values()),
             'map_type', 'public atoms require natural references')
    _require(len(set(atoms.values())) == len(atoms), 'map_collision', 'public atom identities collide')
    role_refs = {}
    for role in env.roles:
        _require("'" + role + "'" in atoms, 'role', 'declared role has no actual atom')
        role_refs[role] = atoms["'" + role + "'"]

    programs = request.get('programs')
    _require(type(programs) is list and all(type(p) is dict for p in programs), 'structure', 'program list required')
    step_programs = _unique([p for p in programs if p.get('source_kind') == 'step'], 'source_id', 'source programs')
    plan_steps = _unique(plan.get('steps'), 'step_id', 'plan steps')
    _require(set(step_programs) <= set(plan_steps), 'extra_program', 'export adds a source step')
    clauses, declarations = [], []

    def fields(label, names, encoded):
        _require(type(names) is list and all(type(n) is str and n in values for n in names),
                 'reference', label + ' has missing or invalid named fields')
        _require(type(encoded) is list and all(type(n) is int and n >= 0 for n in encoded),
                 'reference', label + ' has invalid numeric fields')
        _same([values[name] for name in names], encoded, label + ' ordered fields')
        clauses.append({'label': label, 'names': list(names), 'encoded': list(encoded)})

    def value(label, name, encoded):
        fields(label, [name], [encoded])

    # Verify the declarations actually carried by every transaction, including
    # initialization. An apparently correct step cannot borrow another step's
    # state/key table with a different identity or access policy.
    for index, program in enumerate(programs):
        base = program.get('base')
        _require(type(base) is dict, 'structure', 'program base required')
        actual_keys = _unique(base.get('keys'), 'source_key_ref', 'key declarations')
        _same(sorted(actual_keys), sorted(env.keys), 'program key domain')
        for name, source in env.keys.items():
            row = actual_keys[name]
            if source['kind'] == 'signing_private':
                private = name
            else:
                _require(source['kind'] == 'verification_public', 'unsupported_key', 'only signing pair declarations')
                matches = [key for key, decl in env.keys.items()
                           if decl['kind'] == 'signing_private' and decl['owner'] == source['owner']]
                private = source.get('paired_with') or (matches[0] if len(matches) == 1 else None)
                _require(private in keys, 'key_identity', 'unambiguous private key pairing required')
            public = source['kind'] == 'verification_public'
            _same([row.get('reference'), row.get('owner'), row.get('identity'), row.get('public_key')],
                  [keys[name], role_refs[source['owner']], keys[private], public], 'key identity')
            signature = row.get('signature', {})
            _same([signature.get('name'), signature.get('persistent'), signature.get('arity')],
                  [('Pk_' if public else 'Ltk_') + private, True, 2], 'key fact signature')
        actual_states = _unique(program.get('states'), 'source_state_id', 'state declarations')
        _same(sorted(actual_states), sorted(env.states), 'program state domain')
        for name, source in env.states.items():
            row = actual_states[name]
            _same([row.get('reference'), row.get('owner'), row.get('access')],
                  [states[name], role_refs[source['owner']],
                   sorted({role_refs[source['owner']], *(role_refs[r] for r in source.get('access_roles', []))})],
                  'state identity and access')
            signature = row.get('signature', {})
            _same([signature.get('name'), signature.get('persistent'), signature.get('arity')],
                  ['State_' + name, source.get('persistent', False), len(source['fields']) + 1], 'state lifecycle')
            fields(f'program[{index}].state[{name}]', source['fields'], row.get('fields'))
        declarations.append({'program_index': index, 'keys_checked': len(actual_keys), 'states_checked': len(actual_states)})

    unsupported = []
    for step_id, step in plan_steps.items():
        if step_id not in step_programs:
            unsupported.append({'step_id': step_id, 'reason': 'no exported source program'})
            continue
        program = step_programs[step_id]
        _require(step.get('role') in role_refs, 'role', 'unknown step actor')
        _same(program['base'].get('actor'), role_refs[step['role']], 'source actor')
        _same(program['base'].get('public_values'),
              [[values[name], atoms["'" + name + "'"]] for name in sorted(env.public_values)],
              'public value interpretation')
        operations, actual = step.get('operations'), program.get('operations')
        _require(type(operations) is list and type(actual) is list and len(operations) == len(actual),
                 'operations', 'source operation count differs')
        for i, (source, encoded) in enumerate(zip(operations, actual)):
            _require(type(source) is dict and type(encoded) is dict, 'operations', 'operation objects required')
            kind, label = source.get('kind'), f'{step_id}.operations[{i}]'
            if kind == 'fresh_value':
                _same(encoded.get('kind'), 'fresh', label + ' kind')
                name = source.get('value_ref')
                value(label, name, encoded.get('reference'))
                _same(encoded.get('creator'), role_refs[env.value_creators[name]], label + ' creator')
                continue
            if kind in {'create_state', 'consume_state', 'read_persistent_state'}:
                name = source.get('state_id')
                _require(name in states, 'reference', 'unknown state')
                _same(encoded.get('kind'), 'create' if kind == 'create_state' else 'read', label + ' kind')
                _same(encoded.get('state'), states[name], label + ' state')
                if kind != 'create_state':
                    _same(encoded.get('consume'), kind == 'consume_state', label + ' consumption')
                    bindings = encoded.get('bindings')
                    _require(type(bindings) is list and all(type(b) is list and len(b) == 2 for b in bindings),
                             'structure', 'state bindings required')
                    fields(label, env.states[name]['fields'], [b[0] for b in bindings])
                continue
            _same(encoded.get('kind'), 'core', label + ' wrapper')
            core = encoded.get('operation')
            _require(type(core) is dict, 'structure', 'core operation required')
            if kind in {'receive_message', 'send_message'}:
                message = env.messages[source['message_id']]
                receive = kind == 'receive_message'
                _same(core.get('kind'), 'receive' if receive else 'send', label + ' kind')
                participant = 'receiver' if receive else 'sender'
                _same(core.get(participant), role_refs[message[participant]], label + ' participant')
                encoded_fields = core.get('fields')
                if receive:
                    _require(type(encoded_fields) is list and all(type(b) is list and len(b) == 2 for b in encoded_fields),
                             'structure', 'message bindings required')
                    encoded_fields = [b[0] for b in encoded_fields]
                fields(label, message.get('receive_fields', message['fields']) if receive else message['fields'], encoded_fields)
            elif kind in {'build_transcript', 'bind_identity', 'bind_context'}:
                _same(core.get('kind'), 'build', label + ' kind')
                names = source['components'] if kind == 'build_transcript' else [source['transcript_ref'], source['identity_ref' if kind == 'bind_identity' else 'context_ref']]
                declared = (env.semantic_relations or {}).get('transcripts', {}).get(source['output_ref'])
                if declared is not None and kind == 'build_transcript':
                    _same(names, declared, label + ' declared transcript')
                fields(label, names, core.get('fields'))
                value(label + '.output', source['output_ref'], core.get('output'))
            elif kind in {'sign_registered', 'verify_registered_signature'}:
                _same(core.get('kind'), 'sign' if kind == 'sign_registered' else 'verify', label + ' kind')
                _same(core.get('key_ref'), keys[source['key_ref']], label + ' key')
                value(label + '.message', source['message_ref'], core.get('message'))
                value(label + '.output', source['output_ref'], core.get('output'))
                if kind == 'verify_registered_signature':
                    value(label + '.signature', source['signature_ref'], core.get('signature'))
            elif kind == 'compare_bound_field':
                _same(core.get('kind'), 'compare', label + ' kind')
                fields(label, [source['left_ref'], source['right_ref']], [core.get('left'), core.get('right')])
            elif type(kind) is str and kind.startswith('emit_'):
                event = env.events[source['event_id']]
                _same(core.get('kind'), 'emit', label + ' kind')
                signature = core.get('signature', {})
                _same([signature.get('name'), signature.get('arity'), signature.get('persistent')],
                      ['Event_' + source['event_id'], len(event['arguments']), False], label + ' event signature')
                _require(step['role'] in event['emitter_roles'], 'role', 'event emitter lacks declared access')
                fields(label + '.arguments', event['arguments'], core.get('fields'))
                fields(label + '.verified', event.get('guard_verified', []), core.get('verified'))
            elif kind == 'terminate':
                _same(core, {'kind': 'terminate'}, label + ' termination')
            else:
                raise ProofInputError('authentication_input.unsupported_operation', 'uninterpreted represented source operation')

    return {'schema_version': VERSION, 'environment_sha256': canonical_sha256(environment),
            'plan_sha256': canonical_sha256(plan), 'reference_map': [[n, r] for n, r in sorted(values.items())],
            'ordered_field_clauses': clauses, 'declaration_checks': declarations, 'unsupported_steps': unsupported,
            'scope': 'named_reference_and_ordered_field_evaluation', 'proof_authority': 'none',
            'json_translation_soundness_proved': False, 'protocol_security_proved': False,
            'discharged_blockers': []}


def lean_declarations(contract, *, prefix='actualInput'):
    """Emit closed checks and generic runtime-meaning theorems for each clause."""
    _require(type(prefix) is str and re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*', prefix), 'prefix', 'Lean identifier required')
    _require(contract.get('schema_version') == VERSION, 'version', 'unknown reference contract')

    def natural(value):
        _require(type(value) is int and value >= 0, 'reference', 'natural reference required')
        return str(value)

    def name(value):
        # Domain identifiers are ASCII and already validated. Keep this renderer
        # closed even when called independently with a forged certificate.
        _require(type(value) is str and re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', value), 'reference', 'domain identifier required')
        return json.dumps(value)

    def nats(values): return '[' + ', '.join(natural(value) for value in values) + ']'

    references = '[' + ', '.join('(' + name(n) + ', ' + natural(r) + ')' for n, r in contract['reference_map']) + ']'
    lines = [f'def {prefix}References : AuthenticationInputV6.ReferenceMap := {references}',
             f'theorem {prefix}IdentityCheck : AuthenticationInputV6.mapCheckB {prefix}References = true := by decide',
             f'#print axioms {prefix}IdentityCheck']
    for index, clause in enumerate(contract['ordered_field_clauses']):
        stem = prefix + 'Fields' + str(index)
        names = '[' + ', '.join(name(n) for n in clause['names']) + ']'
        encoded = nats(clause['encoded'])
        lines.extend([
            f'theorem {stem}Check : AuthenticationInputV6.checkB {prefix}References {names} {encoded} = true := by decide',
            f'theorem {stem}Meaning (numeric : List (Nat × MessageTheoryV4.Term)) :',
            f'    AuthenticationInputV6.namedRead (AuthenticationInputV6.interpretNames {prefix}References numeric) {names} =',
            f'      SourceAtomicV5.readRefs numeric {encoded} :=',
            f'  AuthenticationInputV6.checked_interpreted_fields {stem}Check numeric',
            f'#print axioms {stem}Check', f'#print axioms {stem}Meaning'])
    return '\n'.join(lines) + '\n'
