"""Finite contracts for declared operations; no source entailment or name typing.

The formula grammar accepts one flat call (or binary XOR), optionally assigned
to one symbol. Full consumption is required. Nested/unknown expressions stay
opaque. Exact names/aliases resolve operands only when they denote one object.
"""
import re

from sylph_tr.requirements.layer1_schema import iter_facts

VERSION = 'sylph-tr.layer1-operation-contracts/1.0'
_ALIASES = {
    'sign': 'sign', 'signature': 'sign', 'digital signature': 'sign',
    'asymmetric digital signature': 'sign', 'jws asymmetric digital signature': 'sign',
    'jws signing': 'sign', 'jws signature verification': 'verify_signature',
    'verify_signature': 'verify_signature', 'verify': 'verify_signature',
    'signature verification': 'verify_signature',
    'hmac': 'mac', 'mac': 'mac', 'hash': 'hash', 'h': 'hash', 'xor': 'xor',
}
_KEY_KINDS = {
    'signing_private': 'private', 'private': 'private', 'private key': 'private',
    'asymmetric private key': 'private', 'asymmetric_private': 'private',
    'signing_public': 'public', 'verification_public': 'public', 'public': 'public',
    'public key': 'public', 'asymmetric public key': 'public', 'asymmetric_public': 'public',
    'symmetric': 'symmetric', 'symmetric key': 'symmetric', 'shared_secret': 'symmetric',
    'symmetric_secret': 'symmetric',
    'static diffie-hellman private key': 'private',
    'static diffie-hellman public key': 'public',
}
_SYMBOL = r'[A-Za-z_][A-Za-z0-9_.-]*'
_ATOM = rf'(?:{_SYMBOL}|"[^"\\\n]*")'
_CALL = re.compile(rf'(?:(?P<out>{_SYMBOL})\s*:=\s*)?(?P<op>{_SYMBOL})\s*\(\s*(?P<args>{_ATOM}(?:\s*,\s*{_ATOM})*)\s*\)\s*')
_XOR = re.compile(rf'(?:(?P<out>{_SYMBOL})\s*:=\s*)?(?P<left>{_ATOM})\s+XOR\s+(?P<right>{_ATOM})', re.I)
_ARITY = {'sign': 2, 'verify_signature': 3, 'mac': 2, 'hash': 1, 'xor': 2}
_KEY_INDEX = {'sign': 1, 'verify_signature': 2, 'mac': 0}


def value(row, field):
    cell = row.get('fields', {}).get(field, {})
    return cell.get('value') if cell.get('status') == 'specified' else None


def parse_formula(text):
    if not isinstance(text, str) or len(text) > 2048:
        return None
    match = _CALL.fullmatch(text.strip())
    if match:
        operation = _ALIASES.get(match['op'].lower())
        operands = re.findall(_ATOM, match['args'])
        if operation and len(operands) == _ARITY[operation]:
            return {'operation': operation, 'operands': operands, 'output': match['out']}
    match = _XOR.fullmatch(text.strip())
    if match:
        return {'operation': 'xor', 'operands': [match['left'], match['right']], 'output': match['out']}
    return None


def operation_kind(primitive):
    if not isinstance(primitive, str):
        return None
    known = _ALIASES.get(primitive.strip().lower())
    formula = parse_formula(primitive)
    return known or (formula['operation'] if formula else None)


def key_kind(declaration):
    kind = value(declaration, 'key_kind')
    return _KEY_KINDS.get(kind.strip().lower()) if isinstance(kind, str) else None


def check_operation_contracts(structure):
    entries = list(iter_facts(structure))
    facts = {f['id']: f for _, _, f in entries}
    objects = {o['id']: o for o in structure['objects']}
    declarations = {}
    for fact in facts.values():
        if fact['kind'] == 'key' and isinstance(value(fact, 'key'), str):
            declarations.setdefault(value(fact, 'key'), []).append(fact)
    names = {}
    for obj in objects.values():
        for name in [obj['id'], obj['name'], *obj.get('aliases', [])]:
            names.setdefault(name, set()).add(obj['id'])

    def resolve(symbol):
        if symbol is None:
            return None
        # A quoted constant may be represented by a data object with its exact
        # spelling, but a missing literal object is not inferred into existence.
        candidates = names.get(symbol, set()) | (names.get(symbol[1:-1], set())
                      if symbol.startswith('"') else set())
        return next(iter(candidates)) if len(candidates) == 1 else None

    diagnostics = []

    def emit(code, path, ids, *, field=None, status='conflict', actual=None, expected=None, detail=''):
        diagnostics.append({'code': code, 'path': path + ('/fields/' + field if field else ''),
            'fact_ids': ids, 'status': status, 'actual': actual, 'expected': expected,
            'detail': detail, 'contract_version': VERSION,
            'authority': 'declared_contract_consistency_not_source_entailment'})

    for _, path, fact in entries:
        if fact['kind'] != 'operation':
            continue
        kind = operation_kind(value(fact, 'primitive'))
        key = value(fact, 'key')
        if kind is None:
            emit('crypto.contract_unknown', path, [fact['id']], field='primitive', status='unknown',
                 detail='operation is outside the finite contract vocabulary')
            continue
        if kind in _KEY_INDEX:
            expected_kind = {'sign': 'private', 'verify_signature': 'public', 'mac': None}[kind]
            known_kinds = {key_kind(d) for d in declarations.get(key, [])} - {None}
            if kind in {'sign', 'verify_signature'} and any(
                    str(value(d, 'key_kind')).strip().lower() in {
                        'static diffie-hellman private key', 'static diffie-hellman public key'}
                    for d in declarations.get(key, [])):
                emit('crypto.key_purpose', path, [fact['id']], field='key', actual=key, status='unknown',
                     expected='explicit signature capability',
                     detail='DH classification alone does not establish signature capability or exclude explicit dual use')
            if expected_kind is not None and not known_kinds:
                emit('crypto.contract_unknown', path, [fact['id']], field='key', status='unknown',
                     detail='key capability is not explicitly and unambiguously declared')
            elif expected_kind is not None and known_kinds != {expected_kind}:
                emit('crypto.key_kind', path, [fact['id'], *[d['id'] for d in declarations.get(key, [])]],
                     field='key', actual=sorted(known_kinds), expected=expected_kind,
                     detail='declared key capability contradicts the recognized operation contract')
            if key is None and fact['fields']['key']['status'] == 'not_applicable':
                emit('crypto.key_required', path, [fact['id']], field='key',
                     detail='recognized keyed operation cannot declare key not applicable')
        elif key is not None:
            emit('crypto.unexpected_key', path, [fact['id']], field='key', actual=key,
                 detail='hash and XOR take data operands, not a separate key parameter')

        composition = value(fact, 'composition')
        formula_text = composition if composition is not None else value(fact, 'primitive')
        formula = parse_formula(formula_text)
        if formula is None:
            emit('crypto.formula_opaque', path, [fact['id']], field='composition', status='unknown',
                 detail='no fully parsed flat expression; parameter comparison not attempted')
            continue
        if formula['operation'] != kind:
            emit('crypto.formula_operation', path, [fact['id']], field='primitive', actual=kind,
                 expected=formula['operation'], detail='fully parsed formula names another operation')
            continue
        operands = [resolve(token) for token in formula['operands']]
        output = resolve(formula['output'])
        if any(ref is None and not token.startswith('"') for ref, token in zip(operands, formula['operands'])) or (
                formula['output'] is not None and output is None):
            emit('crypto.formula_binding_unknown', path, [fact['id']], field='composition', status='unknown',
                 detail='formula identifier has missing or ambiguous exact object mapping')
            continue
        key_index = _KEY_INDEX.get(kind)
        expected_key = operands[key_index] if key_index is not None else None
        if key_index is not None and expected_key is None:
            emit('crypto.formula_binding_unknown', path, [fact['id']], field='composition', status='unknown',
                 detail='literal key has no unique declared object; comparison not attempted')
            continue
        if expected_key is not None and key is not None and key != expected_key:
            emit('crypto.formula_key', path, [fact['id']], field='key', actual=key, expected=expected_key,
                 detail='key field disagrees with the fully resolved key operand')
        payload = [ref for i, ref in enumerate(operands) if i != key_index]
        actual_inputs = value(fact, 'inputs')
        if None in payload:
            emit('crypto.formula_literals_unmapped', path, [fact['id']], field='inputs', status='unknown',
                 detail='literal operand lacks a data object; input-set comparison not attempted')
        elif actual_inputs is not None:
            # Both conventions (payload only, or all required inputs including
            # the separately declared key) are supported by the existing schema.
            allowed = [set(payload), set(payload) | ({expected_key} if expected_key else set())]
            if set(actual_inputs) not in allowed:
                emit('crypto.formula_inputs', path, [fact['id']], field='inputs', actual=actual_inputs,
                     expected=sorted(set(payload)), detail='inputs disagree with resolved formula operands')
        outputs = value(fact, 'outputs')
        if output is not None and outputs is not None and set(outputs) != {output}:
            emit('crypto.formula_output', path, [fact['id']], field='outputs', actual=outputs,
                 expected=[output], detail='output field disagrees with the resolved assignment target')

    def subject(identity):
        if identity in objects:
            return identity
        fact = facts.get(identity)
        if fact:
            return value(fact, {'key': 'key', 'participant': 'role', 'message': 'message',
                               'state': 'state'}.get(fact['kind'], ''))
        return None

    for index, relation in enumerate(structure['relations']):
        if relation['kind'] != 'same_as':
            continue
        left, right = subject(relation['from_id']), subject(relation['to_id'])
        if not left or not right or left == right:
            continue
        left_kinds = {key_kind(d) for d in declarations.get(left, [])} - {None}
        right_kinds = {key_kind(d) for d in declarations.get(right, [])} - {None}
        # Ownership, scope and spelling do not establish identity or inequality.
        # Only mutually exclusive, explicit key capabilities are a hard conflict.
        incompatible = len(left_kinds) == len(right_kinds) == 1 and left_kinds != right_kinds
        emit('identity.incompatible' if incompatible else 'identity.distinct_references_unverified',
             f'/relations/{index}', [relation['id']], status='conflict' if incompatible else 'unknown',
             actual=[left, right], expected='source-supported identity with compatible capabilities',
             detail='explicit key capabilities differ' if incompatible else
                    'different object IDs require source identity review; no merge or inequality inferred')
        diagnostics[-1]['relation_id'] = relation['id']
    return diagnostics


def generation_contract_context():
    return {'version': VERSION, 'scope': 'declared operation and identity constraints, not source approval',
        'operations': {'sign': 'sign(data, private_key)',
            'verify_signature': 'verify_signature(signature, data, public_key)',
            'mac': 'HMAC(key_material, data)', 'hash': 'H(data)', 'xor': 'left XOR right'},
        'rules': ['key is the input key, never the derived output; name outputs separately',
                  'declare key_kind from source evidence, never from object name',
                  'same spelling or different owners alone does not decide identity',
                  'preserve per-role/per-instance references; propose missing objects with evidence',
                  'unknown expressions remain opaque; do not invent a supported formula',
                  'HMAC key-operand correctness does not establish secrecy or authentication security',
                  'put conditions, exceptions, modality and success prerequisites in relevant fields, not only summaries']}
