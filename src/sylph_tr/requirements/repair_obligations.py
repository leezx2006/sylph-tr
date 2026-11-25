"""Finite content/connection checks for draft repair, not English entailment.

The notation reader accepts complete symbolic expressions only. It records exact
source spans and refuses partial parsing. Unparsed prose remains outside this
checker; neither model quotations nor this projection confer review authority.
"""
from collections import Counter
from copy import deepcopy
import re

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.review_dependencies import IDS, VALUE_FIELDS, VALUE_OUTPUT_FIELDS

OBLIGATION_POLICY_VERSION = 'sylph-tr.repair-obligations/3.0'
_ATOM = r'[A-Za-z][A-Za-z0-9_]*'


def _name(value):
    # Used ONLY to align explicitly written notation symbols, never to derive
    # a type, knowledge source or a semantic fact from an internal identifier.
    return re.sub('_', '', value).casefold()


def parse_term(text):
    """Small complete grammar: atoms, tuples, functions, {payload}key, Xp[data]."""
    tokens = re.findall(_ATOM + r'|[<>{}(),\[\]]|\S', text.strip())
    if len(tokens) > 4096:
        raise ValueError('notation token bound exceeded')
    depth = 0
    for token in tokens:
        depth += int(token in ('<', '{', '(', '[')) - int(token in ('>', '}', ')', ']'))
        if depth > 64 or depth < 0:
            raise ValueError('notation nesting bound exceeded')
    index = 0

    def sequence(end=None):
        nonlocal index
        items = [term()]
        while index < len(tokens) and tokens[index] == ',':
            index += 1
            items.append(term())
        if end:
            if index >= len(tokens) or tokens[index] != end:
                raise ValueError('unclosed expression')
            index += 1
        return items[0] if len(items) == 1 else ('tuple', tuple(items))

    def term():
        nonlocal index
        if index >= len(tokens):
            raise ValueError('missing term')
        word = tokens[index]; index += 1
        if word in ('<', '{', '('):
            payload = sequence({'<': '>', '{': '}', '(': ')'}[word])
            if word == '{':
                return ('enc', payload, term())
            return payload
        if not re.fullmatch(_ATOM, word):
            raise ValueError('unsupported notation')
        if index < len(tokens) and tokens[index] in ('(', '[', '{'):
            op = tokens[index]; index += 1
            body = sequence({'(': ')', '[': ']', '{': '}'}[op])
            if op == '[':
                return ('enc', body, ('atom', word))
            if op == '{':
                return ('sign', body, ('atom', word))
            args = body[1] if body[0] == 'tuple' else (body,)
            name = word.casefold()
            if name in ('h', 'hash'):
                return ('hash', body)
            if name in ('aenc', 'senc', 'sign', 'mac') and len(args) == 2:
                return ('sign' if name == 'sign' else 'mac' if name == 'mac' else 'senc' if name == 'senc' else 'enc', *args)
            return ('function', name, tuple(args))
        return ('atom', word)

    value = sequence()
    if index != len(tokens):
        raise ValueError('trailing/unparsed notation')
    return value


def source_commitments(source):
    records = []
    for match in re.finditer(r'(?m)^[ \t]*(?:\d+[.)][ \t]*)?(' + _ATOM + r')[ \t]*(?:-+>|→)[ \t]*(' + _ATOM + r')[ \t]*[:,][ \t]*([^\r\n]+)', source):
        try:
            value = parse_term(match[3].rstrip().rstrip('.'))
        except ValueError:
            continue
        records.append(dict(kind='message', sender=match[1], receiver=match[2],
            expression=value, start=match.start(), end=match.end(), quote=match[0],
            authority='complete_symbolic_notation_not_prose_entailment'))
    for match in re.finditer(r'(?m)^[ \t]*(' + _ATOM + r')[ \t]*=[ \t]*(?:H|hash)[ \t]*\(', source):
        start, depth, end = match.end(), 1, match.end()
        while end < len(source) and source[end] not in '\r\n' and depth:
            depth += (source[end] == '(') - (source[end] == ')')
            end += 1
        if depth:
            continue
        rest = source[end:].split('\n', 1)[0].strip()
        if rest not in ('', '.'):
            continue  # A conditional/negated prose continuation is not this grammar.
        try:
            value = parse_term(source[start:end - 1])
        except ValueError:
            continue
        records.append(dict(kind='hash', output=_name(match[1]), expression=value,
            start=match.start(), end=end, quote=source[match.start():end],
            authority='complete_symbolic_formula_not_prose_entailment'))
    return records


def notation_boundaries(term):
    """Known unsupported primitives in a completely parsed notation expression."""
    if not isinstance(term, (tuple, list)) or not term:
        return []
    found = ['symmetric_encryption'] if term[0] == 'senc' else []
    if term[0] == 'function' and term[1] in {'kem', 'encaps', 'decaps', 'hkdf', 'kdf', 'aead', 'xor', 'sdec'}:
        found.append(term[1])
    for child in term[1:]:
        if isinstance(child, (tuple, list)):
            if child and isinstance(child[0], str):
                found.extend(notation_boundaries(child))
            else:
                for item in child:
                    found.extend(notation_boundaries(item))
    return sorted(set(found))


def notation_boundary_issues(source):
    return [dict(target=f"source/notation/{c['start']}:{c['end']}", path=f"source/notation/{c['start']}:{c['end']}",
        kind='unsupported_semantics', code='review.notation_unsupported', blocking=True,
        failure_category='unsupported_semantics', authority='host_diagnostic',
        question='This explicit notation uses primitives outside the current requirement/action/source-check chain: ' + ', '.join(boundaries),
        expected_type='supported primitive with explicit source and action semantics',
        dependent_stage='requirement_elaboration', recovery='review_support_boundary',
        reported_source_spans=[dict(start=c['start'], end=c['end'], quote=c['quote'])],
        unsupported_primitives=boundaries, source_entailment_proved=False)
        for c in source_commitments(source) if (boundaries := notation_boundaries(c['expression']))]


class Terms:
    def __init__(self, plan):
        self.plan, self.outputs = plan, {}
        for group, fields in VALUE_OUTPUT_FIELDS.items():
            for row in plan.get(group, []):
                for field in fields:
                    if group == 'encryptions' and field == 'decrypted_ref' and row.get(field) == row.get('message_ref'):
                        continue  # Legal recovered alias, not a recursive producer of its own input.
                    if isinstance(row.get(field), str):
                        self.outputs.setdefault(row[field], []).append((group, field, row))

    def ref(self, ref, seen=()):
        if not isinstance(ref, str):
            return ('unknown',)
        if ref in seen:
            return ('cycle', ref)
        definitions = self.outputs.get(ref, [])
        if len(definitions) != 1:
            return ('atom', ref)
        group, field, row = definitions[0]
        child = lambda r: self.ref(r, (*seen, ref))
        if group == 'transcripts':
            return ('tuple', tuple(child(r) for r in row.get('components', [])))
        if group == 'pairs':
            return ('tuple', (child(row.get('left_ref')), child(row.get('right_ref'))))
        if group == 'hash_bindings':
            return ('hash', child(row.get('input_ref')))
        if group == 'encryptions':
            payload = child(row.get('message_ref'))
            return ('enc', payload, ('key_pair', row.get('key_pair_id'), row.get('recipient_role'))) if field == 'ciphertext_ref' else payload
        if group == 'authentications':
            return (row.get('kind'), child(row.get('message_ref')), ('key', row.get('shared_key_id', row.get('key_pair_id')), row.get('producer_role')))
        return ('atom', ref)

    def fields(self, values):
        terms = tuple(self.ref(v) for v in values or [])
        return terms[0] if len(terms) == 1 else ('tuple', terms)


def _atoms(value):
    if not isinstance(value, tuple):
        return []
    if value[0] == 'atom':
        return [value[1]]
    if value[0] == 'tuple':
        return [v for part in value[1] for v in _atoms(part)]
    # Data under a protection remains content, but a key isn't a payload item.
    if value[0] in ('enc', 'senc', 'sign', 'signature', 'mac', 'hash'):
        return _atoms(value[1])
    return []


def _frames(value):
    if not isinstance(value, tuple):
        return []
    if value[0] == 'tuple':
        return [f for part in value[1] for f in _frames(part)]
    if value[0] in ('enc', 'senc', 'sign', 'signature', 'mac', 'hash'):
        return [(value[0], tuple(_atoms(value[1]))), *_frames(value[1])]
    return []


def _paths(value, protection=()):
    if value[0] == 'atom':
        return {(value[1], protection)}
    if value[0] == 'tuple':
        return {p for part in value[1] for p in _paths(part, protection)}
    if value[0] in ('enc', 'senc', 'sign', 'signature', 'mac', 'hash'):
        return _paths(value[1], (*protection, value[0]))
    return set()


def _shape(value):
    """Compare source payload/protection shape; key identity checked separately."""
    if value[0] == 'tuple':
        return ('tuple', tuple(_shape(v) for v in value[1]))
    if value[0] in ('enc', 'senc', 'sign', 'signature', 'mac', 'hash'):
        return ('sign' if value[0] == 'signature' else value[0], _shape(value[1]))
    return ('atom', _name(value[1])) if value[0] == 'atom' else value


def _key_alignment(actual, expected):
    if notation_boundaries(expected):
        return 'unsupported'
    if expected[0] == 'tuple':
        if actual[0] != 'tuple' or len(actual[1]) != len(expected[1]):
            return 'unresolved'
        states = [_key_alignment(a, b) for a, b in zip(actual[1], expected[1])]
        return 'mismatch' if 'mismatch' in states else 'unresolved' if 'unresolved' in states else 'matched'
    if expected[0] == 'enc':
        if actual[0] != 'enc': return 'unresolved'
        key, target = expected[2], actual[2]
        if key[0] == 'function' and key[1] in ('pub', 'pk') and len(key[2]) == 1 and key[2][0][0] == 'atom' and target[0] == 'key_pair':
            return 'mismatch' if target[2] != key[2][0][1] else _key_alignment(actual[1], expected[1])
        return 'unresolved'  # No invented alias between a source key and IR key.
    if expected[0] in ('sign', 'hash'):
        if _shape(actual)[0] != _shape(expected)[0]: return 'unresolved'
        if expected[0] == 'sign' and expected[2][0] == 'atom' and actual[2][0] == 'key':
            if actual[2][2] != expected[2][1]: return 'mismatch'
        return _key_alignment(actual[1], expected[1])
    return 'matched'


def _notation_equal(actual, expected, plan):
    """Only unambiguous spelling alignment; distinct IR identities stay distinct."""
    symbols = {r.get('value_id') for r in plan.get('base_values', [])} | set(Terms(plan).outputs)
    def equal(a, b):
        if a[0] == b[0] == 'atom':
            if a[1] == b[1]: return True
            return (b[1] not in symbols and _name(a[1]) == _name(b[1])
                    and sum(isinstance(s, str) and _name(s) == _name(b[1]) for s in symbols) == 1)
        if a[0] == b[0] == 'tuple':
            return len(a[1]) == len(b[1]) and all(equal(x, y) for x,y in zip(a[1], b[1]))
        if _shape(a)[0] == _shape(b)[0] and b[0] in ('enc', 'sign', 'hash', 'mac'):
            return equal(a[1], b[1])
        return a == b
    return equal(actual, expected)


def _located_quotes(record, addresses):
    raw = record.get('proposal', {}).get('provenance', [])
    if not isinstance(raw, list):
        return []
    source = record.get('input', {}).get('natural_language', '')
    result = []
    for address in addresses:
        rows = [p for p in raw if isinstance(p, dict) and p.get('target') == address]
        if len(rows) == 1 and isinstance(rows[0].get('quotes'), list):
            result.extend(q for q in rows[0]['quotes'] if isinstance(q, str) and q.strip() and q in source)
    return result


def _source_for_message(parent, row, commitments):
    address = 'messages/' + row['message_id']
    quotes = _located_quotes(parent, [address, address + '/fields'])
    candidates = [c for c in commitments if c['kind'] == 'message' and
        any(c['quote'].strip() in q for q in quotes)]
    # Multiple source statements (including conflicting directions) are retained;
    # they never become automatic replacement permission by guessing a step.
    if not candidates and not quotes:
        candidates = [c for c in commitments if c['kind'] == 'message' and
            (c['sender'], c['receiver']) == (row.get('sender'), row.get('receiver'))]
    # Equal payloads do not identify the same direction, message occurrence,
    # or source span. An ambiguous quotation must not select the last match.
    unique = {canonical_sha256(c): c for c in candidates}
    return next(iter(unique.values())) if len(unique) == 1 else None


def source_hash_claim(record, row, commitments):
    """Locate a unique complete formula through the existing row citation.

    Internal output/binding labels are addresses, not evidence that a source
    equation belongs to that declaration. Multiple quoted formulae stay unknown.
    """
    address = 'hash_bindings/' + str(row.get('output_ref'))
    quotes = _located_quotes(record, [address, address + '/input_ref'])
    matches = [c for c in commitments if c['kind'] == 'hash'
               and any(c['quote'] in q or q == c['quote'] for q in quotes)]
    return matches[0] if len(matches) == 1 else None


def _transition_message_claim(parent, child, row, commitments):
    claim = _source_for_message(parent, row, commitments)
    if claim is not None:
        return claim
    # A new exact field citation may locate an old prose-only proposal. Limit
    # this to a unique source occurrence for the same declared direction; it
    # cannot arbitrate multiple occurrences or redefine a prior located claim.
    same_direction = [c for c in commitments if c['kind'] == 'message'
                      and (c['sender'], c['receiver']) == (row.get('sender'), row.get('receiver'))]
    proposed = _source_for_message(child, row, commitments)
    return proposed if len(same_direction) == 1 and proposed == same_direction[0] else None


def _notation_json(value):
    """Expose parser tuples as JSON arrays without changing the internal term."""
    return [_notation_json(item) for item in value] if isinstance(value, (tuple, list)) else value


def finite_source_correspondence(record):
    """Bidirectional review work over parsed notation, not prose coverage.

    Unlocated source statements are review questions, not automatic findings
    that the protocol author omitted requirements or that an LLM failed.
    """
    plan = record.get('semantic_plan', {})
    source = record.get('input', {}).get('natural_language', '')
    claims = source_commitments(source)
    mappings, targets = [], {}
    for group, identity, selector in (
            ('messages', 'message_id', _source_for_message),
            ('hash_bindings', 'output_ref', source_hash_claim)):
        rows = plan.get(group, [])
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get(identity), str):
                continue
            address = group + '/' + row[identity]
            claim = selector(record, row, claims)
            field = address + ('/fields' if group == 'messages' else '/input_ref')
            claim_id = canonical_sha256(claim) if claim else None
            if claim_id:
                targets.setdefault(claim_id, []).append(field)
            mappings.append(dict(target=field, source_claim_id=claim_id,
                status='located_notation_pending_semantic_review' if claim else 'evidence_not_located',
                origin='finite_source_location_candidate', authority='deterministic_location_mapping',
                known_fact=deepcopy(row), unknown='source entailment and open prose coverage',
                question=None if claim else 'Locate the exact source statement for this field; do not infer it from its internal ID.'))
    reverse = [dict(claim_id=canonical_sha256(c),
        source_span={**deepcopy(c), 'expression': _notation_json(c['expression'])},
        targets=sorted(targets.get(canonical_sha256(c), [])),
        status='mapped_to_proposal_pending_review' if canonical_sha256(c) in targets else 'evidence_not_located',
        question=None if canonical_sha256(c) in targets else
            'Check whether this identified source statement is represented, ambiguous, or outside the current task scope.',
        unsupported_primitives=notation_boundaries(c['expression']),
        authority='deterministic_notation_inventory_not_prose_entailment') for c in claims]
    body = dict(policy_version=OBLIGATION_POLICY_VERSION,
        source_sha256=record.get('source_sha256'), plan_sha256=canonical_sha256(plan),
        plan_to_source=mappings, source_to_plan=reverse, coverage_complete=False,
        source_entailment_proved=False, grants_confirmation=False)
    return {**body, 'mapping_sha256': canonical_sha256(body)}


def _message_consumers(plan, root):
    """Typed data edges only: no role, enum or conservative impact edges."""
    group, identity = root.split('/', 1)
    row = next((r for r in plan.get(group, []) if r.get(IDS.get(group)) == identity), {})
    pending = [row.get(f) for f in VALUE_OUTPUT_FIELDS.get(group, [])]
    seen, messages = set(), set()
    while pending and len(seen) < 1024:
        ref = pending.pop()
        if not isinstance(ref, str) or ref in seen: continue
        seen.add(ref)
        for g, fields in VALUE_FIELDS.items():
            for consumer in plan.get(g, []):
                if any(consumer.get(f) == ref or isinstance(consumer.get(f), list) and ref in consumer[f] for f in fields):
                    if g == 'messages': messages.add(consumer['message_id'])
                    else: pending.extend(consumer.get(f) for f in VALUE_OUTPUT_FIELDS.get(g, []))
    return messages


def connection_obligations(plan):
    """Actual typed producers/consumers, including transitive protected outputs."""
    model = Terms(plan)
    data = {r.get('value_id') for r in plan.get('base_values', [])} | set(model.outputs)
    refs, consumers = [], {}
    for group, fields in VALUE_FIELDS.items():
        for row in plan.get(group, []):
            address = f"{group}/{row.get(IDS[group])}"
            for field in fields:
                values = row.get(field, [])
                for ref in values if isinstance(values, list) else [values]:
                    if isinstance(ref, str):
                        consumers.setdefault(ref, set()).add(address)
                        refs.append((address, field, ref))
    observable = {f"{g}/{r.get(IDS[g])}" for g in ('messages', 'states', 'security_intents', 'behavior_constraints') for r in plan.get(g, [])}
    def used(ref, seen=()):
        if not ref or ref in seen:
            return False
        for address in consumers.get(ref, []):
            if address in observable:
                return True
            group, identity = address.split('/', 1)
            row = next((r for r in plan.get(group, []) if r.get(IDS[group]) == identity), {})
            if any(used(row.get(f), (*seen, ref)) for f in VALUE_OUTPUT_FIELDS.get(group, [])):
                return True
        return False
    obligations = []
    for group, required, output in (
        ('encryptions', ('key_pair_id', 'producer_role', 'recipient_role', 'message_ref', 'ciphertext_ref', 'decrypted_ref', 'key_initialization', 'encryption_trust_source'), 'ciphertext_ref'),
        ('hash_bindings', ('input_ref', 'output_ref'), 'output_ref'),
        ('authentications', ('producer_role', 'verifier_role', 'message_ref', 'evidence_ref', 'verified_ref'), 'evidence_ref')):
        for row in plan.get(group, []):
            address = f"{group}/{row.get(IDS[group])}"
            missing = [f for f in required if row.get(f) is None]
            if row.get('message_ref', row.get('input_ref')) not in data:
                missing.append('data_input_not_declared_in_value_namespace')
            if not used(row.get(output)):
                missing.append('output_not_connected_to_observable_effect')
            obligations.append(dict(target=address, status='incomplete' if missing else 'connected', missing=missing))
    return obligations


def transition_content(parent, child, changes):
    """Return auditable loss witnesses and scoped incompleteness; no authority."""
    old, new = parent['semantic_plan'], child['semantic_plan']
    before, after = Terms(old), Terms(new)
    commitments = source_commitments(parent['input']['natural_language'])
    known = set(before.outputs)
    known.update(r['value_id'] for r in old.get('base_values', []) if isinstance(r.get('value_id'), str))
    source_symbols = {_name(v) for v in re.findall(_ATOM, parent['input']['natural_language'])}
    violations, witnesses, diff = [], [], []
    def fail(code, target, **details):
        violations.append(dict(code=code, target=target, **details))
    for change in changes:
        target = change.get('target', '')
        a, b = change.get('before_value'), change.get('value')
        metadata = target.startswith(('issues/', 'provenance/'))
        diff.append(dict(target=target, before=deepcopy(a), after=deepcopy(b),
            kind='metadata' if metadata else 'no_op' if a == b else 'semantic'))
        if metadata or a == b:
            continue
        if a is not None and a != [] and b is None:
            fail('repair.known_fact_regressed', target, before=a, after=b)
        if target.startswith('messages/') and target.endswith(('/sender', '/receiver')):
            identity = target.split('/')[1]
            row = next(r for r in old['messages'] if r['message_id'] == identity)
            current = next(r for r in new['messages'] if r['message_id'] == identity)
            expected = _transition_message_claim(parent, child, row, commitments)
            if expected and (expected['sender'], expected['receiver']) != (current.get('sender'), current.get('receiver')):
                fail('repair.message_direction_mismatch', target, source_span=expected, actual=current)
        # Payload/list references are projected through actual constructors, so
        # moving plaintext into a connected encryption is allowed. Moving it to
        # an unused relation is not a preservation witness.
        parts = target.split('/')
        if len(parts) != 3:
            continue
        group, identity, field = parts
        if field not in VALUE_FIELDS.get(group, ()):
            continue
        if field in ('verified_ref', 'verified_refs'):
            continue  # Verification identities are checked across consumers below, not treated as payload atoms.
        old_term = before.fields(a) if isinstance(a, list) else before.ref(a)
        new_term = after.fields(b) if isinstance(b, list) else after.ref(b)
        removed = set(_atoms(old_term)) - set(_atoms(new_term))
        lost_paths = _paths(old_term) - _paths(new_term)
        lost_frames = list((Counter(_frames(old_term)) - Counter(_frames(new_term))).elements())
        expected = None
        if group == 'messages' and field == 'fields':
            row = next((r for r in old.get(group, []) if r.get('message_id') == identity), {})
            expected = _transition_message_claim(parent, child, row, commitments)
        replacement_kind = 'complete_notation_replacement'
        replacement = bool(expected and _notation_equal(new_term, expected['expression'], new)
                           and _key_alignment(new_term, expected['expression']) == 'matched')
        if group == 'behavior_constraints' and field == 'receive_fields':
            receive = next((r for r in new.get(group, []) if r.get('constraint_id') == identity), {})
            previous_receive = next((r for r in old.get(group, []) if r.get('constraint_id') == identity), {})
            wire = next((r for r in new.get('messages', []) if r.get('message_id') == receive.get('message_id')), {})
            previous_wire = next((r for r in old.get('messages', []) if r.get('message_id') == receive.get('message_id')), {})
            # An exact wire binding is a required consumer, not a separate
            # permission to replace a local instance, change roles or guess aliases.
            if (receive.get('kind') == 'message_occurrence' and receive.get('direction') == 'receive_message'
                    and previous_receive.get('message_id') == receive.get('message_id')
                    and previous_receive.get('role') == receive.get('role') == wire.get('receiver')
                    and a == previous_wire.get('fields') and b == wire.get('fields')):
                expected = _transition_message_claim(parent, child, previous_wire, commitments)
                replacement = bool(expected and _notation_equal(new_term, expected['expression'], new)
                                   and _key_alignment(new_term, expected['expression']) == 'matched')
                replacement_kind = 'source_bound_wire_receive_binding'
        if not replacement and group != 'messages':
            # A source-correct transformation may change protection (for example
            # signing a hash rather than its input). Require the exact recipe on
            # an actually connected send path, not an unrelated new relation.
            connected = _message_consumers(new, group + '/' + identity)
            for message in new.get('messages', []):
                if message['message_id'] not in connected: continue
                previous = next((r for r in old.get('messages', []) if r['message_id'] == message['message_id']), message)
                claim = _transition_message_claim(parent, child, previous, commitments)
                wire = after.fields(message.get('fields'))
                if claim and _notation_equal(wire, claim['expression'], new) and _key_alignment(wire, claim['expression']) == 'matched':
                    replacement, expected = True, claim
                    break
        if not replacement and group == 'hash_bindings' and field == 'input_ref':
            row = next((r for r in new.get(group, []) if r.get('output_ref') == identity), {})
            claim = source_hash_claim(parent, row, commitments)
            if claim is not None and _notation_equal(new_term, claim['expression'], new):
                replacement, expected = True, claim
        if expected and group == 'messages' and any(frame[0] == 'enc' for frame in _frames(expected['expression'])):
            if not any(frame[0] == 'enc' for frame in _frames(new_term)) and removed:
                fail('repair.protection_missing', target, source_span=expected, actual=new_term)
        # A genuinely dangling spelling can be corrected as a proposal. Literal
        # source symbols (including undeclared identity data) remain obligations.
        # This is a conservative preservation screen, not a source-absence verdict.
        protected_removed = {v for v in removed if v in known or _name(v) in source_symbols}
        other_references = {ref for g, fields in VALUE_FIELDS.items() for row in old.get(g, [])
            for f in fields if f'{g}/{row.get(IDS[g])}/{f}' != target
            for ref in (row.get(f) if isinstance(row.get(f), list) else [row.get(f)]) if isinstance(ref, str)}
        lost_content_paths = [(name, path) for name, path in lost_paths if name in known | other_references or _name(name) in source_symbols]
        if removed or lost_frames or lost_content_paths:
            if replacement:
                witnesses.append(dict(target=target, kind=replacement_kind, source_span=expected,
                    before=old_term, after=new_term, source_entailment_proved=False))
            elif protected_removed or lost_frames or lost_content_paths:
                fail('repair.content_removed', target, removed_atoms=sorted(removed), lost_protection=lost_frames,
                    lost_content_paths=lost_content_paths,
                    before=old_term, after=new_term, recovery='preserve in the actual sent/verified path or supply a checked source transformation')
    # Hash formulas provide a finite independent counterexample even when the
    # original relation was absent. IDs only locate explicitly named formulae.
    source_formulas = []
    for row in new.get('hash_bindings', []):
        prior = next((r for r in old.get('hash_bindings', []) if r.get('output_ref') == row.get('output_ref')), None)
        claim = source_hash_claim(child, row, commitments)
        prior_claim = source_hash_claim(parent, prior, commitments) if prior is not None else None
        if prior_claim is not None and claim != prior_claim:
            fail('repair.source_mapping_changed', f"hash_bindings/{row.get('output_ref')}/input_ref",
                 previous_source_span=prior_claim, proposed_source_span=claim,
                 recovery='retain the uniquely located source relation; semantic remapping needs explicit review')
            claim = prior_claim  # Citation edits cannot erase an existing finite obligation.
        if claim is not None and row.get('input_ref') is not None:
            actual = after.ref(row['input_ref'])
            changed = prior != row or (prior is not None and before.ref(prior.get('input_ref')) != actual)
            matched = _notation_equal(actual, claim['expression'], new)
            source_formulas.append(dict(target=f"hash_bindings/{row.get('output_ref')}/input_ref",
                source_span=claim, status='finite_shape_matched' if matched else 'mapping_or_content_incomplete',
                affected_by_patch=changed, actual=actual))
            if not matched and changed:
                fail('repair.hash_inputs_mismatch', f"hash_bindings/{row.get('output_ref')}/input_ref",
                    expected=claim['expression'], actual=actual, source_span=claim)
    # A reference correction must not leave an alias split across its typed
    # consumers. No scanning of enum strings or prose metadata is used.
    verified = {r.get('verified_ref') for r in new.get('authentications', [])}
    for change in diff:
        a, b = change['before'], change['after']
        if change['kind'] != 'semantic' or not isinstance(a, str) or not isinstance(b, str) or b not in verified:
            continue
        for group, fields in VALUE_FIELDS.items():
            for row in new.get(group, []):
                for field in fields:
                    raw = row.get(field)
                    if raw == a or isinstance(raw, list) and a in raw:
                        fail('repair.consumer_alias_split', f"{group}/{row.get(IDS[group])}/{field}", old_ref=a, corrected_ref=b)
    connections = connection_obligations(new)
    source_content = []
    for row in new.get('messages', []):
        previous = next((r for r in old.get('messages', []) if r['message_id'] == row['message_id']), row)
        expected = _transition_message_claim(parent, child, previous, commitments)
        if expected is None:
            continue
        actual = after.fields(row.get('fields'))
        previous_term = before.fields(previous.get('fields'))
        key_status = _key_alignment(actual, expected['expression'])
        changed_effect = previous_term != actual
        if (changed_effect and _notation_equal(previous_term, expected['expression'], old)
                and _key_alignment(previous_term, expected['expression']) == 'matched'
                and not _notation_equal(actual, expected['expression'], new)):
            fail('repair.source_content_regression', 'messages/' + row['message_id'],
                source_span=expected, before=previous_term, after=actual)
        if changed_effect and key_status == 'mismatch':
            fail('repair.source_key_owner_mismatch', 'messages/' + row['message_id'], source_span=expected, actual=actual)
        source_content.append(dict(target='messages/' + row['message_id'], source_span=expected,
            status='finite_shape_matched' if _notation_equal(actual, expected['expression'], new) and key_status == 'matched' else 'mapping_or_content_incomplete',
            key_alignment=key_status, affected_by_patch=changed_effect, actual=actual))
    # A repeated old value is not a content transaction. Metadata progress must
    # retain existing blockers without pretending to repair all old relations.
    affected = {r['target'] for r in diff if r['kind'] == 'semantic'}
    new_rows = {f'{g}/{r.get(IDS[g])}' for g in IDS for r in new.get(g, [])
                if r.get(IDS[g]) not in {v.get(IDS[g]) for v in old.get(g, [])}}
    incomplete = [r for r in connections if r['status'] == 'incomplete' and
        (r['target'] in new_rows or any(t == r['target'] or t.startswith(r['target'] + '/') for t in affected))]
    incomplete += [dict(target=r['target'], status='incomplete', missing=['finite_source_content_or_key_mapping'])
        for r in source_content if r['status'] != 'finite_shape_matched' and (r['affected_by_patch'] or any(t.startswith(r['target'] + '/') for t in affected))]
    return dict(policy_version=OBLIGATION_POLICY_VERSION, semantic_diff=diff, violations=violations,
        transformation_witnesses=witnesses, incomplete_obligations=incomplete, connections=connections,
        source_commitments=commitments, source_content_obligations=source_content, source_coverage='finite_notation_only_prose_unproved',
        source_formula_obligations=source_formulas,
        source_entailment_proved=False)


def repair_work_plan(draft, targets):
    """Read-only scope planning, never editing permission or runtime causality."""
    from sylph_tr.requirements.repair_operators import work_plan
    return work_plan(draft, targets)


def patch_fingerprint(changes):
    """Patch order/duplicate citation order cannot disguise a repeated attempt."""
    rows = []
    for row in changes:
        value = {k:deepcopy(row.get(k)) for k in ('operation', 'target', 'value')}
        if str(row.get('target', '')).endswith('/quotes') and isinstance(value['value'], list):
            value['value'] = sorted(set(value['value']))
        if str(row.get('target', '')).startswith(('issues/', 'provenance/')):
            value['source_quotes'] = sorted(set(row.get('source_quotes') or []))
        rows.append(value)
    return canonical_sha256(sorted(rows, key=lambda r: (str(r.get('target')), canonical_sha256(r))))
