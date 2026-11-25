"""Finite representation comparison for progress only, never an authority hash.

Normalize pure constructor names and output aliases of the SAME declared
cryptographic operation. Roles, key declarations, base-value instances, guards,
atomic operations and observable order remain literal. An unmatched result is
unknown semantic equivalence, not a proof that protocols differ.
"""
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.review_dependencies import IDS, VALUE_OUTPUT_FIELDS, dependency_model

COMPARISON_POLICY_VERSION = 'sylph-tr.repair-representation-comparison/1.0'
PURE = frozenset(('transcripts', 'hash_bindings', 'pairs', 'pair_projections'))


def representation_fingerprint(plan):
    result = dict(policy_version=COMPARISON_POLICY_VERSION,
        source_plan_sha256=canonical_sha256(plan), status='unknown', fingerprint=None,
        scope='pure_constructor_labels_and_same_operation_output_aliases',
        grants_authority=False, protocol_equivalence_proved=False)
    try:
        model = dependency_model(plan)
        if model['omitted'] or model['unresolved'] or len(model['objects']) > 512:
            return {**result, 'reason': 'incomplete_or_ambiguous_typed_graph'}
        normalized = deepcopy(plan)
        rows = {f'{g}/{r[identity]}': r for g, identity in IDS.items()
                for r in normalized.get(g, [])}
        definitions = {}
        base = {r['value_id'] for r in plan.get('base_values', [])}
        for group in (*PURE, 'authentications', 'encryptions'):
            for row in plan.get(group, []):
                address = f'{group}/{row[IDS[group]]}'
                for field in VALUE_OUTPUT_FIELDS[group]:
                    value = row.get(field)
                    if group == 'encryptions' and field == 'decrypted_ref' and value == row.get('message_ref'):
                        continue  # An explicit recovered alias is the existing input instance.
                    if not isinstance(value, str) or value in base or value in definitions:
                        return {**result, 'reason': 'ambiguous_output_identity'}
                    definitions[value] = (group, address, field, row)
        memo = {}

        def term(symbol, seen=()):
            if not isinstance(symbol, str):
                raise ValueError('non_symbolic_input')
            if symbol in seen or len(seen) > 64:
                raise ValueError('recursive_or_excessive_recipe')
            if symbol in memo:
                return memo[symbol]
            if symbol not in definitions:
                return {'instance_identity': symbol}
            group, address, field, row = definitions[symbol]
            child = lambda value: term(value, (*seen, symbol))
            if group == 'transcripts':
                value = {'tuple': [child(ref) for ref in row['components']]}
            elif group == 'pairs':
                value = {'pair': [child(row['left_ref']), child(row['right_ref'])]}
            elif group == 'hash_bindings':
                value = {'hash': child(row['input_ref'])}
            elif group == 'pair_projections':
                value = {'projection': [child(row['pair_ref']), row['index']]}
            else:
                value = {'operation_output': address, 'slot': field}
            memo[symbol] = value
            return value

        # Only paths proven to be typed value references are rewritten. An enum,
        # source string, key identifier or role with the same spelling is intact.
        for edge in model['edges']:
            symbol = edge['ref']
            definition = definitions.get(symbol) if isinstance(symbol, str) else None
            if (not definition or edge['dependency_type'] != 'reference'
                    or edge['source'] != definition[1]):
                continue
            parts = edge['path'].split('/')
            root = '/'.join(parts[:2])
            if root not in rows:
                continue
            container = rows[root]
            for part in parts[2:-1]:
                container = container[int(part)] if isinstance(container, list) else container[part]
            key = int(parts[-1]) if isinstance(container, list) else parts[-1]
            container[key] = deepcopy(term(symbol))
        for symbol, (group, address, field, row) in definitions.items():
            rows[address][field] = deepcopy(term(symbol))
            if group == 'hash_bindings':
                # binding_id is a declaration label, not a key or value instance.
                rows[address]['binding_id'] = {'constructor_label': deepcopy(term(symbol))}
        for group in PURE:
            if group in normalized:
                normalized[group].sort(key=canonical_sha256)  # Pure declaration order only.
        return {**result, 'status': 'available', 'fingerprint': canonical_sha256(normalized),
                'reason': 'finite_representation_rules_applied'}
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return {**result, 'reason': 'outside_comparison_fragment'}


def compare_representations(before, after):
    a, b = representation_fingerprint(before), representation_fingerprint(after)
    matched = a['fingerprint'] is not None and a['fingerprint'] == b['fingerprint']
    return dict(policy_version=COMPARISON_POLICY_VERSION, before=a, after=b,
        status='same_supported_representation' if matched else 'unknown_equivalence',
        representation_only=matched, grants_authority=False, protocol_equivalence_proved=False)
