"""Check a proposed, rule-local alpha/display mapping over the actual AST.

No compiler is called, no expected program is generated, and no model bytes are
rewritten. A mapping has no semantic authority: the complete normalized actual
inventory still has to satisfy independent source obligations. Formula binders,
function/fact names, constants, field order and multiplicity are never renamed.
"""
from copy import deepcopy
import re

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.verification.tamarin_surface_parser import parse_surface_term

VERSION = 'sylph-tr.surface-mapping/1.0'
_NAME = re.compile(r'[A-Za-z][A-Za-z0-9_]*\Z')


def _require(condition, detail):
    if not condition:
        raise ValueError('surface.mapping: ' + detail)


def _text(node):
    kind = node['kind']
    if kind == 'tuple':
        return '<' + ', '.join(map(_text, node['arguments'])) + '>'
    if kind == 'application':
        return node['symbol'] + '(' + ', '.join(map(_text, node['arguments'])) + ')'
    if kind == 'public_name':
        return node['surface']
    return ('~' if kind == 'fresh_variable' else '') + node['name']


def _rule_inventory(rule):
    variables = {}
    def register(name, sort):
        _require(name not in variables or variables[name] == sort, 'binder used at different sorts')
        variables[name] = sort
    def term(node):
        if node['kind'] in {'variable', 'fresh_variable'}:
            register(node['name'], 'fresh' if node['kind'] == 'fresh_variable' else 'message')
        _require(node['kind'] != 'public_variable', 'public-variable alpha mapping is unsupported')
        for child in node.get('arguments', []):
            term(child)
    for row in rule['let_bindings']:
        register(row['name'], 'message')
        term(parse_surface_term(row['term']))
    for section in ('premises', 'actions', 'conclusions'):
        for fact in rule[section]:
            for value in fact['arguments']:
                term(parse_surface_term(value))
    return variables


def _rename_rule(rule, names, display):
    result = deepcopy(rule)
    result['name'] = display
    def term(node):
        node = deepcopy(node)
        if node['kind'] in {'variable', 'fresh_variable'}:
            node['name'] = names.get(node['name'], node['name'])
        if 'arguments' in node:
            node['arguments'] = [term(child) for child in node['arguments']]
        return node
    for row in result['let_bindings']:
        row['name'] = names.get(row['name'], row['name'])
        row['term'] = _text(term(parse_surface_term(row['term'])))
    for section in ('premises', 'actions', 'conclusions'):
        for fact in result[section]:
            fact['arguments'] = [_text(term(parse_surface_term(v))) for v in fact['arguments']]
    return result


def normalize_units(units, mapping, model):
    """Verify total injective extensions of proposed local partial renamings.

    Both source identities are checked by the source-obligation caller; they
    are retained here, never interpreted as credentials. Unmapped binders and
    rule names participate in collision checking as identity mappings.
    """
    _require(isinstance(mapping, dict) and set(mapping) == {
        'schema_version', 'model_sha256', 'environment_sha256', 'source_plan_sha256', 'rules'},
        'closed mapping fields required')
    _require(mapping['schema_version'] == VERSION and mapping['model_sha256'] == text_sha256(model),
             'mapping version or actual byte identity differs')
    _require(all(isinstance(mapping[k], str) and re.fullmatch('[0-9a-f]{64}', mapping[k])
                 for k in ('environment_sha256', 'source_plan_sha256')), 'source identity required')
    entries = mapping['rules']
    _require(isinstance(entries, list) and len(entries) <= 128, 'bounded rule mapping required')
    rules = {u['name']: u for u in units if u['kind'] == 'rule'}
    proposals = {}
    for entry in entries:
        _require(isinstance(entry, dict) and set(entry) == {'actual', 'canonical', 'binders'}, 'rule mapping fields')
        old, new = entry['actual'], entry['canonical']
        _require(isinstance(old, str) and old in rules and old not in proposals
                 and isinstance(new, str) and _NAME.fullmatch(new), 'unknown/duplicate rule or invalid display name')
        _require(isinstance(entry['binders'], list) and len(entry['binders']) <= 1024, 'bounded binder mapping required')
        inventory, names = _rule_inventory(rules[old]), {}
        for binder in entry['binders']:
            _require(isinstance(binder, dict) and set(binder) == {'actual', 'canonical', 'sort'}, 'binder mapping fields')
            a, b, sort = binder['actual'], binder['canonical'], binder['sort']
            _require(isinstance(a, str) and a in inventory and a not in names and sort == inventory[a], 'unknown/duplicate binder or changed sort')
            _require(isinstance(b, str) and _NAME.fullmatch(b) and b not in {'true', 'false'}, 'invalid binder name')
            names[a] = b
        total = {a: names.get(a, a) for a in inventory}
        _require(len(set(total.values())) == len(total), 'capture/collapsing binders')
        proposals[old] = (new, names)
    displays = [proposals.get(name, (name, {}))[0] for name in rules]
    _require(len(set(displays)) == len(displays), 'collapsing rule identities')
    normalized, checked = [], []
    for unit in units:
        if unit['kind'] != 'rule' or unit['name'] not in proposals:
            normalized.append(deepcopy(unit))
            continue
        display, names = proposals[unit['name']]
        renamed = _rename_rule(unit, names, display)
        inverse = _rename_rule(renamed, {v:k for k,v in names.items()}, unit['name'])
        _require(inverse == _rename_rule(unit, {}, unit['name']), 'alpha mapping inverse failed')
        normalized.append(renamed)
        checked.append(dict(actual=unit['name'], canonical=display,
            binders=[dict(actual=a, canonical=b, sort=_rule_inventory(unit)[a]) for a,b in sorted(names.items())],
            actual_ast_sha256=canonical_sha256(unit), normalized_ast_sha256=canonical_sha256(renamed)))
    witness = dict(schema_version=VERSION, model_sha256=text_sha256(model), mapping_sha256=canonical_sha256(mapping),
        actual_ast_sha256=canonical_sha256(units), normalized_ast_sha256=canonical_sha256(normalized), rules=checked,
        authority='checked_representation_mapping_only', official_tamarin_equivalence_proved=False)
    return normalized, witness
