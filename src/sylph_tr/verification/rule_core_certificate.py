"""Untrusted V9 proposals: independent named AST versus actual core occurrences.

No generator, lowering, expected-model or compiler imports. The caller supplies
both sides. Lean checks local interpretation and exact component multisets.
This layer never authorizes official semantics or strict acceptance.
"""
from copy import deepcopy
import json

VERSION = 'sylph-tr.rule-core-certificate/1.0'


class RuleCoreScopeError(ValueError):
    pass


def _require(condition, message):
    if not condition:
        raise RuleCoreScopeError(message)


def term_value(node, variables, aliases, atoms):
    kind = node['kind']
    if kind == 'variable':
        name, sort = node['name'], node['sort']
        if sort == 'message' and name in aliases:
            return deepcopy(aliases[name])
        _require(name in variables and variables[name]['sort'] == sort, 'unbound variable or sort mismatch: ' + name)
        return dict(kind='var', binder=variables[name]['binder_id'], sort=sort)
    if kind == 'atom':
        _require("'" + node['name'] + "'" in atoms, 'unmapped public atom')
        return dict(kind='atom', slot=atoms["'" + node['name'] + "'"])
    if kind == 'truth':
        _require('true' in atoms, 'unmapped truth constant')
        return dict(kind='atom', slot=atoms['true'])
    args = [term_value(a, variables, aliases, atoms) for a in node['arguments']]
    if kind in {'pair', 'triple'}:
        _require(len(args) == (2 if kind == 'pair' else 3), 'tuple arity')
        right = args[-1]
        for left in reversed(args[:-1]):
            right = dict(kind='pair', left=left, right=right)
        return right
    shape = {'pk': ('app1', 0, 1), 'sign': ('app2', 1, 2), 'verify': ('app3', 2, 3)}
    _require(kind in shape, 'unsupported constructor')
    tag, symbol, arity = shape[kind]
    _require(len(args) == arity, 'constructor arity')
    return dict(kind=tag, symbol=symbol, arguments=args)


def interpret_tree(tree, mapping, atoms, signatures):
    """Engineering preflight; only a subsequent Lean proof has authority."""
    variables = {v['name']: v for v in mapping['binders']}
    _require(len(variables) == len(mapping['binders']), 'duplicate variable name')
    _require(len({v['binder_id'] for v in variables.values()}) == len(variables), 'aliased variable identities')
    _require(all(v['sort'] in {'message', 'fresh'} for v in variables.values()), 'unsupported public variable sort')
    aliases = {}
    for binding in tree['bindings']:
        name = binding['name']
        _require(name not in aliases and name not in variables, 'duplicate/shadowed local binding')
        aliases[name] = term_value(binding['term'], variables, aliases, atoms)
    image = {}
    for section in ('premises', 'actions', 'conclusions'):
        image[section] = []
        for fact in tree[section]:
            _require(fact['name'] in signatures, 'unknown fact signature')
            signature = signatures[fact['name']]
            _require(signature['arity'] == len(fact['arguments']) and signature['persistent'] == fact['persistent'], 'fact header mismatch')
            _require(signature['kind'] == {'Fr': 'fresh', 'In': 'input', 'Out': 'output'}.get(fact['name'], 'ordinary'), 'fact kind mismatch')
            image[section].append(dict(signature=deepcopy(signature), arguments=[term_value(t, variables, aliases, atoms) for t in fact['arguments']]))
    return image


def prepare_rule_core(syntax, rule_mapping, atoms, actual_facts, actual_target):
    report = dict(schema=VERSION, complete=False, rules=[], unsupported=[], proof_authority='none',
        discharged_blockers=[], official_semantics_proved=False, run_correspondence_proved=False,
        boundary='decoded V8 rule AST and supplied injective name maps to existing core; component permutations, not raw event-order equality')
    if not syntax['complete_rule_subset']:
        report['unsupported'].append('complete raw rule syntax is required')
        return report
    signatures = {}
    for fact in actual_facts:
        sig = fact['signature']
        _require(sig['name'] not in signatures or signatures[sig['name']] == sig, 'conflicting signature declaration')
        signatures[sig['name']] = deepcopy(sig)
    _require(len({s['fact_id'] for s in signatures.values()}) == len(signatures), 'aliased fact identities')
    _require(len(set(atoms.values())) == len(atoms), 'aliased public atoms')
    maps = {m['rule_name']: m for m in rule_mapping}
    _require(len(maps) == len(rule_mapping), 'duplicate rule name')
    report.update(atoms=deepcopy(atoms), signatures=signatures)
    for index, row in enumerate(syntax['rules']):
        try:
            tree = row['tree']
            _require(tree['name'] in maps, 'raw/normalized rule name mismatch outside V9 scope')
            mapping = maps[tree['name']]
            rid = mapping['rule_id']
            matches = [i for i, r in enumerate(actual_target['target_rules']) if r['rule_id'] == rid]
            _require(len(matches) == 1, 'missing/duplicate actual core rule')
            actual = {section: [dict(signature=deepcopy(f['signature']), arguments=deepcopy(f['arguments']))
                for f in actual_facts if f['rule'] == rid and f['position'] == position]
                for section, position in [('premises', 'premise'), ('actions', 'action'), ('conclusions', 'conclusion')]}
            _require(interpret_tree(tree, mapping, atoms, signatures) == actual, 'named rule interpretation differs from actual core occurrences')
            report['rules'].append(dict(syntax_index=index, target_index=matches[0], name=tree['name'],
                variables=deepcopy(mapping['binders']), image=actual))
        except (ValueError, KeyError, TypeError, RecursionError) as exc:
            report['unsupported'].append(dict(rule=row['tree']['name'], reason=str(exc)))
    report['complete'] = (not report['unsupported'] and len(report['rules']) == len(actual_target['target_rules'])
        and len({r['target_index'] for r in report['rules']}) == len(report['rules']))
    return report


def required_rule_core_declarations(report):
    if not report['complete']:
        return []
    return [prefix + str(r['syntax_index']) for r in report['rules']
            for prefix in ('actualRuleCoreCheck', 'actualRuleMeaning', 'actualRuleComponents')]


def _s(value):
    return json.dumps(value, ensure_ascii=False)


def _list(values, render):
    return '[' + ', '.join(render(v) for v in values) + ']'


def _sig(sig):
    return '{name := %d, arity := %d, persistent := %s, kind := .%s}' % (sig['fact_id'], sig['arity'], str(sig['persistent']).lower(), sig['kind'])


def _term(t, true_atom):
    kind = t['kind']
    if kind == 'var':
        return '(.var %d .%s)' % (t['binder'], {'message': 'msg', 'fresh': 'fresh'}[t['sort']])
    if kind == 'atom':
        return '.truth' if t['slot'] == true_atom else '(.publicName %d)' % t['slot']
    if kind == 'pair':
        return '(.pair ' + _term(t['left'], true_atom) + ' ' + _term(t['right'], true_atom) + ')'
    ctor = {('app1', 0): 'pk', ('app2', 1): 'sign', ('app3', 2): 'verify'}[(kind, t['symbol'])]
    return '(.' + ctor + ' ' + ' '.join(_term(x, true_atom) for x in t['arguments']) + ')'


def lean_rule_core_declarations(report):
    if not report['complete']:
        return ''
    lines = ['section', 'set_option maxRecDepth 16384', 'set_option maxHeartbeats 4000000']
    atom_rows = [(k[1:-1], v) for k, v in report['atoms'].items() if k.startswith("'") and k.endswith("'")]
    lines += ['def actualRuleAtoms : RuleCoreV9.Atoms := fun name => (' + _list(atom_rows, lambda r: '(' + _s(r[0]) + ', ' + str(r[1]) + ')') + ' : List (String × Nat)).lookup name']
    lines += ['def actualRuleSignatures : RuleCoreV9.Signatures := fun name => (' + _list(report['signatures'].items(), lambda r: '(' + _s(r[0]) + ', ' + _sig(r[1]) + ')') + ' : List (String × TamFactSig)).lookup name']
    for row in report['rules']:
        i = str(row['syntax_index'])
        lines += [f'def actualRuleVariables{i} : List RuleCoreV9.Variable := ' + _list(row['variables'], lambda v: '{sort := .' + v['sort'] + ', name := ' + _s(v['name']) + ', binder := ' + str(v['binder_id']) + '}')]
        fields = []
        for section in ('premises', 'actions', 'conclusions'):
            fields.append(section + ' := ' + _list(row['image'][section], lambda f: '{signature := ' + _sig(f['signature']) + ', arguments := ' + _list(f['arguments'], lambda t: _term(t, report['atoms'].get('true'))) + '}'))
        lines += [f'def actualRuleImage{i} : RuleCoreV9.Image := ' + '{' + ', '.join(fields) + '}']
        lines += [f'def actualRuleCore{i} : RuleCoreV9.Core := CanonicalTraceV4.mapRule MessageTheoryV4.decode (probeV4Target[{row["target_index"]}]\'(by decide))']
        lines += [f'theorem actualRuleCoreCheck{i} : RuleCoreV9.checkB actualRuleVariables{i} actualRuleAtoms actualRuleSignatures actualSurfaceTree{i} actualRuleImage{i} actualRuleCore{i} = true := by decide +kernel']
        lines += [f'theorem actualRuleMeaning{i} (valuation : Nat → MessageTheoryV4.Term) : RuleCoreV9.RuleMeaning (RuleCoreV9.instantiateEnv valuation (RuleCoreV9.baseEnv actualRuleVariables{i})) actualRuleAtoms actualRuleSignatures actualSurfaceTree{i} (RuleCoreV9.mapImage (MessageTheoryV4.substitute valuation) actualRuleImage{i}) := RuleCoreV9.checked_rule_meaning actualRuleCoreCheck{i} valuation']
        lines += [f'theorem actualRuleComponents{i} (transform : MessageTheoryV4.Term → MessageTheoryV4.Term) : ∃ eq projected, actualRuleSignatures "Eq" = some eq ∧ RuleCoreV9.project actualRuleCore{i}.ruleId eq actualRuleImage{i} = some projected ∧ RuleCoreV9.CoreEquivalent (CanonicalTraceV4.mapRule transform projected) (CanonicalTraceV4.mapRule transform actualRuleCore{i}) := RuleCoreV9.checked_core_components actualRuleCoreCheck{i} transform']
    lines += ['#print axioms ' + n for n in required_rule_core_declarations(report)]
    return '\n' + '\n'.join(lines + ['end']) + '\n'
