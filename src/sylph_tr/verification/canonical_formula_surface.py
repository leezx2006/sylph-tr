"""Read the closed canonical formula surface independently of its renderer.

This is a finite syntax parser, not Tamarin's guardedness/equational engine.
It rejects unsupported text rather than trusting a supplied FormulaAST.
"""
import re
from copy import deepcopy

from sylph_tr.verification.tamarin_surface_parser import parse_tamarin_surface, parse_surface_term, TamarinSurfaceError

_TOKEN = re.compile(r"\s*(==>|<=>|!=|#[A-Za-z][A-Za-z0-9_]*|'[^'\\]*'|[A-Za-z][A-Za-z0-9_]*|[().,@&|=<])")


def _term_text(value):
    kind = value['kind']
    if kind == 'tuple': return '<' + ', '.join(_term_text(a) for a in value['arguments']) + '>'
    if kind == 'application': return value['symbol'] + '(' + ', '.join(_term_text(a) for a in value['arguments']) + ')'
    if kind == 'public_name': return value['surface']
    return ('~' if kind == 'fresh_variable' else '') + value['name']


def parse_formula(text):
    tokens, offset = [], 0
    while offset < len(text):
        match = _TOKEN.match(text, offset)
        if not match:
            if text[offset:].strip(): raise ValueError('unsupported formula token')
            break
        tokens.append(match.group(1)); offset = match.end()
    if len(tokens) > 8192: raise ValueError('formula token limit exceeded')
    index = 0
    def take(token=None):
        nonlocal index
        if index >= len(tokens) or token is not None and tokens[index] != token:
            raise ValueError('unexpected formula token')
        value = tokens[index]; index += 1
        return value
    def peek(token=None): return index < len(tokens) and (token is None or tokens[index] == token)
    def parse(min_precedence=0, depth=0):
        if depth > 40: raise ValueError('formula depth limit exceeded')
        if peek('All') or peek('Ex'):
            quantifier = take()
            variables = []
            while not peek('.'):
                name = take()
                if not re.fullmatch(r'#?[A-Za-z][A-Za-z0-9_]*', name): raise ValueError('invalid formula binder')
                variables.append({'name': name.lstrip('#'), 'sort': 'time' if name.startswith('#') else 'message'})
            if not variables: raise ValueError('empty quantifier')
            take('.')
            left = {'kind': 'quantifier', 'quantifier': 'all' if quantifier == 'All' else 'exists', 'variables': variables, 'body': parse(0, depth+1)}
        elif peek('not'):
            take(); left = {'kind': 'not', 'operand': parse(4, depth+1)}
        elif peek('('):
            take(); left = parse(0, depth+1); take(')')
        else:
            name = take()
            if name in {'T', 'F'}:
                left = {'kind': 'boolean', 'value': name == 'T'}
            elif peek('('):
                take(); args = []
                if not peek(')'):
                    args.append(take())
                    while peek(','): take(); args.append(take())
                take(')'); take('@'); timepoint = take()
                if not timepoint.startswith('#'): raise ValueError('action needs a timepoint')
                left = {'kind': 'action', 'fact': {'name': name, 'arguments': args, 'persistent': False}, 'timepoint': timepoint}
            else:
                operator, right = take(), take()
                if operator not in {'=', '!=', '<'}: raise ValueError('unsupported formula relation')
                left = {'kind': 'order' if operator == '<' else 'equality', 'left': name, 'right': right, 'operator': operator}
        # Tamarin 1.12.0: formula := imp [('<=>') imp], and
        # imp := disjunction [('==>') imp]. Implication associates right;
        # equivalence has lower precedence and is not an unparenthesized chain.
        precedences = {'<=>': 0, '==>': 1, '|': 2, '&': 3}
        kinds = {'==>': 'implies', '<=>': 'iff', '|': 'or', '&': 'and'}
        equivalence_seen = False
        while index < len(tokens) and tokens[index] in precedences and precedences[tokens[index]] >= min_precedence:
            operator = take(); kind = kinds[operator]
            if operator == '<=>':
                if equivalence_seen: raise ValueError('unparenthesized equivalence chain')
                equivalence_seen = True
            right = parse(precedences[operator] + (0 if operator == '==>' else 1), depth+1)
            if kind in {'and', 'or'}:
                left = {'kind': kind, 'operands': [*(left['operands'] if left.get('kind') == kind else [left]), right]}
            else: left = {'kind': kind, 'left': left, 'right': right}
        return left
    result = parse()
    if index != len(tokens): raise ValueError('unconsumed formula text')
    return result


def normalize_formula(node):
    if isinstance(node, list): return [normalize_formula(v) for v in node]
    if not isinstance(node, dict): return node
    result = {k: normalize_formula(v) for k, v in node.items()}
    if result.get('kind') in {'and', 'or'}:
        result['operands'] = [value for op in result['operands'] for value in
            (op['operands'] if op.get('kind') == result['kind'] else [op])]
    return result


def actual_units(compiled, protocol_id):
    from sylph_tr.verification.surface_trivia import mask_comments
    surface = parse_tamarin_surface(compiled['model_spthy'])
    model = mask_comments(compiled['model_spthy'])
    headers = list(re.finditer(r'(?m)^[ \t]*(rule|restriction|lemma|end)\b', model))
    # Closed exact headers only. Source admission separately verifies which
    # declarations are required by the actual source authentication relations.
    prefix = model[:headers[0].start()].strip() if headers else ''
    match = re.fullmatch(r'theory\s+[A-Za-z][A-Za-z0-9_]*\s+begin\s+'
        r'(?:(builtins\s*:\s*signing)\s*)?(?:(functions\s*:\s*mac\s*/\s*2)\s*)?', prefix)
    if not match or not any(match.groups()):
        raise TamarinSurfaceError('unsupported or changed theory/builtin header')
    surface['crypto_declarations'] = {
        'builtins': ['signing'] if match.group(1) else [],
        'functions': [{'name':'mac', 'arity':2}] if match.group(2) else [],
    }
    rules = {r['name']: r for r in surface['rules']}
    units = []
    for i, header in enumerate(headers):
        body = model[header.start():headers[i+1].start() if i+1 < len(headers) else len(model)].strip()
        kind = header.group(1)
        if kind == 'end':
            if i != len(headers)-1 or body != 'end': raise ValueError('unexpected trailing model text')
            continue
        if kind == 'rule':
            name = re.match(r'rule\s+(\w+):', body).group(1)
            row = rules[name]
            units.append({'kind': 'rule', 'name': name, 'let_bindings': [
                {'name': binding['name'], 'term': _term_text(parse_surface_term(binding['term']))} for binding in row['let_bindings']],
                **{key: [{'name': f['name'], 'persistent': f['persistent'],
                    'arguments': [_term_text(parse_surface_term(a)) for a in f['arguments']]} for f in row[key]] for key in ('premises', 'actions', 'conclusions')}})
        else:
            match = re.fullmatch(r'(restriction|lemma)\s+([A-Za-z][A-Za-z0-9_]*):\s*(?:(exists-trace|all-traces)\s*)?"([^"\n]*)"', body)
            if not match: raise TamarinSurfaceError('unsupported formula declaration or attributes')
            try:
                formula = parse_formula(match.group(4))
            except ValueError as exc:
                raise TamarinSurfaceError('unsupported formula representation: ' + str(exc)) from exc
            row = {'kind': kind, 'name': match.group(2), 'formula': formula}
            if kind == 'lemma': row.update(trace_quantifier=match.group(3) or 'all-traces', attributes=[])
            elif match.group(3): raise ValueError('restriction cannot use a trace quantifier')
            units.append(row)
    if len({(u['kind'], u['name']) for u in units}) != len(units): raise ValueError('duplicate target declaration')
    if compiled.get('surface_mapping') is not None:
        from sylph_tr.verification.surface_normalization import normalize_units
        units, witness = normalize_units(units, compiled['surface_mapping'], compiled['model_spthy'])
        surface = {**surface, 'rules': [dict(u, source_span=raw['source_span'])
                   for u, raw in zip((u for u in units if u['kind'] == 'rule'), surface['rules'])],
                   'normalization': witness}
    return units, surface
