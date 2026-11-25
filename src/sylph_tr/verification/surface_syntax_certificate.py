"""Untrusted proposals for SurfaceSyntaxV8, from ORIGINAL rule text.

No compiler/expected-model construction. The second reader retains token spans;
Lean checks raw characters, lexical boundaries, inductive rule grammar and term
meaning. This is NOT an official parser equivalence or a whole-theory proof.
"""
from __future__ import annotations

import json
import re

from sylph_tr.hashing import text_sha256
from sylph_tr.verification.tamarin_surface_parser import parse_tamarin_surface

VERSION = 'sylph-tr.surface-syntax-certificate/1.0'
TOKEN = re.compile(r"--\[|\]->|~[A-Za-z][A-Za-z0-9_]*|\$[A-Za-z][A-Za-z0-9_]*|'[A-Za-z][A-Za-z0-9_]*'|[A-Za-z][A-Za-z0-9_]*|[!<>()\[\],:=]")
NAME = re.compile(r'[A-Za-z][A-Za-z0-9_]*\Z')
SPACE = ' \r\n\t'


class SyntaxScopeError(ValueError):
    pass


def tokenize(raw):
    pieces, spans, i = [], [], 0
    while i < len(raw):
        start = i
        while i < len(raw) and raw[i] in SPACE:
            i += 1
        if i == len(raw):
            return pieces, raw[start:], spans
        match = TOKEN.match(raw, i)
        if not match:
            raise SyntaxScopeError(f'unsupported lexical content at character {i}')
        pieces.append(dict(whitespace=raw[start:i], token=match.group()))
        spans.append((i, match.end()))
        i = match.end()
    return pieces, '', spans


class Reader:
    def __init__(self, raw):
        self.raw = raw
        self.pieces, self.tail, self.spans = tokenize(raw)
        self.tokens = [p['token'] for p in self.pieces]
        self.index = 0
        self.terms = []

    def peek(self):
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def take(self, expected=None):
        token = self.peek()
        if token is None or expected is not None and token != expected:
            raise SyntaxScopeError(f'expected {expected!r}, got {token!r} at token {self.index}')
        self.index += 1
        return token

    def name(self):
        name = self.take()
        if not NAME.fullmatch(name) or name in {'true', 'false', 'let', 'in', 'rule'}:
            raise SyntaxScopeError('unsupported identifier: ' + name)
        return name

    def term(self, depth=0):
        if depth > 64:
            raise SyntaxScopeError('term depth exceeds 64')
        start = self.index
        token = self.take()
        if token == '<':
            args = [self.term(depth + 1)]
            while self.peek() == ',':
                self.take(','); args.append(self.term(depth + 1))
            self.take('>')
            if len(args) not in (2, 3):
                raise SyntaxScopeError('only binary/ternary tuple syntax is proved')
            node = dict(kind='pair' if len(args) == 2 else 'triple', arguments=args)
        elif token.startswith("'"):
            node = dict(kind='atom', name=token[1:-1])
        elif token == 'true':
            node = dict(kind='truth')
        elif token in {'pk', 'sign', 'verify'} and self.peek() == '(':
            self.take('(')
            args = [self.term(depth + 1)]
            while self.peek() == ',':
                self.take(','); args.append(self.term(depth + 1))
            self.take(')')
            if len(args) != {'pk': 1, 'sign': 2, 'verify': 3}[token]:
                raise SyntaxScopeError('incorrect constructor arity')
            node = dict(kind=token, arguments=args)
        else:
            sort, name = ({'~': 'fresh', '$': 'publicName'}.get(token[:1], 'message'), token.lstrip('~$'))
            if not NAME.fullmatch(name) or name in {'true', 'false', 'rule', 'let', 'in'}:
                raise SyntaxScopeError('unsupported variable')
            node = dict(kind='variable', sort=sort, name=name)
        if depth == 0:
            a, b = self.spans[start][0], self.spans[self.index - 1][1]
            pieces, tail, _ = tokenize(self.raw[a:b])
            self.terms.append(dict(start=a, end=b, raw=self.raw[a:b], tree=node, pieces=pieces, tail=tail))
        return node

    def facts(self):
        result = []
        while self.peek() not in {']', ']->'}:
            persistent = self.peek() == '!'
            if persistent:
                self.take('!')
            name = self.name()
            if not name[0].isupper():
                raise SyntaxScopeError('fact must begin with ASCII uppercase')
            self.take('(')
            args = [] if self.peek() == ')' else [self.term()]
            while self.peek() == ',':
                self.take(','); args.append(self.term())
            self.take(')')
            result.append(dict(name=name, persistent=persistent, arguments=args))
            if self.peek() != ',':
                break
            self.take(',')
            if self.peek() in {']', ']->'}:
                raise SyntaxScopeError('trailing fact comma is outside proved grammar')
        return result

    def rule(self):
        self.take('rule'); name = self.name(); self.take(':')
        bindings = []
        if self.peek() == 'let':
            self.take('let')
            while self.peek() != 'in':
                binder = self.name(); self.take('=')
                bindings.append(dict(name=binder, term=self.term()))
            if not bindings or len({b['name'] for b in bindings}) != len(bindings):
                raise SyntaxScopeError('empty or duplicate let bindings')
            self.take('in')
        self.take('['); pre = self.facts(); self.take(']')
        self.take('--['); act = self.facts(); self.take(']->')
        self.take('['); post = self.facts(); self.take(']')
        if self.peek() is not None:
            raise SyntaxScopeError('unconsumed rule text')
        return dict(name=name, bindings=bindings, premises=pre, actions=act, conclusions=post)


def term_text(node):
    kind = node['kind']
    if kind == 'variable':
        return {'message': '', 'fresh': '~', 'publicName': '$'}[node['sort']] + node['name']
    if kind == 'atom':
        return "'" + node['name'] + "'"
    if kind == 'truth':
        return 'true'
    args = ','.join(map(term_text, node['arguments']))
    return '<' + args + '>' if kind in {'pair', 'triple'} else kind + '(' + args + ')'


def _ordinary_shape(tree):
    result = dict(name=tree['name'], let_bindings=[dict(name=b['name'], term=term_text(b['term'])) for b in tree['bindings']])
    for key in ('premises', 'actions', 'conclusions'):
        result[key] = [{**f, 'arguments': list(map(term_text, f['arguments']))} for f in tree[key]]
    return result


def prepare_syntax(model, consumption):
    """Partial proposal only; unsupported syntax never inherits a proved status."""
    report = dict(schema=VERSION, model=model, model_sha256=text_sha256(model), rules=[], unsupported=[],
        complete_rule_subset=False, proof_authority='none', discharged_blockers=[],
        full_theory_proved=False, official_parser_equivalence_proved=False,
        remaining=['theory/crypto declarations', 'restriction and lemma grammar',
                   'let expansion and variable resolution', 'official grammar inclusion',
                   'raw UTF-8/Python span selection/extraction/Lean literal trust'])
    if len(model) > 512000:
        raise SyntaxScopeError('model exceeds 512000 characters')
    surface = parse_tamarin_surface(model)
    by_name = {r['name']: r for r in surface['rules']}
    for span in consumption['coverage']:
        if span['kind'] != 'rule':
            continue
        start, end = span['character_start'], span['character_end']
        raw = model[start:end]
        try:
            reader = Reader(raw)
            tree = reader.rule()
            actual = by_name[tree['name']]
            shape = dict(name=actual['name'], let_bindings=actual['let_bindings'])
            for key in ('premises', 'actions', 'conclusions'):
                shape[key] = [{k: f[k] for k in ('name', 'persistent', 'arguments')} for f in actual[key]]
            if _ordinary_shape(tree) != shape or tree['name'] != span['name']:
                raise SyntaxScopeError('independent raw reader disagrees with finite parser')
            report['rules'].append(dict(start=start, end=end, raw=raw, tree=tree,
                pieces=reader.pieces, tail=reader.tail, terms=reader.terms))
        except (ValueError, KeyError, RecursionError) as exc:
            report['unsupported'].append(dict(name=span['name'], reason=str(exc)))
    report['complete_rule_subset'] = bool(report['rules']) and not report['unsupported'] and len(report['rules']) == len(by_name)
    return report


def _s(value):
    # ASCII escaping is not Lean's \uXXXX convention; emit actual Unicode.
    return json.dumps(value, ensure_ascii=False)


def _list(values, encode):
    return '[' + ', '.join(map(encode, values)) + ']'


def _term(node):
    kind = node['kind']
    if kind == 'variable':
        return '(.variable .' + node['sort'] + ' ' + _s(node['name']) + ')'
    if kind == 'atom':
        return '(.atom ' + _s(node['name']) + ')'
    if kind == 'truth':
        return '.truth'
    return '(.' + kind + ' ' + ' '.join(map(_term, node['arguments'])) + ')'


def _pieces(pieces):
    return _list(pieces, lambda p: '{whitespace := ' + _s(p['whitespace']) + ', token := ' + _s(p['token']) + '}')


def _fact(fact):
    return '{name := ' + _s(fact['name']) + ', persistent := ' + str(fact['persistent']).lower() + ', arguments := ' + _list(fact['arguments'], _term) + '}'


def required_syntax_declarations(report):
    if not report['complete_rule_subset']:
        return []
    names = []
    for i, row in enumerate(report['rules']):
        names += ['actualSurfaceCheck' + str(i), 'actualSurfaceSyntax' + str(i)]
        for j, _ in enumerate(row['terms']):
            names += ['actualTermCheck' + f'{i}_{j}', 'actualTermMeaning' + f'{i}_{j}']
    return names


def lean_syntax_declarations(report):
    if not report['complete_rule_subset']:
        return ''
    lines = ['section', 'set_option maxRecDepth 16384', 'set_option maxHeartbeats 4000000']
    for i, row in enumerate(report['rules']):
        name, raw, tree = str(i), 'actualSurfaceRaw' + str(i), row['tree']
        lines += ['def ' + raw + ' : String := ' + _s(row['raw'])]
        encoded = '{name := ' + _s(tree['name']) + ', bindings := ' + _list(tree['bindings'], lambda b: '{name := ' + _s(b['name']) + ', term := ' + _term(b['term']) + '}')
        for key in ('premises', 'actions', 'conclusions'):
            encoded += ', ' + key + ' := ' + _list(tree[key], _fact)
        lines += [f'def actualSurfaceTree{name} : SurfaceSyntaxV8.Rule := ' + encoded + '}']
        chars = '[' + ', '.join('(Char.ofNat ' + str(ord(c)) + ')' for c in row['raw']) + ']'
        lines += [f'theorem actualSurfaceLiteral{name} : {raw} = String.ofList {chars} := by rfl']
        lines += [f'theorem actualSurfaceCheck{name} : SurfaceSyntaxV8.ruleCertificateB {raw} {_pieces(row["pieces"])} {_s(row["tail"])} actualSurfaceTree{name} = true := by\n'
                  f'  apply SurfaceSyntaxV8.rule_certificate_of_parts (by decide +kernel)\n'
                  f'  · rw [actualSurfaceLiteral{name}, String.toList_ofList]\n    decide +kernel\n'
                  '  · decide +kernel\n  · decide +kernel\n  · decide +kernel']
        lines += [f'theorem actualSurfaceSyntax{name} : SurfaceSyntaxV8.RawRuleParses {raw} actualSurfaceTree{name} := SurfaceSyntaxV8.checked_rule_syntax actualSurfaceCheck{name}']
        for j, term in enumerate(row['terms']):
            tag = f'{i}_{j}'
            chars = '[' + ', '.join('(Char.ofNat ' + str(ord(c)) + ')' for c in term['raw']) + ']'
            lines += [f'def actualTermRaw{tag} : String := ' + _s(term['raw']),
                f'def actualTermTree{tag} : SurfaceSyntaxV8.Term := ' + _term(term['tree']),
                f'theorem actualTermLiteral{tag} : actualTermRaw{tag} = String.ofList {chars} := by rfl',
                f'theorem actualTermCheck{tag} : SurfaceSyntaxV8.termCertificateB actualTermRaw{tag} {_pieces(term["pieces"])} {_s(term["tail"])} actualTermTree{tag} = true := by\n'
                f'  apply SurfaceSyntaxV8.term_certificate_of_parts (by decide +kernel)\n'
                f'  · rw [actualTermLiteral{tag}, String.toList_ofList]\n    decide +kernel\n'
                '  · decide +kernel\n  · decide +kernel\n  · decide +kernel',
                f'theorem actualTermMeaning{tag} (variables : SurfaceSyntaxV8.VarSort → String → MessageTheoryV4.Term) (atoms : String → Nat) :',
                f'    ∃ tokens, SurfaceSyntaxV8.Lexes actualTermRaw{tag}.toList tokens ∧ SurfaceSyntaxV8.TermParses tokens actualTermTree{tag} ∧',
                f'      SurfaceSyntaxV8.Meaning variables atoms tokens (SurfaceSyntaxV8.denote variables atoms actualTermTree{tag}) := SurfaceSyntaxV8.checked_term_meaning actualTermCheck{tag}']
    lines += ['#print axioms ' + n for n in required_syntax_declarations(report)]
    lines += ['end']
    return '\n' + '\n'.join(lines) + '\n'
