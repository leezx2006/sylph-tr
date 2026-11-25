"""Untrusted whole-text grammar proposals, independently consumed by Lean.

Reads the entire actual model. No generator/lowering or old formula parser.
Comments, escapes, macros and other theories are explicitly outside this new
proof subset; existing production admission is not broadened or weakened.
"""
from copy import deepcopy
import re

from sylph_tr.hashing import text_sha256
from sylph_tr.verification.surface_syntax_certificate import (
    Reader as RuleReader, SyntaxScopeError, _s, _list, _pieces)

VERSION = 'sylph-tr.full-theory-certificate/1.0'
TOKEN = re.compile(r"--\[|\]->|==>|<=>|exists-trace|all-traces|[~$#]?[A-Za-z][A-Za-z0-9_]*|'[A-Za-z][A-Za-z0-9_]*'|[\[\]():,=<>!@&|.\"]")
SPACE = re.compile(r'[ \t\r\n]*')
NAME = re.compile(r'[A-Za-z][A-Za-z0-9_]*')


def tokenize(raw):
    if not isinstance(raw, str) or len(raw) > 512000:
        raise SyntaxScopeError('whole theory must be bounded text')
    pieces, spans, pos = [], [], 0
    while pos < len(raw):
        end = SPACE.match(raw, pos).end()
        trivia = raw[pos:end]
        if end == len(raw):
            return pieces, trivia, spans
        match = TOKEN.match(raw, end)
        if not match:
            raise SyntaxScopeError('unsupported whole-theory token/comment/escape at character ' + str(end))
        pieces.append(dict(whitespace=trivia, token=match.group()))
        spans.append((end, match.end()))
        pos = match.end()
        if len(pieces) > 16384:
            raise SyntaxScopeError('whole-theory token limit exceeded')
    return pieces, '', spans


def lift(level, body):
    return dict(kind='lift', level=level, body=body)


class Reader(RuleReader):
    def __init__(self, raw):
        self.raw = raw
        self.pieces, self.tail, self.spans = tokenize(raw)
        self.tokens = [p['token'] for p in self.pieces]
        self.index, self.terms = 0, []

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
        return dict(name=name, bindings=bindings, premises=pre, actions=act, conclusions=post)

    def value(self):
        token = self.take()
        if token.startswith("'"):
            return dict(kind='publicName', name=token[1:-1])
        if token == 'true':
            return dict(kind='truth')
        if not NAME.fullmatch(token) or token in {'false', 'rule', 'let', 'in'}:
            raise SyntaxScopeError('unsupported formula message value')
        return dict(kind='name', name=token)

    def time(self):
        token = self.take()
        if not token.startswith('#') or not NAME.fullmatch(token[1:]):
            raise SyntaxScopeError('formula needs a named time variable')
        return token[1:]

    def formula(self, level=0, depth=0):
        if depth > 96:
            raise SyntaxScopeError('formula syntax depth exceeds 96')
        if level == 0 and self.peek() in {'All', 'Ex'}:
            all_ = self.take() == 'All'; binders = []
            while self.peek() != '.':
                token = self.take()
                name = token[1:] if token.startswith('#') else token
                if not NAME.fullmatch(name) or name in {'true','false','rule','let','in'}:
                    raise SyntaxScopeError('invalid formula binder')
                binders.append(dict(time=token.startswith('#'), name=name))
            if not binders:
                raise SyntaxScopeError('empty quantifier')
            self.take('.')
            return dict(kind='quant', all=all_, binders=binders, body=self.formula(0, depth+1))
        if level < 4:
            left = self.formula(level+1, depth+1)
            op, kind = [('<=>','equiv'),('==>','imp'),('|','disj'),('&','conj')][level]
            if self.peek() != op:
                return lift(level, left)
            while self.peek() == op:
                self.take(op)
                right = self.formula(level if level == 1 else level+1, depth+1)
                # Left-associative conjunction/disjunction need an explicit
                # promotion for the first left operand in the grammar proof.
                left = dict(kind=kind, left=lift(level,left) if level in (2,3) and left.get('kind') != kind else left, right=right)
                if level in (0,1):
                    break
            return left
        if level == 4:
            if self.peek() == 'not':
                self.take('not'); return dict(kind='neg', body=self.formula(4, depth+1))
            return lift(4, self.formula(5, depth+1))
        if self.peek() == '(':
            self.take('('); body = self.formula(0, depth+1); self.take(')')
            return dict(kind='parens', body=body)
        if self.peek() in {'T','F'}:
            return dict(kind='atom', atom=dict(kind='boolean', value=self.take()=='T'))
        if self.peek() and self.peek().startswith('#'):
            a = self.time(); op = self.take(); b = self.time()
            if op not in {'<','='}:
                raise SyntaxScopeError('unsupported formula time relation')
            return dict(kind='atom', atom=dict(kind='before' if op=='<' else 'timeEqual', left=a, right=b))
        if self.index+1 < len(self.tokens) and self.tokens[self.index+1] == '(':
            name = self.name()
            if not name[0].isupper():
                raise SyntaxScopeError('action fact must start uppercase')
            self.take('('); args = [] if self.peek()==')' else [self.value()]
            while self.peek()==',': self.take(','); args.append(self.value())
            self.take(')'); self.take('@'); time = self.time()
            return dict(kind='atom', atom=dict(kind='action', name=name, arguments=args, time=time))
        a = self.value(); self.take('='); b = self.value()
        return dict(kind='atom', atom=dict(kind='messageEqual', left=a, right=b))

    def theory(self):
        self.take('theory'); name=self.name(); self.take('begin')
        self.take('builtins'); self.take(':'); self.take('signing')
        declarations=[]
        while self.peek() != 'end':
            start=self.index; kind=self.peek()
            if kind=='rule':
                declarations.append(dict(kind='rule', tree=self.rule()))
            elif kind in {'restriction','lemma'}:
                self.take(); declname=self.name(); self.take(':'); mode='implicitAll'
                if kind=='lemma' and self.peek() in {'all-traces','exists-trace'}:
                    mode='explicitAll' if self.take()=='all-traces' else 'existsTrace'
                self.take('"'); body=self.formula(); self.take('"')
                declarations.append(dict(kind=kind,name=declname,mode=mode,body=body))
            else:
                raise SyntaxScopeError('unsupported declaration: '+repr(kind))
            declarations[-1]['token_range']=[start,self.index]
        self.take('end')
        if self.peek() is not None:
            raise SyntaxScopeError('unconsumed whole theory text')
        names=[d['tree']['name'] if d['kind']=='rule' else d['name'] for d in declarations]
        if len(set(names))!=len(names):
            raise SyntaxScopeError('duplicate theory declaration name')
        return dict(name=name,declarations=declarations)


def resolve(tree, row, atoms, signatures):
    """Independent concrete-syntax resolution; never uses canonical_formula_surface."""
    tables={'message':row['message_identifiers'],'time':row['time_identifiers']}
    if any(len(set(t.values()))!=len(t) for t in tables.values()):
        raise SyntaxScopeError('aliased formula identifiers')
    def ref(name, sort, scope):
        if name not in scope[sort] or name not in tables[sort]:
            raise SyntaxScopeError('unbound formula '+sort+': '+name)
        return tables[sort][name]
    def value(v,scope):
        if v['kind']=='truth': return dict(kind='truth')
        if v['kind']=='publicName':
            token="'"+v['name']+"'"
            if token not in atoms: raise SyntaxScopeError('unmapped formula public atom')
            return dict(kind='publicName',value=atoms[token])
        return dict(kind='bound',value=ref(v['name'],'message',scope))
    def walk(t,scope):
        kind=t['kind']
        if kind in {'lift','parens'}: return walk(t['body'],scope)
        if kind=='quant':
            new={k:set(v) for k,v in scope.items()}
            for b in t['binders']: new['time' if b['time'] else 'message'].add(b['name'])
            result=walk(t['body'],new)
            for b in reversed(t['binders']):
                sort='time' if b['time'] else 'message'
                result=dict(kind=('all' if t['all'] else 'exists')+sort.title(),variable=ref(b['name'],sort,new),body=result)
            return result
        if kind=='neg': return dict(kind='neg',body=walk(t['body'],scope))
        if kind in {'conj','disj','imp','equiv'}:
            return dict(kind=kind,left=walk(t['left'],scope),right=walk(t['right'],scope))
        a=t['atom']; kind=a['kind']
        if kind=='boolean': return deepcopy(a)
        if kind in {'timeEqual','before'}:
            return dict(kind=kind,left=ref(a['left'],'time',scope),right=ref(a['right'],'time',scope))
        if kind=='messageEqual': return dict(kind=kind,left=value(a['left'],scope),right=value(a['right'],scope))
        sig=signatures.get(a['name'])
        if sig is None or sig['persistent'] or sig['kind']!='ordinary' or sig['arity']!=len(a['arguments']):
            raise SyntaxScopeError('formula action signature mismatch')
        return dict(kind='action',signature=deepcopy(sig),arguments=[value(v,scope) for v in a['arguments']],time=ref(a['time'],'time',scope))
    return walk(tree,dict(message=set(),time=set()))


def pack_syntax(tree):
    """Postorder storage keeps proof JSON within its existing depth limit."""
    nodes=[]
    def walk(t):
        row=deepcopy(t)
        for key in ('body','left','right'):
            if key in t: row[key]=walk(t[key])
        nodes.append(row)
        return len(nodes)-1
    return dict(root=walk(tree),nodes=nodes)


def unpack_syntax(packed):
    nodes=packed['nodes']; root=packed['root']
    if not isinstance(nodes,list) or not 0<len(nodes)<=8192 or type(root) is not int or root!=len(nodes)-1:
        raise SyntaxScopeError('invalid syntax table')
    built=[]; depths=[]; used=set()
    for index,node in enumerate(nodes):
        row=deepcopy(node); depth=0
        for key in ('body','left','right'):
            if key not in row:continue
            child=row[key]
            if type(child) is not int or not 0<=child<index or child in used:
                raise SyntaxScopeError('syntax references must form one postorder tree')
            used.add(child);row[key]=built[child];depth=max(depth,depths[child]+1)
        if depth>96: raise SyntaxScopeError('syntax table depth exceeds 96')
        depths.append(depth);built.append(row)
    if used!=set(range(root)): raise SyntaxScopeError('unreachable syntax table node')
    return built[root]


def prepare_full_theory(model, syntax, rule_core, formulas):
    report=dict(schema=VERSION,complete=False,proof_authority='none',discharged_blockers=[],
        official_parser_equivalence_proved=False,protocol_security_proved=False,
        model_sha256=text_sha256(model),unsupported=[],
        boundary='entire decoded text to restricted signing grammar and explicitly resolved actual formulas; not official semantics')
    try:
        reader=Reader(model); theory=reader.theory()
        if not syntax['complete_rule_subset'] or not rule_core['complete']:
            raise SyntaxScopeError('complete V8/V9 rule coverage required')
        rules=[d['tree'] for d in theory['declarations'] if d['kind']=='rule']
        if rules!=[r['tree'] for r in syntax['rules']]:
            raise SyntaxScopeError('whole-theory rules differ from actual V8 trees')
        actual=[(i,f) for i,f in enumerate(formulas)]
        declarations=[d for d in theory['declarations'] if d['kind']!='rule']
        if len(actual)!=len(declarations): raise SyntaxScopeError('formula coverage differs')
        for d,(i,f) in zip(declarations,actual):
            if f['status']!='encoded' or f['name']!=d['name'] or f['declaration_kind']!=d['kind']:
                raise SyntaxScopeError('formula declaration identity differs')
            if d['kind']=='lemma' and f['trace_quantifier']!=('exists-trace' if d['mode']=='existsTrace' else 'all-traces'):
                raise SyntaxScopeError('formula trace quantifier differs')
            if resolve(d['body'],f,rule_core['atoms'],rule_core['signatures'])!=f['formula']:
                raise SyntaxScopeError('concrete formula resolution differs from actual formula')
            d['body']=pack_syntax(d['body'])
            d.update(formula_index=i,references=dict(messages=[list(p) for p in f['message_identifiers'].items()],times=[list(p) for p in f['time_identifiers'].items()]))
        report.update(complete=True,raw=model,theory=theory,pieces=reader.pieces,tail=reader.tail)
    except (ValueError,KeyError,TypeError,RecursionError) as exc:
        report['unsupported'].append(str(exc))
    return report


def _value(v):
    return '.truth' if v['kind']=='truth' else '(.'+v['kind']+' '+_s(v['name'])+')'
def _atom(a):
    kind=a['kind']
    if kind=='boolean': return '(.boolean '+str(a['value']).lower()+')'
    if kind=='action': return '(.action '+_s(a['name'])+' '+_list(a['arguments'],_value)+' '+_s(a['time'])+')'
    render=_value if kind=='messageEqual' else _s
    return '(.'+kind+' '+render(a['left'])+' '+render(a['right'])+')'
def _syntax(t):
    kind=t['kind']
    if kind=='atom': return '(.atom '+_atom(t['atom'])+')'
    if kind=='quant':
        return '(.quant '+str(t['all']).lower()+' '+_list(t['binders'],lambda b:'{time := '+str(b['time']).lower()+', name := '+_s(b['name'])+'}')+' '+_syntax(t['body'])+')'
    if kind in {'parens','neg','lift'}:
        return '(.'+kind+' '+(str(t['level'])+' ' if kind=='lift' else '')+_syntax(t['body'])+')'
    return '(.'+kind+' '+_syntax(t['left'])+' '+_syntax(t['right'])+')'


def required_full_theory_declarations(report):
    if not report['complete']: return []
    return ['actualWholeLiteralCheck','actualWholeGrammarCheck','actualWholeRawCheck',
        'actualWholeChunksCheck','actualWholeTokensCheck','actualWholeTheoryCheck',
        'actualWholeTheorySyntax','actualWholeCharacterCoverage','actualWholeRules']+[
        prefix+str(d['formula_index']) for d in report['theory']['declarations'] if d['kind']!='rule'
        for prefix in ('actualWholeFormulaCheck','actualWholeFormulaConnection')]


def required_execution_declarations(value):
    if not value['full_theory']['complete']: return []
    names=['actualParsedCoverageCheck','actualTargetCoverageCheck','actualParsedRunCoverage','actualTargetRunCoverage']
    names+=['actualProjectedCheck'+str(r['syntax_index']) for r in value['rule_core']['rules']]
    names+=['actualParsedInjectiveAgreement'+str(i) for i,p in enumerate(value['authentication_profiles'])
            if p['eligible'] and not value['uncovered_candidate_rules']]
    if all(p['eligible'] for p in value['authentication_profiles']) and value['authentication_profiles'] and not value['uncovered_candidate_rules']:
        names.append('actualParsedOperationalExecutability')
    return names


def lean_execution_declarations(value, preceding_source):
    if not value['full_theory']['complete']: return ''
    lines=['section','set_option maxRecDepth 32768','set_option maxHeartbeats 8000000']
    rules=[]
    for r in value['rule_core']['rules']:
        i=str(r['syntax_index'])
        expr='RuleCoreV9.project actualRuleCore'+i+'.ruleId ((actualRuleSignatures "Eq").getD ⟨0, 0, false, .ordinary⟩) actualRuleImage'+i
        lines.append('def actualProjected'+i+' : RuleCoreV9.Core := ('+expr+').getD actualRuleCore'+i)
        # This mandatory theorem prohibits the fallback from concealing rejection.
        lines.append('theorem actualProjectedCheck'+i+' : '+expr+' = some actualProjected'+i+' := by decide +kernel')
        rules.append('(CanonicalTraceV4.mapRule MessageTheoryV4.encode actualProjected'+i+')')
    lines.append('def actualParsedRules : List (CanonicalTraceV4.Rule MessageTheoryV4.TargetTerm) := ['+', '.join(rules)+']')
    for stem,left,right in [('Parsed','actualParsedRules','probeV4Target'),('Target','probeV4Target','actualParsedRules')]:
        lines.append('theorem actual'+stem+'CoverageCheck : RuleExecutionV10.coveredB '+left+' '+right+' = true := by decide +kernel')
        lines.append('theorem actual'+stem+'RunCoverage (run : CanonicalTraceV4.Run AdversaryV4.targetAlgebra '+left+' before trace after) : ∃ observations next, CanonicalTraceV4.Run AdversaryV4.targetAlgebra '+right+' before observations next ∧ WorldEquivalenceV6.BatchEquivalent trace observations ∧ WorldEquivalenceV6.Equivalent after next := RuleExecutionV10.run_simulates (RuleExecutionV10.checked_coverage actual'+stem+'CoverageCheck) (WorldEquivalenceV6.equivalent_refl _) run')
    for i,p in enumerate(value['authentication_profiles']):
        if not p['eligible'] or value['uncovered_candidate_rules']: continue
        formula='actualFormula'+str(p['formula_index'])
        lines.append('theorem actualParsedInjectiveAgreement'+str(i)+' (run : CanonicalTraceV4.Run AdversaryV4.targetAlgebra actualParsedRules (CanonicalTraceV4.initialState _) trace after) : FormulaSemanticsV6.Interpret AdversaryV4.targetAlgebra trace '+formula+' valuation times := by\n  obtain ⟨observations, next, targetRun, same, _⟩ := actualParsedRunCoverage run\n  exact (RuleExecutionV10.formula_batch_invariant same '+formula+').mpr (actualInjectiveAgreement'+str(i)+' targetRun)')
    if 'theorem actualOperationalExecutability :' in preceding_source:
        host=next(f for f in value['formula_encodings'] if f['name']=='HostDerivedExecutability')
        index=value['formula_encodings'].index(host)
        lines.append('theorem actualParsedOperationalExecutability : ∃ trace after, CanonicalTraceV4.Run AdversaryV4.targetAlgebra actualParsedRules (CanonicalTraceV4.initialState _) trace after ∧ FormulaSemanticsV6.Interpret AdversaryV4.targetAlgebra trace actualFormula'+str(index)+' (fun _ => .publicConst 0) (fun _ => 0) := by\n  obtain ⟨trace, after, run, holds⟩ := actualOperationalExecutability\n  obtain ⟨observations, next, targetRun, same, _⟩ := actualTargetRunCoverage run\n  exact ⟨observations, next, targetRun, (RuleExecutionV10.formula_batch_invariant same _).mp holds⟩')
    lines+=['#print axioms '+n for n in required_execution_declarations(value)]
    return '\n'+'\n'.join(lines+['end'])+'\n'


def lean_full_theory_declarations(report):
    if not report['complete']: return ''
    lines=['section','set_option maxRecDepth 32768','set_option maxHeartbeats 8000000',
           'def actualWholeRaw : String := '+_s(report['raw'])]
    ds=[]; rule=0
    for d in report['theory']['declarations']:
        if d['kind']=='rule':
            ds.append('(.rule actualSurfaceTree'+str(rule)+')');rule+=1;continue
        i=str(d['formula_index']); ref=d['references']
        lines.append('def actualWholeFormulaSyntax'+i+' : FormulaSyntaxV10.Syntax := '+_syntax(unpack_syntax(d['body'])))
        lines.append('def actualWholeFormulaRefs'+i+' : FormulaSyntaxV10.References := {messages := '+_list(ref['messages'],lambda p:'('+_s(p[0])+', '+str(p[1])+')')+', times := '+_list(ref['times'],lambda p:'('+_s(p[0])+', '+str(p[1])+')')+'}')
        ds.append('(.'+d['kind']+' '+_s(d['name'])+(' .'+d['mode'] if d['kind']=='lemma' else '')+' actualWholeFormulaSyntax'+i+')')
    lines.append('def actualWholeTheory : FullTheoryV10.Theory := {name := '+_s(report['theory']['name'])+', declarations := ['+', '.join(ds)+']}')
    lines.append('def actualWholePieces : List SurfaceSyntaxV8.Piece := '+_pieces(report['pieces']))
    chunks=[report['pieces'][i:i+8] for i in range(0,len(report['pieces']),8)]
    lines.append('def actualWholeChunks : List FullTheoryV10.Chunk := '+_list(chunks,lambda ps:'{raw := '+_s(''.join(p['whitespace']+p['token'] for p in ps))+', pieces := '+_pieces(ps)+'}'))
    lines.append('theorem actualWholeGrammarCheck : FullTheoryV10.theoryB actualWholeTheory = true := by decide +kernel')
    lines.append('def actualWholeCharacters : List Char := ['+', '.join('(Char.ofNat '+str(ord(c))+')' for c in report['raw'])+']')
    lines.append('theorem actualWholeLiteralCheck : actualWholeRaw = String.ofList actualWholeCharacters := by rfl')
    chunk_theorems=[]
    for i,ps in enumerate(chunks):
        text=''.join(p['whitespace']+p['token'] for p in ps)
        chars='['+', '.join('(Char.ofNat '+str(ord(c))+')' for c in text)+']'
        name='actualWholeChunkChars'+str(i);chunk_theorems.append(name)
        lines.append('theorem '+name+' : '+_s(text)+'.toList = '+chars+' := String.toList_ofList')
    lines.append('theorem actualWholeRawCheck : actualWholeRaw.toList = FullTheoryV10.chunksChars actualWholeChunks ++ '+_s(report['tail'])+'.toList := by\n  rw [actualWholeLiteralCheck, String.toList_ofList]\n  simp only [FullTheoryV10.chunksChars, actualWholeChunks, List.flatMap_cons, List.flatMap_nil, '+', '.join(chunk_theorems)+']\n  decide +kernel')
    lines.append('theorem actualWholeChunksCheck : FullTheoryV10.chunksB "" actualWholeChunks = true := by decide +kernel')
    lines.append('theorem actualWholeTokensCheck : FullTheoryV10.chunksTokens actualWholeChunks = FullTheoryV10.theoryTokens actualWholeTheory := by rfl')
    lines.append('theorem actualWholeTheoryCheck : FullTheoryV10.chunkCertificateB actualWholeRaw actualWholeChunks '+_s(report['tail'])+' actualWholeTheory = true := by\n  simp only [FullTheoryV10.chunkCertificateB, Bool.and_eq_true, beq_iff_eq]\n  exact ⟨⟨⟨⟨actualWholeGrammarCheck, actualWholeRawCheck⟩, actualWholeChunksCheck⟩, by decide +kernel⟩, actualWholeTokensCheck⟩')
    lines.append('theorem actualWholeTheorySyntax : FullTheoryV10.RawTheoryParses actualWholeRaw actualWholeTheory := FullTheoryV10.checked_chunk_theory actualWholeTheoryCheck')
    lines.append('theorem actualWholeCharacterCoverage : actualWholeRaw.toList = FullTheoryV10.chunksChars actualWholeChunks ++ '+_s(report['tail'])+'.toList := FullTheoryV10.checked_chunk_characters actualWholeTheoryCheck')
    lines.append('theorem actualWholeRules : FullTheoryV10.rules actualWholeTheory = ['+', '.join('actualSurfaceTree'+str(i) for i in range(rule))+'] := by rfl')
    for d in report['theory']['declarations']:
        if d['kind']=='rule':continue
        i=str(d['formula_index'])
        lines.append('theorem actualWholeFormulaCheck'+i+' : FullTheoryV10.formulaB actualWholeFormulaRefs'+i+' actualRuleAtoms actualRuleSignatures actualWholeFormulaSyntax'+i+' actualFormula'+i+' = true := by decide +kernel')
        lines.append('theorem actualWholeFormulaConnection'+i+' : FormulaSyntaxV10.Parses 0 (FormulaSyntaxV10.tokens actualWholeFormulaSyntax'+i+') (FormulaSyntaxV10.named actualWholeFormulaSyntax'+i+') ∧ FormulaSyntaxV10.Resolves actualWholeFormulaRefs'+i+' actualRuleAtoms actualRuleSignatures {} (FormulaSyntaxV10.named actualWholeFormulaSyntax'+i+') actualFormula'+i+' := FullTheoryV10.checked_formula actualWholeFormulaCheck'+i)
    lines+=['#print axioms '+n for n in required_full_theory_declarations(report)]
    return '\n'+'\n'.join(lines+['end'])+'\n'
