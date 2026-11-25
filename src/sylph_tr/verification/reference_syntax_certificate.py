"""Propose explicit V11 reference side conditions; only Lean can prove them.

Fixed upstream text is provenance, never proof of the upstream implementation.
No generator, lowering, model or external prover is called here.
"""
import hashlib
import json
from pathlib import Path
import re

from sylph_tr.verification.full_theory_certificate import unpack_syntax

ROOT = Path(__file__).resolve().parents[3]
REFERENCE = 'formal/references/tamarin-1.12.0'
REVISION = '82780bbaf3328a45f624ddb41e51bf75425f851c'
MANIFEST_SHA256 = 'bd2ea457f6aa018ba84294c7af0a27b38144ba9c333ad78737b11ef4042887e0'
FILES = ('LICENSE', 'grammar.ebnf', 'lib__term__src__Term__Builtin__Signature.hs',
    'lib__theory__src__Theory__Text__Parser__Token.hs',
    'lib__theory__src__Theory__Text__Parser__Term.hs',
    'lib__theory__src__Theory__Text__Parser__Fact.hs',
    'lib__theory__src__Theory__Text__Parser__Rule.hs',
    'lib__theory__src__Theory__Text__Parser__Formula.hs',
    'lib__theory__src__Theory__Text__Parser__Signature.hs',
    'manual__src__004_cryptographic-messages.md')


def reference_identity():
    path = ROOT / REFERENCE
    raw = (path/'manifest.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != MANIFEST_SHA256:
        raise ValueError('fixed reference manifest identity mismatch')
    manifest = json.loads(raw)
    if manifest['revision'] != REVISION or sorted(r['file'] for r in manifest['files']) != sorted(FILES):
        raise ValueError('fixed reference revision/file set mismatch')
    identities = {REFERENCE+'/manifest.json': hashlib.sha256(raw).hexdigest()}
    for row in manifest['files']:
        data = (path/row['file']).read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if row['revision'] != REVISION or digest != row['sha256'] or len(data) != row['bytes']:
            raise ValueError('fixed reference content mismatch: '+row['file'])
        identities[REFERENCE+'/'+row['file']] = digest
    return dict(sorted(identities.items()))


def syntax_findings(theory):
    """Mirror explicit Lean side conditions, without granting proof authority."""
    findings = []
    def fail(path, code): findings.append(dict(path=path, code=code))
    def name(n, path, variable=False, public=False):
        if not isinstance(n, str) or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_]*', n):
            fail(path, 'reference.identifier'); return
        if not public and (n in {'in','let','rule','diff'} or variable and n == 'true'):
            fail(path, 'reference.reserved_name')
    def term(t, path):
        k=t['kind']
        if k=='variable':
            name(t['name'], path, variable=True)
            if t['sort'] not in {'message','fresh','publicName'}: fail(path,'reference.sort')
        elif k=='atom': name(t['name'], path, public=True)
        elif k=='truth': pass
        elif k in {'pk','sign','verify','pair','triple'}:
            if len(t['arguments']) != {'pk':1,'sign':2,'verify':3,'pair':2,'triple':3}[k]: fail(path,'reference.arity')
            for i, child in enumerate(t['arguments']): term(child, path+'/'+str(i))
        else: fail(path,'reference.function')
    def header(n, p, arity, path):
        name(n,path)
        if not n or not ('A' <= n[0] <= 'Z'): fail(path, 'reference.fact_case')
        if n.upper() in {'FR','IN','OUT','KU','KD','DED'} and (n not in {'Fr','In','Out'} or p or arity!=1):
            fail(path, 'reference.special_fact')
    def fact(f,path):
        header(f['name'], f['persistent'], len(f['arguments']), path)
        for i,t in enumerate(f['arguments']): term(t,path+'/'+str(i))
    def value(v,path):
        if v['kind']!='truth': name(v['name'],path,variable=v['kind']=='name',public=v['kind']=='publicName')
    def formula(t,path):
        k=t['kind']
        if k=='neg':
            child=t['body']
            while child['kind']=='lift': child=child['body']
            if child['kind']=='neg': fail(path,'reference.negation_requires_atom')
        if k=='quant':
            for b in t['binders']: name(b['name'],path+'/binder',variable=True)
        if k=='atom':
            a=t['atom']; ak=a['kind']
            if ak=='action':
                header(a['name'],False,len(a['arguments']),path)
                if a['name'] in {'T','F'}: fail(path,'reference.contextual_formula_head')
                for v in a['arguments']: value(v,path+'/argument')
                name(a['time'],path+'/time',variable=True)
            elif ak=='messageEqual':
                value(a['left'],path+'/left'); value(a['right'],path+'/right')
                left=a['left']
                if left['kind']=='name' and (left['name'].startswith('not') or left['name'] in {'T','F'}):
                    fail(path,'reference.contextual_formula_head')
            elif ak in {'timeEqual','before'}: name(a['left'],path,variable=True); name(a['right'],path,variable=True)
        for child in ('body','left','right'):
            if child in t: formula(t[child],path+'/'+child)
    name(theory['name'],'theory')
    for i,d in enumerate(theory['declarations']):
        path='declarations/'+str(i)
        if d['kind']=='rule':
            r=d['tree']; name(r['name'],path+'/name')
            for b in r['bindings']: name(b['name'],path+'/let',variable=True); term(b['term'],path+'/let/value')
            for field in ('premises','actions','conclusions'):
                for f in r[field]: fact(f,path+'/'+field)
        else:
            name(d['name'],path+'/name')
            body=d['body']; formula(unpack_syntax(body) if 'nodes' in body else body,path+'/formula')
    return findings


def prepare_reference(full):
    report=dict(schema='sylph-tr.reference-syntax-equations/1.0',complete=False,
        proof_authority='none',discharged_blockers=[],reference_revision=REVISION,
        reference_files=reference_identity(),unsupported=[],
        official_parser_implementation_proved=False,official_equational_semantics_proved=False,
        official_intruder_adequacy_proved=False,
        boundary='manual reference grammar and signing/pairing term algebra; no official runs or final acceptance')
    if not full['complete']:
        report['unsupported']=[dict(code='reference.complete_theory_required',path='full_theory')]
    else:
        report['unsupported']=syntax_findings(full['theory'])
        report['complete']=not report['unsupported']
    return report


def required_reference_declarations(report):
    if not report['complete']: return []
    return ['actualReferenceCheck','actualReferenceSyntax','actualReferenceTermMeaning',
        'actualReferenceSigningEquality','actualReferenceSigningSubstitution']


def lean_reference_declarations(value):
    report=value['reference_connection']
    if not report['complete']: return ''
    lines=['section', 'set_option maxRecDepth 32768', 'set_option maxHeartbeats 8000000',
        'theorem actualReferenceCheck : ReferenceSyntaxV11.bridgeB actualWholeTheory = true := by decide +kernel',
        'theorem actualReferenceSyntax : ReferenceSyntaxV11.RawReferenceParses actualWholeRaw (ReferenceSyntaxV11.theory actualWholeTheory) := ReferenceSyntaxV11.checked_reference actualWholeTheoryCheck actualReferenceCheck',
        # Arbitrary terms from an actual parsed rule are included, with explicit
        # carrier premises. This does not claim official intruder closure.
        'def actualReferenceTerms : List SurfaceSyntaxV8.Term := (FullTheoryV10.rules actualWholeTheory).flatMap (fun r => r.bindings.map SurfaceSyntaxV8.Binding.term ++ (r.premises ++ r.actions ++ r.conclusions).flatMap SurfaceSyntaxV8.Fact.arguments)',
        'theorem actualReferenceTermMeaning (t : SurfaceSyntaxV8.Term) (_member : t ∈ actualReferenceTerms) (vars) (atoms) : SigningReferenceV11.interpret vars atoms (ReferenceSyntaxV11.term t) = some (MessageTheoryV4.encode (SurfaceSyntaxV8.denote vars atoms t)) := SigningReferenceV11.interpretation_commutes t vars atoms',
        'theorem actualReferenceSigningEquality (a b : SurfaceSyntaxV8.Term) (_member : a ∈ actualReferenceTerms) (vars) (atoms) (scope : ∀ s n, SigningReferenceV11.SigningOnly (MessageTheoryV4.encode (vars s n))) : SigningReferenceV11.Equation (MessageTheoryV4.encode (SurfaceSyntaxV8.denote vars atoms a)) (MessageTheoryV4.encode (SurfaceSyntaxV8.denote vars atoms b)) ↔ MessageTheoryV4.EqualModulo (SurfaceSyntaxV8.denote vars atoms a) (SurfaceSyntaxV8.denote vars atoms b) := SigningReferenceV11.surface_equality a b vars atoms scope',
        'theorem actualReferenceSigningSubstitution (t : SurfaceSyntaxV8.Term) (_member : t ∈ actualReferenceTerms) (vars) (atoms) (scope : ∀ s n, SigningReferenceV11.SigningOnly (MessageTheoryV4.encode (vars s n))) (rho : Nat → MessageTheoryV4.Term) (rhoScope : ∀ n, SigningReferenceV11.SigningOnly (MessageTheoryV4.encode (rho n))) : MessageTheoryV4.substituteTarget (fun n => MessageTheoryV4.encode (rho n)) (MessageTheoryV4.encode (SurfaceSyntaxV8.denote vars atoms t)) = MessageTheoryV4.encode (MessageTheoryV4.substitute rho (SurfaceSyntaxV8.denote vars atoms t)) ∧ SigningReferenceV11.SigningOnly (MessageTheoryV4.encode (MessageTheoryV4.substitute rho (SurfaceSyntaxV8.denote vars atoms t))) := SigningReferenceV11.substitution_bridge rho _ (SigningReferenceV11.surface_scope t vars atoms scope) rhoScope']
    lines += ['#print axioms '+name for name in required_reference_declarations(report)]
    return '\n'+'\n'.join(lines+['end'])+'\n'
