"""Untrusted V12 mapping/profile proposals. No generator or lowering imports.

Reference DY is a ground signing presentation, covered by the unchanged MAC-
capable core. Official KU/KD/MSR adequacy and the reverse direction stay open.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
REFERENCE = 'formal/references/tamarin-1.12.0/intruder-v12'
REVISION = '82780bbaf3328a45f624ddb41e51bf75425f851c'
MANIFEST_SHA256 = 'de8db2b70e4c5cd4e3146da5d31e4593668ea35a06d86671726e461c32da0140'
FILES = ('lib__theory__src__Theory__Tools__IntruderRules.hs', 'lib__term__src__Term__LTerm.hs',
         'lib__term__src__Term__Substitution__SubstVFree.hs', 'manual__src__005_protocol-specification-rules.md')


def intruder_reference_identity():
    folder = ROOT / REFERENCE
    raw = (folder / 'manifest.json').read_bytes()
    if hashlib.sha256(raw).hexdigest() != MANIFEST_SHA256:
        raise ValueError('fixed intruder reference manifest identity mismatch')
    manifest = json.loads(raw)
    if manifest['revision'] != REVISION or sorted(r['file'] for r in manifest['files']) != sorted(FILES):
        raise ValueError('fixed intruder reference revision/file set mismatch')
    identity = {REFERENCE + '/manifest.json': MANIFEST_SHA256}
    for row in manifest['files']:
        data = (folder / row['file']).read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if row['revision'] != REVISION or digest != row['sha256'] or len(data) != row['bytes']:
            raise ValueError('fixed intruder reference content mismatch: ' + row['file'])
        identity[REFERENCE + '/' + row['file']] = digest
    return dict(sorted(identity.items()))


def profile_findings(rule_core, target):
    """Actual decoded occurrence profile; proof predicates recheck the result."""
    findings = []
    def fail(code, path): findings.append(dict(code=code, path=path))
    def natural(v): return type(v) is int and v >= 0
    atoms = rule_core['atoms']
    if not all(isinstance(k, str) and natural(v) for k, v in atoms.items()):
        fail('intruder.atom_type', 'atoms')
    elif len(set(atoms.values())) != len(atoms): fail('intruder.atom_collision', 'atoms')
    rules = target['target_rules']
    selected = [r['target_index'] for r in rule_core['rules']]
    if any(not natural(i) for i in selected) or sorted(selected) != list(range(len(rules))):
        fail('intruder.rule_coverage', 'rules'); return findings
    ids = [r['rule_id'] for r in rules]
    if any(not natural(i) for i in ids) or len(set(ids)) != len(ids):
        fail('intruder.rule_identity', 'rules')
    for row in rule_core['rules']:
        index = row['target_index']; path = 'rules/' + str(index); rule = rules[index]
        variables = row['variables']
        if any(set(v) != {'name', 'binder_id', 'sort'} or not isinstance(v['name'], str)
               or not natural(v['binder_id']) or v['sort'] not in {'fresh', 'message', 'publicName'} for v in variables):
            fail('intruder.variable_shape', path); continue
        if len({v['name'] for v in variables}) != len(variables) or len({v['binder_id'] for v in variables}) != len(variables):
            fail('intruder.variable_collision', path)
        refs = {v['binder_id']: v['sort'] for v in variables}
        def term(t, at, depth=0):
            if depth > 128 or not isinstance(t, dict): fail('intruder.term_shape', at); return
            kind = t.get('kind')
            if kind == 'var':
                if set(t) != {'kind','binder','sort'} or not natural(t['binder']) or refs.get(t['binder']) != t['sort']:
                    fail('intruder.variable_scope_sort', at)
            elif kind == 'atom':
                if set(t) != {'kind','slot'} or not natural(t['slot']) or t['slot'] not in atoms.values():
                    fail('intruder.atom_reference', at)
            elif kind == 'pair':
                if set(t) != {'kind','left','right'}: fail('intruder.term_shape', at); return
                term(t['left'], at+'/left', depth+1); term(t['right'], at+'/right', depth+1)
            elif kind in {'app1','app2','app3'}:
                expected = {'app1':(0,1),'app2':(1,2),'app3':(2,3)}[kind]
                if (set(t) != {'kind','symbol','arguments'} or type(t['symbol']) is not int
                    or t['symbol'] != expected[0] or not isinstance(t['arguments'], list)
                    or len(t['arguments']) != expected[1]):
                    fail('intruder.function', at); return
                for i,a in enumerate(t['arguments']): term(a, at+'/'+str(i), depth+1)
            else: fail('intruder.function', at)
        for section in ('linear_premises','persistent_premises','linear_conclusions','persistent_conclusions','events'):
            for i,fact in enumerate(rule[section]):
                for j,t in enumerate(fact['arguments']): term(t, path+'/'+section+'/'+str(i)+'/'+str(j))
        for section in ('inputs','outputs'):
            for i,t in enumerate(rule[section]): term(t,path+'/'+section+'/'+str(i))
        for i,pair in enumerate(rule['equalities']):
            if not isinstance(pair,list) or len(pair)!=2: fail('intruder.guard_shape',path); continue
            for j,t in enumerate(pair): term(t,path+'/equalities/'+str(i)+'/'+str(j))
        fresh = rule['fresh_binders']
        if any(not natural(n) or refs.get(n)!='fresh' for n in fresh) or len(set(fresh)) != len(fresh):
            fail('intruder.fresh_binders', path)
    return findings


def prepare_intruder(value):
    report = dict(schema='sylph-tr.intruder-reference/1.0', complete=False, proof_authority='none',
        reference_files=intruder_reference_identity(), reference_revision=REVISION, unsupported=[],
        discharged_blockers=[], direction='reference_to_unchanged_custom_core',
        reverse_core_deduction_proved=False, official_KU_KD_adequacy_proved=False,
        official_MSR_adequacy_proved=False, user_confirmed=False,
        boundary='ground signing reference deduction and reference-input-qualified custom steps; shared core state primitives')
    if not value['reference_connection']['complete'] or not value['rule_core']['complete']:
        report['unsupported']=[dict(code='intruder.reference_and_rule_core_required',path='candidate')]
    else:
        try: report['unsupported']=profile_findings(value['rule_core'],value['actual_target'])
        except (ValueError,KeyError,TypeError,RecursionError):
            report['unsupported']=[dict(code='intruder.invalid_structure',path='candidate')]
        report['complete']=not report['unsupported']
    report['rules']=deepcopy(value['rule_core'].get('rules',[])) if report['complete'] else []
    report['authentication_profiles']=[dict(index=i,formula_index=p['formula_index'])
        for i,p in enumerate(value['authentication_profiles'])
        if p['eligible'] and not value['uncovered_candidate_rules']]
    report['witness_rule_indices']=witness_phases(value) if report['complete'] else []
    report['host_formula_index']=next((i for i,f in enumerate(value['formula_encodings'])
        if f['name']=='HostDerivedExecutability' and f['status']=='encoded'),None)
    return report


def witness_phases(value):
    """Select existing proposed bindings by operation role; Lean checks every step."""
    programs=value['programs']
    def core(p,k):return any(o['kind']=='core' and o['operation']['kind']==k for o in p['operations'])
    phases=[[p for p in programs if p['source_kind']=='key_initialization'],
        [p for p in programs if p['source_kind']=='step' and any(o['kind']=='fresh' for o in p['operations'])],
        [p for p in programs if p['source_kind']=='step' and core(p,'sign')],
        [p for p in programs if p['source_kind']=='step' and core(p,'verify')]]
    if any(len(ps)!=1 for ps in phases) or len(programs)!=4 or value['uncovered_candidate_rules']:return []
    ids=[ps[0]['base']['rule_id'] for ps in phases]
    if len(set(ids))!=4 or len(value['registrations'])!=1 or len(value['state_references'])!=1:return []
    rules=value['actual_target']['target_rules']
    return [next(r['syntax_index'] for r in value['rule_core']['rules']
        if rules[r['target_index']]['rule_id']==n) for n in ids]


def required_intruder_declarations(report):
    if not report['complete']: return []
    names=['actualIntruderAtomBinding','actualIntruderAtomCheck','actualIntruderDeductionCoverage',
            'actualIntruderRunCoverage','actualIntruderCarrier','actualIntruderEquation'] + [
            prefix+str(r['syntax_index']) for r in report['rules']
            for prefix in ('actualIntruderProfileCheck','actualIntruderSortedInstantiation')]
    names+=['actualReferenceInjectiveAgreement'+str(p['index']) for p in report['authentication_profiles']]
    if report['witness_rule_indices'] and report['host_formula_index'] is not None:
        names += [prefix+str(i) for i in range(4) for prefix in ('actualReferenceReady','actualReferenceStep')]
        names += ['actualReferenceRun','actualReferenceNonempty','actualReferenceExecutabilityCheck','actualReferenceOperationalExecutability']
    return names


def lean_intruder_declarations(value, *, include_execution=True):
    report=deepcopy(value['intruder_connection'])
    # Diagnostic rendering intentionally omits existential proposals. Normal
    # export/recheck always renders the complete mandatory declaration list.
    if not include_execution: report['witness_rule_indices']=[]
    if not report['complete']: return ''
    rows=[(k[1:-1],v) for k,v in value['rule_core']['atoms'].items() if k.startswith("'") and k.endswith("'")]
    literal='['+', '.join('('+json.dumps(n,ensure_ascii=False)+', '+str(i)+')' for n,i in rows)+']'
    lines=['section','set_option maxRecDepth 32768','set_option maxHeartbeats 8000000',
        'def actualIntruderAtoms : List (String × Nat) := '+literal,
        'theorem actualIntruderAtomBinding : actualRuleAtoms = (fun n => actualIntruderAtoms.lookup n) := rfl',
        'theorem actualIntruderAtomCheck : SortedSubstitutionV12.atomsB actualIntruderAtoms = true := by decide +kernel',
        'theorem actualIntruderCarrier (t : MessageTheoryV4.Term) : (∃ m, ReferenceIntruderV12.embed m = t) ↔ MessageTheoryV4.variables t = [] ∧ SigningReferenceV11.SigningOnly (MessageTheoryV4.encode t) := ReferenceIntruderV12.representation_iff t',
        'theorem actualIntruderEquation (a b : ReferenceIntruderV12.Message) : ReferenceIntruderV12.Equation a b ↔ MessageTheoryV4.EqualModulo (ReferenceIntruderV12.embed a) (ReferenceIntruderV12.embed b) := ReferenceIntruderV12.equation_iff a b',
        'theorem actualIntruderDeductionCoverage (known : List ReferenceIntruderV12.Message) (m : ReferenceIntruderV12.Message) (h : ReferenceIntruderV12.Derives known m) : AdversaryV4.DY AdversaryV4.targetAlgebra ((known.map ReferenceIntruderV12.embed).map MessageTheoryV4.encode) (MessageTheoryV4.encode (ReferenceIntruderV12.embed m)) := ReferenceIntruderV12.target_deduction_sound h',
        'theorem actualIntruderRunCoverage (run : ReferenceExecutionV12.Run (probeV4Target.map (CanonicalTraceV4.mapRule MessageTheoryV4.decode)) before trace after) : CanonicalTraceV4.Run AdversaryV4.targetAlgebra probeV4Target (CanonicalTraceV4.mapState MessageTheoryV4.encode before) (CanonicalTraceV4.mapTrace MessageTheoryV4.encode trace) (CanonicalTraceV4.mapState MessageTheoryV4.encode after) := ReferenceExecutionV12.target_run_covered run']
    for row in report['rules']:
        i=str(row['syntax_index'])
        lines += [f'theorem actualIntruderProfileCheck{i} : ReferenceExecutionV12.profileB actualRuleVariables{i} actualRuleCore{i} = true := by decide +kernel',
            f'theorem actualIntruderSortedInstantiation{i} (rho : Nat → ReferenceIntruderV12.Message) (values : SortedSubstitutionV12.valuesB actualRuleVariables{i} rho = true) (t : MessageTheoryV4.Term) (member : t ∈ ReferenceExecutionV12.terms actualRuleCore{i}) : ∃ m, ReferenceIntruderV12.embed m = MessageTheoryV4.substitute (fun n => ReferenceIntruderV12.embed (rho n)) t ∧ SortedSubstitutionV12.fits (SortedSubstitutionV12.termSort t) m = true := ReferenceExecutionV12.actual_term_sorted (ReferenceExecutionV12.profile_sorted actualIntruderProfileCheck{i} values) member']
    decoded='(probeV4Target.map (CanonicalTraceV4.mapRule MessageTheoryV4.decode))'
    for p in report['authentication_profiles']:
        i=str(p['index']); formula='actualFormula'+str(p['formula_index'])
        lines.append('theorem actualReferenceInjectiveAgreement'+i+' (run : ReferenceExecutionV12.Run '+decoded+' (CanonicalTraceV4.initialState _) trace after) : FormulaSemanticsV6.Interpret AdversaryV4.targetAlgebra (CanonicalTraceV4.mapTrace MessageTheoryV4.encode trace) '+formula+' valuation times := actualInjectiveAgreement'+i+' (actualIntruderRunCoverage run)')
    if report['witness_rule_indices'] and report['host_formula_index'] is not None:
        for phase,index in enumerate(report['witness_rule_indices']):
            i=str(phase); r='actualRuleCore'+str(index)
            before='(CanonicalTraceV4.initialState MessageTheoryV4.Term)' if phase==0 else 'actualReferenceAfter'+str(phase-1)
            rest='[]' if phase in {0,1,3} else before+'.linear'
            names='[0]' if phase==0 else '[1]' if phase==1 else '[]'
            rho='actualReferenceRho'+i
            lines += [f'def {rho} (n : Nat) : ReferenceIntruderV12.Message := ReferenceExecutionV12.proposed (ConcreteExecutionV6.valuation proposedBindings{i} n)',
                f'def actualReferenceEvents{i} := ReferenceExecutionV12.events {r} {rho}',
                f'def actualReferenceAfter{i} := ReferenceExecutionV12.result {r} {rho} {before} {rest} {names}',
                f'theorem actualReferenceReady{i} : ReferenceExecutionV12.readyB {r} {rho} {before} {rest} {names} = true := by decide +kernel',
                f'theorem actualReferenceStep{i} : ReferenceExecutionV12.Step {decoded} {before} actualReferenceEvents{i} actualReferenceAfter{i} := ReferenceExecutionV12.checked_step (by decide +kernel) actualReferenceReady{i}']
        formula='actualFormula'+str(report['host_formula_index'])
        lines += ['def actualReferenceTrace := [actualReferenceEvents0,actualReferenceEvents1,actualReferenceEvents2,actualReferenceEvents3]',
            'theorem actualReferenceRun : ReferenceExecutionV12.Run '+decoded+' (CanonicalTraceV4.initialState _) actualReferenceTrace actualReferenceAfter3 := .cons actualReferenceStep0 (.cons actualReferenceStep1 (.cons actualReferenceStep2 (.cons actualReferenceStep3 (.nil _))))',
            'theorem actualReferenceNonempty : actualReferenceTrace.length = 4 := rfl',
            'theorem actualReferenceExecutabilityCheck : ExistentialFormulaV6.checkB actualReferenceTrace (fun _ => .publicName 0) (fun _ => 0) '+formula+' proposedFormulaWitness = true := by decide +kernel',
            'theorem actualReferenceOperationalExecutability : ∃ trace after, ReferenceExecutionV12.Run '+decoded+' (CanonicalTraceV4.initialState _) trace after ∧ FormulaSemanticsV6.Interpret AdversaryV4.sourceAlgebra trace '+formula+' (fun _ => .publicName 0) (fun _ => 0) := ⟨_,_,actualReferenceRun,ExistentialFormulaV6.checkB_sound actualReferenceExecutabilityCheck⟩']
    lines += ['#print axioms '+n for n in required_intruder_declarations(report)]
    return '\n'+'\n'.join(lines+['end'])+'\n'
