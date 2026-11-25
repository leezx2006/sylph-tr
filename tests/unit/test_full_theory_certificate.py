"""Complete raw-text proposals stay independent and grant no proof authority."""
from copy import deepcopy
import json

import pytest
from unit.test_actual_authentication import current
from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.full_theory_certificate import (
    Reader, SyntaxScopeError, prepare_full_theory, pack_syntax, unpack_syntax,
    resolve, required_full_theory_declarations, required_execution_declarations)
from sylph_tr.verification.source_stateful_v6 import prepare, render, export
from sylph_tr.verification.source_proof_bundle import check_bundle, reconstruct_bundle
from sylph_tr.verification.proof_input_json import strict_json_loads


def actual():
    env, plan, projection = current()
    value = prepare(env, plan, projection)
    assert value['full_theory']['complete'], value['full_theory']
    return env, plan, projection, value


def test_entire_actual_text_and_all_required_statements():
    _, _, projection, value = actual()
    report = value['full_theory']
    assert report['raw'] == projection['compiled_protocol']['model_spthy']
    assert ''.join(p['whitespace'] + p['token'] for p in report['pieces']) + report['tail'] == report['raw']
    declarations = report['theory']['declarations']
    assert [d['kind'] for d in declarations] == ['rule'] * 4 + ['restriction', 'lemma', 'lemma']
    intervals = [d['token_range'] for d in declarations]
    assert all(a[1] == b[0] for a, b in zip(intervals, intervals[1:]))
    source = render(value)
    for name in required_full_theory_declarations(report) + required_execution_declarations(value):
        assert 'theorem ' + name in source and '#print axioms ' + name in source
    assert strict_json_loads(json.dumps(value)) == value
    assert report['proof_authority'] == 'none' and report['discharged_blockers'] == []
    assert not report['official_parser_equivalence_proved']


@pytest.mark.parametrize('case', ['extra_rule', 'delete_rule', 'duplicate_rule', 'false_restriction',
    'changed_equality', 'weak_goal', 'changed_builtin', 'changed_sort', 'changed_message',
    'changed_event', 'persistent', 'duplicate_fact', 'comment', 'escape', 'tail', 'attribute',
    'preprocessor', 'implication', 'equivalence', 'quantifier', 'parenthesis'])
def test_changed_raw_text_cannot_reuse_original_structures(case):
    _, _, _, v = actual()
    text = v['full_theory']['raw']
    first_rule = v['surface_syntax']['rules'][0]['raw']
    changes = {
        'extra_rule': lambda s:s.replace('end\n', 'rule Extra: [] --[]-> []\nend\n'),
        'delete_rule': lambda s:s.replace(first_rule, ''),
        'duplicate_rule': lambda s:s.replace(first_rule, first_rule+'\n'+first_rule),
        'false_restriction': lambda s:s.replace('end\n', 'restriction Unreachable: "F"\nend\n'),
        'changed_equality': lambda s:s.replace('(x = y)', '(x = x)'),
        'weak_goal': lambda s:s.replace('lemma InjectiveAgreement:', 'lemma InjectiveAgreement: "T"\nlemma Other:'),
        'changed_builtin': lambda s:s.replace('builtins: signing', 'builtins: hashing'),
        'changed_sort': lambda s:s.replace('~challenge', '$challenge', 1),
        'changed_message': lambda s:s.replace("'alice_id'", "'changed_id'", 1),
        'changed_event': lambda s:s.replace('Event_InjectiveAgreementRunning', 'Event_Changed', 1),
        'persistent': lambda s:s.replace('State_', '!State_', 1),
        'duplicate_fact': lambda s:s.replace('Fr(~challenge)', 'Fr(~challenge), Fr(~challenge)', 1),
        'comment': lambda s:s+'// ignored?\n',
        'escape': lambda s:s.replace('"All', '"\\All', 1),
        'tail': lambda s:s+'rule Tail: [] --[]-> []',
        'attribute': lambda s:s.replace('lemma InjectiveAgreement:', 'lemma InjectiveAgreement [reuse]:'),
        'preprocessor': lambda s:'#ifdef X\n'+s+'\n#endif',
        'implication': lambda s:s.replace('==>', '&', 1),
        'equivalence': lambda s:s.replace('==>', '<=>', 1),
        'quantifier': lambda s:s.replace('All challenge', 'Ex challenge', 1),
        'parenthesis': lambda s:s.replace('(Eq(x, y) @ #i)', '(Eq(x, y) @ #i', 1),
    }
    changed = changes[case](text)
    assert changed != text, 'mutation must reach its target'
    report = prepare_full_theory(changed,v['surface_syntax'],v['rule_core'],v['formula_encodings'])
    assert not report['complete'], case
    assert report['unsupported'] and report['proof_authority'] == 'none'


@pytest.mark.parametrize('formula,expected', [('T ==> F ==> T', 'imp'),
    ('(T ==> F) ==> T', 'imp'), ('T | F & T', 'disj'), ('T <=> F', 'equiv')])
def test_precedence_is_explicit_and_parens_preserved(formula, expected):
    tree = Reader('theory P begin builtins: signing lemma L: "'+formula+'" end').theory()['declarations'][0]['body']
    resolved = resolve(tree,dict(message_identifiers={},time_identifiers={}),{}, {})
    assert resolved['kind'] == expected
    if formula == 'T ==> F ==> T': assert resolved['right']['kind']=='imp'
    if formula == '(T ==> F) ==> T': assert resolved['left']['kind']=='imp'
    if formula == 'T | F & T': assert resolved['right']['kind']=='conj'
    assert unpack_syntax(pack_syntax(tree)) == tree


@pytest.mark.parametrize('case', ['cycle','shared','unreachable','bool_ref','excess_depth'])
def test_malicious_postorder_tables_rejected_without_expansion(case):
    atom={'kind':'atom','atom':{'kind':'boolean','value':True}}
    packed={'nodes':[atom, {'kind':'neg','body':0}], 'root':1}
    if case=='cycle': packed['nodes'][1]['body']=1
    if case=='shared': packed['nodes'][1]={'kind':'conj','left':0,'right':0}
    if case=='unreachable': packed['nodes'][1]=deepcopy(atom)
    if case=='bool_ref': packed['nodes'][1]['body']=False
    if case=='excess_depth': packed={'nodes':[atom]+[{'kind':'neg','body':i} for i in range(98)],'root':98}
    with pytest.raises(SyntaxScopeError): unpack_syntax(packed)


@pytest.mark.parametrize('case',['raw','formula','missing_theorem'])
def test_rehashed_full_theory_evidence_cannot_rebind(tmp_path, case):
    env,plan,projection,_=actual()
    directory=tmp_path/'bundle';export(directory,env,plan,projection)
    if case=='missing_theorem':
        path=directory/'ActualSourceStatefulV6.lean'
        path.write_text(path.read_text(encoding='utf8').replace('#print axioms actualWholeTheorySyntax',''),encoding='utf8')
    else:
        path=directory/'source-stateful-v6-request.json';record=json.loads(path.read_text(encoding='utf8'))
        report=record['witness']['full_theory']
        if case=='raw': report['raw']+='rule Extra: [] --[]-> []'
        else: report['theory']['declarations'][-1]['mode']='existsTrace'
        record['witness_sha256']=canonical_sha256(record['witness'])
        path.write_text(json.dumps(record),encoding='utf8')
    with pytest.raises(ValueError) as error: reconstruct_bundle(directory,env,plan,projection)
    assert error.value.code==('v6.bundle_source' if case=='missing_theorem' else 'v6.bundle_request')


def test_required_whole_theory_is_strict_boolean(tmp_path):
    with pytest.raises(ValueError,match='require_full_theory must be Boolean'):
        check_bundle(tmp_path,{}, {}, {}, output=tmp_path/'out',require_full_theory=1)


@pytest.mark.real_lean
def test_actual_whole_text_runs_and_authentication_compile(tmp_path):
    env,plan,projection,_=actual();export(tmp_path/'bundle',env,plan,projection)
    report=check_bundle(tmp_path/'bundle',env,plan,projection,output=tmp_path/'check',
        require_full_theory=True,require_authentication=True,require_input_contract=True,
        require_rule_core=True,require_surface_syntax=True)
    assert report['kernel_checked'] and report['complete_restricted_theory_proved'], report
    audited=report['axiom_audit']['declarations']
    assert 'actualParsedInjectiveAgreement0' in audited
    assert 'actualParsedOperationalExecutability' in audited
    assert not report['accepted'] and not report['official_tamarin_refinement_proved']
    assert not report['raw_json_correctness_proved'] and not report['discharged_blockers']


@pytest.mark.real_lean
def test_faulty_raw_text_proposer_is_rejected_by_kernel(tmp_path):
    from sylph_tr.verification.lean_development import LeanDevelopmentTool
    _,_,_,value=actual()
    # Bypass Python's proposer and change raw text only. A rehashed string or
    # old selected-rule proof must not hide the extra semantic content.
    value['full_theory']['raw']+='\nrule Hidden: [] --[]-> []\n'
    path=tmp_path/'FaultyWholeTheory.lean'
    path.write_text(render(value),encoding='utf8')
    result=LeanDevelopmentTool().run([str(path)],timeout=60)
    assert result.returncode==1
    assert 'actualWholeRawCheck' in result.stdout and 'error:' in result.stdout
    assert 'FullTheoryV10.chunksChars' in result.stdout or 'decide' in result.stdout
    if result.execution.get('process_lifetime_guard','').startswith('wsl_'):
        assert result.execution['supervisor_receipt']['reason']=='exited'
        assert result.execution['supervisor_receipt']['cleanup']['live_members_after']==0
