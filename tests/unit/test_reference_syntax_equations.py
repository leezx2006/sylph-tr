"""Reference-side conditions are narrower than V10; no new proof authority."""
from copy import deepcopy
import json
import hashlib
import shutil
import pytest
from unit.test_full_theory_certificate import actual
from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.full_theory_certificate import Reader, SyntaxScopeError
from sylph_tr.verification.reference_syntax_certificate import (
    syntax_findings, reference_identity, required_reference_declarations, REVISION)
from sylph_tr.verification.source_stateful_v6 import render, export
from sylph_tr.verification.source_proof_bundle import check_bundle, reconstruct_bundle


def test_actual_reference_requirements_and_complete_source_binding():
    _,_,_,value=actual(); report=value['reference_connection']
    assert report['complete'] and report['reference_revision']==REVISION
    assert report['reference_files']==reference_identity()
    assert all(value['binding']['checker_files'][k]==v for k,v in report['reference_files'].items())
    assert report['proof_authority']=='none' and not report['discharged_blockers']
    assert not report['official_parser_implementation_proved']
    assert not report['official_equational_semantics_proved']
    assert not report['official_intruder_adequacy_proved']
    source=render(value)
    for name in required_reference_declarations(report):
        assert 'theorem '+name in source and '#print axioms '+name in source
    assert 'actualReferenceTerms' in source and 'actualWholeTheory' in source


@pytest.mark.parametrize('good,bad,code',[
    ('not (not T)','not not T','reference.negation_requires_atom'),
    ('All d. d = d','All diff. diff = diff','reference.reserved_name'),
    ('All x #i. A(x) @ #i','All x #diff. A(x) @ #diff','reference.reserved_name'),
])
def test_old_formula_admission_has_new_reference_conditions(good,bad,code):
    def parse(f): return Reader('theory P begin builtins: signing lemma L: "'+f+'" end').theory()
    assert not syntax_findings(parse(good))
    # The old reader really accepts the counterexample: regression is not
    # satisfied by an unrelated parse error or missing prerequisite.
    bad_tree=parse(bad)
    assert code in {r['code'] for r in syntax_findings(bad_tree)}


@pytest.mark.parametrize('name',['notable','not_foo','not0','notation'])
def test_contextual_not_prefix_guard_preserves_safe_positions(name):
    def parse(body):return Reader('theory P begin builtins: signing lemma L: "All '+name+' x #i. '+body+'" end').theory()
    assert not syntax_findings(parse('x = '+name))
    assert not syntax_findings(parse('Eq('+name+',x) @ #i'))
    bad=parse(name+' = x')
    assert {r['code'] for r in syntax_findings(bad)}=={'reference.contextual_formula_head'}


@pytest.mark.parametrize('name',['T','F'])
def test_boolean_fact_name_cannot_bypass_reference_formula_priority(name):
    # Bypass the Python reader as a lying proposer could; Lean's executable
    # grammar condition must reject the same structured node.
    tree=Reader('theory P begin builtins: signing lemma L: "All x #i. Eq(x) @ #i" end').theory()
    body=tree['declarations'][0]['body']
    while body['kind']!='atom': body=body['body']
    body['atom']['name']=name
    assert {r['code'] for r in syntax_findings(tree)}=={'reference.contextual_formula_head'}


@pytest.mark.parametrize('good,bad,code',[
    ('rule R: [] --[]-> []','rule diff: [] --[]-> []','reference.reserved_name'),
    ('rule R: [In(x)] --[]-> [Out(x)]','rule R: [In(diff)] --[]-> [Out(diff)]','reference.reserved_name'),
    ('rule R: [In(x)] --[]-> [Out(x)]','rule R: [In(sign(x,diff))] --[]-> [Out(x)]','reference.reserved_name'),
    ('rule R: [Fr(~n)] --[]-> []','rule R: [!Fr(~n)] --[]-> []','reference.special_fact'),
    ('rule R: [] --[]-> [Out(x)]','rule R: [] --[]-> [!Out(x)]','reference.special_fact'),
    ('rule R: [In(x)] --[]-> []','rule R: [IN(x)] --[]-> []','reference.special_fact'),
    ('rule R: [In(x)] --[]-> []','rule R: [In(x,y)] --[]-> []','reference.special_fact'),
    ('rule R: [In(x)] --[]-> []','rule R: [KU(x)] --[]-> []','reference.special_fact'),
    ('rule R: let d=x in [In(x)] --[]-> [Out(d)]','rule R: let diff=x in [In(x)] --[]-> [Out(diff)]','reference.reserved_name'),
])
def test_paired_rule_conditions_reach_specific_rejection(good,bad,code):
    def parse(r): return Reader('theory P begin builtins: signing '+r+' end').theory()
    assert not syntax_findings(parse(good))
    assert code in {r['code'] for r in syntax_findings(parse(bad))}


@pytest.mark.parametrize('suffix',['// comment','/* comment */','#ifdef X','rule Extra: [] --[]-> []'])
def test_unconsumed_lexical_content_is_rejected(suffix):
    with pytest.raises(SyntaxScopeError): Reader('theory P begin builtins: signing end '+suffix).theory()


@pytest.mark.parametrize('field',['reference_revision','reference_files','complete','proof_authority','missing_theorem'])
def test_recomputed_digest_cannot_reuse_reference_evidence(tmp_path,field):
    env,plan,projection,_=actual(); export(tmp_path/'bundle',env,plan,projection)
    if field=='missing_theorem':
        path=tmp_path/'bundle/ActualSourceStatefulV6.lean'
        original=path.read_text(encoding='utf8')
        changed=original.replace('#print axioms actualReferenceSyntax','')
        assert changed!=original; path.write_text(changed,encoding='utf8')
    else:
        path=tmp_path/'bundle/source-stateful-v6-request.json'
        record=json.loads(path.read_text(encoding='utf8')); r=record['witness']['reference_connection']
        if field=='reference_files': r[field][next(iter(r[field]))]='0'*64
        elif field=='complete': r[field]=False
        else: r[field]='forged'
        record['witness_sha256']=canonical_sha256(record['witness'])
        path.write_text(json.dumps(record),encoding='utf8')
    with pytest.raises(ValueError) as error: reconstruct_bundle(tmp_path/'bundle',env,plan,projection)
    assert error.value.code==('v6.bundle_source' if field=='missing_theorem' else 'v6.bundle_request')


def test_reference_requirement_is_strict_boolean(tmp_path):
    with pytest.raises(ValueError,match='require_reference_syntax must be Boolean'):
        check_bundle(tmp_path,{}, {}, {},output=tmp_path/'out',require_reference_syntax=1)


@pytest.mark.parametrize('rehash',[False,True])
def test_reference_source_change_cannot_be_hidden_by_manifest_rehash(tmp_path,monkeypatch,rehash):
    from sylph_tr.verification import reference_syntax_certificate as module
    dest=tmp_path/module.REFERENCE
    shutil.copytree(module.ROOT/module.REFERENCE,dest)
    manifest=json.loads((dest/'manifest.json').read_text(encoding='utf8'))
    row=next(r for r in manifest['files'] if r['file'].endswith('Formula.hs'))
    path=dest/row['file']; original=path.read_bytes();changed=original.replace(b'Not <$> fatom',b'Not <$> negation')
    assert original!=changed;path.write_bytes(changed)
    if rehash:
        row.update(sha256=hashlib.sha256(changed).hexdigest(),bytes=len(changed))
        (dest/'manifest.json').write_text(json.dumps(manifest),encoding='utf8')
    monkeypatch.setattr(module,'ROOT',tmp_path)
    with pytest.raises(ValueError,match='fixed reference'): module.reference_identity()


@pytest.mark.real_lean
def test_real_actual_reference_instance_and_scoped_equations(tmp_path):
    env,plan,projection,_=actual();export(tmp_path/'bundle',env,plan,projection)
    result=check_bundle(tmp_path/'bundle',env,plan,projection,output=tmp_path/'check',
        require_authentication=True,require_input_contract=True,require_full_theory=True,require_reference_syntax=True)
    assert result['kernel_checked'] and result['reference_grammar_embedding_proved'],result
    assert result['signing_reference_algebra_proved']
    assert not result['accepted'] and not result['official_tamarin_refinement_proved']
    assert not result['raw_json_correctness_proved'] and not result['discharged_blockers']
    assert 'actualParsedOperationalExecutability' in result['axiom_audit']['declarations']


@pytest.mark.real_lean
def test_faulty_proposer_cannot_bypass_new_reference_condition(tmp_path):
    from sylph_tr.verification.lean_development import LeanDevelopmentTool
    _,_,_,value=actual(); full=value['full_theory']
    old_name=full['theory']['name']
    assert old_name!='diff'
    changed=full['raw'].replace('theory '+old_name+'\n','theory diff\n',1)
    assert changed!=full['raw']
    full['raw']=changed; full['theory']['name']='diff'
    reader=Reader(changed); reader.theory()
    full['pieces'],full['tail']=reader.pieces,reader.tail
    assert value['reference_connection']['complete'] # malicious stale success
    path=tmp_path/'FaultyReference.lean';path.write_text(render(value),encoding='utf8')
    result=LeanDevelopmentTool().run([str(path)],timeout=60)
    assert result.returncode==1
    assert 'actualReferenceCheck' in result.stdout and 'error:' in result.stdout
    assert 'failed to synthesize' not in result.stdout
    assert result.execution['status']=='abnormal_exit' # adapter labels every nonzero exit this way
    if result.execution.get('process_lifetime_guard','').startswith('wsl_'):
        assert result.execution['supervisor_receipt']['reason']=='exited'
        assert result.execution['supervisor_receipt']['cleanup']['live_members_after']==0
