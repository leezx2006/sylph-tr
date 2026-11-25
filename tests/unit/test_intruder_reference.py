"""V12 actual compiler profiles, independent rejection and real proof instances."""
from copy import deepcopy
from pathlib import Path
import hashlib
import json
import shutil
import pytest
from unit.test_full_theory_certificate import actual
from unit.test_source_proof_bundle import lifecycle_tool
from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.intruder_reference_certificate import (
    prepare_intruder, profile_findings, intruder_reference_identity, required_intruder_declarations)
from sylph_tr.verification.source_stateful_v6 import export, render
from sylph_tr.verification.source_proof_bundle import reconstruct_bundle, check_bundle


def test_actual_scope_profiles_source_binding_and_required_nonempty_run():
    _,_,_,value=actual(); report=value['intruder_connection']
    assert report['complete'] and not report['unsupported']
    assert report['reference_files']==intruder_reference_identity()
    assert all(value['binding']['checker_files'][k]==v for k,v in report['reference_files'].items())
    assert report['witness_rule_indices']==[0,1,2,3]
    assert report['authentication_profiles']==[dict(index=0,formula_index=2)]
    assert report['proof_authority']=='none' and report['discharged_blockers']==[]
    assert not report['reverse_core_deduction_proved'] and not report['official_KU_KD_adequacy_proved']
    source=render(value)
    for name in required_intruder_declarations(report):
        assert 'theorem '+name+' ' in source and '#print axioms '+name+'\n' in source
    assert 'actualReferenceOperationalExecutability' in required_intruder_declarations(report)


@pytest.mark.parametrize('mutation,expected',[
    ('atom_collision','intruder.atom_collision'),('atom_bool','intruder.atom_type'),
    ('variable_sort','intruder.variable_scope_sort'),('binder_unknown','intruder.variable_scope_sort'),
    ('binder_collision','intruder.variable_collision'),('rule_missing','intruder.rule_coverage'),
    ('rule_duplicate','intruder.rule_identity'),('fresh_duplicate','intruder.fresh_binders'),
    ('fresh_wrong_sort','intruder.variable_scope_sort'),('mac_symbol','intruder.function'),
    ('unguarded_extra_input','intruder.variable_scope_sort'),('unknown_term_field','intruder.term_shape'),
    ('unknown_atom','intruder.atom_reference'),('bool_binder','intruder.variable_scope_sort'),
])
def test_paired_actual_profiles_reach_specific_fault(mutation,expected):
    _,_,_,v=actual(); rc=v['rule_core']; target=v['actual_target']; rules=target['target_rules']
    assert profile_findings(rc,target)==[]
    if mutation=='atom_collision':rc['atoms']["'Alice'"]=rc['atoms']["'Bob'"]
    elif mutation=='atom_bool':rc['atoms']["'Alice'"]=True
    elif mutation=='variable_sort':rules[0]['outputs'][0]['arguments'][0]['sort']='message'
    elif mutation=='binder_unknown':rules[0]['outputs'][0]['arguments'][0]['binder']=999
    elif mutation=='binder_collision':rc['rules'][2]['variables'][1]['binder_id']=0
    elif mutation=='rule_missing':rc['rules'].pop()
    elif mutation=='rule_duplicate':rules[1]['rule_id']=rules[0]['rule_id']
    elif mutation=='fresh_duplicate':rules[0]['fresh_binders']*=2
    elif mutation=='fresh_wrong_sort':rc['rules'][0]['variables'][0]['sort']='message'
    elif mutation=='mac_symbol':rules[2]['outputs'][0]['right']['symbol']=99
    elif mutation=='unguarded_extra_input':rules[0]['inputs'].append(dict(kind='var',binder=991,sort='message'))
    elif mutation=='unknown_term_field':rules[2]['outputs'][0]['ignored']=True
    elif mutation=='unknown_atom':rules[0]['events'][0]['arguments'][0]['slot']=999
    elif mutation=='bool_binder':rules[0]['outputs'][0]['arguments'][0]['binder']=False
    found=profile_findings(rc,target)
    assert expected in {r['code'] for r in found},found
    report=prepare_intruder(v)
    assert not report['complete'] and report['rules']==[] and report['proof_authority']=='none'


def test_same_binder_numbers_across_rules_are_not_session_identity():
    _,_,_,v=actual()
    assert v['rule_core']['rules'][0]['variables'][0]['binder_id']==v['rule_core']['rules'][1]['variables'][0]['binder_id']==0
    assert profile_findings(v['rule_core'],v['actual_target'])==[]


def test_diagnostic_render_omits_proposals_without_changing_full_requirements():
    _,_,_,value=actual()
    source=render(value,include_execution=False)
    assert 'actualReferenceRho0' not in source and 'proposedBindings0' not in source
    assert 'theorem actualIntruderRunCoverage' in source
    assert 'actualReferenceOperationalExecutability' in required_intruder_declarations(value['intruder_connection'])
    assert 'theorem actualReferenceOperationalExecutability' in render(value)


@pytest.mark.parametrize('bad',[None,True,42,[],{'kind':'pair'}])
def test_abnormal_structures_never_issue_scope(bad):
    _,_,_,v=actual();v['actual_target']['target_rules'][0]['outputs'][0]=bad
    report=prepare_intruder(v)
    assert not report['complete'] and report['unsupported'] and report['discharged_blockers']==[]


@pytest.mark.parametrize('field',['reference_files','reference_revision','complete','proof_authority','missing_theorem','old_version'])
def test_rehashed_intruder_evidence_is_rejected(tmp_path,field):
    env,plan,projection,_=actual();export(tmp_path/'bundle',env,plan,projection)
    path=tmp_path/'bundle/source-stateful-v6-request.json';record=json.loads(path.read_text(encoding='utf8'))
    if field=='missing_theorem':
        path=tmp_path/'bundle/ActualSourceStatefulV6.lean';source=path.read_text(encoding='utf8')
        changed=source.replace('#print axioms actualIntruderRunCoverage','')
        assert changed!=source;path.write_text(changed,encoding='utf8')
    elif field=='old_version':
        record['schema_version']='sylph-tr.source-stateful-refinement/1.7';path.write_text(json.dumps(record),encoding='utf8')
    else:
        r=record['witness']['intruder_connection']
        if field=='reference_files':r[field][next(iter(r[field]))]='0'*64
        else:r[field]=False if field=='complete' else 'forged'
        record['witness_sha256']=canonical_sha256(record['witness']);path.write_text(json.dumps(record),encoding='utf8')
    with pytest.raises(ValueError) as err: reconstruct_bundle(tmp_path/'bundle',env,plan,projection)
    assert err.value.code==('v6.bundle_source' if field=='missing_theorem' else 'v6.bundle_request')


@pytest.mark.parametrize('rehash',[False,True])
def test_changed_official_intruder_bytes_fail_even_after_manifest_rehash(tmp_path,monkeypatch,rehash):
    from sylph_tr.verification import intruder_reference_certificate as m
    dest=tmp_path/m.REFERENCE;shutil.copytree(m.ROOT/m.REFERENCE,dest)
    manifest=json.loads((dest/'manifest.json').read_text(encoding='utf8'));row=manifest['files'][0]
    path=dest/row['file'];changed=path.read_bytes()+b'\n-- mutation\n';path.write_bytes(changed)
    if rehash:
        row.update(bytes=len(changed),sha256=hashlib.sha256(changed).hexdigest())
        (dest/'manifest.json').write_text(json.dumps(manifest),encoding='utf8')
    monkeypatch.setattr(m,'ROOT',tmp_path)
    with pytest.raises(ValueError,match='fixed intruder reference'):m.intruder_reference_identity()


@pytest.mark.parametrize('value',[1,None,'true',[]])
def test_intruder_required_flag_rejects_non_boolean(tmp_path,value):
    with pytest.raises(ValueError,match='require_intruder_reference must be Boolean'):
        check_bundle(tmp_path,{},{},{},output=tmp_path/'out',require_intruder_reference=value)
    assert not (tmp_path/'out').exists()


@pytest.mark.parametrize('status',['timeout','unknown','tool_failure','cancelled'])
def test_intruder_failure_receipts_never_promote_evidence(tmp_path,monkeypatch,status):
    from sylph_tr.verification.lean_kernel_client import LeanKernelError
    env,plan,projection,_=actual();export(tmp_path/'bundle',env,plan,projection)
    def action(_):raise LeanKernelError('test-only failure',status=status)
    lifecycle_tool(monkeypatch,action)
    result=check_bundle(tmp_path/'bundle',env,plan,projection,output=tmp_path/'check',require_intruder_reference=True)
    assert result['status']==status and not result['kernel_checked']
    assert not result['reference_intruder_coverage_proved'] and not result['reference_input_runs_proved']
    assert not result['accepted'] and result['discharged_blockers']==[]


@pytest.mark.real_lean
def test_actual_reference_deduction_run_authentication_and_execution(tmp_path):
    env,plan,projection,_=actual();export(tmp_path/'bundle',env,plan,projection)
    result=check_bundle(tmp_path/'bundle',env,plan,projection,output=tmp_path/'check',
        require_intruder_reference=True,require_authentication=True,require_input_contract=True,
        require_full_theory=True,require_reference_syntax=True)
    assert result['kernel_checked'],result
    assert result['reference_intruder_coverage_proved'] and result['reference_input_runs_proved']
    audited=result['axiom_audit']['declarations']
    assert 'actualReferenceInjectiveAgreement0' in audited and 'actualReferenceOperationalExecutability' in audited
    assert not result['accepted'] and not result['reverse_core_deduction_proved']
    assert not result['official_KU_KD_adequacy_proved'] and not result['official_MSR_adequacy_proved']
    assert not result['official_tamarin_refinement_proved'] and not result['discharged_blockers']


@pytest.mark.real_lean
def test_wrong_reference_valuation_reaches_kernel_witness_rejection(tmp_path):
    from sylph_tr.verification.lean_development import LeanDevelopmentTool
    _,_,_,v=actual();source=render(v)
    original='def actualReferenceRho3 (n : Nat) : ReferenceIntruderV12.Message := ReferenceExecutionV12.proposed (ConcreteExecutionV6.valuation proposedBindings3 n)'
    assert source.count(original)==1
    source=source.replace(original,'def actualReferenceRho3 (n : Nat) : ReferenceIntruderV12.Message := if n = 0 then .pk (.freshName 999) else ReferenceExecutionV12.proposed (ConcreteExecutionV6.valuation proposedBindings3 n)')
    path=tmp_path/'WrongKey.lean';path.write_text(source,encoding='utf8')
    result=LeanDevelopmentTool().run([str(path)],timeout=120)
    assert result.returncode==1 and 'actualReferenceReady3' in result.stdout and 'error:' in result.stdout
    assert 'failed to synthesize' not in result.stdout and 'maximum recursion depth' not in result.stdout
    assert result.execution['status']=='abnormal_exit'
    if result.execution.get('process_lifetime_guard','').startswith('wsl_'):
        assert result.execution['supervisor_receipt']['reason']=='exited'
        assert result.execution['supervisor_receipt']['cleanup']['live_members_after']==0
