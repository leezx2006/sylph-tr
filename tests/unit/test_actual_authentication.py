"""Actual public candidate certificates, not Tamarin or production acceptance."""
from copy import deepcopy
import json
from pathlib import Path
import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.verification.source_stateful_v6 import prepare, export, render
from sylph_tr.verification.source_proof_bundle import check_bundle, reconstruct_bundle
from sylph_tr.verification.authentication_proposals import prepare_profiles, required_declarations

ROOT=Path(__file__).resolve().parents[2]

def current():
    request=json.loads((ROOT/'examples/lora-v7/request.json').read_text(encoding='utf8'))
    env=elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],source_text=request['source_text'])['requirement_environment']
    plan=request['semantic_action_plan']
    return env,plan,compile_semantic_action_plan(plan,env)


def test_actual_goal_is_requested_without_changing_protocol_or_closing_blockers():
    env,plan,projection=current();value=prepare(env,plan,projection)
    assert len(value['authentication_profiles'])==1
    profile=value['authentication_profiles'][0]
    assert profile['eligible'] and profile['status']=='closed_check_required'
    assert profile['actual_rule_inventory_sha256']==canonical_sha256(value['actual_target']['target_rules'])
    assert value['authentication_input_contract']['unsupported_steps']==[]
    assert len(value['authentication_input_contract']['ordered_field_clauses'])==24
    source=render(value)
    for declaration in required_declarations(value['authentication_profiles']):
        assert 'theorem '+declaration in source and '#print axioms '+declaration in source
    assert 'actualGuardRestrictionCorrespondence' in source
    assert value['discharged_blockers']==[] and value['protocol_security_proved'] is False
    assert value['official_Tamarin_refinement_proved'] is False


@pytest.mark.parametrize('mutation',['no_prior_order','no_uniqueness','wrong_parameter_order','missing_state'])
def test_outside_authentication_profile_is_explicitly_unsupported(mutation):
    env,plan,projection=current();value=prepare(env,plan,projection)
    formula=value['formula_encodings'][-1]['formula']
    implication=formula['body']['body']['body']
    if mutation=='no_prior_order':
        implication['right']['body']['left']['right']={'kind':'boolean','value':True}
    elif mutation=='no_uniqueness':
        implication['right']['body']['right']={'kind':'boolean','value':True}
    elif mutation=='wrong_parameter_order':
        implication['left']['arguments'][2:]=list(reversed(implication['left']['arguments'][2:]))
    else:
        for rule in value['actual_target']['target_rules']:rule['linear_premises']=[]
    profiles=prepare_profiles(value,env['security_goals'])
    assert len(profiles)==1 and not profiles[0]['eligible'] and profiles[0]['reason']
    assert required_declarations(profiles)==[]


@pytest.mark.parametrize('field',['authentication_profiles','authentication_input_contract'])
def test_rehashed_authentication_records_cannot_replace_actual_candidate(tmp_path,field):
    env,plan,projection=current();bundle=tmp_path/'bundle';export(bundle,env,plan,projection)
    path=bundle/'source-stateful-v6-request.json';request=json.loads(path.read_text(encoding='utf8'))
    request['witness'][field]=[]
    request['witness_sha256']=canonical_sha256(request['witness'])
    path.write_text(json.dumps(request),encoding='utf8')
    with pytest.raises(ValueError) as error:reconstruct_bundle(bundle,env,plan,projection)
    assert error.value.code=='v6.bundle_request'


@pytest.mark.real_lean
def test_actual_complete_core_authentication_is_kernel_checked_and_still_not_accepted(tmp_path):
    env,plan,projection=current();bundle=tmp_path/'bundle';export(bundle,env,plan,projection)
    report=check_bundle(bundle,env,plan,projection,output=tmp_path/'check',require_authentication=True,timeout=120)
    assert report['kernel_checked'],report
    assert report['authentication_required'] and report['custom_core_authentication_proved']
    assert len(report['required_authentication_declarations'])==4
    assert set(report['required_authentication_declarations'])<=set(report['axiom_audit']['declarations'])
    assert report['accepted'] is False and report['discharged_blockers']==[]
    assert report['protocol_security_proved'] is False and report['official_tamarin_refinement_proved'] is False


@pytest.mark.parametrize('flag',[1,0,None,'true'])
def test_authentication_requirement_is_not_a_truthy_claim(tmp_path,flag):
    env,plan,projection=current()
    with pytest.raises(ValueError,match='must be Boolean'):
        check_bundle(tmp_path/'absent',env,plan,projection,output=tmp_path/'check',require_authentication=flag)
    assert not (tmp_path/'check').exists()
