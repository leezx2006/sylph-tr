"""Actual compiler projection records; no Lean or protocol prover dispatch."""
from copy import deepcopy
from unittest.mock import patch
import pytest

from unit.test_declared_comparison_repair import fixture as current_fixture, apply
from sylph_tr.hashing import canonical_sha256


def material():
    from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
    parent, environment, job, host, parameters=current_fixture()
    plan=apply(parent,environment,job,host,parameters)['plan']
    env=environment.normalized
    projection=compile_semantic_action_plan(plan,environment)
    compiled=projection['compiled_protocol']
    result=dict(requirement_environment=env,semantic_action_plan=plan,
        typed_action_ir=projection['typed_action_ir'],protocol_dsl=projection['protocol_dsl'],
        property_ast=compiled['property_ast'],model_sha256=compiled['model_sha256'],
        certification_blockers=['typed_signature_key_identity.concrete_refinement_unproved'])
    return result,compiled['model_spthy'].encode()


def test_actual_candidate_inventory_covers_v6_without_granting_proof():
    from sylph_tr.verification.evidence_inventory import attach_candidate_evidence, validate_current_candidate_evidence
    result,model=material()
    with patch('subprocess.Popen',side_effect=AssertionError('inventory must not run tools')):
        result=attach_candidate_evidence(result,source_text='public fixture',actual_model=model)
        assert validate_current_candidate_evidence(result,source_text='public fixture',actual_model=model)
    record=result['source_stateful_v6_inventory']
    assert record['status']=='binding_checked'
    assert record['coverage']['all_source_steps'] and record['coverage']['all_actual_rules']
    assert record['coverage']['all_actual_formulas']
    assert record['remaining_obligations'] and record['required_certification_blockers']
    assert record['proof_authority']=='none' and record['discharged_blockers']==[]
    assert record['nonempty_execution']=='not_checked_by_inventory'
    assert not result['candidate_evidence_manifest']['records']['source_stateful_v6_inventory']['authorizes_acceptance']


@pytest.mark.parametrize('mutation',['passed','coverage','remaining','model','source','plan','ir'])
def test_rehashed_v6_inventory_cannot_replace_actual_recomputation(mutation):
    from sylph_tr.verification.evidence_inventory import attach_candidate_evidence, validate_current_candidate_evidence, evidence_checker_identity
    from sylph_tr.domain.candidate_evidence import build_candidate_evidence_manifest
    result,model=material();source='public fixture'
    result=attach_candidate_evidence(result,source_text=source,actual_model=model)
    if mutation=='passed':result['source_stateful_v6_inventory'].update(passed=True,proof_authority='Lean')
    elif mutation=='coverage':result['source_stateful_v6_inventory']['coverage']['source_steps']=[]
    elif mutation=='remaining':result['source_stateful_v6_inventory']['remaining_obligations']=[]
    elif mutation=='model':model+=b'\n// changed model identity\n'
    elif mutation=='source':source+=' changed source'
    elif mutation=='plan':result['semantic_action_plan']['steps'][0]['role']='Alice'
    elif mutation=='ir':result['typed_action_ir']['extra']='changed'
    record=result['source_stateful_v6_inventory'];record['record_sha256']=canonical_sha256({k:v for k,v in record.items() if k!='record_sha256'})
    result['candidate_evidence_manifest']=build_candidate_evidence_manifest(result,source_text=source,checker_identity=evidence_checker_identity())
    assert not validate_current_candidate_evidence(result,source_text=source,actual_model=model)


def test_missing_actual_model_is_unavailable_and_never_an_export_or_success():
    from sylph_tr.verification.evidence_inventory import attach_candidate_evidence
    result,_=material()
    bound=attach_candidate_evidence(result,source_text='public fixture')
    record=bound['source_stateful_v6_inventory']
    assert record['status']=='not_available' and record['reason']=='actual_model_bytes_missing'
    assert record['proof_authority']=='none' and record['discharged_blockers']==[]


def test_strict_gate_recomputes_inventory_after_outer_hashes_are_rebuilt(tmp_path):
    from pathlib import Path
    from unit.test_canonical_strict_authority import strict_unit_fixture
    from sylph_tr.acceptance.strict_verdict import evaluate_strict_verdict
    from sylph_tr.verification.evidence_inventory import attach_candidate_evidence, evidence_checker_identity
    from sylph_tr.domain.candidate_evidence import build_candidate_evidence_manifest
    _,result,context=strict_unit_fixture(tmp_path)
    source=context['contract']['natural_language']
    result=attach_candidate_evidence(result,source_text=source,actual_model=Path(result['model_path']).read_bytes())
    result.pop('result_sha256',None);result['result_sha256']=canonical_sha256(result)
    assert evaluate_strict_verdict(result,**context)['accepted'] is True
    result['source_stateful_v6_inventory']['proof_authority']='fabricated_Lean'
    result['candidate_evidence_manifest']=build_candidate_evidence_manifest(result,source_text=source,checker_identity=evidence_checker_identity())
    result.pop('result_sha256',None);result['result_sha256']=canonical_sha256(result)
    verdict=evaluate_strict_verdict(result,**context)
    assert not verdict['accepted'] and 'inventory' in verdict['reason']
