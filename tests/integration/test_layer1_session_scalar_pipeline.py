"""Session-scoped scalar contradictions stop the native pipeline before proofs."""
import json
from types import SimpleNamespace
import threading
import pytest
from sylph_tr.generation.planning.semantic_action_plan import validate_requirement_environment
from sylph_tr.generation.planning.semantic_action_types import SemanticActionError
from sylph_tr.runtime.workflow.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from sylph_tr.runtime.workflow.stages.semantic_execution_requirements import prepare_requirements
from unit.test_layer1_session_scalar_conflicts import inputs

@pytest.mark.parametrize('mutation,expected_fact,expected_field',[
    ('persistent','pending_state','lifecycle'),('registered_key','verification_key','acquisition')])
def test_scoped_source_conflict_stops_before_any_model_or_proof_artifact(tmp_path,mutation,expected_fact,expected_field):
    bundle,env,plan=inputs()
    if mutation=='persistent':
        env['states'][0]['persistent']=True
        plan['steps'][2]['operations'][0]['kind']='read_persistent_state'
    else:env['keys'][1]['trust_source']='registered'
    result=run_semantic_action_pipeline(run_id=mutation,layer1_output=bundle,requirement_environment=env,
        semantic_action_plan=plan,config=SemanticActionPipelineConfig(tamarin='missing-test-only-prover',artifact_dir=tmp_path))
    assert result['status']=='layer1_output_rejected',result.get('diagnostic')
    assert result['layer1_output_alignment']['has_definite_conflicts']
    assert any(d.get('fact_ids')==[expected_fact] and d.get('field')==expected_field
               for d in result['layer1_output_alignment']['diagnostics'])
    assert not result['accepted'] and not result['semantic_fidelity_passed']
    assert not (tmp_path/mutation/'model.spthy').exists()
    assert not result.get('proofs')
    assert json.loads((tmp_path/mutation/'result.json').read_text(encoding='utf-8'))==result


@pytest.mark.parametrize('mutation,expected_fact',[
    ('persistent','pending_state'),('registered_key','verification_key')])
def test_imported_requirement_stage_rejects_scoped_scalar_drift_before_action_generation(mutation,expected_fact):
    bundle,env,_=inputs()
    if mutation=='persistent':env['states'][0]['persistent']=True
    else:env['keys'][1]['trust_source']='registered'
    host=SimpleNamespace(_model_call_context=SimpleNamespace(),_build_workflow_retrieval=lambda *args,**kwargs:{})
    job=SimpleNamespace(result={},layer1_output=bundle,natural_language=bundle['source_documents'][0]['text'],
        requirement_environment=env,requirement_checkpoint=None,executable_operator_mode=False,
        signature_goal=None,signature_goal_mode=False,excluded_family_ids=[])
    ports=SimpleNamespace(SemanticActionError=SemanticActionError,validate_requirement_environment=validate_requirement_environment)
    with pytest.raises(SemanticActionError,match=expected_fact) as error:
        prepare_requirements(host,job,'source-drift',threading.Event(),_ports=ports)
    assert error.value.code=='layer1.output_mismatch'
