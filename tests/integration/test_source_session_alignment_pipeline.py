"""Source-session mismatches stop the existing runtime before model/proof use."""
import json
import threading
from types import SimpleNamespace

import pytest

from sylph_tr.generation.planning.semantic_action_plan import validate_requirement_environment
from sylph_tr.generation.planning.semantic_action_types import SemanticActionError
from sylph_tr.runtime.workflow.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from sylph_tr.runtime.workflow.stages.semantic_execution_requirements import prepare_requirements
from unit._session_source_fixture import specified
from unit.test_layer1_alignment import reseal
from unit.test_source_session_alignment import fact
from unit.test_source_session_execution import inputs


def drift(bundle, env, mutation):
    if mutation == 'unknown_session':
        env['security_goals'][-1]['execution_witness']['source_session_ref'] = 'not_declared'
    elif mutation == 'identity':
        fact(bundle, 'session_definition')['fields']['identity_values'] = specified(['operation'])
        reseal(bundle)
    elif mutation == 'creator':
        fact(bundle, 'create_session_nonce')['fields']['actor'] = specified('responder')
        reseal(bundle)
    else:
        fact(bundle, 'session_definition')['fields']['participants'] = specified(['requester'])
        reseal(bundle)


@pytest.mark.parametrize('mutation', ['unknown_session', 'identity', 'creator', 'participants'])
def test_source_session_drift_stops_native_pipeline_before_model_or_proof_artifacts(tmp_path, mutation):
    bundle, env, plan = inputs()
    drift(bundle, env, mutation)
    result = run_semantic_action_pipeline(run_id=mutation, layer1_output=bundle, requirement_environment=env,
        semantic_action_plan=plan, config=SemanticActionPipelineConfig(tamarin='missing-test-only-prover', artifact_dir=tmp_path))
    assert result['status'] == ('semantic_action_rejected' if mutation == 'participants' else 'layer1_output_rejected')
    assert result['layer1_output_alignment']['has_definite_conflicts']
    assert not result['accepted'] and not result['semantic_fidelity_passed']
    assert not (tmp_path / mutation / 'model.spthy').exists()
    assert not result.get('proofs')
    assert json.loads((tmp_path / mutation / 'result.json').read_text(encoding='utf-8')) == result


@pytest.mark.parametrize('mutation', ['unknown_session', 'identity', 'creator'])
def test_imported_requirement_preflight_rejects_session_drift_before_action_generation(mutation):
    bundle, env, _ = inputs()
    drift(bundle, env, mutation)
    host = SimpleNamespace(_model_call_context=SimpleNamespace(), _build_workflow_retrieval=lambda *args, **kwargs: {})
    job = SimpleNamespace(result={}, layer1_output=bundle, natural_language=bundle['source_documents'][0]['text'],
        requirement_environment=env, requirement_checkpoint=None, executable_operator_mode=False,
        signature_goal=None, signature_goal_mode=False, excluded_family_ids=[])
    ports = SimpleNamespace(SemanticActionError=SemanticActionError, validate_requirement_environment=validate_requirement_environment)
    with pytest.raises(SemanticActionError) as error:
        prepare_requirements(host, job, 'source-session-preflight', threading.Event(), _ports=ports)
    assert error.value.code == ('layer1.output_source_session_unmapped' if mutation == 'unknown_session' else 'layer1.output_mismatch')


def test_valid_session_binding_reaches_actual_compiled_creation_and_witness_without_certifying_fidelity(tmp_path):
    bundle, env, plan = inputs()
    result = run_semantic_action_pipeline(run_id='linked-session', layer1_output=bundle, requirement_environment=env,
        semantic_action_plan=plan, config=SemanticActionPipelineConfig(tamarin='missing-test-only-prover', artifact_dir=tmp_path))
    assert result['status'] == 'tool_unavailable', result.get('diagnostic')
    assert result['layer1_output_alignment']['status'] == 'needs_review'
    lineage = result['layer1_compiler_lineage']
    session = next(row for row in lineage['facts'] if row['id'] == 'session_definition')
    assert session['property_ids'] == ['ConcurrentCompletion']
    assert 'Step_Request' in session['compiled_rule_ids']
    assert lineage['compiled_locations']['properties']['ConcurrentCompletion']['start_line'] > 0
    assert not lineage['semantic_fidelity_passed'] and not lineage['security_verified']
    assert json.loads((tmp_path / 'linked-session/result.json').read_text(encoding='utf-8')) == result
