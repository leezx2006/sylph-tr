"""Native source gates must catch session-state drift despite valid compilation.

All source confirmations and candidates are synthetic development fixtures.
No test supplies independent fidelity evidence or runs a proof tool.
"""
import json
import threading
from types import SimpleNamespace

import pytest

from sylph_tr.generation.planning.semantic_action_plan import (
    compile_semantic_action_plan,
    validate_requirement_environment,
)
from sylph_tr.generation.planning.semantic_action_types import SemanticActionError
from sylph_tr.runtime.workflow.semantic_action_pipeline import (
    SemanticActionPipelineConfig,
    run_semantic_action_pipeline,
)
from sylph_tr.runtime.workflow.stages.semantic_execution_requirements import prepare_requirements
from unit.test_layer1_alignment import field
from unit.test_source_session_execution import inputs


def state_environment_drift(env, mutation):
    if mutation == 'owner':
        env['states'][0]['owner'] = 'responder'
    elif mutation == 'missing_operation':
        env['states'][0]['fields'] = ['nonce']
    elif mutation == 'network_nonce':
        env['states'][0]['fields'] = ['operation']
        env['messages'][1]['fields'].append('nonce')
    else:
        raise AssertionError(f'unknown test mutation: {mutation}')


@pytest.mark.parametrize('mutation,source_field', [
    ('owner', 'owner'),
    ('missing_operation', 'contents'),
    ('network_nonce', 'contents'),
])
def test_compilable_session_state_drift_stops_before_model_or_proof_artifacts(tmp_path, mutation, source_field):
    bundle, env, plan = inputs()
    state_environment_drift(env, mutation)
    compiled = compile_semantic_action_plan(plan, env)
    assert compiled['compiled_protocol']['dsl_validation']['passed']
    if mutation == 'network_nonce':
        # Every honest witness marker may retain nonce even though neither
        # concrete state instance contains it. That is the bug this case catches.
        transitions = {row['id']: row for row in compiled['protocol_dsl']['transitions']}
        for instance in (transitions['Request']['post_state'], transitions['AcceptReceipt']['pre_state']):
            assert instance['arguments'] == [
                {'kind': 'public_constant', 'value': 'operation', 'type': 'message'}]

    result = run_semantic_action_pipeline(run_id=mutation, layer1_output=bundle,
        requirement_environment=env, semantic_action_plan=plan,
        config=SemanticActionPipelineConfig(tamarin='missing-test-only-prover', artifact_dir=tmp_path))

    assert result['status'] == 'layer1_output_rejected', result.get('diagnostic')
    alignment = result['layer1_output_alignment']
    assert alignment['has_definite_conflicts']
    assert field(alignment, 'pending_state', source_field)['status'] == 'mismatch'
    assert not result['accepted'] and not result['semantic_fidelity_passed']
    assert not (tmp_path / mutation / 'model.spthy').exists()
    assert not result.get('proofs')
    assert json.loads((tmp_path / mutation / 'result.json').read_text(encoding='utf-8')) == result


@pytest.mark.parametrize('mutation', ['owner', 'missing_operation', 'network_nonce'])
def test_imported_state_environment_is_rejected_before_action_generation(mutation):
    bundle, env, _ = inputs()
    state_environment_drift(env, mutation)
    host = SimpleNamespace(_model_call_context=SimpleNamespace(),
        _build_workflow_retrieval=lambda *args, **kwargs: {})
    job = SimpleNamespace(result={}, layer1_output=bundle,
        natural_language=bundle['source_documents'][0]['text'], requirement_environment=env,
        requirement_checkpoint=None, executable_operator_mode=False, signature_goal=None,
        signature_goal_mode=False, excluded_family_ids=[])
    ports = SimpleNamespace(SemanticActionError=SemanticActionError,
        validate_requirement_environment=validate_requirement_environment)

    with pytest.raises(SemanticActionError) as error:
        prepare_requirements(host, job, 'session-state-preflight', threading.Event(), _ports=ports)

    assert error.value.code == 'layer1.output_mismatch'


def test_missing_state_lifecycle_cannot_be_replaced_with_a_network_nonce(tmp_path):
    bundle, env, plan = inputs()
    env['messages'][1]['fields'].append('nonce')
    for step in plan['steps']:
        step['operations'] = [op for op in step['operations']
                              if op['kind'] not in {'create_state', 'consume_state'}]
    # Removing only consume would already fail the linear-resource compiler.
    # Omitting both endpoints keeps an otherwise valid, unused declaration and
    # exposes the missing source-required consume at the source/action boundary.
    compiled = compile_semantic_action_plan(plan, env)
    assert compiled['compiled_protocol']['dsl_validation']['passed']
    assert all(row['pre_state'] is None and row['post_state'] is None
               for row in compiled['protocol_dsl']['transitions'])

    result = run_semantic_action_pipeline(run_id='missing-state-actions', layer1_output=bundle,
        requirement_environment=env, semantic_action_plan=plan,
        config=SemanticActionPipelineConfig(tamarin='missing-test-only-prover', artifact_dir=tmp_path))

    assert result['status'] == 'semantic_action_rejected', result.get('diagnostic')
    alignment = result['layer1_output_alignment']
    assert alignment['has_definite_conflicts']
    assert field(alignment, 'pending_access', 'access')['status'] == 'mismatch'
    assert not result['accepted'] and not result['semantic_fidelity_passed']
    assert not (tmp_path / 'missing-state-actions' / 'model.spthy').exists()
    assert not result.get('proofs')
    assert json.loads((tmp_path / 'missing-state-actions/result.json').read_text(encoding='utf-8')) == result


def test_valid_session_state_reaches_the_prover_boundary_without_fidelity_certification(tmp_path):
    bundle, env, plan = inputs()
    result = run_semantic_action_pipeline(run_id='valid-session-state', layer1_output=bundle,
        requirement_environment=env, semantic_action_plan=plan,
        config=SemanticActionPipelineConfig(tamarin='missing-test-only-prover', artifact_dir=tmp_path))

    assert result['status'] == 'tool_unavailable', result.get('diagnostic')
    assert result['layer1_output_alignment']['status'] == 'needs_review'
    assert not result['layer1_output_alignment']['has_definite_conflicts']
    assert not result['accepted'] and not result['semantic_fidelity_passed']
    assert not result['layer1_compiler_lineage']['semantic_fidelity_passed']
    assert json.loads((tmp_path / 'valid-session-state/result.json').read_text(encoding='utf-8')) == result
