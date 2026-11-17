"""Unbound per-session obligations stop the native pipeline before proofs."""
import json

import pytest
from sylph_tr.runtime.workflow.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline
from unit.test_native_session_witness import with_goal
from unit.test_session_witness_binding import unbound_step


@pytest.mark.parametrize('position', [1, 3])
def test_unbound_witness_is_rejected_before_model_file_or_proof_queue(tmp_path, position):
    env, plan = unbound_step(position)
    result = run_semantic_action_pipeline(run_id='unbound-session', requirement_environment=with_goal(env),
        semantic_action_plan=plan, config=SemanticActionPipelineConfig(
            tamarin='unavailable-test-prover', artifact_dir=tmp_path))
    assert result['status'] == 'semantic_action_rejected'
    assert result['diagnostic']['code'] == 'projection.execution_witness'
    assert 'UnrelatedReport' in result['diagnostic']['message']
    assert not result['accepted'] and not result['semantic_fidelity_passed']
    assert not result.get('proofs') and not (tmp_path/'unbound-session'/'model.spthy').exists()
    assert json.loads((tmp_path/'unbound-session'/'result.json').read_text(encoding='utf-8')) == result
