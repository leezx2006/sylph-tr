from copy import deepcopy
import threading
from unittest.mock import patch
import pytest
from unit.test_semantic_action_plan import base_environment, base_plan
from current_requirements import current_import_fixture
from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, SemanticActionError


@pytest.mark.parametrize('delete_commit', [False, True])
def test_missing_terminal_is_repaired_but_cannot_delete_existing_behavior(tmp_path, delete_commit):
    # Generic compiler orchestration, not the archived bounded-v1 profile.
    # Source-bound import semantics are explicit for this current fixture.
    env, correct = base_environment(), base_plan()
    env = current_import_fixture(env, 'Design a signed challenge handshake.')
    bad = deepcopy(correct)
    for step in bad['steps']:
        step['operations'] = [op for op in step['operations'] if op['kind'] != 'terminate']
    replacement = deepcopy(correct)
    if delete_commit:
        for step in replacement['steps']:
            step['operations'] = [op for op in step['operations'] if op['kind'] != 'emit_commit']
    responses, sent, evaluated = [bad, replacement], [], []
    runtime = _runtime(tmp_path)
    runtime.trusted_public_rag_catalog = []
    def model(**kwargs):
        sent.append(kwargs)
        return responses.pop(0)
    def evaluate(**kwargs):
        evaluated.append(deepcopy(kwargs['semantic_action_plan']))
        try:
            compile_semantic_action_plan(kwargs['semantic_action_plan'], kwargs['requirement_environment'])
        except SemanticActionError as exc:
            return {'status': 'semantic_action_rejected', 'accepted': False, 'diagnostic': exc.to_data()}
        return {'status': 'semantic_fidelity_required', 'accepted': False, 'semantic_fidelity_passed': False,
                'executability_proved': True, 'security_goal_proved': True, 'proofs': []}
    try:
        with patch.object(runtime, '_require_capability'), patch.object(runtime._task_executor, 'submit'):
            job = runtime.start_semantic_action_workflow({'natural_language': 'Design a signed challenge handshake.',
                'requirement_environment': env, 'executable_operator_mode': False, 'text_rag_enabled': True})
        with patch.object(runtime, '_call_generation_chat', side_effect=model), patch(
                'sylph_tr.benchmark.server.run_semantic_action_pipeline', side_effect=evaluate):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        done = runtime.get_generation_workflow(job.workflow_id)
        assert len(sent) == 2, (done.error, done.result)
        assert done.result['accepted'] is False
        if delete_commit:
            assert evaluated == [bad]
            assert done.result['semantic_action_global_repairs'][-1]['status'] == 'terminal_completion_changed_existing_behavior'
        else:
            assert evaluated == [bad, correct]
            assert done.state == 'awaiting_fidelity'
    finally:
        runtime.close()
