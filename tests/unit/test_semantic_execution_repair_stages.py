"""Standalone stage checks: public fixtures, no provider or prover network calls."""
from copy import deepcopy
from types import SimpleNamespace
import threading

from sylph_tr.benchmark import server as api
from sylph_tr.benchmark.semantic_execution_global_repair import run_global_repair
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, validate_requirement_environment
from unit.test_semantic_action_plan import base_environment, base_plan


def test_terminal_completion_revalidates_and_returns_current_candidate():
    environment = validate_requirement_environment(base_environment())
    original = base_plan()
    for step in original['steps']:
        step['operations'] = [op for op in step['operations'] if op['kind'] != 'terminate']
    proposed = deepcopy(original)
    proposed['steps'][-1]['operations'].append({'kind': 'terminate'})
    diagnostic = {'code': 'lifecycle.no_terminal_transition', 'path': 'steps', 'message': 'missing terminal'}
    requests, evaluations, checkpoints, attempts = [], [], [], []
    def generate(**kwargs):
        requests.append(kwargs)
        return proposed
    def evaluate(plan, current_environment, current_composition):
        evaluations.append((deepcopy(plan), current_environment, current_composition))
        compile_semantic_action_plan(plan, current_environment.normalized)
        return {'status': 'semantic_fidelity_required', 'accepted': False}
    host = SimpleNamespace(_call_generation_chat=generate, _model_call_context=SimpleNamespace(),
        _model_ledger_snapshot=lambda _: {}, _update_workflow_job=lambda *a, **k: checkpoints.append(k),
        _build_workflow_retrieval=lambda *a, **k: {}, _workflow_prompt_guidance=lambda *a: {})
    job = SimpleNamespace(result={}, task_mode='synthesize_new', natural_language='Authenticate Alice to Bob.', excluded_family_ids=[],
        model='fixture', model_timeout_seconds=10)
    composition = {'status': 'not_requested'}
    result = run_global_repair(host, action_diagnostic=diagnostic, action_retrieval={},
        atomic_only_retrieval=False, cancel_event=threading.Event(), environment=environment,
        evaluate=evaluate, global_repair_attempts=attempts, global_repair_fingerprints=set(),
        job=job, operator_composition=composition, operator_repair_decision=None,
        plan=original, public_environment={},
        repair_deterministic_lifecycle_failures=lambda plan, result, env: (plan, result),
        repair_policy=SimpleNamespace(begin=lambda **k: None, finish=lambda **k: None),
        result={'status': 'semantic_action_rejected', 'accepted': False, 'diagnostic': diagnostic},
        workflow_id='fixture', _ports=api._runtime_semantic_execution_dependencies())
    assert len(requests) == len(evaluations) == len(attempts) == 1
    assert evaluations[0] == (proposed, environment, composition)
    assert result.plan == proposed
    assert result.result['accepted'] is False
    assert result.action_diagnostic is None
    assert checkpoints[-1]['semantic_action_checkpoint']['semantic_action_plan'] == proposed
    assert all(op['kind'] != 'terminate' for step in original['steps'] for op in step['operations'])
