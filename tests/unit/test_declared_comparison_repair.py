"""Actual current-v3 source, compiler, independent target checks and workflow.

Ordinary tests use the repository's explicitly synthetic kernel transport.
No source confirmation, protocol security or cross-session theorem is granted.
"""
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import json
import threading
import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.requirements.semantic_action_environment import validate_canonical_requirement_environment
from sylph_tr.generation.planning.source_atomic_plan import propose_source_atomic_plan
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
from sylph_tr.generation.repair import semantic_repair_contract as repair
from sylph_tr.generation.repair.comparison_repair import discover_declared_comparison
from sylph_tr.verification.canonical_source_obligations import check_source_obligations
from sylph_tr.verification.canonical_kernel_bridge import lower_candidate

ROOT = Path(__file__).resolve().parents[2]


def fixture():
    request = json.loads((ROOT/'examples/lora-v7/request.json').read_text(encoding='utf-8'))
    raw = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'], source_text=request['source_text'])['requirement_environment']
    raw['source_semantics']['task_mode'] = 'model_existing'
    env = validate_canonical_requirement_environment(raw, source_text=request['source_text'])
    plan = propose_source_atomic_plan(env)
    for step in plan['steps']:
        step['operations'] = [o for o in step['operations'] if o['kind'] != 'compare_bound_field']
    job = SimpleNamespace(workflow_id='guard-research', natural_language=request['source_text'],
        task_mode=raw['source_semantics']['task_mode'], fixed_semantic_action_plan=None, document_contract=None)
    host = dict(task_id='guard-research', natural_language=job.natural_language,
        task_mode=job.task_mode, document_contract=None, requirement_environment=deepcopy(raw))
    diagnostic = repair._parent_diagnostic(plan, env)
    parameters = discover_declared_comparison(plan, env, diagnostic)
    assert parameters is not None
    return plan, env, job, host, parameters


def apply(parent, env, job, host, parameters):
    return repair.apply_semantic_repair_template(parent, env, template_id=repair.COMPARE,
        parameters=parameters, job=job, host_contract=host)


def test_declared_comparison_restores_actual_guard_without_changing_contract():
    parent, env, job, host, parameters = fixture()
    frozen = deepcopy(env.normalized)
    with pytest.raises(SemanticActionError, match='comparison_not_on_acceptance_path'):
        compile_semantic_action_plan(parent, env)
    result = apply(parent, env, job, host, parameters)
    projection = compile_semantic_action_plan(result['plan'], env)
    check_source_obligations(projection, env.normalized, result['plan'])
    lower_candidate(env.normalized, result['plan'], projection=projection)
    rule = next(u for u in projection['compiled_protocol']['codegen_units'] if u['name'] == 'Step_BobAcceptAtomic')
    assert any(a['name'] == 'Eq' and len(a['arguments']) == 2 and
               'auth_transcript' in str(a['arguments']) and 'verify(' not in str(a['arguments']) for a in rule['actions'])
    report = result['repair_contract_check']
    assert report['repair_levels']['full_elaboration_succeeded']
    assert report['requires_complete_reverification'] and not report['accepted']
    assert env.normalized == frozen and host['requirement_environment'] == frozen
    assert report['proof_authority'] == 'none'


def test_same_missing_comparison_is_preserved_when_source_never_declared_it():
    parent, env, job, host, parameters = fixture()
    raw = deepcopy(env.normalized)
    raw['source_semantics']['behavior_constraints'] = [r for r in raw['source_semantics']['behavior_constraints'] if r['kind'] != 'compare']
    for group in raw['source_semantics']['atomic_groups']:
        group['operations'] = [o for o in group['operations'] if o['kind'] != 'compare_bound_field']
    env2 = validate_canonical_requirement_environment(raw, source_text=job.natural_language)
    projection = compile_semantic_action_plan(parent, env2)
    check_source_obligations(projection, env2.normalized, parent)
    host['requirement_environment'] = raw
    with pytest.raises(repair.SemanticRepairContractError, match='well-formed model'):
        apply(parent, env2, job, host, parameters)
    assert not any(o['kind'] == 'compare_bound_field' for s in parent['steps'] for o in s['operations'])
    # This is a structured-contract control, not a claim that the unchanged
    # English source entails the deliberately altered comparison-free contract.


@pytest.mark.parametrize('change', ['swap_operands','remove_event','change_key','move_guard','add_restriction'])
def test_actual_delta_rejects_out_of_scope_mutations(change):
    parent, env, job, host, parameters = fixture()
    child = apply(parent, env, job, host, parameters)['plan']
    ops = child['steps'][-1]['operations']; index = parameters['operation_index']
    if change == 'swap_operands': ops[index]['left_ref'], ops[index]['right_ref'] = ops[index]['right_ref'], ops[index]['left_ref']
    elif change == 'remove_event': ops.pop(index+1)
    elif change == 'change_key': next(o for o in ops if o['kind']=='verify_registered_signature')['key_ref'] = 'UnknownKey'
    elif change == 'move_guard': ops.append(ops.pop(index))
    else: child['restrictions'] = ['HideAttack']
    with pytest.raises(repair.SemanticRepairContractError):
        repair.check_semantic_repair(parent, child, env, template_id=repair.COMPARE,
            parameters=parameters, job=job, host_contract=host)


def test_checker_does_not_call_proposal_constructor(monkeypatch):
    from sylph_tr.generation.repair import comparison_repair
    parent, env, job, host, parameters = fixture()
    child = apply(parent, env, job, host, parameters)['plan']
    monkeypatch.setattr(comparison_repair, 'propose_comparison', lambda *_: pytest.fail('checker called proposer'))
    report = repair.check_semantic_repair(parent, child, env, template_id=repair.COMPARE,
        parameters=parameters, job=job, host_contract=host)
    assert report['checked'] and report['invalidated_evidence']


def test_workflow_reenters_full_evaluator_and_cannot_inherit_acceptance():
    from sylph_tr.runtime.workflow.stages.semantic_execution_deterministic import repair_lifecycle, DeterministicRepairState
    parent, env, job, host, parameters = fixture()
    evaluated, attempts = [], []
    def evaluate(plan):
        projection = compile_semantic_action_plan(plan, env)
        check_source_obligations(projection, env.normalized, plan)
        evaluated.append(plan)
        return {'status': 'semantic_fidelity_required', 'accepted': False}
    ports = SimpleNamespace(SemanticActionError=SemanticActionError, canonical_sha256=canonical_sha256,
        _make_semantic_action_checkpoint=lambda *a, **k: {})
    child, result = repair_lifecycle(SimpleNamespace(_update_workflow_job=lambda *a, **k: None), job, job.workflow_id,
        parent, {'status': 'semantic_action_rejected', 'diagnostic': repair._parent_diagnostic(parent, env), 'accepted': False},
        environment=env, cancel_event=threading.Event(), repair_attempts=attempts, state=DeterministicRepairState(1),
        evaluate=evaluate, _ports=ports, host_contract=host)
    assert evaluated == [child] and not result['accepted'] and len(attempts) == 1
    assert attempts[0]['operation'] == repair.COMPARE


@pytest.mark.parametrize('mode', ['cancelled','timeout','tool_error'])
def test_kernel_failure_cannot_qualify_a_correction(monkeypatch, mode):
    from sylph_tr.verification import comparison_repair_proof as proof
    from sylph_tr.verification.lean_kernel_client import LeanKernelError
    parent, env, job, host, parameters = fixture()
    def fail(*a, **kw):
        raise LeanKernelError('controlled failure', status=mode)
    monkeypatch.setattr(proof, 'check_comparison_footprint', fail)
    with pytest.raises(repair.SemanticRepairContractError, match='repair.kernel_'+mode):
        apply(parent, env, job, host, parameters)


def test_changed_candidate_or_workflow_invalidates_proposal():
    parent, env, job, host, parameters = fixture()
    result = apply(parent, env, job, host, parameters)
    old = result['proposal']
    job.workflow_id = 'different-workflow'
    with pytest.raises(repair.SemanticRepairContractError, match='stale_or_forged'):
        repair.check_semantic_repair(parent, result['plan'], env, template_id=repair.COMPARE,
            parameters=parameters, job=job, host_contract=host, proposal=old)


@pytest.mark.real_lean
def test_real_closed_footprint_and_unsafe_negative(tmp_path):
    from sylph_tr.verification.comparison_repair_proof import render_certificate
    from sylph_tr.verification.lean_kernel_client import render_probe_source
    from sylph_tr.verification.canonical_kernel_bridge import discover_canonical_kernel
    parent, env, job, host, parameters = fixture()
    result = apply(parent, env, job, host, parameters)
    report = result['repair_contract_check']
    assert report['kernel_check']['authority'] == 'lean_process'
    assert report['kernel_check']['execution']['kernel_process_calls'] == 1
    numeric = report['witness']['numeric']
    declarations, expression = render_certificate(numeric)
    (tmp_path/'ActualComparison.lean').write_text(render_probe_source(declarations,expression), encoding='utf-8')
    # Recomputed metadata cannot make changed original bytes fit the theorem.
    corrupted = deepcopy(numeric)
    corrupted['after'][0]['header'].append(255)
    declarations, expression = render_certificate(corrupted)
    (tmp_path/'CorruptedComparison.lean').write_text(render_probe_source(declarations,expression), encoding='utf-8')
    from sylph_tr.verification.lean_kernel_client import LeanKernelError
    with pytest.raises(LeanKernelError, match='Lean probe failed') as error:
        discover_canonical_kernel().evaluate_bool_checked(declarations, expression)
    assert error.value.status == 'abnormal_exit'
    assert 'actualComparisonFootprint' in str(error.value) or 'decide' in str(error.value)
