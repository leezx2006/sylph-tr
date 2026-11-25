"""Stage-matched controls using production elaboration, correction and checking.

No model call, confirmation, reviewer or alternative acceptance implementation.
"""
from __future__ import annotations

from copy import deepcopy
from dataclasses import replace
from types import SimpleNamespace

from sylph_tr.hashing import canonical_sha256
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.requirements.semantic_action_environment import validate_canonical_requirement_environment
from sylph_tr.verification.canonical_kernel_bridge import lower_candidate, discover_canonical_kernel
from .competition_readiness import _observe
from .experiment_store import write_json


def environment_for(request):
    raw = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],
        source_text=request['source_text'])['requirement_environment']
    return validate_canonical_requirement_environment(raw, source_text=request['source_text'])


def repair_control(trial, request):
    from sylph_tr.generation.repair.semantic_repair_authority import apply_registered_semantic_repair
    from sylph_tr.generation.repair.semantic_repair_contract import TRANSCRIPT
    env = environment_for(request)
    frozen = canonical_sha256(env.normalized)
    plan = deepcopy(request['semantic_action_plan'])
    if trial['expected']['input'] == 'transcript-omission':
        plan['steps'][1]['operations'][1]['components'] = ['alice_id', 'bob_id']
    parent = deepcopy(plan)
    report = {'parent_plan': parent, 'repair_attempts': 0, 'repair': None,
              'frozen_environment_sha256': frozen, 'candidate_count': 1}
    try:
        projection = compile_semantic_action_plan(plan, env)
    except ValueError as error:
        if getattr(error, 'code', None) != 'requirement.transcript_component_mismatch':
            raise
        report['parent_diagnostic'] = error.code
        if trial['arm'] == 'off':
            return {**report, 'outcome': 'rejected', 'expectation_met': trial['expected']['status'] == 'rejected'}
        job = SimpleNamespace(workflow_id=trial['trial_id'], natural_language=request['source_text'],
            task_mode='synthesize_new', fixed_semantic_action_plan=None, document_contract=None)
        host = {'task_id': job.workflow_id, 'natural_language': job.natural_language,
            'requirement_environment': deepcopy(env.normalized), 'task_mode': job.task_mode, 'document_contract': None}
        correction = apply_registered_semantic_repair(plan, env, template_id=TRANSCRIPT,
            parameters={'step_id': 'AliceResponse', 'operation_index': 1}, job=job, host_contract=host)
        plan = correction['plan']
        report.update(repair_attempts=1, repair=correction, candidate_count=2)
        projection = compile_semantic_action_plan(plan, env)
    lowered = lower_candidate(env.normalized, plan, projection=projection)
    if canonical_sha256(env.normalized) != frozen:
        raise ValueError('experiment.repair_changed_requirement')
    return {**report, 'child_plan': plan, 'environment': env.normalized,
            'projection': projection, 'independent_check_binding': lowered['binding'],
            'outcome': 'passed', 'expectation_met': trial['expected']['status'] == 'passed',
            'evidence_reused': False, 'confirmation_authority': 'none_public_local_harness'}


def certificate_control(trial, request, *, cancelled, remaining_seconds):
    from sylph_tr.generation.online_constraint_engine import ProofBackedConstraintEngine
    from sylph_tr.verification.lean_kernel_client import _lean_state
    env = environment_for(request)
    projection = compile_semantic_action_plan(request['semantic_action_plan'], env)
    lowered = lower_candidate(env.normalized, request['semantic_action_plan'], projection=projection)
    state = lowered['state']
    original = state
    kind = trial['expected']['input']
    if kind != 'valid':
        index = next(i for i, rule in enumerate(state.sealed_rules) if rule.binders)
        rule = replace(state.sealed_rules[index], binders=())
        if kind == 'sealed-unbound':
            state = replace(state, sealed_rules=state.sealed_rules[:index]+(rule,)+state.sealed_rules[index+1:])
        else:
            # A malformed draft remains open. It must not be called impossible.
            state = replace(state, sealed_rules=state.sealed_rules[:index], draft_rule=rule,
                            holes=1, completed=False)
    kernel = discover_canonical_kernel()
    search = {'disposition': 'not_applied', 'branch_prunable': False,
              'kernel_process_calls': 0, 'proof_authority': 'none'}
    if trial['arm'] == 'on':
        search = ProofBackedConstraintEngine(kernel).check_candidate_states([state],
            contract_sha256=canonical_sha256(env.normalized), branch_id=trial['trial_id'],
            cancelled=cancelled, remaining_seconds=remaining_seconds)
        if search['disposition'] == 'stop':
            return {'outcome': search['stop_reason'], 'expectation_met': False, 'search': search}
    # Identical independent final static measurement in both arms, including a
    # pruned branch. It never becomes protocol verification or final acceptance.
    final = kernel.evaluate_bool_checked('def probeState : PartialTheory := '+_lean_state(state),
        'staticGoodB probeState.materialize', cancelled=cancelled, timeout_seconds=remaining_seconds())
    good = final['value']
    return {'outcome': 'static_good' if good else 'static_rejected',
        'expectation_met': type(good) is bool and good == trial['expected']['static_good']
            and search['branch_prunable'] == trial['expected']['pruned'],
        'original_compiler_state': original.to_data(), 'actual_test_state': state.to_data(),
        'mutation': kind, 'projection': projection, 'lowering_binding': lowered['binding'],
        'search': search, 'independent_final_static': final,
        'candidate_count': 1, 'full_static_checks': 1,
        'kernel_process_calls': search['kernel_process_calls']+final['execution']['kernel_process_calls'],
        'scope': 'actual lowered candidate with explicitly perturbed committed/draft static prefix; not a protocol attack',
        'speedup_claimed': False}


def execute_mechanism(trial, plan, output, *, cancelled, remaining_seconds):
    entry = plan['inputs'][trial['case_id']]
    request = entry['request']
    write_json(output/'request.json', request)
    if trial['mechanism'] == 'canonical':
        observed = _observe(entry['declaration'], request)
        return {'outcome': observed[trial['expected']['layer']]['status'],
                'expectation_met': observed['offline_expectation_met'], 'stages': observed,
                'candidate_count': int('projection' in observed)}
    if trial['mechanism'] == 'transcript-repair':
        return repair_control(trial, request)
    if trial['mechanism'] == 'certificate-search':
        return certificate_control(trial, request, cancelled=cancelled, remaining_seconds=remaining_seconds)
    raise ValueError('experiment.unknown_mechanism')
