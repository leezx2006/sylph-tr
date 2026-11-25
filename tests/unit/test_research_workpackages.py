"""Actual public v3 compiler/checker/repair controls; no model dispatch.

The ordinary kernel transport is explicitly synthetic. Real proof compilation
is performed separately by the registered formal profile and study --lean.
"""
from copy import deepcopy
from types import SimpleNamespace
import threading
import pytest

from unit.test_declared_comparison_repair import fixture
from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.planning.source_atomic_plan import propose_source_atomic_plan
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
from sylph_tr.generation.repair import semantic_repair_contract as repair
from sylph_tr.generation.repair.comparison_repair import discover_declared_comparison
from sylph_tr.evaluation.semantic_repair_study import repair_parent
from sylph_tr.evaluation.compiler_v4_cases import target_variant
from sylph_tr.verification.canonical_source_obligations import check_source_obligations, BridgeRejected
from sylph_tr.verification.canonical_kernel_bridge import lower_candidate, check_canonical_kernel, verify_report_binding


def inputs():
    _, env, job, host, _ = fixture()
    plan = propose_source_atomic_plan(env)
    return plan, env, job, host


@pytest.mark.parametrize('variant', ['unchanged','whitespace','premise_order','private_binder_alpha'])
def test_public_atomic_legitimate_representation_reaches_actual_kernel(variant):
    plan,env,_,_=inputs()
    compiled=compile_semantic_action_plan(plan,env)
    candidate,_=target_variant(compiled,env.normalized,variant,accept_rule_name='Step_BobAcceptAtomic')
    check_source_obligations(candidate,env.normalized,plan)
    result=check_canonical_kernel(candidate,env.normalized,plan)
    assert result['passed'] and result['kernel_authority']=='test_double'
    assert verify_report_binding(result,candidate,env.normalized,plan)


@pytest.mark.parametrize('variant,code',[
    ('wrong_key_identity','source.event_compilation'),
    ('state_duplicated','source.event_compilation'),
    ('verification_removed','source.event_compilation'),
    ('event_arguments_swapped','source.fact_inventory'),
    ('goal_weakened','property.formula'),
    ('extra_restriction','model.restriction')])
def test_minimal_deviations_reach_the_declared_independent_assertion(variant,code):
    plan,env,_,_=inputs()
    compiled=compile_semantic_action_plan(plan,env)
    candidate,_=target_variant(compiled,env.normalized,variant,accept_rule_name='Step_BobAcceptAtomic')
    with pytest.raises(BridgeRejected) as error:
        check_source_obligations(candidate,env.normalized,plan)
    assert error.value.code==code and not error.value.unsupported


def test_two_actual_repairs_remain_bound_to_each_parent_and_recheck_target():
    plan,env,job,host=inputs()
    parent=repair_parent(plan,'missing_transcript_and_comparison')
    before=deepcopy(parent),deepcopy(env.normalized)
    diagnostic=repair._parent_diagnostic(parent,env)
    assert diagnostic['code']=='requirement.transcript_component_mismatch'
    first=repair.apply_semantic_repair_template(parent,env,template_id=repair.TRANSCRIPT,
        parameters={'step_id':'AliceResponseAtomic','operation_index':1},job=job,host_contract=host)
    report=first['repair_contract_check']
    assert report['checked'] and not report['repair_levels']['full_elaboration_succeeded']
    assert report['elaboration_diagnostic']['code']=='requirement_plan.comparison_not_on_acceptance_path'
    parameters=discover_declared_comparison(first['plan'],env,report['elaboration_diagnostic'])
    second=repair.apply_semantic_repair_template(first['plan'],env,template_id=repair.COMPARE,
        parameters=parameters,job=job,host_contract=host)
    second_report=second['repair_contract_check']
    assert second_report['binding']['parent_plan_sha256']==report['binding']['candidate_plan_sha256']
    assert second_report['repair_levels']['full_elaboration_succeeded']
    # The authorized template inserts immediately before Commit. The original
    # planner puts this comparison before verification; neither is a byte oracle.
    expected=deepcopy(first['plan'])
    expected['steps'][-1]['operations'].insert(parameters['operation_index'],
        next(o for o in plan['steps'][-1]['operations'] if o['kind']=='compare_bound_field'))
    assert second['plan']==expected
    for r in (report,second_report):
        assert not r['accepted'] and r['proof_authority']=='none'
        assert r['requires_complete_reverification'] and 'security_proof' in r['invalidated_evidence']
    with pytest.raises(repair.SemanticRepairContractError):
        repair.check_semantic_repair(first['plan'],second['plan'],env,template_id=repair.COMPARE,
            parameters=parameters,job=job,host_contract=host,proposal=first['proposal'])
    regressed=deepcopy(second['plan'])
    regressed['steps'][1]['operations'][1]['components'].pop()
    with pytest.raises(repair.SemanticRepairContractError,match='footprint'):
        repair.check_semantic_repair(first['plan'],regressed,env,template_id=repair.COMPARE,
            parameters=parameters,job=job,host_contract=host)
    compiled=compile_semantic_action_plan(second['plan'],env)
    check_source_obligations(compiled,env.normalized,second['plan'])
    lower_candidate(env.normalized,second['plan'],projection=compiled)
    assert before==(parent,env.normalized)


@pytest.mark.parametrize('limit,expected',[(1,'semantic_action_rejected'),(2,'semantic_fidelity_required')])
def test_current_workflow_composes_repairs_without_budget_or_acceptance_bypass(limit,expected):
    from sylph_tr.runtime.workflow.stages.semantic_execution_deterministic import repair_lifecycle, DeterministicRepairState
    from sylph_tr.generation.repair import semantic_action_repairs as operations
    plan,env,job,host_contract=inputs()
    parent=repair_parent(plan,'missing_transcript_and_comparison')
    calls,attempts=[],[]
    def evaluate(candidate):
        calls.append(canonical_sha256(candidate))
        try:
            compiled=compile_semantic_action_plan(candidate,env)
            check_source_obligations(compiled,env.normalized,candidate)
            lower_candidate(env.normalized,candidate,projection=compiled)
            return {'status':'semantic_fidelity_required','accepted':False}
        except SemanticActionError as error:
            return {'status':'semantic_action_rejected','diagnostic':error.to_data(),'accepted':False}
    ports=SimpleNamespace(SemanticActionError=SemanticActionError,canonical_sha256=canonical_sha256,
        _make_semantic_action_checkpoint=lambda *a,**k:{},**{name:getattr(operations,name) for name in (
        'apply_terminal_state_output_repair','split_same_transition_linear_state_repair',
        'relocate_secret_events_after_confirmation_repair','reorder_local_value_producers_repair',
        'enforce_requirement_transcript_components_repair')})
    state=DeterministicRepairState(limit)
    child,result=repair_lifecycle(SimpleNamespace(_update_workflow_job=lambda *a,**k:None),job,job.workflow_id,
        parent,evaluate(parent),environment=env,cancel_event=threading.Event(),repair_attempts=attempts,
        state=state,evaluate=evaluate,_ports=ports,host_contract=host_contract)
    assert result['status']==expected and not result['accepted']
    assert state.count==limit and len(set(calls))==limit+1
    if limit==2:
        assert child['steps'][1]==plan['steps'][1]
        ops=child['steps'][-1]['operations']
        assert ops[next(i for i,o in enumerate(ops) if o['kind']=='emit_commit')-1]['kind']=='compare_bound_field'


def test_actual_export_requires_transcript_theorems_for_every_build():
    from sylph_tr.verification.source_stateful_v6 import prepare,render
    plan,env,_,_=inputs()
    value=prepare(env.normalized,plan,compile_semantic_action_plan(plan,env))
    source=render(value)
    builds=[(i,j) for i,p in enumerate(value['programs']) for j,o in enumerate(p['operations'])
            if o['kind']=='core' and o['operation']['kind']=='build']
    assert len(builds)==2
    for i,j in builds:
        for name in ('actualTranscriptOperation','actualTranscriptEvaluation','actualTranscriptBinding','actualTranscriptInvalidation'):
            assert 'theorem '+name+str(i)+'_'+str(j) in source
            assert '#print axioms '+name+str(i)+'_'+str(j) in source
    assert 'actualOperationalExecutability' in source
    # This current-v3 draft differs from the older closed authentication pilot.
    # A local transcript theorem cannot silently remove its actual profile gap.
    assert value['authentication_profiles'][0]['reason']=='authentication_commit_binding_profile_not_supported'
    assert not value['authentication_profiles'][0]['eligible']
    assert 'actualSourceInjectiveAgreement0' not in source
    assert 'SourceRepairV13.lean' in str(value['binding'])


@pytest.mark.real_lean
def test_new_local_repair_library_does_not_break_actual_atomic_kernel_probe():
    # The canonical runtime inlines V4 declarations after importing the root
    # library. Importing the V6 repair theory into that root duplicates them.
    # A synthetic transport cannot detect the resulting Lean declaration error.
    plan,env,_,_=inputs()
    compiled=compile_semantic_action_plan(plan,env)
    report=check_canonical_kernel(compiled,env.normalized,plan)
    assert report['status']=='passed' and report['passed'],report['diagnostics']
    assert report['kernel_authority']=='lean_kernel'
    assert report['kernel_execution']['execution']['kernel_process_calls']==1
    assert verify_report_binding(report,compiled,env.normalized,plan)
    assert not report['protocol_security_proved'] and not report['full_refinement_proved']
