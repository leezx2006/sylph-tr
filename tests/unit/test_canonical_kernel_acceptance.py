"""Acceptance integration around real compiler artifacts; synthetic transports only."""
from copy import deepcopy

import pytest

from kernel_double import SyntheticKernel
from current_requirements import current_import_fixture
from unit.test_semantic_action_plan import base_environment, base_plan
from unit.test_canonical_strict_authority import strict_unit_fixture
from sylph_tr.acceptance.strict_verdict import evaluate_strict_verdict
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.workflow import semantic_action_pipeline as pipeline


@pytest.mark.parametrize('mutation', ['missing', 'version', 'state', 'obligation', 'probe', 'static_flag', 'reflection_flag', 'checker', 'downgrade'])
def test_authenticated_result_cannot_reuse_missing_or_mutated_kernel_evidence(tmp_path, mutation):
    _, result, context = strict_unit_fixture(tmp_path)
    assert evaluate_strict_verdict(result, **context)['accepted']
    report = result['canonical_kernel_check']
    if mutation == 'missing':
        result.pop('canonical_kernel_check')
    elif mutation == 'version':
        report['schema_version'] = 'sylph-tr.canonical-kernel-check/unknown'
    elif mutation == 'state':
        report['direct_state']['open_obligations'] = ['unclosed']
    elif mutation == 'obligation':
        report['witness']['source_obligations'].pop()
        report['binding']['witness_sha256'] = canonical_sha256(report['witness'])
    elif mutation == 'probe':
        report['kernel_execution']['probe_sha256'] = '0' * 64
    elif mutation == 'static_flag':
        report['static_kernel']['checked'] = False
    elif mutation == 'reflection_flag':
        report['formal_reflection']['passed'] = False
    elif mutation == 'checker':
        report['binding']['checker_sha256'] = '1' * 64
    else:
        report.update(status='unsupported', passed=False)
    result['canonical_kernel_check_sha256'] = canonical_sha256(report)
    result['result_sha256'] = canonical_sha256({k: v for k, v in result.items() if k != 'result_sha256'})
    verdict = evaluate_strict_verdict(result, **context)
    assert not verdict['accepted']
    assert 'kernel' in verdict['reason'], verdict
    assert context['queue'].validate_evidence(result['proof_queue']), 'the failure is kernel evidence, not the unchanged proof fixture'


def test_failed_kernel_gate_stops_before_any_proof_dispatch(tmp_path, monkeypatch):
    class RejectingKernel(SyntheticKernel):
        def evaluate_bool_checked(self, *args, **kwargs):
            result = super().evaluate_bool_checked(*args, **kwargs)
            result['value'] = False
            return result

    def forbidden(*args, **kwargs):
        raise AssertionError('the rejected actual candidate must not reach Tamarin or a proof queue')

    monkeypatch.setattr(pipeline, 'resolve_tamarin_binary', forbidden)
    monkeypatch.setattr(pipeline, 'seal_compiled_protocol_rules', forbidden)
    monkeypatch.setattr(pipeline, 'ResumableProofQueue', forbidden)
    environment = current_import_fixture(base_environment(), 'signed authentication requirement')
    result = pipeline.run_semantic_action_pipeline(run_id='kernel-reject', requirement_environment=environment,
        semantic_action_plan=base_plan(), config=pipeline.SemanticActionPipelineConfig(
            tamarin='must-not-dispatch', artifact_dir=tmp_path, canonical_kernel=RejectingKernel()))
    assert result['status'] == 'canonical_kernel_rejected'
    assert result['canonical_kernel_check']['status'] == 'rejected'
    assert result['canonical_kernel_check']['source_target']['passed']
    assert not result['accepted'] and not result['executability_proved'] and not result['security_goal_proved']
    assert 'proof_queue' not in result and 'rule_seal_report' not in result
    assert result['canonical_kernel_check_sha256'] == canonical_sha256(result['canonical_kernel_check'])


def test_public_kernel_summary_excludes_host_paths_and_numeric_witness():
    from sylph_tr.runtime.storage.workflow_models import _canonical_kernel_projection
    report = {'schema_version': 'test', 'status': 'passed', 'passed': True,
              'kernel_execution': {'command': ['private-host-wrapper']},
              'witness': {'private': 'numeric'}, 'direct_state': {'secret': 'host'},
              'full_refinement_proved': False, 'protocol_security_proved': False}
    summary = _canonical_kernel_projection({'canonical_kernel_check': deepcopy(report)})
    assert summary['status'] == 'passed' and summary['full_refinement_proved'] is False
    assert not {'kernel_execution', 'witness', 'direct_state'} & set(summary)


def test_public_kernel_summary_redacts_actual_tool_failure_diagnostics():
    import json
    from sylph_tr.runtime.storage.workflow_models import _canonical_kernel_projection
    from sylph_tr.verification.canonical_kernel_bridge import check_canonical_kernel
    from sylph_tr.verification.lean_kernel_client import LeanKernelError
    from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan

    private = 'C:/Users/private-reviewer/AppData/Local/Temp/Probe.lean'
    class FailingKernel(SyntheticKernel):
        def evaluate_bool_checked(self, *args, **kwargs):
            raise LeanKernelError('Lean checker identity input missing: ' + private)

    environment = current_import_fixture(base_environment(), 'signed authentication requirement')
    plan = base_plan()
    projection = compile_semantic_action_plan(plan, environment)
    report = check_canonical_kernel(projection, environment, plan, kernel=FailingKernel())
    assert report['status'] == 'dependency_unavailable'
    assert private in json.dumps(report), 'local diagnostic must remain available for host debugging'
    public = _canonical_kernel_projection({'canonical_kernel_check': report})
    assert public['status'] == 'dependency_unavailable' and not public['passed']
    assert public['diagnostics'], 'public failure must still be explicit'
    assert private not in json.dumps(public)
    assert 'private-reviewer' not in json.dumps(public)


@pytest.mark.kernel_transport_boundary
def test_host_authenticated_synthetic_kernel_never_grants_strict_acceptance(tmp_path):
    _, result, context = strict_unit_fixture(tmp_path)
    assert result['canonical_kernel_check']['kernel_authority'] == 'test_double'
    assert context['receipt_valid'] is True
    assert context['queue'].validate_evidence(result['proof_queue'])
    verdict = evaluate_strict_verdict(result, **context)
    assert verdict['accepted'] is False
    assert 'real Lean execution authority' in verdict['reason']


@pytest.mark.parametrize('pair_mode', ['direct', 'transitive', 'public_background'])
def test_state_equality_refinement_duty_survives_deleted_ir_audit(pair_mode):
    from unit.test_canonical_kernel_bridge import fixture, check
    from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
    from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
    from sylph_tr.acceptance.refinement_policy import concrete_refinement_blockers

    env, plan, _ = fixture()
    if pair_mode == 'public_background':
        env['values'].append({'id': 'carry_a', 'type': {'kind': 'Agent'}, 'creator': None, 'public': False})
        env['messages'][0]['fields'].append('carry_a')
        env['messages'][0]['receive_fields'].append('carry_a')
        for constraint in env['source_semantics']['behavior_constraints']:
            if constraint.get('message_id')==env['messages'][0]['id'] and constraint.get('direction')=='receive_message':
                constraint['receive_fields'].append('carry_a')
        # This policy probe deliberately uses the actual source operations,
        # independently of an IR audit; it makes no validity claim for this
        # incomplete construction and does not enter a compiler/prover.
        plan['steps'][0]['operations'].insert(1, {'kind': 'compare_bound_field', 'left_ref': 'carry_a', 'right_ref': 'alice_id'})
        env['states'][0]['fields'].append('carry_a')
        ir = {'transitions': deepcopy(plan['steps'])}
    else:
        refs = ['carry_a', 'carry_b'] + (['carry_mid'] if pair_mode == 'transitive' else [])
        ops = []
        for ref in refs:
            env['values'].append({'id': ref, 'type': {'kind': 'Transcript'}, 'creator': None, 'public': False})
            env['semantic_relations']['transcripts'][ref] = ['alice_id', 'bob_id', 'challenge']
            ops.append({'kind': 'build_transcript', 'output_ref': ref, 'components': ['alice_id', 'bob_id', 'challenge']})
        env['states'][0]['fields'] += ['carry_a', 'carry_b']
        pairs = [('carry_a', 'carry_b')] if pair_mode == 'direct' else [('carry_a', 'carry_mid'), ('carry_mid', 'carry_b')]
        ops += [{'kind': 'compare_bound_field', 'left_ref': a, 'right_ref': b} for a, b in pairs]
        plan['steps'][0]['operations'][1:1] = ops
        comparisons=[dict(constraint_id='CarryEquality'+str(i),kind='compare',role='Bob',left_ref=a,right_ref=b,
            acceptance_id=None,input_message_id=None) for i,(a,b) in enumerate(pairs)]
        env['source_semantics']['behavior_constraints'].extend(comparisons)
        from current_requirements import source_atomic_groups
        env['source_semantics']['atomic_groups']=source_atomic_groups(plan,comparisons)
        projection = compile_semantic_action_plan(plan, env)
        ir = projection['typed_action_ir']
        assert check(env, plan, projection)['status'] == 'passed'
        assert any(step.get('evidence_audit', {}).get('transferred_equalities') for step in ir['transitions'])
    for step in ir['transitions']:
        step.get('evidence_audit', {}).pop('transferred_equalities', None)
    ir['typed_action_ir_sha256'] = canonical_sha256({k: v for k, v in ir.items() if k != 'typed_action_ir_sha256'})
    blockers = concrete_refinement_blockers(validate_requirement_environment(env), ir)
    assert 'state_equality_transfer.concrete_refinement_unproved' in blockers
    # Production supplies the actual source plan: removing every IR comparison
    # as well cannot erase the source-level duty (the bridge separately rejects
    # this corrupted IR).
    for step in ir['transitions']:
        step['operations'] = [op for op in step['operations'] if op['kind'] != 'compare_bound_field']
    assert 'state_equality_transfer.concrete_refinement_unproved' in concrete_refinement_blockers(
        validate_requirement_environment(env), ir, plan)
