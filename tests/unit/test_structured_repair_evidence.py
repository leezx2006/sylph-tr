"""Actual host failures; no model or formal-tool transport in this module."""
from copy import deepcopy

import pytest

from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.generation.repair import semantic_repair_contract as repair
from sylph_tr.generation.repair.semantic_action_repairs import enforce_requirement_transcript_components_repair
from sylph_tr.hashing import canonical_sha256
from unit.test_semantic_repair_contract import fixture


def test_continuation_discovery_does_not_parse_diagnostic_display_text():
    parent, env, *_ = fixture()
    diagnostic = repair._parent_diagnostic(parent, env)
    expected = repair.discover_declared_continuation_repair(parent, env, diagnostic)
    assert expected is not None
    diagnostic['message'] = '保留在上一转移中的挑战值尚未恢复。'
    assert repair.discover_declared_continuation_repair(parent, env, diagnostic) == expected


def test_transcript_correction_does_not_parse_diagnostic_display_text():
    parent, env, *_ = fixture(repair.TRANSCRIPT)
    diagnostic = repair._parent_diagnostic(parent, env)
    expected = enforce_requirement_transcript_components_repair(parent, diagnostic, env)
    diagnostic['message'] = 'The declared ordered transcript differs; details are in evidence.'
    assert enforce_requirement_transcript_components_repair(parent, diagnostic, env) == expected


def test_compiler_failure_evidence_binds_actual_source_parent_and_failure():
    parent, env, *_ = fixture(repair.TRANSCRIPT)
    diagnostic = repair._parent_diagnostic(parent, env)
    evidence = diagnostic.get('evidence')
    assert isinstance(evidence, dict)
    assert evidence['schema_version'] == 'sylph-tr.semantic-failure-evidence/1.0'
    assert evidence['binding']['parent_plan_sha256'] == canonical_sha256(parent)
    assert evidence['binding']['requirement_sha256'] == canonical_sha256(env.normalized)
    assert evidence['failure'] == {k: diagnostic[k] for k in ('code', 'path')}
    assert evidence['details']['required_components'] == ['alice_id', 'bob_id', 'challenge']
    assert evidence['proof_authority'] == 'none'
    assert evidence['evidence_sha256'] == canonical_sha256({k: v for k, v in evidence.items() if k != 'evidence_sha256'})


@pytest.mark.parametrize('field', ['details', 'parent', 'requirement', 'version'])
def test_rehashed_failure_evidence_cannot_authorize_a_different_repair(field):
    parent, env, *_ = fixture()
    diagnostic = repair._parent_diagnostic(parent, env)
    evidence = diagnostic.get('evidence')
    assert isinstance(evidence, dict)
    if field == 'details':
        evidence['details']['requirements'][0]['missing_value_refs'] = ['alice_id']
    elif field == 'version':
        evidence['schema_version'] = 'sylph-tr.semantic-failure-evidence/999'
    else:
        evidence['binding'][field + ('_plan_sha256' if field == 'parent' else '_sha256')] = '0' * 64
    evidence['evidence_sha256'] = canonical_sha256({k: v for k, v in evidence.items() if k != 'evidence_sha256'})
    assert repair.discover_declared_continuation_repair(parent, env, diagnostic) is None


def test_legacy_diagnostic_is_replayed_and_not_trusted_for_repair_authority():
    parent, env, *_ = fixture()
    diagnostic = repair._parent_diagnostic(parent, env)
    expected = repair.discover_declared_continuation_repair(parent, env, diagnostic)
    legacy = {k: diagnostic[k] for k in ('code', 'path', 'message')}
    legacy['message'] = 'Legacy presentation is not an authority.'
    assert repair.discover_declared_continuation_repair(parent, env, legacy) == expected
    legacy['code'] = 'scope.unbound_value'
    assert repair.discover_declared_continuation_repair(parent, env, legacy) is None


def test_real_delta_report_binds_failure_and_changed_dependency_inventory():
    parent, env, job, host, parameters = fixture(repair.TRANSCRIPT)
    result = repair.apply_semantic_repair_template(parent, env, template_id=repair.TRANSCRIPT,
        parameters=parameters, job=job, host_contract=host)
    report = result['repair_contract_check']
    binding = report.get('edit_dependency_binding')
    assert isinstance(binding, dict)
    assert binding['parent_plan_sha256'] == canonical_sha256(parent)
    assert binding['candidate_plan_sha256'] == canonical_sha256(result['plan'])
    assert binding['failure_evidence_sha256'] == report['actual_parent_diagnostic']['evidence']['evidence_sha256']
    assert binding['actual_delta_sha256'] == report['actual_delta_sha256']
    assert binding['impact_sha256'] == canonical_sha256(report['evidence_dependency_impact'])
    assert report['requires_complete_reverification'] and not report['accepted']
    assert not report['evidence_dependency_impact']['proof_reuse_authorized']


def test_structured_location_refers_to_original_plan_after_scheduling():
    parent, env, *_ = fixture(repair.TRANSCRIPT)
    # Independent source roles may be scheduled; preserve Bob's local order.
    parent['steps'][0], parent['steps'][1] = parent['steps'][1], parent['steps'][0]
    diagnostic = repair._parent_diagnostic(parent, env)
    assert diagnostic['code'] == 'requirement.transcript_component_mismatch'
    corrected = enforce_requirement_transcript_components_repair(parent, diagnostic, env)
    target = next(s for s in corrected['steps'] if s['step_id'] == 'AliceResponse')
    assert target['operations'][1]['components'] == ['alice_id', 'bob_id', 'challenge']
    assert [s['step_id'] for s in corrected['steps']] == [s['step_id'] for s in parent['steps']]


def test_legacy_exception_identity_and_plain_serialization_stay_compatible():
    error = SemanticActionError('audit.code', 'audit.path', 'plain text')
    assert isinstance(error, ValueError)
    assert error.to_data() == {'code': 'audit.code', 'path': 'audit.path', 'message': 'plain text'}


def test_reorder_uses_bound_missing_reference_after_message_translation():
    from unit.test_semantic_action_plan import staged_binding_fixture
    from sylph_tr.compiler.semantic_action_elaboration import elaborate_semantic_action_plan
    from sylph_tr.generation.repair.semantic_action_repairs import reorder_local_value_producers_repair
    environment, plan = staged_binding_fixture()
    operations = plan['steps'][1]['operations']
    operations[2], operations[3] = operations[3], operations[2]
    with pytest.raises(SemanticActionError) as caught:
        elaborate_semantic_action_plan(plan, environment)
    diagnostic = caught.value.to_data()
    expected = reorder_local_value_producers_repair(plan, diagnostic, environment)
    diagnostic['message'] = '请先计算当前输入所需的局部值。'
    assert reorder_local_value_producers_repair(plan, diagnostic, environment) == expected
    elaborate_semantic_action_plan(expected, environment)


def test_comparison_selector_replays_evidence_and_preserves_frozen_operands():
    from unit.test_declared_comparison_repair import fixture as comparison_fixture
    from sylph_tr.generation.repair.comparison_repair import discover_declared_comparison
    parent, env, _, _, parameters = comparison_fixture()
    diagnostic = repair._parent_diagnostic(parent, env)
    diagnostic['message'] = 'The same source-declared comparison is missing.'
    assert discover_declared_comparison(parent, env, diagnostic) == parameters
    diagnostic['evidence']['details']['source_constraints'][0]['left_ref'] = 'alice_id'
    diagnostic['evidence']['evidence_sha256'] = canonical_sha256({k: v for k, v in diagnostic['evidence'].items() if k != 'evidence_sha256'})
    assert discover_declared_comparison(parent, env, diagnostic) is None


def test_transcript_delta_checker_does_not_obtain_expected_plan_from_proposer(monkeypatch):
    from sylph_tr.generation.repair import semantic_action_repairs as operators
    parent, env, job, host, parameters = fixture(repair.TRANSCRIPT)
    candidate = enforce_requirement_transcript_components_repair(parent, repair._parent_diagnostic(parent, env), env)
    def forbidden(*args, **kwargs):
        pytest.fail('the independent checker called the proposal constructor')
    monkeypatch.setattr(operators, 'enforce_requirement_transcript_components_repair', forbidden)
    report = repair.check_semantic_repair(parent, candidate, env, template_id=repair.TRANSCRIPT,
        parameters=parameters, job=job, host_contract=host)
    assert report['checked'] and report['requires_complete_reverification'] and not report['accepted']


def test_stagnation_fingerprint_ignores_display_text_and_does_not_spend_budget():
    from sylph_tr.compiler.semantic_failure import diagnostic_identity
    from sylph_tr.runtime.workflow.stages.semantic_execution_deterministic import DeterministicRepairState
    from unit.test_semantic_repair_contract import _run_composed
    parent, env, job, contract, _ = fixture(repair.TRANSCRIPT)
    diagnostic = repair._parent_diagnostic(parent, env)
    diagnostic['message'] = 'Different display text from an earlier UI language.'
    fingerprint = canonical_sha256({'diagnostic': diagnostic_identity(diagnostic),
                                    'semantic_action_plan_sha256': canonical_sha256(parent)})
    state = DeterministicRepairState(4, fingerprints={fingerprint})
    plan, result, attempts, evaluations, state = _run_composed(parent, env, job, contract, 4, state)
    assert plan == parent and not evaluations and state.count == 0
    assert attempts[0]['status'] == 'stalled_identical_deterministic_failure'
    assert not result['accepted']
