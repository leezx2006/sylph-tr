"""Public correction fixtures; kernel doubles here are not formal proof evidence."""
from copy import deepcopy
from types import SimpleNamespace
import threading
from time import monotonic

import pytest

from current_requirements import current_import_fixture
from unit.test_semantic_action_plan import base_environment, base_plan
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.generation.repair import semantic_repair_contract as repair
from sylph_tr.hashing import canonical_sha256

SOURCE = 'Alice signs Bob\'s challenge. Bob retains his challenge in the declared linear continuation.'


def fixture(template=repair.CARRY):
    raw = base_environment()
    raw['semantic_relations'] = {'transcripts': {'auth_transcript': ['alice_id', 'bob_id', 'challenge']},
        'hash_bindings': {}, 'authentications': {}, 'dh_exchanges': {}}
    raw['states'][0]['fields'].append('bob_id')
    env = validate_requirement_environment(current_import_fixture(raw, SOURCE))
    job = SimpleNamespace(workflow_id='public-repair-contract', natural_language=SOURCE,
        task_mode='synthesize_new', fixed_semantic_action_plan=None, document_contract=None)
    host = {'task_id': 'public-owned-repair', 'natural_language': SOURCE, 'requirement_environment': deepcopy(env.normalized),
        'task_mode': job.task_mode, 'document_contract': None}
    parent = base_plan()
    if template == repair.CARRY:
        for step in parent['steps']:
            step['operations'] = [op for op in step['operations'] if op.get('state_id') != 'PendingChallenge']
        parameters = {'state_id': 'PendingChallenge', 'producer_step_id': 'BobChallenge', 'consumer_step_id': 'BobAccept'}
    else:
        parent['steps'][1]['operations'][1]['components'] = ['alice_id', 'bob_id']
        parameters = {'step_id': 'AliceResponse', 'operation_index': 1}
    return parent, env, job, host, parameters


@pytest.fixture
def kernel_double(monkeypatch):
    calls = []
    def evaluate(numeric, **_kwargs):
        calls.append(deepcopy(numeric))
        return {'status': 'test_double', 'formal_proof_claimed': False, 'numeric_witness_sha256': canonical_sha256(numeric)}
    monkeypatch.setattr(repair, '_check_carry_kernel', evaluate)
    return calls


@pytest.mark.parametrize('template', [repair.CARRY, repair.TRANSCRIPT])
def test_actual_templates_correct_broken_representation_and_preserve_frozen_inputs(template, kernel_double):
    parent, env, job, host, parameters = fixture(template)
    before = deepcopy(parent), deepcopy(env.normalized), deepcopy(host)
    with pytest.raises(SemanticActionError):
        compile_semantic_action_plan(parent, env)
    result = repair.apply_semantic_repair_template(parent, env, template_id=template,
        parameters=parameters, job=job, host_contract=host)
    compiled = compile_semantic_action_plan(result['plan'], env)
    report = result['repair_contract_check']
    assert report['checked'] and report['classification'] == 'modeling_correction'
    assert report['semantic_preservation_proved'] is False and report['proof_authority'] == 'none'
    assert report['requires_complete_reverification'] and 'security_proof' in report['invalidated_evidence']
    assert report['binding']['candidate_plan_sha256'] != report['binding']['parent_plan_sha256']
    assert compiled['compiled_protocol']['local_derivability']['passed']
    assert (parent, env.normalized, host) == before
    if template == repair.CARRY:
        assert kernel_double and report['witness']['fields'] == ['challenge', 'bob_id']
        assert report['witness']['actual_lifecycle']['create_count'] == report['witness']['actual_lifecycle']['consume_count'] == 1
        source = compiled['compiled_protocol']['model_spthy']
        assert 'PendingChallenge' in source and 'challenge' in source
    else:
        assert not kernel_double
        assert result['plan']['steps'][1]['operations'][1]['components'] == ['alice_id', 'bob_id', 'challenge']


@pytest.mark.parametrize('change', ['delete_event', 'change_message', 'role', 'restriction', 'persistent_operation'])
def test_independent_checker_rejects_real_out_of_scope_actions(change, kernel_double):
    parent, env, job, host, parameters = fixture()
    proposed = repair.apply_semantic_repair_template(parent, env, template_id=repair.CARRY, parameters=parameters, job=job, host_contract=host)
    candidate = deepcopy(proposed['plan'])
    if change == 'delete_event': candidate['steps'][2]['operations'].pop(-2)
    elif change == 'change_message': candidate['steps'][0]['operations'][1]['message_id'] = 'AuthenticationMessage'
    elif change == 'role': candidate['steps'][0]['role'] = 'Alice'
    elif change == 'restriction': candidate['restrictions'] = ['prevent_attack']
    else: candidate['steps'][2]['operations'][0]['kind'] = 'read_persistent_state'
    with pytest.raises((repair.SemanticRepairContractError, SemanticActionError)):
        repair.check_semantic_repair(parent, candidate, env, template_id=repair.CARRY, parameters=parameters, job=job, host_contract=host)


@pytest.mark.parametrize('field', ['threat_model', 'security_goals', 'keys', 'provenance'])
def test_frozen_environment_change_is_not_a_repair_permission(field, kernel_double):
    parent, env, job, host, parameters = fixture()
    raw = deepcopy(env.normalized)
    if field == 'threat_model': raw[field]['network'] = 'passive_only'
    elif field == 'security_goals': raw[field][0]['id'] = 'WeakerGoal'
    elif field == 'keys': raw[field][0]['initialization'] = 'at_most_once'
    else: raw[field]['natural_language_sha256'] = '0' * 64
    with pytest.raises((repair.SemanticRepairContractError, SemanticActionError)):
        repair.apply_semantic_repair_template(parent, raw, template_id=repair.CARRY, parameters=parameters, job=job, host_contract=host)


@pytest.mark.parametrize('slot', ['producer_step_id', 'consumer_step_id', 'state_id'])
def test_wrong_endpoints_or_declaration_do_not_authorize_carry(slot, kernel_double):
    parent, env, job, host, parameters = fixture()
    parameters[slot] = 'AliceResponse' if slot != 'state_id' else 'InventedState'
    with pytest.raises((repair.SemanticRepairContractError, SemanticActionError)):
        repair.apply_semantic_repair_template(parent, env, template_id=repair.CARRY, parameters=parameters, job=job, host_contract=host)


def test_actual_correction_witness_is_recomputed_and_old_proposal_cannot_replay(kernel_double):
    parent, env, job, host, parameters = fixture()
    result = repair.apply_semantic_repair_template(parent, env, template_id=repair.CARRY, parameters=parameters, job=job, host_contract=host)
    stale = deepcopy(result['proposal']); stale['workflow_id'] = 'other'
    with pytest.raises(repair.SemanticRepairContractError, match='stale_or_forged'):
        repair.check_semantic_repair(parent, result['plan'], env, template_id=repair.CARRY, parameters=parameters,
            job=job, host_contract=host, proposal=stale)
    numeric = result['repair_contract_check']['witness']['numeric']
    assert numeric['fields'] == [list(sorted(env.values)).index(ref) + 1 for ref in ['challenge', 'bob_id']]
    assert numeric['before'] != numeric['after']


@pytest.mark.parametrize('stop', ['cancelled', 'deadline'])
def test_cancellation_and_deadline_stop_before_kernel_or_proposal(stop, kernel_double):
    parent, env, job, host, parameters = fixture()
    event = threading.Event()
    if stop == 'cancelled': event.set()
    with pytest.raises(repair.SemanticRepairContractError, match='cancelled|deadline'):
        repair.apply_semantic_repair_template(parent, env, template_id=repair.CARRY, parameters=parameters,
            job=job, host_contract=host, cancel_event=event, deadline=monotonic() - 1 if stop == 'deadline' else None)
    assert not kernel_double


def test_auto_carry_selection_requires_unique_frozen_flow():
    parent, env, *_ = fixture()
    diagnostic = repair._parent_diagnostic(parent, env)
    assert repair.discover_declared_continuation_repair(parent, env, diagnostic)['state_id'] == 'PendingChallenge'
    raw = deepcopy(env.normalized); other = deepcopy(raw['states'][0]); other['id'] = 'OtherCarry'; raw['states'].append(other)
    assert repair.discover_declared_continuation_repair(parent, validate_requirement_environment(raw), diagnostic) is None


def test_auto_carry_uses_actual_local_receive_binding_instead_of_sender_constant():
    from unit.test_source_receive_patterns import fixture as receive_fixture
    from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
    source, parent = receive_fixture(literal=False)
    raw = elaborate_requirement_semantic_plan(source, source_text='Bob receives an unchecked identity and retains it.')['requirement_environment']
    raw['states'].append(dict(id='IdentityCarry', owner='Bob', access_roles=['Bob'],
        persistent=False, initial=False, fields=['claimed_identity']))
    raw['source_semantics']['behavior_constraints'].append(dict(constraint_id='LaterIdentityComparison',kind='compare',
        role='Bob',left_ref='claimed_identity',right_ref='bob_id',acceptance_id=None,input_message_id='AuthenticationMessage'))
    parent['steps'].append(dict(step_id='BobContinue',role='Bob',operations=[
        dict(kind='compare_bound_field',left_ref='claimed_identity',right_ref='bob_id'),dict(kind='terminate')]))
    env = validate_requirement_environment(raw)
    diagnostic = repair._parent_diagnostic(parent, env)
    choice = repair.discover_declared_continuation_repair(parent, env, diagnostic)
    assert choice == dict(state_id='IdentityCarry',producer_step_id='BobAccept',consumer_step_id='BobContinue')
    # The wire sender's public constant is not another local source of the
    # received identity. Removing the real input binding removes authority.
    parent['steps'][2]['operations'] = [o for o in parent['steps'][2]['operations'] if o['kind'] != 'receive_message']
    assert repair.discover_declared_continuation_repair(parent, env, diagnostic) is None


@pytest.mark.parametrize('template', [repair.CARRY, repair.TRANSCRIPT])
def test_runtime_deterministic_stage_executes_registered_corrections(template, kernel_double):
    from sylph_tr.runtime.workflow.stages.semantic_execution_deterministic import repair_lifecycle, DeterministicRepairState
    from sylph_tr.generation.repair import semantic_action_repairs as operations
    parent, env, job, host_contract, parameters = fixture(template)
    diagnostic = repair._parent_diagnostic(parent, env)
    evaluations, attempts = [], []
    def evaluate(plan):
        evaluations.append(deepcopy(plan)); compile_semantic_action_plan(plan, env)
        return {'status': 'semantic_fidelity_required', 'accepted': False}
    ports = SimpleNamespace(SemanticActionError=SemanticActionError, canonical_sha256=canonical_sha256,
        _make_semantic_action_checkpoint=lambda *a, **k: {}, **{name:getattr(operations,name) for name in (
            'apply_terminal_state_output_repair','split_same_transition_linear_state_repair',
            'relocate_secret_events_after_confirmation_repair','reorder_local_value_producers_repair','enforce_requirement_transcript_components_repair')})
    repaired, result = repair_lifecycle(SimpleNamespace(_update_workflow_job=lambda *a, **k: None), job, job.workflow_id,
        parent, {'status': 'semantic_action_rejected','diagnostic': diagnostic,'accepted':False}, environment=env,
        cancel_event=threading.Event(), repair_attempts=attempts,state=DeterministicRepairState(2),evaluate=evaluate,
        _ports=ports,host_contract=host_contract)
    assert evaluations == [repaired] and result['accepted'] is False
    assert attempts[0]['operation'] == template and attempts[0]['patch_authority_check']['checked']
    assert attempts[0]['patch_authority_check']['invalidated_evidence'] == list(repair.INVALIDATED)


def test_protocol_redesign_cannot_be_selected_as_local_policy():
    from sylph_tr.generation.repair.repair_policy import eligible_actions
    result = eligible_actions({'semantic_repair_class':'protocol_redesign','local_allowed':True,
        'budget_remaining':3,'failure_stage':'semantic_action_rejected'})
    assert result['allowed'] == [] and result['stop_reason'] == 'needs_authorized_revision'


@pytest.mark.real_lean
def test_actual_lean_checks_emitted_carry_witness_and_rejects_payload_drift(record_testsuite_property):
    parent, env, job, host, parameters = fixture()
    result = repair.apply_semantic_repair_template(parent, env, template_id=repair.CARRY,
        parameters=parameters, job=job, host_contract=host)
    report = result['repair_contract_check']
    assert report['kernel_check']['status'] == 'checked' and report['kernel_check']['value'] is True
    assert report['kernel_check']['execution']['kernel_process_calls'] == 1
    assert not report['kernel_check'].get('test_double')
    import json
    record_testsuite_property('actual_carry_kernel_receipt', json.dumps(report['kernel_check'], sort_keys=True))
    numeric = deepcopy(report['witness']['numeric'])
    create = next(op for step in numeric['after'] for op in step['operations'] if op[0] == 1)
    create[3:] = list(reversed(create[3:]))
    with pytest.raises(repair.SemanticRepairContractError, match='kernel_rejected'):
        repair._check_carry_kernel(numeric)
    # Also exercise the production deterministic stage with the real transport.
    # Calling this public fixture directly does not request its kernel double.
    test_runtime_deterministic_stage_executes_registered_corrections(repair.CARRY, None)


def test_stale_proposal_is_rejected_before_any_new_kernel_call(kernel_double):
    parent, env, job, host, parameters = fixture()
    result = repair.apply_semantic_repair_template(parent, env, template_id=repair.CARRY,
        parameters=parameters, job=job, host_contract=host)
    kernel_double.clear()
    forged = {**result['proposal'], 'proof_authority': 'verified'}
    with pytest.raises(repair.SemanticRepairContractError, match='stale_or_forged'):
        repair.check_semantic_repair(parent, result['plan'], env, template_id=repair.CARRY,
            parameters=parameters, job=job, host_contract=host, proposal=forged)
    assert kernel_double == []


def test_model_cannot_reclassify_a_template_or_expand_its_slots(kernel_double):
    parent, env, job, host, parameters = fixture()
    with pytest.raises(repair.SemanticRepairContractError, match='parameters'):
        repair.apply_semantic_repair_template(parent, env, template_id=repair.CARRY,
            parameters={**parameters, 'classification': 'representation_preserving'}, job=job, host_contract=host)
    assert kernel_double == []


def test_independent_delta_checker_does_not_reinvoke_the_constructor(monkeypatch, kernel_double):
    from sylph_tr.generation.repair import semantic_action_repairs as operations
    parent, env, job, host, parameters = fixture()
    candidate = repair.apply_semantic_repair_template(parent, env, template_id=repair.CARRY,
        parameters=parameters, job=job, host_contract=host)['plan']
    monkeypatch.setattr(operations, 'restore_declared_continuation_repair',
        lambda *_args, **_kwargs: pytest.fail('independent checker called proposal constructor'))
    report = repair.check_semantic_repair(parent, candidate, env, template_id=repair.CARRY,
        parameters=parameters, job=job, host_contract=host)
    assert report['checked'] and report['checker_sources']


def test_checker_source_identity_change_fails_closed(monkeypatch, kernel_double):
    parent, env, job, host, parameters = fixture()
    candidate = repair.apply_semantic_repair_template(parent, env, template_id=repair.CARRY,
        parameters=parameters, job=job, host_contract=host)['plan']
    identities = iter([{'actual_checker': 'old'}, {'actual_checker': 'changed'}])
    monkeypatch.setattr(repair, '_checker_sources', lambda: next(identities))
    with pytest.raises(repair.SemanticRepairContractError, match='checker_identity_changed'):
        repair.check_semantic_repair(parent, candidate, env, template_id=repair.CARRY,
            parameters=parameters, job=job, host_contract=host)


def test_runtime_does_not_evaluate_candidate_after_kernel_failure(monkeypatch, kernel_double):
    def unavailable(*_args, **_kwargs):
        raise repair.SemanticRepairContractError('repair.kernel_unavailable', 'explicit test dependency failure')
    monkeypatch.setattr(repair, '_check_carry_kernel', unavailable)
    # The stage assertion in the positive helper must fail because evaluation
    # never occurs. Inspect the real entry separately to retain that boundary.
    from sylph_tr.runtime.workflow.stages.semantic_execution_deterministic import repair_lifecycle, DeterministicRepairState
    from sylph_tr.generation.repair import semantic_action_repairs as ops
    parent, env, job, contract, _ = fixture()
    ports = SimpleNamespace(SemanticActionError=SemanticActionError, canonical_sha256=canonical_sha256,
        _make_semantic_action_checkpoint=lambda *a, **k: pytest.fail('unverified correction checkpointed'),
        **{n:getattr(ops,n) for n in ('apply_terminal_state_output_repair','split_same_transition_linear_state_repair','relocate_secret_events_after_confirmation_repair','reorder_local_value_producers_repair','enforce_requirement_transcript_components_repair')})
    attempts=[]
    actual, result=repair_lifecycle(SimpleNamespace(_update_workflow_job=lambda *a,**k:None),job,job.workflow_id,parent,
        {'status':'semantic_action_rejected','accepted':False,'diagnostic':repair._parent_diagnostic(parent,env)},
        environment=env,cancel_event=threading.Event(),repair_attempts=attempts,state=DeterministicRepairState(2),
        evaluate=lambda *_:pytest.fail('unverified correction reached evaluator'),_ports=ports,host_contract=contract)
    assert actual == parent and result['repair_disposition'] == 'repair.kernel_unavailable'
    assert attempts[0]['accepted'] is False


def _composed_fixture(kind):
    parent, env, job, host, parameters = fixture(repair.TRANSCRIPT if kind == 'two_transcripts' else repair.CARRY)
    if kind == 'two_transcripts':
        parent['steps'][2]['operations'][2]['components'] = ['alice_id', 'bob_id']
    elif kind == 'mixed':
        parent['steps'][1]['operations'][1]['components'] = ['alice_id', 'bob_id']
    return parent, env, job, host, parameters


def _run_composed(parent, env, job, contract, limit, state=None):
    from sylph_tr.runtime.workflow.stages.semantic_execution_deterministic import repair_lifecycle, DeterministicRepairState
    from sylph_tr.generation.repair import semantic_action_repairs as ops
    state = state if state is not None else DeterministicRepairState(limit)
    evaluations, attempts = [], []
    def evaluate(plan):
        try:
            compiled = compile_semantic_action_plan(plan, env)
            result = {'status': 'semantic_fidelity_required', 'accepted': False,
                'model_sha256': compiled['compiled_protocol']['model_sha256']}
        except SemanticActionError as exc:
            result = {'status': 'semantic_action_rejected', 'diagnostic': exc.to_data(), 'accepted': False}
        evaluations.append((deepcopy(plan), deepcopy(result)))
        return result
    original_result = {'status': 'semantic_action_rejected', 'accepted': False,
        'diagnostic': repair._parent_diagnostic(parent, env),
        'proofs': [{'old_candidate_evidence': True}], 'semantic_fidelity_passed': True, 'security_goal_proved': True}
    ports = SimpleNamespace(SemanticActionError=SemanticActionError, canonical_sha256=canonical_sha256,
        _make_semantic_action_checkpoint=lambda *a, **k: {}, **{name:getattr(ops,name) for name in (
            'apply_terminal_state_output_repair','split_same_transition_linear_state_repair',
            'relocate_secret_events_after_confirmation_repair','reorder_local_value_producers_repair',
            'enforce_requirement_transcript_components_repair')})
    plan, result = repair_lifecycle(SimpleNamespace(_update_workflow_job=lambda *a, **k: None), job, job.workflow_id,
        parent, original_result, environment=env, cancel_event=threading.Event(), repair_attempts=attempts,
        state=state, evaluate=evaluate, _ports=ports, host_contract=contract)
    return plan, result, attempts, evaluations, state


@pytest.mark.parametrize('kind', ['two_transcripts', 'mixed'])
def test_partial_delta_is_checked_without_claiming_complete_elaboration(kind, kernel_double):
    parent, env, job, host, parameters = _composed_fixture(kind)
    template = repair.TRANSCRIPT if kind == 'two_transcripts' else repair.CARRY
    proposal = repair.apply_semantic_repair_template(parent, env, template_id=template,
        parameters=parameters, job=job, host_contract=host)
    report = proposal['repair_contract_check']
    assert report['repair_levels'] == dict(template_applicable=True, delta_compliant=True,
        full_elaboration_succeeded=False, revalidation_completed=False, task_accepted=False)
    assert report['accepted'] is False and report['semantic_preservation_proved'] is False
    assert report['elaboration_diagnostic']['code'] == 'requirement.transcript_component_mismatch'
    assert report['actual_delta'] and report['actual_delta_sha256'] == canonical_sha256(report['actual_delta'])
    assert report['binding']['diagnostic_sha256'] == canonical_sha256(report['actual_parent_diagnostic'])
    if kind == 'mixed':
        assert report['witness']['typed_postconditions'] == 'pending_complete_elaboration'
        assert 'actual_lifecycle' not in report['witness']


@pytest.mark.parametrize('kind', ['two_transcripts', 'mixed'])
def test_bounded_composition_binds_each_current_parent_and_retains_failure(kind, kernel_double):
    parent, env, job, contract, _ = _composed_fixture(kind)
    frozen = deepcopy(env.normalized), deepcopy(contract), deepcopy(parent)
    plan, result, attempts, evaluations, state = _run_composed(parent, env, job, contract, 2)
    assert state.count == len(evaluations) == len(attempts) == 2
    assert evaluations[0][1]['status'] == 'semantic_action_rejected'
    assert result['status'] == 'semantic_fidelity_required' and result['accepted'] is False
    assert all(row['accepted'] is False and row['candidate_committed'] is True for row in attempts)
    assert attempts[0]['repair_levels']['full_elaboration_succeeded'] is False
    assert attempts[1]['repair_levels']['full_elaboration_succeeded'] is True
    assert not any(row['repair_levels']['revalidation_completed'] or row['repair_levels']['task_accepted'] for row in attempts)
    assert attempts[1]['plan_sha256_before'] == canonical_sha256(evaluations[0][0])
    assert attempts[1]['patch_authority_check']['binding']['parent_plan_sha256'] == attempts[0]['plan_sha256_after']
    assert attempts[0]['actual_delta'] and attempts[1]['actual_delta']
    assert result.get('proofs') is None and result.get('semantic_fidelity_passed') is not True
    assert (env.normalized, contract, parent) == frozen


@pytest.mark.parametrize('kind', ['two_transcripts', 'mixed'])
def test_incomplete_composition_does_not_reset_shared_budget_or_promote_old_evidence(kind, kernel_double):
    parent, env, job, contract, _ = _composed_fixture(kind)
    partial, result, attempts, evaluated, state = _run_composed(parent, env, job, contract, 1)
    assert len(evaluated) == state.count == 1
    assert result['status'] == 'semantic_action_rejected' and result['accepted'] is False
    assert result.get('proofs') is None and result.get('security_goal_proved') is not True
    assert attempts[-1]['status'] == 'bounded_deterministic_repair_budget_exhausted'
    again, rejected, new_attempts, reevaluated, same_state = _run_composed(partial, env, job, contract, 99, state)
    assert same_state is state and state.limit == state.count == 1
    assert again == partial and not reevaluated and rejected['accepted'] is False
    assert new_attempts[0]['status'] == 'bounded_deterministic_repair_budget_exhausted'


def test_ambiguous_carry_cannot_be_authorized_by_supplying_a_preferred_slot(kernel_double):
    parent, env, job, host, parameters = fixture()
    raw = deepcopy(env.normalized)
    other = deepcopy(raw['states'][0]); other['id'] = 'OtherCarry'; raw['states'].append(other)
    env = validate_requirement_environment(raw)
    host['requirement_environment'] = deepcopy(env.normalized)
    with pytest.raises(repair.SemanticRepairContractError, match='diagnostic_target'):
        repair.apply_semantic_repair_template(parent, env, template_id=repair.CARRY,
            parameters=parameters, job=job, host_contract=host)
    assert not kernel_double
    _, result, attempts, evaluations, state = _run_composed(parent, env, job, host, 4)
    assert not evaluations and state.count == 0
    assert attempts[0]['status'] == 'unsupported_or_ambiguous_deterministic_target'
    assert result['status'] == 'semantic_action_rejected'


def test_transcript_template_cannot_change_another_still_broken_target(kernel_double):
    parent, env, job, host, _ = _composed_fixture('two_transcripts')
    candidate = deepcopy(parent)
    candidate['steps'][2]['operations'][2]['components'] = ['alice_id', 'bob_id', 'challenge']
    with pytest.raises(repair.SemanticRepairContractError, match='diagnostic_target'):
        repair.check_semantic_repair(parent, candidate, env, template_id=repair.TRANSCRIPT,
            parameters={'step_id':'BobAccept','operation_index':2}, job=job, host_contract=host)


@pytest.mark.parametrize('drift', ['workflow', 'task', 'parent'])
def test_bound_proposal_rejects_cross_task_and_parent_drift_before_kernel(drift, kernel_double):
    parent, env, job, host, parameters = fixture()
    result = repair.apply_semantic_repair_template(parent, env, template_id=repair.CARRY,
        parameters=parameters, job=job, host_contract=host)
    kernel_double.clear()
    if drift == 'workflow': job.workflow_id = 'different-workflow'
    elif drift == 'task': host['task_id'] = 'different-task'
    else: parent['steps'][0], parent['steps'][1] = parent['steps'][1], parent['steps'][0]
    with pytest.raises((repair.SemanticRepairContractError, SemanticActionError)):
        repair.check_semantic_repair(parent, result['plan'], env, template_id=repair.CARRY,
            parameters=parameters, job=job, host_contract=host, proposal=result['proposal'])
    assert not kernel_double


def test_frozen_host_contract_also_blocks_representation_authority_drift():
    from sylph_tr.generation.repair.semantic_repair_authority import build_repair_authority
    parent, env, job, host, _ = fixture(repair.TRANSCRIPT)
    host['natural_language'] = 'A separately authorized protocol revision.'
    authority = build_repair_authority(parent, env, repair._parent_diagnostic(parent, env), job=job,
        candidate_id='current-parent', host_contract=host)
    assert authority['repair_allowed'] is False
    assert authority['decision'] == 'needs_authorized_revision'
    assert 'frozen_host_contract_drift' in authority['immutable_contract_blockers']


@pytest.mark.real_lean
def test_partial_carry_real_kernel_keeps_typing_and_acceptance_obligations_open(record_testsuite_property):
    import json
    parent, env, job, contract, _ = _composed_fixture('mixed')
    _, result, attempts, evaluations, state = _run_composed(parent, env, job, contract, 2)
    report = attempts[0]['patch_authority_check']
    receipt = report['kernel_check']
    assert receipt['status'] == 'checked' and receipt['value'] is True
    assert receipt['execution']['kernel_process_calls'] == 1 and not receipt.get('test_double')
    record_testsuite_property('actual_partial_carry_kernel_receipt', json.dumps(receipt, sort_keys=True))
    assert report['witness']['typed_postconditions'] == 'pending_complete_elaboration'
    assert report['repair_levels']['full_elaboration_succeeded'] is False
    assert evaluations[0][1]['status'] == 'semantic_action_rejected'
    assert state.count == 2 and attempts[1]['repair_levels']['full_elaboration_succeeded'] is True
    assert result['accepted'] is False


def test_rejected_kernel_attempt_consumes_the_existing_total_budget(monkeypatch, kernel_double):
    def reject(*a, **k):
        raise repair.SemanticRepairContractError('repair.kernel_unavailable', 'test-only unavailable transport')
    monkeypatch.setattr(repair, '_check_carry_kernel', reject)
    parent, env, job, host, _ = fixture()
    _, result, attempts, evaluations, state = _run_composed(parent, env, job, host, 1)
    assert state.count == state.limit == 1 and not evaluations
    assert result['repair_disposition'] == 'repair.kernel_unavailable'
    assert not attempts[0]['accepted'] and not attempts[0]['candidate_committed']


def test_extra_integer_to_boolean_edit_cannot_hide_in_python_equality():
    from unit.test_semantic_pair_fields import requirement_pair_fixture
    from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
    from sylph_tr.generation.repair import semantic_action_repairs as ops
    source = 'Encrypt the exact ordered pair of transcript and challenge; recover its first field.'
    requirement, parent = requirement_pair_fixture()
    env = validate_requirement_environment(elaborate_requirement_semantic_plan(requirement, source_text=source)['requirement_environment'])
    compile_semantic_action_plan(parent, env)
    parent['steps'][1]['operations'][1]['components'].pop()
    job = SimpleNamespace(workflow_id='numeric-delta', natural_language=source, task_mode='synthesize_new',
        fixed_semantic_action_plan=None, document_contract=None)
    host = dict(task_id='numeric-delta', natural_language=source, task_mode=job.task_mode,
        document_contract=None, requirement_environment=deepcopy(env.normalized))
    candidate = ops.enforce_requirement_transcript_components_repair(parent, repair._parent_diagnostic(parent, env), env)
    projection = next(op for step in candidate['steps'] for op in step['operations'] if op['kind'] == 'project_pair')
    projection['index'] = False
    with pytest.raises(repair.SemanticRepairContractError, match='repair.footprint'):
        repair.check_semantic_repair(parent, candidate, env, template_id=repair.TRANSCRIPT,
            parameters=dict(step_id=parent['steps'][1]['step_id'], operation_index=1), job=job, host_contract=host)
