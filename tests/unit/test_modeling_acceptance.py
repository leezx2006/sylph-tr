"""Modeling verdict tests: real compiler, host receipts, queue authentication and
Ed25519 review; only the external prover/toolchain probe is replaced. These are
interface tests, not Tamarin executions or natural-language fidelity proofs.
"""
from copy import deepcopy
from pathlib import Path
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sylph_tr.acceptance.host_contracts import HostContractStore, REGISTRY_SCHEMA
from sylph_tr.acceptance.strict_verdict import (
    HostAcceptanceContext, evaluate_strict_verdict, finalize_result_acceptance,
    public_projection, strict_review_binding,
)
from sylph_tr.generation.planning.semantic_action_plan import validate_requirement_environment
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.protocol_document_contract import (
    DOCUMENT_CONTRACT_VERSION, check_document_obligations,
)
from sylph_tr.runtime.workflow.semantic_action_pipeline import (
    REQUIRED_SEMANTIC_FIDELITY_CHECKS, make_semantic_action_fidelity_evidence,
)
from sylph_tr.verification.bounded_process import execution_runtime_identity
from sylph_tr.verification.proofs import ProofResult
from sylph_tr.verification.resumable_proofs import ResumableProofConfig, ResumableProofQueue
from unit.test_canonical_strict_authority import complete_host_task, strict_unit_fixture
from unit.test_semantic_action_plan import base_plan


def _digest(result):
    result['result_sha256'] = canonical_sha256({k: v for k, v in result.items() if k != 'result_sha256'})


def modeling_fixture(tmp_path, monkeypatch, *, security='falsified', execution='verified', extra_security=None):
    _, result, _ = strict_unit_fixture(tmp_path / 'static-fixture')
    task, projection = complete_host_task()
    if extra_security:
        # Declare the additional frozen target at the requirement source, then
        # obtain a new actual model and kernel witness for that contract.
        # Appending only a target to old model bytes is now correctly stale.
        goal = deepcopy(next(row for row in task['requirement_environment']['security_goals']
                             if row['kind'] != 'exists_trace'))
        goal['id'] = 'SecondAgreement'
        task['requirement_environment']['security_goals'].append(goal)
        semantics = task['requirement_environment']['source_semantics']
        context = deepcopy(semantics['goal_contexts'][0])
        acceptance = deepcopy(next(c for c in semantics['behavior_constraints'] if c['kind']=='accept'))
        context.update(goal_id='SecondAgreement', acceptance_id='SecondAcceptance')
        acceptance.update(goal_id='SecondAgreement', constraint_id='SecondAcceptance')
        semantics['goal_contexts'].append(context)
        semantics['behavior_constraints'].append(acceptance)
        from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
        projection = compile_semantic_action_plan(base_plan(), task['requirement_environment'])
        task['property_ast'] = deepcopy(projection['compiled_protocol']['property_ast'])
    environment = dict(validate_requirement_environment(task['requirement_environment']).normalized)
    task['requirement_environment'] = environment
    task['task_mode'] = 'model_existing'
    plan = base_plan()
    source = task['natural_language']
    document = {
        'schema_version': DOCUMENT_CONTRACT_VERSION, 'protocol_id': environment['protocol_id'],
        'task_mode': 'model_existing', 'source': {'id': 'public-unit', 'revision': '1', 'sha256': text_sha256(source)},
        'obligations': [
            {'id': name, 'category': 'cryptographic_structure',
             'source_spans': [{'start': 0, 'end': len(source), 'quote': source}],
             'target': {'artifact': name, 'pointer': ''}, 'expected': deepcopy(value)}
            for name, value in [('requirement_environment', environment), ('semantic_action_plan', plan)]
        ], 'holes': [], 'ambiguities': [], 'unsupported_requirements': [], 'assumptions': [],
    }
    task['document_contract'] = document
    # Extra target is deliberately a separate frozen target with the same formula,
    # not a second counted occurrence of one target.
    if extra_security:
        model = Path(result['model_path'])
        model.write_text(projection['compiled_protocol']['model_spthy'], encoding='utf-8', newline='\n')
        import hashlib
        digest = hashlib.sha256(model.read_bytes()).hexdigest()
        result['model_sha256'] = digest
        result['static_check']['source_sha256'] = digest
        seals = result['rule_seal_report']
        seals['model_sha256'] = digest
        for checkpoint in seals['checkpoints']:
            checkpoint['full_context_sha256'] = checkpoint['check']['source_sha256'] = digest
            checkpoint['checkpoint_sha256'] = canonical_sha256({k: v for k, v in checkpoint.items() if k != 'checkpoint_sha256'})
        seals['report_sha256'] = canonical_sha256({k: v for k, v in seals.items() if k != 'report_sha256'})
    store = HostContractStore(tmp_path / 'host', {'schema_version': REGISTRY_SCHEMA, 'tasks': {'task': task}}, source_fingerprint='a' * 64)
    contract = store.freeze('job', 'task', task)

    monkeypatch.setattr('sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint',
        lambda _: {'verified_identity': True, 'runtime': {'tamarin_version': '1.12.0', 'maude_version': '3.2.1'}})

    def prover(path, lemma, quantifier, config):
        status = execution if quantifier == 'exists-trace' else (extra_security if lemma == 'SecondAgreement' else security)
        command = [config.tamarin, path.name, f'--prove={lemma}', '--quit-on-warning', *config.extra_args]
        return ProofResult(lemma=lemma, trace_quantifier=quantifier, status=status,
            return_code=0 if status in {'verified', 'falsified', 'unknown'} else None,
            duration_seconds=0.01, steps=1, command=command, execution_command=command,
            diagnostic='fixed external proof response', output_truncated=False,
            stdout=f'{lemma} ({quantifier}): {status} (1 steps)\n' if status in {'verified', 'falsified'} else '', stderr='',
            runtime_identity=execution_runtime_identity(config.tamarin))
    monkeypatch.setattr('sylph_tr.verification.resumable_proofs.run_proof', prover)
    queue = ResumableProofQueue(ResumableProofConfig(tamarin=sys.executable, store_dir=tmp_path / 'proofs', max_attempts_per_lemma=1))
    queue.create_or_load(run_id='candidate', model_source=Path(result['model_path']).read_text(encoding='utf-8'),
                         properties=contract['property_ast']['properties'])
    result.update(proof_queue=queue.resume('candidate'), property_ast=deepcopy(contract['property_ast']),
                  task_mode='model_existing', requirement_environment=environment, semantic_action_plan=plan,
                  protocol_dsl=projection['protocol_dsl'], typed_action_ir=deepcopy(projection['typed_action_ir']))
    from kernel_double import synthetic_report
    report = synthetic_report(projection, environment, plan)
    result.update(canonical_kernel_check=report, canonical_kernel_check_sha256=canonical_sha256(report))
    result['status'] = 'semantic_fidelity_required' if execution == security == 'verified' and not extra_security else 'proof_rejected'
    result['document_contract_check'] = check_document_obligations(document, source_text=source,
        artifacts={name: result[name] for name in ('requirement_environment', 'semantic_action_plan', 'protocol_dsl', 'typed_action_ir')})
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    context = HostAcceptanceContext(store, 'job', queue, Path(result['model_path']).parents[1], {'test-reviewer': public})

    def sign():
        review = strict_review_binding(contract, result)
        ir = result['typed_action_ir']
        binding = {key: ir[key] for key in ('requirement_sha256', 'semantic_action_plan_sha256', 'typed_action_ir_sha256')}
        binding.update(model_sha256=result['model_sha256'])
        binding.update({k: result['document_contract_check'][k] for k in ('document_contract_sha256', 'source_sha256')})
        result['strict_fidelity_review'] = review
        result['strict_fidelity_evidence'] = make_semantic_action_fidelity_evidence(binding,
            checks={name: True for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS}, evaluator='test-reviewer',
            signing_private_key=private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
            evaluation_report_sha256=canonical_sha256(review))
        _digest(result)
    sign()
    return result, context, sign


def test_faithful_unsafe_model_can_be_accepted_without_security_certification(tmp_path, monkeypatch):
    result, context, _ = modeling_fixture(tmp_path, monkeypatch)
    answer = context.evaluate(result)
    assert answer.get('modeling_accepted') is True
    assert answer['modeling_status'] == 'accepted_with_attack'
    assert answer['analysis_complete'] is True and answer['attack_found'] is True
    assert answer['accepted'] is False and answer['security_goal_proved'] is False
    assert answer['semantic_fidelity_passed'] is True and answer['executability_proved'] is True


def test_secure_model_preserves_original_strict_security_acceptance(tmp_path, monkeypatch):
    result, context, _ = modeling_fixture(tmp_path, monkeypatch, security='verified')
    answer = context.evaluate(result)
    assert answer.get('modeling_accepted') is True and answer['accepted'] is True
    assert answer['modeling_status'] == 'accepted_no_target_attack'
    assert answer['analysis_complete'] is True and answer['attack_found'] is False


def test_attack_survives_a_different_unknown_target_without_complete_analysis(tmp_path, monkeypatch):
    result, context, _ = modeling_fixture(tmp_path, monkeypatch, extra_security='timeout')
    answer = context.evaluate(result)
    assert answer.get('attack_found') is True
    assert answer['analysis_complete'] is False and answer['modeling_accepted'] is False


def test_falsified_executability_is_not_a_security_attack(tmp_path, monkeypatch):
    result, context, _ = modeling_fixture(tmp_path, monkeypatch, execution='falsified', security='verified')
    answer = context.evaluate(result)
    assert answer.get('analysis_complete') is True
    assert answer['attack_found'] is False and answer['modeling_accepted'] is False
    assert answer['executability_proved'] is False


@pytest.mark.parametrize('outcome', ['timeout', 'unknown', 'tool_error'])
def test_unresolved_proof_is_never_complete_or_modeling_accepted(tmp_path, monkeypatch, outcome):
    result, context, _ = modeling_fixture(tmp_path, monkeypatch, security=outcome)
    answer = context.evaluate(result)
    assert answer.get('analysis_complete') is False
    assert answer['modeling_accepted'] is False and answer['attack_found'] is False


@pytest.mark.parametrize('change', ['missing_review', 'foreign_review', 'foreign_model', 'source_binding',
    'artifact_binding', 'mode', 'blocker', 'forged_queue', 'duplicate_target', 'missing_target', 'contradictory_result'])
def test_bound_modeling_authority_rejects_incomplete_or_cross_candidate_evidence(tmp_path, monkeypatch, change):
    result, context, _ = modeling_fixture(tmp_path, monkeypatch)
    if change == 'missing_review':
        result.pop('strict_fidelity_evidence')
    elif change == 'foreign_review':
        result['strict_fidelity_review']['candidate_id'] = 'other'
    elif change == 'foreign_model':
        Path(result['model_path']).write_text('theory Other begin end', encoding='utf-8')
    elif change == 'source_binding':
        result['document_contract_check']['source_sha256'] = '0' * 64
    elif change == 'artifact_binding':
        result['semantic_action_plan']['steps'][0]['operations'].pop()
    elif change == 'mode':
        result['task_mode'] = 'synthesize_new'
    elif change == 'blocker':
        result['certification_blockers'] = ['unsupported.concrete_refinement_unproved']
    elif change == 'forged_queue':
        result['proof_queue']['lemmas'][1]['state'] = 'verified'
    elif change == 'duplicate_target':
        result['proof_queue']['lemmas'].append(deepcopy(result['proof_queue']['lemmas'][0]))
    elif change == 'missing_target':
        result['proof_queue']['lemmas'].pop()
    else:
        result['proof_queue']['lemmas'][1]['result']['return_code'] = 1
    _digest(result)
    assert context.evaluate(result).get('modeling_accepted') is False


def test_missing_host_context_and_historical_public_flags_fail_closed(tmp_path, monkeypatch):
    result, _, _ = modeling_fixture(tmp_path, monkeypatch)
    result.update(modeling_accepted=True, modeling_status='accepted_with_attack', analysis_complete=True, attack_found=True)
    _digest(result)
    answer = finalize_result_acceptance(result)
    assert answer.get('modeling_accepted') is False
    assert answer['unified_verdict']['analysis_complete'] is False
    visible = public_projection({'state': 'succeeded', 'pipeline': result, **result})
    assert visible.get('modeling_accepted') is False and visible['analysis_complete'] is False
    assert visible['attack_found'] is False and visible['pipeline']['modeling_accepted'] is False


def test_legacy_bound_security_evidence_is_not_automatically_modeling_certified(tmp_path):
    _, result, kwargs = strict_unit_fixture(tmp_path)
    answer = evaluate_strict_verdict(result, **kwargs)
    assert answer['accepted'] is True  # Existing security acceptance is unchanged.
    assert answer.get('modeling_accepted') is False


def test_unsafe_complete_model_without_independent_review_waits_for_review(tmp_path, monkeypatch):
    result, context, _ = modeling_fixture(tmp_path, monkeypatch)
    result.pop('strict_fidelity_evidence')
    _digest(result)
    answer = context.evaluate(result)
    assert answer['analysis_complete'] is True and answer['attack_found'] is True
    assert answer['modeling_status'] == 'awaiting_fidelity'
    assert answer['modeling_accepted'] is False and answer['accepted'] is False


@pytest.mark.parametrize('security,claimed_attack,want_attack', [('verified', True, False), ('falsified', False, True)])
def test_model_self_report_cannot_invent_or_hide_an_attack(tmp_path, monkeypatch, security, claimed_attack, want_attack):
    result, context, _ = modeling_fixture(tmp_path, monkeypatch, security=security)
    result.update(attack_found=claimed_attack, analysis_complete=False, modeling_accepted=False)
    _digest(result)
    answer = context.evaluate(result)
    visible = public_projection(result, answer)
    assert visible['attack_found'] is want_attack
    assert visible['analysis_complete'] is True and visible['modeling_accepted'] is True


def test_an_independent_review_cannot_authorize_a_changed_frozen_plan(tmp_path, monkeypatch):
    result, context, sign = modeling_fixture(tmp_path, monkeypatch)
    result['semantic_action_plan']['steps'][0]['operations'].pop()
    # A reviewer signs the candidate as supplied. Host input obligations and
    # compiler replay are independent gates, so this signature cannot repair it.
    sign()
    answer = context.evaluate(result)
    assert answer['modeling_accepted'] is False
    assert answer['modeling_status'] == 'needs_revalidation'


def test_document_report_boolean_cannot_override_declared_obligations(tmp_path, monkeypatch):
    result, context, sign = modeling_fixture(tmp_path, monkeypatch)
    result['document_contract_check']['obligations'][0]['expected_values'] = [{}]
    result['document_contract_check']['constraints_satisfied'] = True
    sign()
    assert context.evaluate(result)['modeling_accepted'] is False


@pytest.mark.parametrize('outer_status,queue_state', [('verified', 'falsified'), ('tool_error', 'falsified'), ('proof_rejected', 'verified')])
def test_contradictory_resolved_aggregate_cannot_claim_complete_analysis(tmp_path, monkeypatch, outer_status, queue_state):
    result, context, _ = modeling_fixture(tmp_path, monkeypatch)
    result['status'] = outer_status
    result['proof_queue']['state'] = queue_state
    _digest(result)
    answer = context.evaluate(result)
    assert answer['analysis_complete'] is False and answer['modeling_accepted'] is False


def test_positive_finalizer_publishes_host_modeling_verdict_without_changing_proof_diagnostics(tmp_path, monkeypatch):
    result, context, _ = modeling_fixture(tmp_path, monkeypatch)
    result.update(analysis_complete=True, attack_found=True, analysis_boundary='declared_model_analysis_not_fidelity')
    _digest(result)
    answer = finalize_result_acceptance(result, host_context=context)
    assert answer['modeling_accepted'] is True
    assert answer['unified_verdict']['attack_found'] is True
    assert answer['strict_acceptance']['passed'] is False
    assert answer['accepted'] is False
    assert answer['result_sha256'] == canonical_sha256({k: v for k, v in answer.items() if k != 'result_sha256'})


def test_host_authorized_new_design_contract_cannot_inherit_parent_review_or_proofs(tmp_path, monkeypatch):
    result, context, _ = modeling_fixture(tmp_path, monkeypatch)
    assert context.evaluate(result)['modeling_accepted'] is True
    parent = context.contract_store.load('job')
    revised = deepcopy(context.contract_store.registry['tasks']['task'])
    revised['task_mode'] = revised['document_contract']['task_mode'] = 'synthesize_new'
    revised['requirement_version'] = '2'
    revised['authorized_revision'] = {'parent_workflow_id': 'job', 'parent_contract_sha256': canonical_sha256(parent)}
    registry = {'schema_version': REGISTRY_SCHEMA, 'tasks': {'design-task': revised}}
    host = HostContractStore(context.contract_store.root, registry, source_fingerprint='a' * 64)
    child = host.freeze('design-workflow', 'design-task', revised)
    assert child['authorized_revision']['parent_contract_sha256'] == canonical_sha256(parent)
    assert child['workflow_id'] != parent['workflow_id']
    next_context = HostAcceptanceContext(host, 'design-workflow', context.queue, context.model_root, context.trusted_fidelity_evaluators)
    stale = next_context.evaluate(result)
    assert stale['accepted'] is False and stale['modeling_accepted'] is False
    assert stale['semantic_fidelity_passed'] is False
