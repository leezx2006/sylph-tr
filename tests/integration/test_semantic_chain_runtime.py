"""Fixed transport and real host boundaries; no live LLM or existing service."""
from copy import deepcopy
import threading
from unittest.mock import patch
import pytest

from integration.test_semantic_action_pipeline import adapter
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_semantic_action_plan import base_environment, base_plan
from current_requirements import current_import_fixture
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan, validate_requirement_environment
from sylph_tr.runtime.workflow.semantic_action_pipeline import SemanticActionPipelineConfig, run_semantic_action_pipeline


def test_pipeline_keeps_exact_artifacts_for_independent_source_obligation_recheck(tmp_path):
    env, plan = base_environment(), base_plan()
    result = run_semantic_action_pipeline(run_id='candidate', requirement_environment=env,
        semantic_action_plan=plan, config=SemanticActionPipelineConfig(tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path/'runs'))
    assert result['requirement_environment'] == validate_requirement_environment(env).normalized
    assert result['semantic_action_plan'] == plan
    assert result['protocol_dsl'] == compile_semantic_action_plan(plan, env)['protocol_dsl']
    assert result['accepted'] is False


def test_pipeline_source_mode_survives_to_the_result_review_boundary(tmp_path):
    from integration.test_frozen_document_model_workflow import frozen_payload
    request = frozen_payload()
    result = run_semantic_action_pipeline(run_id='source-bound',
        requirement_environment=request['requirement_environment'],
        semantic_action_plan=request['fixed_semantic_action_plan'],
        document_contract=request['document_contract'], source_text=request['natural_language'],
        config=SemanticActionPipelineConfig(tamarin=str(adapter(tmp_path)), artifact_dir=tmp_path/'runs'))
    assert result.get('task_mode') == 'model_existing'
    assert result['accepted'] is False


@pytest.mark.parametrize('operation', ['retry', 'resume'])
def test_reviewed_modeling_terminal_cannot_be_repaired_again(operation, tmp_path):
    from unit.test_trusted_task_continuity import nl_request
    from tools.evaluation.verify_canonical_trust_tamarin import prepare_fixtures
    requests, registry = prepare_fixtures(60)
    runtime = _runtime(tmp_path)
    runtime._contract_store.registry = deepcopy(registry)
    request = {**requests['positive'], 'executable_operator_mode': False, 'text_rag_enabled': False}
    try:
        with patch.object(runtime, '_require_capability'), patch.object(runtime._task_executor, 'submit'), patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}):
            job = runtime.start_semantic_action_workflow(request)
        runtime._update_workflow_job(job.workflow_id, state='rejected')
        # Only the existing host-verdict boundary is replaced, not lifecycle logic.
        # Identity validation and real signing are tested separately.
        with patch.object(runtime, '_workflow_verdict', return_value={'modeling_accepted': True, 'accepted': False}), patch.object(runtime, 'start_semantic_action_workflow', side_effect=AssertionError('new generation was started')):
            with pytest.raises(ValueError, match='modeling.already_analyzed'):
                if operation == 'retry':
                    runtime.retry_generation_workflow(job.workflow_id)
                else:
                    runtime.resume_semantic_action_workflow(job.workflow_id, {})
    finally:
        runtime.close()


@pytest.mark.parametrize('leak', [False, True])
@pytest.mark.parametrize('frozen', [False, True])
def test_frozen_runtime_review_history_retry_and_download_share_one_verdict(tmp_path, monkeypatch, leak, frozen):
    """Real compiler/queue/signature/lifecycle with a fixed prover executable.

    This tests interfaces only. Actual Tamarin counterparts live in the separate
    real-verification runner; these fixed results are never proof evidence there.
    The private nonce and secrecy target remain unchanged. Secrecy is outside
    signature-linear-static/1.0, which must block both modeling and acceptance
    even after successful bound proofs and independent source review.
    """
    import json
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from tools.evaluation.verify_semantic_chain import public_fixture, document_for
    from sylph_tr.acceptance.strict_verdict import strict_review_binding
    from sylph_tr.runtime.workflow.semantic_action_pipeline import make_semantic_action_fidelity_evidence, REQUIRED_SEMANTIC_FIDELITY_CHECKS
    from sylph_tr.hashing import canonical_sha256
    env, plan, source = public_fixture(leak)
    if leak:
        # The existing fixed prover has an explicit falsified response for this
        # name; the actual semantics/goal remain unchanged in the fixture.
        env['security_goals'][-1]['id'] = 'SylphTR_PublishedValueNotKnown'
        env['source_semantics']['secrecy_contexts'][0]['goal_id'] = 'SylphTR_PublishedValueNotKnown'
    env = current_import_fixture(env, source)
    document = document_for(env, plan, source)
    projection = compile_semantic_action_plan(plan, env)
    monkeypatch.setattr('sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint',
        lambda _: {'verified_identity': True, 'runtime': {'tamarin_version': '1.12.0', 'maude_version': '3.2.1'}})
    runtime = _runtime(tmp_path)
    runtime.tamarin = str(adapter(tmp_path))
    task = {'task_mode': 'model_existing', 'document_contract': document, 'natural_language': source,
        'requirement_environment': env, 'threat_model': {'network': 'hostile', 'compromise': 'none'},
        'property_ast': projection['compiled_protocol']['property_ast'], 'interpretation_status': 'needs_review', 'review_scope': ['source', 'goals']}
    runtime._contract_store.registry['tasks']['task'] = task
    key = Ed25519PrivateKey.generate()
    runtime._semantic_fidelity_trust = {'test-reviewer': key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)}
    try:
        request = {'host_task_id': 'task', 'natural_language': source, 'text_rag_enabled': False}
        if frozen:
            request['fixed_semantic_action_plan'] = plan
        with patch.object(runtime, '_require_capability'), patch.object(runtime._task_executor, 'submit'):
            job = runtime.start_semantic_action_workflow(request)
        from sylph_tr.runtime.workflow import runtime_semantic_execution as execution
        search_boundary, requests = [], []
        real_search = execution.run_operator_search
        def checked_search(*args, **kwargs):
            search_boundary.append(kwargs.get('host_contract'))
            return real_search(*args, **kwargs)
        monkeypatch.setattr(execution, 'run_operator_search', checked_search)
        def fixed_generation(**kwargs):
            if frozen:
                raise AssertionError('frozen model requested LLM')
            requests.append(kwargs)
            return deepcopy(plan)
        with patch.object(runtime, '_call_generation_chat', side_effect=fixed_generation):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        job = runtime.get_generation_workflow(job.workflow_id)
        assert job.state == 'awaiting_fidelity', (job.error, job.result.get('diagnostic'), job.result.get('status'))
        before = job.public_dict()
        assert before['accepted'] is False
        assert before['modeling_accepted'] is False
        assert before['analysis_complete'] is True, before['unified_verdict']
        assert before['attack_found'] is leak
        contract = runtime._contract_store.load(job.workflow_id)
        if not frozen:
            assert search_boundary == [contract], 'operator search lost the registered immutable contract'
            assert len(requests) == 1
        review = strict_review_binding(contract, job.result)
        ir = job.result['typed_action_ir']
        binding = {field: ir[field] for field in ('requirement_sha256', 'semantic_action_plan_sha256', 'typed_action_ir_sha256')}
        binding.update(model_sha256=job.result['model_sha256'], **{field: job.result['document_contract_check'][field] for field in ('document_contract_sha256', 'source_sha256')})
        evidence = make_semantic_action_fidelity_evidence(binding, checks={field: True for field in REQUIRED_SEMANTIC_FIDELITY_CHECKS},
            evaluator='test-reviewer', signing_private_key=key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
            evaluation_report_sha256=canonical_sha256(review))
        reviewed = runtime.submit_semantic_action_fidelity(job.workflow_id, {'review': review, 'evidence': evidence})
        public = reviewed.public_dict()
        assert public['modeling_accepted'] is False, public['unified_verdict']
        assert public['accepted'] is False
        assert public['unified_verdict']['modeling_status'] == 'unsupported'
        assert public['semantic_fidelity_passed'] is True
        assert public['analysis_complete'] is True
        assert public['attack_found'] is leak
        assert public['unified_verdict']['proof_status'] == ('falsified' if leak else 'verified')
        assert public['execution_state'] == 'rejected'
        assert reviewed.result['canonical_kernel_check']['status'] == 'unsupported'
        assert reviewed.result['canonical_kernel_check']['diagnostics'][0]['code'] == 'profile.construct'
        assert 'canonical_kernel.unsupported_profile' in reviewed.result['certification_blockers']
        assert reviewed.result['proof_execution_counts']['new_proof_calls'] == 3
        assert reviewed.result['proof_execution_counts']['cache_reuses'] == 0
        with patch.object(runtime._task_executor, 'cancel', side_effect=AssertionError('terminal modeling result reached worker cancellation')):
            terminal, already = runtime.cancel_generation_workflow(job.workflow_id)
            assert already is True
            assert terminal.state == reviewed.state
        with pytest.raises(ValueError, match='strictly accepted'):
            runtime.download_generation_model(job.workflow_id)
        # An unsupported result has not achieved modeling acceptance. A retry is
        # allowed to re-analyze the same source, never to inherit review authority
        # or silently redesign the frozen protocol/targets.
        original_result = deepcopy(reviewed.result)
        with patch.object(runtime, '_require_capability'), patch.object(runtime._task_executor, 'submit'):
            retried = runtime.retry_generation_workflow(job.workflow_id)
        assert retried.workflow_id != job.workflow_id and retried.retry_of == job.workflow_id
        assert retried.state == 'queued' and retried.public_dict()['accepted'] is False
        assert retried.result is None or not retried.result.get('strict_fidelity_evidence')
        retry_contract = runtime._contract_store.load(retried.workflow_id)
        assert retry_contract['natural_language'] == contract['natural_language'] == source
        assert retry_contract['document_contract'] == contract['document_contract']
        assert retry_contract['requirement_environment'] == contract['requirement_environment']
        assert retry_contract['property_ast'] == contract['property_ast']
        assert retry_contract['parent_workflow_id'] == job.workflow_id
        assert retry_contract['parent_contract_sha256'] == canonical_sha256(contract)
        assert reviewed.result == original_result
        assert runtime._contract_store.load(job.workflow_id) == contract
        with pytest.raises(ValueError, match='frozen budgets'):
            runtime.resume_semantic_action_workflow(job.workflow_id, {'change_source': True})
        # The real resume entry reuses authenticated queue proofs for the exact
        # candidate, invalidates the previous review, and retains the blocker.
        with patch.object(runtime._task_executor, 'submit') as submitted:
            runtime.resume_semantic_action_workflow(job.workflow_id, {})
        submitted.call_args.args[1](threading.Event())
        resumed = runtime.get_generation_workflow(job.workflow_id)
        resumed_public = resumed.public_dict()
        assert resumed.state == 'awaiting_fidelity', (resumed.error, resumed.result)
        assert resumed_public['accepted'] is False and resumed_public['modeling_accepted'] is False
        assert resumed_public['semantic_fidelity_passed'] is False
        assert resumed_public['analysis_complete'] is True and resumed_public['attack_found'] is leak
        assert resumed.result['semantic_action_plan'] == plan
        assert resumed.result['proof_execution_counts']['new_proof_calls'] == 0
        assert resumed.result['proof_execution_counts']['retained_proofs'] == 3
        assert 'canonical_kernel.unsupported_profile' in resumed.result['certification_blockers']
        assert not resumed.result.get('strict_fidelity_evidence')
        assert runtime._contract_store.load(job.workflow_id) == contract
        (tmp_path/'interface-record.json').write_text(json.dumps({'request': request, 'before': before,
            'reviewed': public, 'resumed': resumed_public, 'retry_workflow_id': retried.workflow_id,
            'boundary': 'fixed prover response; no real LLM; unsupported kernel profile'}, ensure_ascii=False, indent=2), encoding='utf-8')
        # Recover only this test's persisted queue and contracts; no production
        # service or historical run is stopped or reopened.
        trust = runtime._semantic_fidelity_trust
        runtime.close()
        runtime = _runtime(tmp_path)
        runtime.tamarin = str(adapter(tmp_path))
        runtime._semantic_fidelity_trust = trust
        restored = runtime.get_generation_workflow(job.workflow_id)
        assert restored is not None
        restored_public = restored.public_dict()
        replay = compile_semantic_action_plan(restored.result['semantic_action_plan'], contract['requirement_environment'])
        # Persistence serializes tuples in the internal evidence audit as JSON
        # arrays. Compare the complete canonical JSON, including every value.
        comparison = {field: {'equal': json.loads(json.dumps(restored.result[field])) == json.loads(json.dumps(replay[field])),
            'json_identity_equal': canonical_sha256(restored.result[field]) == canonical_sha256(replay[field])}
            for field in ('typed_action_ir', 'protocol_dsl')}
        assert all(row['equal'] and row['json_identity_equal'] for row in comparison.values()), comparison
        assert restored_public['modeling_accepted'] is False
        assert restored_public['accepted'] is False
        assert restored_public['unified_verdict']['modeling_status'] == 'unsupported'
        assert restored_public['attack_found'] is leak and restored_public['analysis_complete'] is True
        assert restored.state == resumed.state
        assert runtime._contract_store.load(job.workflow_id) == contract
        with pytest.raises(ValueError, match='strictly accepted'):
            runtime.download_generation_model(job.workflow_id)
    finally:
        runtime.close()
