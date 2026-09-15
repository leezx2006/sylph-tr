"""Fixed transport and real host boundaries; no live LLM or existing service."""
from copy import deepcopy
import threading
from unittest.mock import patch
import pytest

from integration.test_semantic_action_pipeline import adapter
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_semantic_action_plan import base_environment, base_plan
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
        assert before['analysis_complete'] is True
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
        assert public['modeling_accepted'] is True, public['unified_verdict']
        assert public['accepted'] is (not leak)
        assert public['attack_found'] is leak
        assert public['execution_state'] == ('completed' if leak else 'succeeded')
        with patch.object(runtime._task_executor, 'cancel', side_effect=AssertionError('terminal modeling result reached worker cancellation')):
            terminal, already = runtime.cancel_generation_workflow(job.workflow_id)
            assert already is True
            assert terminal.state == reviewed.state
        for operation in ('retry', 'resume'):
            with pytest.raises(ValueError, match='modeling.already_analyzed'):
                runtime.retry_generation_workflow(job.workflow_id) if operation == 'retry' else runtime.resume_semantic_action_workflow(job.workflow_id, {})
        if leak:
            with pytest.raises(ValueError, match='strictly accepted'):
                runtime.download_generation_model(job.workflow_id)
        else:
            assert runtime.download_generation_model(job.workflow_id) == projection['compiled_protocol']['model_spthy'].encode('utf-8')
        (tmp_path/'interface-record.json').write_text(json.dumps({'request': request, 'before': before, 'reviewed': public, 'boundary': 'fixed prover response; no real LLM'}, ensure_ascii=False, indent=2), encoding='utf-8')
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
        comparison = {field: {'equal': restored.result[field] == replay[field],
            'json_identity_equal': canonical_sha256(restored.result[field]) == canonical_sha256(replay[field])}
            for field in ('typed_action_ir', 'protocol_dsl')}
        assert restored_public['modeling_accepted'] is True, (restored_public['unified_verdict'].get('modeling_reason'), comparison)
        assert restored_public['accepted'] is (not leak)
        assert restored.state == reviewed.state
        assert runtime._contract_store.load(job.workflow_id) == contract
        with pytest.raises(ValueError, match='modeling.already_analyzed'):
            runtime.resume_semantic_action_workflow(job.workflow_id, {})
    finally:
        runtime.close()
