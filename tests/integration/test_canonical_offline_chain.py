"""Current HTTP chain with real Lean, public replies and a bounded fake prover.

This proves offline integration and strict authority composition, including the
typed-key refinement blocker. It proves neither real model quality, a Tamarin
theorem nor benchmark effectiveness. No oracle loads.
"""
from copy import deepcopy
from http.client import HTTPConnection
import json
import threading
import time

import pytest

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from integration.test_review_provider_boundary_recovery import host
from integration.test_existing_review_handoff import inline_proposal, model_plan, review_request, SOURCE
from integration.test_semantic_action_pipeline import adapter, _fixture_toolchain_identity  # noqa: F401
from sylph_tr.acceptance.strict_verdict import strict_review_binding
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.api.server import BenchmarkApiServer
from sylph_tr.runtime.api.security import ApiSecurityPolicy
from sylph_tr.runtime.providers.call_evidence import verify_model_call_directory
from sylph_tr.runtime.workflow.semantic_action_pipeline import (
    make_semantic_action_fidelity_evidence, REQUIRED_SEMANTIC_FIDELITY_CHECKS,
    semantic_action_fidelity_binding_for_candidate,
)


@pytest.mark.real_lean
@pytest.mark.parametrize('tamper_lowering', [False, True, 'local_refinement'])
def test_confirmed_http_chain_keeps_rag_delivery_proof_and_independent_review_bound(host, monkeypatch, tmp_path, tamper_lowering):
    runtime, provider = host
    runtime.tamarin = str(adapter(tmp_path))
    runtime._security = ApiSecurityPolicy.from_environment('offline-chain-synthetic-token')
    # The actual execution below uses the Python fake through the real bounded
    # supervisor; installed real-tool capability probes are outside this test.
    monkeypatch.setattr(runtime, '_require_capability', lambda _name: None)
    if tamper_lowering:
        from dataclasses import replace
        from sylph_tr.verification import canonical_kernel_bridge as bridge
        original = bridge.lower_candidate

        def corrupt_actual_state(*args, **kwargs):
            material = original(*args, **kwargs)
            # The source/model-derived numeric witness still describes the
            # original state. The real kernel must reject this contradictory
            # lowering, even though the Python producer claims no failure.
            if tamper_lowering == 'local_refinement':
                row = material['witness']['local_refinement']['fact_obligations'][0]
                row['source']['arguments'][0] = {'kind': 'atom', 'slot': 9999}
            else:
                material['state'] = replace(material['state'], open_obligations=('injected_unclosed_obligation',))
            return material

        def forbidden_prover(*args, **kwargs):
            raise AssertionError('kernel rejection must precede every Tamarin execution')

        monkeypatch.setattr(bridge, 'lower_candidate', corrupt_actual_state)
        monkeypatch.setattr('sylph_tr.runtime.workflow.semantic_action_pipeline.seal_compiled_protocol_rules', forbidden_prover)
        monkeypatch.setattr('sylph_tr.runtime.workflow.semantic_action_pipeline.check_file', forbidden_prover)
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    runtime._semantic_fidelity_trust = {'offline-independent-reviewer': key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)}
    server = BenchmarkApiServer(('127.0.0.1', 0), runtime)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    exchanges = []

    def http(path, payload=None):
        client = HTTPConnection('127.0.0.1', server.server_port, timeout=20)
        try:
            client.request('POST' if payload is not None else 'GET', path,
                body=json.dumps(payload) if payload is not None else None,
                headers={'Content-Type': 'application/json', 'X-Sylph-TR-Client': 'benchmark-console',
                    'Authorization': 'Bearer offline-chain-synthetic-token'})
            response = client.getresponse()
            value = json.loads(response.read())
            exchanges.append({'path': path, 'status': response.status})
            return response.status, value
        finally:
            client.close()

    try:
        provider.enqueue(inline_proposal())
        status, draft = http('/api/requirement-clarifications', {
            **review_request(), 'task_mode': 'model_existing', 'provider': 'deepseek', 'model': 'public-fixture-model'})
        assert status == 200 and draft['status'] == 'needs_outline_confirmation', draft
        assert not draft['accepted'] and len(provider.requests) == 1
        status, blocked = http('/api/generation-workflows', {
            'workflow_kind': 'semantic_action', 'clarification_id': draft['clarification_id']})
        assert status == 400 and blocked['error'] == 'invalid_request', blocked
        assert runtime._workflow_jobs == {} and len(provider.requests) == 1
        resolve_path = f'/api/requirement-clarifications/{draft["clarification_id"]}/resolve'
        assert http(resolve_path, {'draft_sha256': draft['draft_sha256'], 'confirmed': False, 'patches': []})[0] == 400
        status, confirmed = http(resolve_path, {'draft_sha256': draft['draft_sha256'], 'confirmed': True, 'patches': []})
        assert status == 200 and confirmed['status'] == 'resolved_requires_fidelity_review', confirmed
        assert not confirmed['accepted'] and not confirmed['semantic_fidelity_passed']
        wire = confirmed['generation_input']
        plan = model_plan()  # Hand-authored public response, independent of any benchmark oracle.
        projection = compile_semantic_action_plan(plan, wire['requirement_environment'])
        runtime._contract_store.registry['tasks']['offline-confirmed-chain'] = {
            **{field: deepcopy(wire[field]) for field in ('natural_language', 'task_mode', 'document_contract', 'requirement_environment')},
            'threat_model': deepcopy(wire['requirement_environment']['threat_model']),
            'property_ast': projection['compiled_protocol']['property_ast'],
            'interpretation_status': 'needs_review', 'review_scope': ['source', 'model', 'threat_model', 'properties'],
            'benchmark_mode': False,
        }
        provider.enqueue(plan)
        status, created = http('/api/generation-workflows', {
            **wire, 'workflow_kind': 'semantic_action', 'host_task_id': 'offline-confirmed-chain',
            'clarification_id': confirmed['clarification_id'], 'provider': 'deepseek', 'model': 'public-fixture-model',
            'model_timeout_seconds': 90, 'text_rag_enabled': True, 'retrieval_scope': 'atomic_only',
            'executable_operator_mode': False, 'operator_cegis_enabled': False})
        assert status == 202 and not created['accepted'], created
        identity = created['workflow_id']
        contract = runtime._contract_store.load(identity)
        assert contract['task_mode'] == 'model_existing'
        assert contract['requirement_environment'] == wire['requirement_environment']
        deadline = time.monotonic() + 60
        while True:
            status, public = http(f'/api/generation-workflows/{identity}')
            assert status == 200
            if public['state'] not in {'queued', 'running', 'submitting'}:
                break
            assert time.monotonic() < deadline, public
            threading.Event().wait(.02)
        job = runtime.get_generation_workflow(identity)
        kernel = job.result.get('canonical_kernel_check', {})
        assert kernel.get('kernel_authority') == 'lean_kernel', job.error or job.result
        assert kernel['kernel_execution']['execution']['kernel_process_calls'] == 1
        assert kernel['kernel_execution']['execution']['lean_version']
        assert kernel['full_refinement_proved'] is False
        assert public['canonical_kernel_check']['status'] == kernel['status']
        assert 'witness' not in public['canonical_kernel_check']
        if tamper_lowering:
            assert job.state == 'rejected' and job.result['status'] == 'canonical_kernel_rejected'
            assert kernel['status'] == 'rejected' and kernel['kernel_execution']['value'] is False
            assert not job.result['accepted'] and not public['accepted']
            assert 'proof_queue' not in job.result and 'rule_seal_report' not in job.result
            assert len(provider.requests) == 2
            return
        assert kernel['status'] == 'passed' and kernel['kernel_execution']['value'] is True
        assert kernel['source_target']['checked'] and kernel['source_target']['passed']
        assert kernel['local_refinement']['lean_checked']
        assert kernel['local_refinement']['discharged_blockers'] == []
        assert kernel['local_refinement']['source_leaf_counts']['verification_identity'] > 0
        assert job.state == 'awaiting_fidelity', job.error or job.result
        result = deepcopy(job.result)
        assert not result['accepted'] and not public['accepted']
        assert result['proof_queue']['state'] == 'verified'
        assert runtime._queue_for_job(job).validate_evidence(result['proof_queue'])
        assert runtime._contract_store.validate_receipt(identity, result, runtime._execution_receipts[identity])
        assert result['proofs'] and all(row['runtime_identity'] and row['execution_command'] for row in result['proofs'])
        assert len(provider.requests) == 2
        generation = json.loads(provider.requests[1]['messages'][-1]['content'])
        assert generation['natural_language_requirement'] == SOURCE
        assert generation['task_mode'] == 'model_existing'
        assert 'security_goals' not in generation['public_requirement_environment']
        assert 'property_ast' not in generation
        assert generation['atomic_guidance']['operators']
        assert result['retrieval']['channels']['public_knowledge']['enabled'] is False
        records = runtime._model_ledger_snapshot(identity)['model_call_records']
        assert len(records) == 1
        assert records[0]['canonical_guidance_delivery']['status'] == 'sent_to_provider'
        assert records[0]['canonical_guidance_delivery']['prepared_context_matches_actual'] is True
        assert verify_model_call_directory(runtime.artifacts_root / records[0]['artifact_directory'])['passed']
        review = strict_review_binding(contract, result)
        binding = semantic_action_fidelity_binding_for_candidate(
            requirement_environment=wire['requirement_environment'], semantic_action_plan=plan,
            document_contract=wire['document_contract'], source_text=SOURCE)
        evidence = make_semantic_action_fidelity_evidence(binding,
            checks={name: True for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS},
            evaluator='offline-independent-reviewer', signing_private_key=private,
            evaluation_report_sha256=canonical_sha256(review))
        bad = deepcopy(review)
        bad['proof_report_sha256'] = '0' * 64
        review_path = f'/api/generation-workflows/{identity}/semantic-fidelity'
        assert http(review_path, {'review': bad, 'evidence': evidence})[0] == 400
        assert runtime.get_generation_workflow(identity).result == result
        status, final = http(review_path, {'review': review, 'evidence': evidence})
        assert status == 200 and final['accepted'] is False, final
        assert final['semantic_fidelity_passed'] and final['executability_proved'] and final['security_goal_proved']
        # The confirmed input names a concrete key pair. The independent
        # symbolic proof/review do not discharge its concrete refinement.
        reviewed_result = runtime.get_generation_workflow(identity).result
        assert final['experimental_features'] == reviewed_result['experimental_features'] == ['typed_signature_key_identity']
        assert final['certification_blockers'] == reviewed_result['certification_blockers'] == ['typed_signature_key_identity.concrete_refinement_unproved']
        assert final['unified_verdict']['modeling_status'] == 'unsupported'
        assert final['unified_verdict']['reason'] == 'unmet certification blockers'
        # Even a newly host-authenticated envelope cannot erase an actual
        # typed-key refinement duty by deleting its presentation label.
        from sylph_tr.acceptance.strict_verdict import evaluate_strict_verdict
        stripped = deepcopy(reviewed_result)
        stripped['certification_blockers'] = []
        stripped['result_sha256'] = canonical_sha256({k: v for k, v in stripped.items() if k != 'result_sha256'})
        receipt = runtime._contract_store.execution_receipt(identity, stripped)
        checked = evaluate_strict_verdict(stripped, contract=contract,
            receipt_valid=runtime._contract_store.validate_receipt(identity, stripped, receipt),
            queue=runtime._queue_for_job(job), model_root=runtime.artifacts_root / 'semantic-action-workflows',
            trusted_fidelity_evaluators=runtime._semantic_fidelity_trust)
        assert checked['accepted'] is False and 'refinement obligations were removed' in checked['reason']
        assert len(provider.requests) == 2, 'review must not repeat extraction or generation'
        assert runtime._contract_store.load(identity) == contract
        (tmp_path / 'offline-chain-evidence.json').write_text(json.dumps({
            'scope': 'real Lean static bridge; synthetic provider/prover/reviewer; not a Tamarin or model experiment',
            'http': exchanges, 'workflow_id': identity, 'contract_sha256': canonical_sha256(contract),
            'review': review, 'provider_requests': len(provider.requests)}, indent=2), encoding='utf-8')
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()
