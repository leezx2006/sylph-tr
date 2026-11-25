"""Real HTTP and Lean trace gate with public synthetic external responses.

The synthetic model/prover do not establish protocol security. Both paths
retain final rejection until the existing independent duties are discharged.
"""
from copy import deepcopy
from http.client import HTTPConnection
import json
import threading
import time

import pytest

from integration.test_review_provider_boundary_recovery import host  # noqa: F401
from integration.test_existing_review_handoff import inline_proposal, model_plan, review_request
from integration.test_semantic_action_pipeline import adapter, _fixture_toolchain_identity  # noqa: F401
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.api.server import BenchmarkApiServer
from sylph_tr.runtime.api.security import ApiSecurityPolicy


def _corrupt_one_source_atom(node):
    if isinstance(node, dict):
        if node.get('kind') == 'atom' and 'slot' in node:
            node['slot'] = 9999
            return True
        return any(_corrupt_one_source_atom(child) for child in node.values())
    if isinstance(node, list):
        return any(_corrupt_one_source_atom(child) for child in node)
    return False


@pytest.mark.real_lean
@pytest.mark.parametrize('tamper_trace', [False, True])
def test_confirmed_http_chain_requires_actual_trace_correspondence(host, monkeypatch, tmp_path, tamper_trace):
    runtime, provider = host
    runtime.tamarin = str(adapter(tmp_path))
    runtime._security = ApiSecurityPolicy.from_environment('offline-trace-synthetic-token')
    monkeypatch.setattr(runtime, '_require_capability', lambda _name: None)
    if tamper_trace:
        from sylph_tr.verification import canonical_kernel_bridge as bridge
        original = bridge.lower_candidate

        def corrupt_actual_trace(*args, **kwargs):
            material = original(*args, **kwargs)
            assert _corrupt_one_source_atom(material['witness']['trace_refinement']['source_rules'])
            return material

        def forbidden_prover(*args, **kwargs):
            pytest.fail('trace rejection must precede every prover execution')

        monkeypatch.setattr(bridge, 'lower_candidate', corrupt_actual_trace)
        monkeypatch.setattr('sylph_tr.runtime.workflow.semantic_action_pipeline.seal_compiled_protocol_rules', forbidden_prover)
        monkeypatch.setattr('sylph_tr.runtime.workflow.semantic_action_pipeline.check_file', forbidden_prover)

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
                         'Authorization': 'Bearer offline-trace-synthetic-token'})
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
        assert draft['accepted'] is False
        status, premature = http('/api/generation-workflows', {
            'workflow_kind': 'semantic_action', 'clarification_id': draft['clarification_id']})
        assert status == 400 and premature['error'] == 'invalid_request'
        assert runtime._workflow_jobs == {} and len(provider.requests) == 1
        status, confirmed = http(f'/api/requirement-clarifications/{draft["clarification_id"]}/resolve',
            {'draft_sha256': draft['draft_sha256'], 'confirmed': True, 'patches': []})
        assert status == 200 and confirmed['status'] == 'resolved_requires_fidelity_review', confirmed
        wire = confirmed['generation_input']
        plan = model_plan()
        projection = compile_semantic_action_plan(plan, wire['requirement_environment'])
        runtime._contract_store.registry['tasks']['offline-confirmed-trace'] = {
            **{field: deepcopy(wire[field]) for field in ('natural_language', 'task_mode', 'document_contract', 'requirement_environment')},
            'threat_model': deepcopy(wire['requirement_environment']['threat_model']),
            'property_ast': projection['compiled_protocol']['property_ast'],
            'interpretation_status': 'needs_review', 'review_scope': ['source', 'model', 'threat_model', 'properties'],
            'benchmark_mode': False,
        }
        provider.enqueue(plan)
        status, created = http('/api/generation-workflows', {
            **wire, 'workflow_kind': 'semantic_action', 'host_task_id': 'offline-confirmed-trace',
            'clarification_id': confirmed['clarification_id'], 'provider': 'deepseek', 'model': 'public-fixture-model',
            'model_timeout_seconds': 90, 'text_rag_enabled': True, 'retrieval_scope': 'atomic_only',
            'executable_operator_mode': False, 'operator_cegis_enabled': False})
        assert status == 202 and created['accepted'] is False, created
        workflow_id = created['workflow_id']
        contract = runtime._contract_store.load(workflow_id)
        assert contract['requirement_environment'] == wire['requirement_environment']
        deadline = time.monotonic() + 60
        while True:
            status, public = http(f'/api/generation-workflows/{workflow_id}')
            assert status == 200
            if public['state'] not in {'queued', 'running', 'submitting'}:
                break
            assert time.monotonic() < deadline, public
            threading.Event().wait(.02)
        job = runtime.get_generation_workflow(workflow_id)
        result = job.result
        kernel = result.get('canonical_kernel_check', {})
        assert kernel.get('kernel_authority') == 'lean_kernel', job.error or result
        assert kernel['kernel_execution']['execution']['kernel_process_calls'] == 1
        assert kernel['kernel_execution']['execution']['lean_version']
        assert kernel['full_refinement_proved'] is False
        assert kernel['protocol_security_proved'] is False
        assert kernel['trace_refinement']['discharged_blockers'] == []
        assert kernel['trace_refinement']['official_Tamarin_refinement'] is False
        assert kernel['trace_refinement']['source_DSL_refinement'] is False
        assert kernel['trace_refinement']['protocol_security_proved'] is False
        assert result['accepted'] is False and public['accepted'] is False
        assert public['canonical_kernel_check']['trace_refinement'] == kernel['trace_refinement']
        assert 'witness' not in public['canonical_kernel_check']
        assert len(provider.requests) == 2
        if tamper_trace:
            assert job.state == 'rejected' and result['status'] == 'canonical_kernel_rejected'
            assert kernel['status'] == 'rejected'
            assert kernel['kernel_execution']['value'] is False
            assert kernel['trace_refinement']['kernel_checked'] is False
            assert kernel['trace_refinement']['all_traces_correspond'] is False
            assert 'proof_queue' not in result and 'rule_seal_report' not in result
        else:
            assert kernel['status'] == 'passed' and kernel['kernel_execution']['value'] is True
            assert kernel['trace_refinement']['kernel_checked'] is True
            assert kernel['trace_refinement']['all_traces_correspond'] is True
            assert job.state == 'awaiting_fidelity', job.error or result
            assert result['proof_queue']['state'] == 'verified'
            assert runtime._queue_for_job(job).validate_evidence(result['proof_queue'])
            assert 'typed_signature_key_identity.concrete_refinement_unproved' in result['certification_blockers']
            assert not result['semantic_fidelity_passed']
            assert runtime._contract_store.validate_receipt(workflow_id, result, runtime._execution_receipts[workflow_id])
        assert runtime._contract_store.load(workflow_id) == contract
        (tmp_path / 'trace-http-evidence.json').write_text(json.dumps({
            'scope': 'real HTTP/workflow and Lean trace core; synthetic model/prover; not protocol security',
            'http': exchanges, 'workflow_id': workflow_id, 'tamper_trace': tamper_trace,
            'contract_sha256': canonical_sha256(contract), 'kernel': kernel,
            'model_spthy': projection['compiled_protocol']['model_spthy'],
            'accepted': result['accepted'], 'provider_requests': len(provider.requests),
        }, ensure_ascii=False, indent=2), encoding='utf-8')
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)
        assert not thread.is_alive()
