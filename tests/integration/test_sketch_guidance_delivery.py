"""Actual runtime -> HTTP request boundary; transport/prover are test doubles.

No external request is made. Fixed responses do not measure LLM capability.
"""
from copy import deepcopy
import io
import json
import threading
from pathlib import Path
import subprocess
from unittest.mock import patch

import pytest

from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
from sylph_tr.hashing import canonical_sha256
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_sketch_guidance import public_fixture
from unit.test_benchmark_rag_isolation import policy, host_manifest
from current_requirements import current_import_fixture


@pytest.mark.parametrize('rag_enabled', [True, False])
def test_actual_http_payload_has_atomic_guidance_and_repair_dependencies(tmp_path, rag_enabled):
    runtime = _runtime(tmp_path)
    runtime.trusted_public_rag_catalog = []
    environment, correct = public_fixture()
    environment = current_import_fixture(environment, 'Authenticate Alice to Bob.')
    bad = deepcopy(correct)
    public_key = next(op['key_ref'] for s in correct['steps'] for op in s['operations'] if op['kind'] == 'verify_registered_signature')
    failed = next(s for s in bad['steps'] if any(op['kind'] == 'sign_registered' for op in s['operations']))
    next(op for op in failed['operations'] if op['kind'] == 'sign_registered')['key_ref'] = public_key
    original_step = next(s for s in correct['steps'] if s['step_id'] == failed['step_id'])
    patch_response = {'schema_version': 'sylph-tr.semantic-action-plan-patch/1.0',
                      'protocol_id': environment['protocol_id'], 'step_id': failed['step_id'], 'operations': original_step['operations']}
    responses = [bad, patch_response]
    calls, retrievals = [], []

    def http(request, **kwargs):
        body = json.loads(request.data)
        calls.append(body)
        retrievals.append(deepcopy(runtime._model_call_context.retrieval_payload))
        assert responses, 'unexpected additional external call'
        return io.BytesIO(json.dumps({'choices': [{'message': {'content': json.dumps(responses.pop(0))}, 'finish_reason': 'stop'}],
                                    'usage': {'prompt_tokens': 0, 'completion_tokens': 0, 'total_tokens': 0}}).encode())

    def pipeline(**kwargs):
        try:
            compile_semantic_action_plan(kwargs['semantic_action_plan'], kwargs['requirement_environment'])
        except SemanticActionError as exc:
            return {'status': 'semantic_action_rejected', 'accepted': False, 'semantic_fidelity_passed': False,
                    'executability_proved': False, 'security_goal_proved': False, 'diagnostic': exc.to_data()}
        return {'status': 'semantic_fidelity_required', 'accepted': False, 'semantic_fidelity_passed': False,
                'executability_proved': True, 'security_goal_proved': True, 'proofs': []}

    try:
        with patch.object(runtime, '_require_capability'), patch.object(runtime._task_executor, 'submit'):
            job = runtime.start_semantic_action_workflow({'natural_language': 'Authenticate Alice to Bob.',
                'requirement_environment': environment, 'provider': 'deepseek',
                'executable_operator_mode': False, 'text_rag_enabled': rag_enabled})
        with patch('sylph_tr.benchmark.server.urlopen', side_effect=http), patch.object(
                # Only replace the registry lookup with an independent test
                # trust root; actual content filtering/validation still runs.
                runtime, '_rag_policy', return_value=policy(host_manifest())), patch(
                'sylph_tr.benchmark.server.run_semantic_action_pipeline', side_effect=pipeline):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        done = runtime.get_generation_workflow(job.workflow_id)
        assert len(calls) == 2, (done.error, done.result)
        assert done.result['accepted'] is False  # a fixture cannot grant strict success
        for request, retrieval in zip(calls, retrievals):
            body = json.loads(request['messages'][-1]['content'])
            guide = body['atomic_guidance']
            assert bool(guide['operators']) is rag_enabled
            assert guide['delivered_sha256'] == canonical_sha256(guide['operators'])
            assert guide['retrieval_sha256'] == retrieval['retrieval_sha256']
            source_hashes = {r['operator_id']: r['source_hash'] for r in retrieval['retrieved_atomic_operators']}
            assert all(source_hashes[r['operator_id']] == r['source_hash'] for r in guide['operators'])
            assert 'security_goals' not in body['public_requirement_environment']
            assert body['dependency_context']['proof_authority'] == 'none'
        repair = json.loads(calls[-1]['messages'][-1]['content'])
        assert repair['dependency_context']['candidate_sha256'] == canonical_sha256(bad)
        assert repair['dependency_context']['candidate_status'] == 'failed_candidate'
        assert any(row.get('step_id') != failed['step_id'] and row.get('outputs')
                   for row in repair['dependency_context']['relations']['data'])
        records = runtime._model_ledger_snapshot(job.workflow_id)['model_call_records']
        assert len(records) == 2
        assert [r['request_sha256'] for r in records] == [canonical_sha256(r) for r in calls]
        assert [r['retrieval_sha256'] for r in records] == [canonical_sha256(r) for r in retrievals]
        with patch.object(runtime, '_require_capability'), patch.object(runtime._task_executor, 'submit'):
            retry = runtime.retry_generation_workflow(job.workflow_id)
        assert retry.text_rag_enabled is rag_enabled
        assert retry.requirement_environment == done.requirement_environment
        with patch('sylph_tr.benchmark.server.urlopen', side_effect=http), patch.object(
                runtime, '_rag_policy', return_value=policy(host_manifest())), patch(
                'sylph_tr.benchmark.server.run_semantic_action_pipeline', side_effect=pipeline):
            runtime._execute_semantic_action_workflow(retry.workflow_id, threading.Event())
        retried = runtime.get_generation_workflow(retry.workflow_id)
        # A valid unchanged action checkpoint is reused, not resampled. This
        # is a retry execution test, not evidence of an additional model call.
        assert len(calls) == 2, (retried.error, retried.result)
        assert retried.result['accepted'] is False
        retry_records = runtime._model_ledger_snapshot(retry.workflow_id)['model_call_records']
        assert retry_records == []
        assert retried.requirement_environment == done.requirement_environment
        assert retried.text_rag_enabled is rag_enabled
        # Explicit fixture artifacts, distinct from provider execution evidence.
        (tmp_path / 'transport-fixture.json').write_text(json.dumps({'origin': 'fixed_transport_fixture_not_llm',
            'requests': calls, 'retrievals': retrievals}, ensure_ascii=False, indent=2), encoding='utf-8')
    finally:
        runtime.close()


def test_paired_guidance_uses_same_reviewed_public_projection():
    from unit.test_paired_generation_entry import public_task
    from unit.test_semantic_action_plan import base_environment
    from sylph_tr.benchmark.paired_generation_entry import build_pair_packets, generate_plan_once
    task = public_task()
    packets = build_pair_packets(task, approved_public_sha256=canonical_sha256(task), environment=base_environment())
    received = []
    class TransportFixture:
        def call_once(self, **kwargs):
            received.append(kwargs)
            return {'fixture_only': True}
    for arm in ('A', 'B'):
        generate_plan_once(TransportFixture(), packets[arm], timeout_seconds=1)
    a, b = [json.loads(row['messages'][0]['content']) for row in received]
    assert a['atomic_guidance'] == []
    receive = next(row for row in b['atomic_guidance'] if row['operator_id'] == 'receive')
    assert 'declared message previously sent' not in receive['contract']['preconditions']
    assert receive['proof_authority'] == 'none'


def test_codex_transport_preserves_guidance_schema_and_retrieval_evidence(tmp_path):
    from sylph_tr.generation.semantic_action_rag import build_semantic_action_retrieval, atomic_prompt_guidance
    from sylph_tr.generation.semantic_action_context import dependency_context
    from sylph_tr.generation.semantic_action_plan import semantic_action_plan_contract
    from sylph_tr.generation.json_schema import validate_json_schema
    runtime = _runtime(tmp_path)
    environment, plan = public_fixture()
    retrieval = build_semantic_action_retrieval(natural_language='sign and verify', atomic_only=True)
    payload = {'atomic_guidance': atomic_prompt_guidance(retrieval, enabled=True),
               'dependency_context': dependency_context(environment, candidate_id='transport-fixture')}
    prompts, schemas = [], []
    def process(command, **kwargs):
        prompts.append(json.loads(kwargs['input'].split('\n', 1)[1]))
        schemas.append(json.loads(Path(command[command.index('--output-schema') + 1]).read_text(encoding='utf-8')))
        Path(command[command.index('--output-last-message') + 1]).write_text(
            json.dumps({'result': plan}), encoding='utf-8')
        return subprocess.CompletedProcess(command, 0, '{"type":"turn.completed","usage":{"input_tokens":0,"output_tokens":0}}\n', '')
    try:
        runtime._model_call_context.provider = 'codex_app_cli'
        runtime._model_call_context.workflow_id = 'fixture-guidance'
        runtime._model_call_context.retrieval_payload = retrieval
        with patch('sylph_tr.benchmark.codex_cli_provider._run_cancellable_cli', side_effect=process):
            runtime._call_generation_chat(messages=[{'role':'user', 'content':json.dumps(payload)}],
                model='gpt-5.6-sol', temperature=0, max_tokens=1000, timeout_seconds=10,
                response_schema=semantic_action_plan_contract(environment), schema_name='semantic_action_plan')
        assert len(prompts) == 1
        assert json.loads(prompts[0]['messages'][0]['content']) == payload
        # The transport must constrain the plan itself, not a serialized string.
        assert 'result_json' not in schemas[0]['properties']
        assert validate_json_schema({'result': plan}, schemas[0])['passed']
        wrong_role = deepcopy(plan)
        signing_step = next(step for step in wrong_role['steps']
                            if any(op['kind'] == 'sign_registered' for op in step['operations']))
        signing_step['role'] = 'Bob'
        assert not validate_json_schema({'result': wrong_role}, schemas[0])['passed']
        wrong_key = deepcopy(plan)
        signing = next(op for step in wrong_key['steps'] for op in step['operations']
                       if op['kind'] == 'sign_registered')
        signing['key_ref'] = 'alice_pk'
        assert not validate_json_schema({'result': wrong_key}, schemas[0])['passed']
        record = runtime._model_ledger_snapshot('fixture-guidance')['model_call_records'][0]
        assert record['prompt_sha256'] == canonical_sha256(prompts[0])
        assert record['retrieval_sha256'] == canonical_sha256(retrieval)
        assert record['transport_schema_sha256'] == canonical_sha256(schemas[0])
        provider = runtime._model_call_context.codex_provider
        saved = json.loads((provider.artifacts_root / record['artifact_dir'] / 'retrieval.json').read_text(encoding='utf-8'))
        assert saved == retrieval
    finally:
        runtime.close()
