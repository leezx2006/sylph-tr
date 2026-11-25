"""Public, isolated pre-generation review. No real LLM or prover calls."""
import json
from copy import deepcopy
from unittest.mock import patch

import pytest

from integration.test_requirement_clarification_runtime import isolate_host_configuration, queue
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_review_provenance_transport import inline_proposal

SOURCE = "Alice signs a fresh challenge from Bob. Bob verifies Alice's signature."
IDS = ['participants', 'cryptography', 'initial_trust', 'interaction', 'state_and_threat', 'goals']


def proposal():
    return {'sections': {key: {'text': SOURCE if key == 'participants' else '',
        'quotes': [SOURCE] if key == 'participants' else [],
        'question': '' if key == 'participants' else 'Please specify this requirement.'} for key in IDS}}


def request(**extra):
    return {'intent': 'extract_protocol_requirements', 'natural_language': SOURCE,
        'protocol_id': 'Reviewed', 'task_mode': 'synthesize_new', 'provider': 'codex_app_cli',
        'model': 'gpt-5.6-sol', 'reasoning_effort': 'low', 'confirm_model_calls': True, **extra}


def prepare(runtime, output=None):
    """Seed an isolated HISTORICAL record, not the current extraction endpoint."""
    import uuid
    from sylph_tr.requirements.requirement_outline import build_outline
    draft = build_outline(request(), output or proposal())
    draft['clarification_id'] = uuid.uuid4().hex[:24]
    runtime._contract_store.save_clarification(draft['clarification_id'], 'draft', draft)
    return draft


def response(draft):
    return {'draft_sha256': draft['draft_sha256'], 'confirmed': True,
        'sections': {key: {'text': draft['sections'][key]['text'], 'retain_unknown': key != 'participants'} for key in IDS}}


def test_extract_then_confirm_binds_exact_source_without_certifying(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        draft = prepare(runtime)
        assert list(draft['sections']) == IDS
        assert draft['sections']['goals']['status'] == 'unknown'
        assert not draft['accepted']
        with pytest.raises(ValueError, match='needs_revalidation'):
            runtime.start_semantic_action_workflow({'clarification_id': draft['clarification_id']})
        resolved = runtime.resolve_requirement_clarification(draft['clarification_id'], response(draft))
        assert resolved['generation_input']['natural_language'].startswith(SOURCE + '\n')
        assert resolved['generation_input']['document_contract'] is None  # no fabricated structural contract
        assert not resolved['semantic_fidelity_passed'] and not resolved['accepted']
        assert resolved['reviewed_sections']['goals']['retain_unknown']
        assert runtime.get_requirement_clarification(draft['clarification_id']) == resolved
        with pytest.raises(ValueError, match='needs_revalidation'):
            queue(runtime, resolved)
        with pytest.raises(ValueError, match='needs_revalidation'):
            queue(runtime, resolved, natural_language=SOURCE + ' changed')
    finally:
        runtime.close()


@pytest.mark.parametrize('change', ['confirmation', 'unknown', 'missing', 'hash'])
def test_confirmation_cannot_silently_fill_or_drop_unknown_fields(tmp_path, change):
    runtime = _runtime(tmp_path)
    try:
        draft = prepare(runtime)
        body = response(draft)
        if change == 'confirmation': body['confirmed'] = False
        if change == 'unknown': body['sections']['goals']['retain_unknown'] = False
        if change == 'missing': del body['sections']['goals']
        if change == 'hash': body['draft_sha256'] = '0' * 64
        with pytest.raises(ValueError):
            runtime.resolve_requirement_clarification(draft['clarification_id'], body)
        assert runtime.get_requirement_clarification(draft['clarification_id'])['status'] == 'needs_outline_confirmation'
    finally:
        runtime.close()


def test_invalid_quotes_hidden_fields_and_unconfirmed_calls_rejected(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('must not call')):
            for extra in ({'confirm_model_calls': False}, {'host_task_id': 'frozen'}, {'blind_oracle': {}}, {'provider': 'invented'}):
                with pytest.raises(ValueError): runtime.prepare_requirement_clarification(request(**extra))
        bad = proposal()
        bad['sections']['participants']['quotes'] = ['invented quote']
        with pytest.raises(ValueError, match='quote'): prepare(runtime, bad)
        bad = proposal()
        bad['property_ast'] = {'hidden': True}
        with pytest.raises(ValueError): prepare(runtime, bad)
        assert runtime.history_payload()['items'] == []
    finally:
        runtime.close()


def test_confirmation_is_immutable_and_user_edits_are_not_source_quotes(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        draft = prepare(runtime)
        body = response(draft)
        body['sections']['goals'] = {'text': 'Authenticate Alice, not mutual authentication.', 'retain_unknown': False}
        result = runtime.resolve_requirement_clarification(draft['clarification_id'], body)
        assert result['reviewed_sections']['goals']['origin'] == 'user_supplement'
        assert runtime.resolve_requirement_clarification(draft['clarification_id'], body) == result
        body['sections']['goals']['text'] = 'Mutual authentication'
        with pytest.raises(ValueError, match='immutable'):
            runtime.resolve_requirement_clarification(draft['clarification_id'], body)
    finally:
        runtime.close()


@pytest.mark.parametrize('provider', ['deepseek', 'codex_app_cli'])
def test_real_provider_transport_outline_confirmation_generation_and_restart(tmp_path, provider):
    import io
    import subprocess
    import threading
    from pathlib import Path
    from unit.test_semantic_action_plan import base_plan
    from unit.test_structured_requirement_review import review_request
    runtime = _runtime(tmp_path)
    wires = []
    def http(req, **kwargs):
        wires.append(json.loads(req.data))
        value = inline_proposal() if len(wires) == 1 else base_plan()
        return io.BytesIO(json.dumps({'choices': [{'message': {'content': json.dumps(value)}, 'finish_reason': 'stop'}]}).encode())
    def cli(command, **kwargs):
        wires.append(json.loads(kwargs['input'].split('\n', 1)[1]))
        value = inline_proposal() if len(wires) == 1 else base_plan()
        Path(command[command.index('--output-last-message') + 1]).write_text(json.dumps({'result': value}), encoding='utf-8')
        return subprocess.CompletedProcess(command, 0, '{"type":"turn.completed","usage":{"input_tokens":0,"output_tokens":0}}\n', '')
    try:
        with patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch(
            'sylph_tr.benchmark.server.urlopen', side_effect=http), patch(
            'sylph_tr.benchmark.codex_cli_provider._run_cancellable_cli', side_effect=cli), patch(
            'sylph_tr.benchmark.server.run_semantic_action_pipeline', return_value={'status': 'semantic_fidelity_required', 'accepted': False}):
            draft = runtime.prepare_requirement_clarification({**review_request(), 'provider': provider})
            assert vars(runtime._model_call_context) == {}
            extraction = json.loads(wires[0]['messages'][-1]['content'])
            assert extraction['natural_language_requirement'] == review_request()['natural_language']
            assert list(extraction['section_questions']) == IDS
            assert 'property_ast' not in extraction
            assert 'result_json' not in json.dumps(wires[0])
            resolved = runtime.resolve_requirement_clarification(draft['clarification_id'], {'draft_sha256': draft['draft_sha256'], 'confirmed': True, 'patches': []})
            from integration.test_structured_requirement_review_runtime import queue as structured_queue
            job = structured_queue(runtime, resolved, provider=provider)
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
            assert len(wires) == 1, job.error  # host action composition, NO second requirement interpretation
            assert job.result.get('semantic_action_plan'), job.error
            assert not job.public_dict()['accepted']
        (tmp_path / 'requests-fixture-only.json').write_text(json.dumps({'real_llm_calls': 0,
            'real_proofs': 0, 'requests': wires, 'outline': draft, 'resolution': resolved}, ensure_ascii=False, indent=2), encoding='utf-8')
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    try:
        assert restored.get_requirement_clarification(draft['clarification_id']) == resolved
    finally:
        restored.close()


def test_partial_known_section_question_requires_supplement_or_unknown_ack(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        value = proposal()
        value['sections']['participants']['question'] = 'Are there additional roles?'
        draft = prepare(runtime, value)
        with pytest.raises(ValueError, match='unknown'):
            runtime.resolve_requirement_clarification(draft['clarification_id'], response(draft))
    finally:
        runtime.close()


def test_frontend_api_and_authenticated_proxy_complete_real_http_review_flow(tmp_path):
    """Real TS API/helpers/proxy + HTTP server/store. Only LLM and job execution are substitutes."""
    import os
    import subprocess
    import threading
    from pathlib import Path
    from sylph_tr.benchmark.server import BenchmarkApiServer
    from unit.test_structured_requirement_review import review_request
    runtime = _runtime(tmp_path)
    runtime.security.console_token = 'outline-test-backend'
    host = BenchmarkApiServer(('127.0.0.1', 0), runtime)
    thread = threading.Thread(target=host.serve_forever, daemon=True)
    thread.start()
    code = r'''
import assert from 'node:assert/strict';
import path from 'node:path';
import {loadSource} from './tests/helpers/render-source.mjs';
const {SylphApi} = loadSource(path.resolve('app/lib/api.ts'));
const {outlineResponse, reviewedNaturalLanguageInput} = loadSource(path.resolve('app/lib/requirementClarification.ts'));
const proxy = loadSource(path.resolve('app/api/sylph/[...path]/route.ts'));
globalThis.window = globalThis;
const networkFetch = globalThis.fetch;
globalThis.fetch = async (url, init) => {
  if (!String(url).startsWith('http://127.0.0.1:3000/')) return networkFetch(url, init);
  const request = new Request(url, {...init, headers: {...init.headers, origin: 'http://127.0.0.1:3000'}});
  return proxy[request.method](request, {params: Promise.resolve({path: new URL(url).pathname.split('/').slice(3)})});
};
const api = new SylphApi('http://127.0.0.1:3000/api/sylph');
const input = JSON.parse(process.env.OUTLINE_TEST_INPUT);
const receipt = await api.startRequirementExtraction(input);
const draft = await api.waitRequirementExtraction(receipt);
assert.equal(draft.status, 'needs_outline_confirmation');
await assert.rejects(api.startSemanticActionWorkflow({clarification_id: draft.clarification_id}), /confirmation/);
const reviewModule = await import('./app/lib/requirementClarification.ts');
const resolved = await api.resolveRequirementClarification(draft.clarification_id, reviewModule.structuredReviewResponse(draft, {}, true, input.natural_language));
assert.equal(resolved.issues.length, 0);
assert.deepEqual(resolved.semantic_plan, draft.semantic_plan);
assert.equal(resolved.accepted, false);
const frozen = reviewedNaturalLanguageInput(resolved, input.natural_language, '', 'signature_goal', input.protocol_id);
assert.equal(frozen.document_contract, null);
assert.equal(frozen.natural_language, input.natural_language);
assert.equal(frozen.signature_goal_mode, false);
const job = await api.startSemanticActionWorkflow({...frozen, provider: 'codex_app_cli', text_rag_enabled: false});
assert.equal(job.input.clarification_id, draft.clarification_id);
assert.equal(job.input.natural_language, frozen.natural_language);
assert.equal(job.accepted, false);
await assert.rejects(api.startSemanticActionWorkflow({...frozen, natural_language: 'changed'}), /binding/);
console.log(JSON.stringify({transport: 'actual_frontend_proxy_to_isolated_http_backend', real_llm_calls: 0, real_proofs: 0, clarification_id: draft.clarification_id, workflow_id: job.workflow_id}));
'''
    real_submit = runtime._task_executor.submit
    def submit_only_extraction(key, work, **kwargs):
        if key.startswith('workflow:outline-'):
            return real_submit(key, work, **kwargs)
        return None
    try:
        with patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(runtime, '_require_capability'), patch.object(runtime._task_executor, 'submit', side_effect=submit_only_extraction), patch.object(
            runtime, '_call_generation_chat', return_value={'choices': [{'message': {'content': json.dumps(inline_proposal())}, 'finish_reason': 'stop'}]}):
            run = subprocess.run(['node', '--input-type=module', '-e', code], cwd=Path(__file__).resolve().parents[2] / 'apps/benchmark-web',
                env={**os.environ, 'SYLPH_TR_BACKEND_URL': f'http://127.0.0.1:{host.server_port}', 'SYLPH_TR_PROXY_AUTH_MODE': 'local',
                     'SYLPH_TR_LOCAL_SESSION_TOKEN': 'outline-test-session', 'SYLPH_TR_CONSOLE_TOKEN': 'outline-test-backend',
                     'OUTLINE_TEST_INPUT': json.dumps(review_request())}, text=True, encoding='utf-8', capture_output=True, timeout=40)
        (tmp_path / 'http-proxy-result.txt').write_text(run.stdout + run.stderr, encoding='utf-8')
        assert run.returncode == 0, run.stdout + run.stderr
    finally:
        host.shutdown(); host.server_close(); thread.join(timeout=5); runtime.close()


def test_source_whitespace_is_not_silently_rebound_and_truncated_call_is_not_a_draft(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('no call for invalid source')):
            with pytest.raises(ValueError, match='whitespace'):
                runtime.prepare_requirement_clarification(request(natural_language='\n' + SOURCE))
        with patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(runtime, '_call_generation_chat',
            return_value={'choices': [{'message': {'content': json.dumps(proposal())}, 'finish_reason': 'length'}]}):
            result = runtime.prepare_requirement_clarification(request())
            assert result['status'] == 'provider_error'
            assert not result['ready_to_resolve']
        assert vars(runtime._model_call_context) == {}
    finally:
        runtime.close()


def test_separate_question_answers_survive_storage_and_legacy_receipts_stay_immutable(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        legacy = prepare(runtime)
        old_result = runtime.resolve_requirement_clarification(legacy['clarification_id'], response(legacy))
        draft = prepare(runtime)
        body = response(draft)
        body['question_answers'] = {key: '' for key in IDS}
        result = runtime.resolve_requirement_clarification(draft['clarification_id'], body)
        assert len(result['open_questions']) == 5
        assert runtime.resolve_requirement_clarification(draft['clarification_id'], body) == result
        changed = deepcopy(body)
        changed['question_answers']['goals'] = 'Authentication of Alice.'
        changed['sections']['goals']['retain_unknown'] = False
        with pytest.raises(ValueError, match='immutable'):
            runtime.resolve_requirement_clarification(draft['clarification_id'], changed)
        assert runtime.get_requirement_clarification(legacy['clarification_id']) == old_result
    finally:
        runtime.close()
    restarted = _runtime(tmp_path)
    try:
        assert restarted.get_requirement_clarification(draft['clarification_id']) == result
        assert restarted.get_requirement_clarification(legacy['clarification_id']) == old_result
    finally:
        restarted.close()
