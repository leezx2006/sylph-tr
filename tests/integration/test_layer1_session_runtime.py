"""Production extraction, store and Layer2 handoff; external providers are doubles."""
from copy import deepcopy
import io
import json
from pathlib import Path
import subprocess
from unittest.mock import patch

import pytest

from integration.test_requirement_clarification_runtime import isolate_host_configuration
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_queries import build_layer1_queries
from sylph_tr.requirements.layer2_input import build_layer2_input, validate_layer2_input
from sylph_tr.runtime.api.runtime_clarification import Layer1CandidateError
from unit._session_source_fixture import session_wire_inputs


@pytest.mark.parametrize('provider', ['deepseek', 'codex_app_cli'])
def test_session_source_reaches_provider_review_layer2_and_restart(tmp_path, provider):
    request, value = session_wire_inputs(); request['provider'] = provider
    runtime = _runtime(tmp_path); wires = []

    def http(req, **kwargs):
        wires.append(json.loads(req.data))
        return io.BytesIO(json.dumps(_completion(value)).encode())

    def cli(command, **kwargs):
        wires.append(json.loads(kwargs['input'].decode('utf-8').split('\n', 1)[1]))
        Path(command[command.index('--output-last-message')+1]).write_text(
            json.dumps({'result': value}), encoding='utf8')
        return subprocess.CompletedProcess(command, 0,
            '{"type":"turn.completed","usage":{"input_tokens":0,"output_tokens":0}}\n', '')

    try:
        with patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch(
                'sylph_tr.benchmark.server.urlopen', side_effect=http), patch(
                'sylph_tr.benchmark.codex_cli_provider.subprocess.run', side_effect=cli):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        result = runtime._contract_store.load_clarification(identity, 'extraction-result')
        assert json.loads(result['raw_response']['choices'][0]['message']['content']) == value
        assert result['request'] == request
        assert draft['extraction']['transport']['schema_version'] == 'sylph-tr.layer1-extraction/2.5'
        assert draft['extraction']['repair_rounds'] == 0
        answer = {'draft_sha256': draft['draft_sha256'], 'confirmed': True,
            'sections': {name: {'text': row['text'], 'retain_unknown': bool(row['question'])}
                         for name, row in draft['sections'].items()},
            'structure_review': {'decisions': [], 'supplements': []}}
        resolved = runtime.resolve_requirement_clarification(identity, answer)
        bundle = resolved['generation_input']['layer1_output']
        packet = build_layer2_input(bundle, operation_contract={}, retrieval_context={})
        assert validate_layer2_input(packet) == bundle
        assert packet['layer1_output']['structure'] == bundle['structure']
        assert packet['source_context']['documents'][0]['text'] == request['natural_language']
        for strategy in ('A', 'B', 'C'):
            plan = build_layer1_queries(bundle, strategy=strategy)
            assert any('session_definition' in q['text'] and 'create_session_nonce' in q['text']
                       for q in plan['queries'])
        assert not resolved['accepted'] and not resolved['semantic_fidelity_passed']
        sent = json.loads(wires[0]['messages'][-1]['content'])
        assert sent['natural_language_requirement'] == request['natural_language']
        assert sent['source_segments']
        assert vars(runtime._model_call_context) == {}
        before_restart = runtime.get_requirement_clarification(identity)
        assert {key: before_restart[key] for key in resolved} == resolved
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    try:
        assert restored.get_requirement_clarification(identity) == before_restart
        assert restored._contract_store.load_clarification(identity, 'extraction-result') == result
    finally:
        restored.close()


@pytest.mark.parametrize('failure', ['citation', 'reference', 'json', 'length', 'transport'])
def test_session_extraction_failure_preserves_raw_result_and_never_creates_a_reviewable_draft(tmp_path, failure):
    request, value = session_wire_inputs(); request['provider'] = 'deepseek'
    if failure == 'citation':
        value['structure']['modules']['participants']['facts'][-1]['source']['citation_ids'] = ['invented']
    if failure == 'reference':
        value['structure']['modules']['participants']['facts'][-1]['fields']['session']['value'] = 'nonce'
    output = _completion(value)
    if failure == 'json': output['choices'][0]['message']['content'] = '{incomplete'
    if failure == 'length': output['choices'][0]['finish_reason'] = 'length'
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=(
                TimeoutError('synthetic provider timeout') if failure == 'transport' else lambda **_: deepcopy(output))):
            with pytest.raises(Layer1CandidateError) as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        result = runtime._contract_store.load_clarification(identity, 'extraction-result')
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert result['raw_response'] == (None if failure == 'transport' else output)
        assert first['original_response'] == result['raw_response']
        assert first['draft_created'] is False
        assert first['semantic_fidelity_passed'] is False
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        current = runtime.get_requirement_clarification(identity)
        assert current['status'] == 'working_candidate'
        assert current['ready_to_resolve'] is False
        assert vars(runtime._model_call_context) == {}
    finally:
        runtime.close()


@pytest.mark.parametrize('stage', ['extraction-raw', 'draft-prepared', 'draft'])
def test_session_extraction_resumes_saved_provider_result_after_persistence_interruption(tmp_path, stage):
    request, value = session_wire_inputs(); request['provider'] = 'deepseek'
    runtime = _runtime(tmp_path)
    original_save = runtime._contract_store.save_clarification

    def interrupted(identity, name, body):
        if name == stage:
            raise OSError('synthetic interruption after provider result was saved')
        return original_save(identity, name, body)

    try:
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(value)), patch.object(
                runtime._contract_store, 'save_clarification', side_effect=interrupted):
            with pytest.raises(Layer1CandidateError) as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        result = runtime._contract_store.load_clarification(identity, 'extraction-result')
        assert result['raw_response'] == _completion(value)
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    try:
        current = restored.get_requirement_clarification(identity)
        assert current['status'] == 'working_candidate'
        recovery = ({'action': 'retry_initial_extraction', 'request_sha256': canonical_sha256(request),
                     'confirm_model_calls': True} if stage == 'extraction-raw' else
                    {'action': 'retry_finalize', 'parent_candidate_sha256': canonical_sha256(value)})
        with patch.object(restored, '_call_generation_chat', side_effect=AssertionError('saved result must be reused')):
            draft = restored.resolve_requirement_clarification(identity, recovery)
        assert draft['structure']['modules']['participants']['facts'][-1]['fields']['identity_values']['value'] == ['nonce']
        assert not draft['accepted'] and not draft['semantic_fidelity_passed']
        assert restored._contract_store.load_clarification(identity, 'extraction-result') == result
    finally:
        restored.close()


@pytest.mark.parametrize('gate', ['source_agreement_gate', 'object_registry_gate'])
def test_legacy_revision_rejects_unsupported_gate_instead_of_silently_skipping_it(tmp_path, gate):
    request, _ = session_wire_inputs(); request.update(provider='deepseek', outline_format='structured_v2_2', **{gate: True})
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('must reject before model')):
            with pytest.raises(ValueError, match='requires structured_v2_3'):
                runtime.prepare_requirement_clarification(request)
    finally:
        runtime.close()
