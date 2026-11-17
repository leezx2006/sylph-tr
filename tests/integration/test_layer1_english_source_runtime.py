"""Non-English source inputs stop before any new Layer 1 provider call."""

import json
from unittest.mock import patch

import pytest

from integration.test_layer1_failed_candidates import failed_case
from integration.test_layer1_registry_runtime import valid_case
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_source_versions import create_source_version


def test_initial_non_english_source_is_rejected_before_provider_call(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _ = valid_case()
        request['natural_language'] = 'The server 验证 the proof.'
        with patch.object(runtime, '_call_generation_chat') as model:
            with pytest.raises(ValueError, match='English'):
                runtime.prepare_requirement_clarification(request)
        model.assert_not_called()
    finally:
        runtime.close()


def test_english_extraction_preserves_original_text_and_requests_english_output(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, candidate = valid_case()
        seen = []

        def model(**kwargs):
            seen.append(kwargs['messages'])
            return _completion(candidate)

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        assert draft['input']['natural_language'] == request['natural_language']
        assert len(seen) == 1
        assert 'English' in seen[0][0]['content']
        assert json.loads(seen[0][1]['content'])['natural_language_requirement'] == request['natural_language']
    finally:
        runtime.close()


@pytest.mark.parametrize('kind', ['original_replacement', 'user_requirement'])
def test_non_english_source_revision_is_rejected_before_provider_call(tmp_path, kind):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        payload = {'action': 'submit_source_revision', 'source_kind': kind,
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_candidate_sha256': canonical_sha256(bad),
            'reason': 'Source correction', 'confirm_model_calls': True}
        if kind == 'original_replacement':
            payload['replacement_original_text'] = 'The server 验证 the proof.'
        else:
            payload.update(parent_source_version_sha256=create_source_version(
                request['natural_language'])['source_version_sha256'],
                document_id='addendum_1', text='The server 验证 the proof.')
        with patch.object(runtime, '_call_generation_chat') as model:
            with pytest.raises(ValueError, match='English'):
                runtime.resolve_requirement_clarification(identity, payload)
        model.assert_not_called()
    finally:
        runtime.close()
