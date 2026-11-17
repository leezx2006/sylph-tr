"""Assist admission remains denied even after environment mode is changed."""
from unittest.mock import patch

import pytest

from integration.test_layer1_registry_runtime import valid_case
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from sylph_tr.requirements.requirement_outline import SECTIONS


@pytest.mark.parametrize('mode,blocked', [('off', False), ('shadow', False), ('assist', True)])
def test_assist_requires_signed_review_at_actual_binding_boundary(tmp_path, monkeypatch, mode, blocked):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', mode)
    request, candidate = valid_case()
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    try:
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(candidate)):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        answer = {'draft_sha256': draft['draft_sha256'], 'confirmed': True,
            'sections': {name: {'text': draft['sections'][name]['text'], 'retain_unknown': True} for name in SECTIONS},
            'structure_review': {'decisions': [], 'supplements': []}}
        resolved = runtime.resolve_requirement_clarification(identity, answer)
        assert resolved['generation_input']['layer1_output']['content_sha256']
        # The recorded preparation mode is authoritative; changing the process
        # environment must not remove an assist review requirement.
        monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'off')
        from sylph_tr.runtime.api.runtime_clarification import bind_clarification
        if blocked:
            with pytest.raises(ValueError, match='language_handoff.required'):
                bind_clarification(runtime, {'clarification_id': identity})
        else:
            bound = bind_clarification(runtime, {'clarification_id': identity})
            assert bound['layer1_output'] == resolved['generation_input']['layer1_output']
    finally:
        runtime.close()
