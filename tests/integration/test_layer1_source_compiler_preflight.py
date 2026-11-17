"""A source-bound compiler error does not consume a content repair call."""

from copy import deepcopy
from unittest.mock import patch

import pytest

from integration.test_layer1_registry_runtime import valid_case
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_semantic_action_server_adapter import _runtime


def test_logic_source_mismatch_is_recorded_before_screen_or_repair(tmp_path):
    request, valid = valid_case()
    request['source_agreement_gate'] = True
    candidate = deepcopy(valid)
    candidate['structure']['logic_groups'][0]['alternatives'][1]['text'] = (
        'share the knowledge of a secret transformation to generate a shared secret')
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(candidate)) as model:
            with pytest.raises(ValueError, match='unscoped') as error:
                runtime.prepare_requirement_clarification(request)
        model.assert_called_once()
        identity = error.value.clarification_id
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first['candidate'] == candidate
        assert first['inspection']['nonlocal_error_paths'] == [
            '/structure/logic_groups/0/alternatives/1/text']
        assert runtime.get_requirement_clarification(identity)['status'] == 'working_candidate'
    finally:
        runtime.close()


def test_duplicate_logic_object_reference_is_recorded_before_repair(tmp_path):
    request, valid = valid_case()
    candidate = deepcopy(valid)
    objects = candidate['structure']['logic_groups'][0]['alternatives'][0]['object_ids']
    objects.append(objects[0])
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(candidate)) as model:
            with pytest.raises(ValueError, match='unscoped') as error:
                runtime.prepare_requirement_clarification(request)
        model.assert_called_once()
        identity = error.value.clarification_id
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first['candidate'] == candidate
        path = '/structure/logic_groups/0/alternatives/0/object_ids/1'
        assert path in first['inspection']['nonlocal_error_paths']
        issue = next(row for row in first['inspection']['diagnostics'] if row['path'] == path)
        assert issue['code'] == 'layer1.logic.duplicate_object_reference'
        assert runtime.get_requirement_clarification(identity)['status'] == 'working_candidate'
    finally:
        runtime.close()
