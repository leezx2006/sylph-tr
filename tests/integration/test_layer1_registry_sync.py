from copy import deepcopy
import json
from unittest.mock import patch

from integration.test_layer1_registry_runtime import valid_case
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.requirements.object_registry import validate_registry


def test_added_message_updates_current_registry_without_erasing_initial_registry(tmp_path):
    request, candidate = valid_case(); request['object_registry_gate'] = True
    message_id = candidate['structure']['modules']['interaction']['facts'][0]['fields']['message']['value']
    objects = [o for o in candidate['structure']['objects'] if o['id'] != message_id]
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if kwargs['schema_name'] == 'layer1_object_registry':
            return _completion({'objects': objects})
        if 'repair_context' not in body:
            registry = body['object_registry']; mapping = registry['handle_to_id']
            def remap(value):
                if isinstance(value, dict): return {k: remap(v) for k, v in value.items()}
                if isinstance(value, list): return [remap(v) for v in value]
                return mapping.get(value, value) if isinstance(value, str) else value
            proposed = remap(candidate); proposed['structure']['objects'] = registry['objects']
            return _completion(proposed)
        fact = body['candidate']['structure']['modules']['interaction']['facts'][0]
        path = '/structure/modules/interaction/facts/0/fields/message'
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': body['repair_context']['context_sha256'], 'decision': 'patch',
            'reason': 'Restore a cited message', 'edits': [{
                'op': 'add_registered_object', 'path': path, 'object': {
                    'id': 'new_message', 'kind': 'message', 'name': 'OTP', 'aliases': [],
                    'scope': deepcopy(fact['fields']['scope']), 'source': deepcopy(fact['source'])},
                'affected_reference_paths': [path], 'source_segment_ids': fact['source']['citation_ids'], 'reason': 'Cited OTP'},
                {'op': 'replace_cell', 'path': path,
                 'value': {'status': 'specified', 'value': 'new_message', 'question': ''},
                 'source_segment_ids': fact['source']['citation_ids'], 'reason': 'Bind the added object'}]})
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        current = draft['extraction']['object_registry']
        assert {o['id'] for o in current['objects']} == {o['id'] for o in draft['structure']['objects']}
        assert current['handle_to_id']['new_message'] in {o['id'] for o in current['objects']}
        initial = draft['extraction']['initial_object_registry']
        assert len(initial['objects']) + 1 == len(current['objects'])
        assert current['parent_registry_sha256'] == initial['registry_sha256']
        validate_registry(current, request['natural_language'])
        saved = runtime._contract_store.load_clarification(draft['clarification_id'], 'object-registry')
        assert saved['registry'] == initial
    finally:
        runtime.close()
