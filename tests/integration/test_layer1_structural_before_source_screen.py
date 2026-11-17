"""A repairable structural error must not reach semantic source screening."""
from copy import deepcopy
import json
from unittest.mock import patch

from integration.test_layer1_registry_runtime import valid_case
from integration.test_layer1_manual_revision_runtime import _screen
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.runtime.api.layer1_workflow import budget_count


def test_source_screen_runs_only_after_a_reference_error_has_been_repaired(tmp_path):
    request, valid = valid_case()
    request['source_agreement_gate'] = True
    broken = deepcopy(valid)
    target = broken['structure']['modules']['cryptography']['facts'][0]
    correct = deepcopy(target['fields']['key'])
    target['fields']['key'] = {'status': 'specified', 'value': 'key_missing', 'question': ''}
    stages = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'source_agreement_request' in body:
            stages.append('screen')
            assert stages == ['extract', 'repair', 'screen'], 'Unrepaired references must not reach source screening.'
            return _screen(body['source_agreement_request'])
        if 'repair_context' in body:
            stages.append('repair')
            context = body['repair_context']
            return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.2',
                'context_sha256': context['context_sha256'], 'decision': 'patch', 'reason': 'Correct the typed reference.',
                'edits': [{'op': 'replace_cell', 'path': '/structure/modules/cryptography/facts/0/fields/key',
                    'value': correct, 'source_segment_ids': target['source']['citation_ids'],
                    'reason': 'Use the declared key already supported by the source.'}]})
        stages.append('extract')
        return _completion(broken)

    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        assert stages == ['extract', 'repair', 'screen']
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first['candidate'] == broken
        assert first['source_agreement'] is None
        assert first['draft_created'] is False
        assert draft['consistency']['consistent'] is True
        assert draft['semantic_fidelity_passed'] is False
        assert draft['source_review']['handoff_ready'] is False
        assert budget_count(runtime, identity) == 1
    finally:
        runtime.close()
