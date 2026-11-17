"""The actual runtime applies model patches only under local review authority."""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_manual_revision_runtime import _screen
from integration.test_layer1_source_agreement_runtime import _completion
from unit.test_layer1_language_repair import prepared, proposal, PATH
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.api.layer1_workflow import budget_count


def start(runtime):
    data = prepared()
    request, parent, _, record, report, _, relation_id, statement = data
    request['source_agreement_gate'] = True
    draft = runtime.prepare_requirement_clarification(request)
    identity = draft['clarification_id']
    current = runtime.get_requirement_clarification(identity)
    review = current['language_relation_preview']['review']
    diagnostic = next(d for d in report['diagnostics'] if d['source_statement_id'] == statement['statement_id'])
    review = runtime.resolve_requirement_clarification(identity, {
        'action': 'review_language_relation', 'review_sha256': review['review_sha256'],
        'decisions': [{'relation_id': relation_id, 'source_state': 'confirmed',
            'alignment_state': 'confirmed_error', 'evidence_start': statement['start'],
            'evidence_end': statement['end'], 'quote': statement['text'],
            'candidate_path': diagnostic['candidate_path'], 'reason': 'Explicit rejection condition is missing.'}]})
    payload = {'action': 'repair_language_relation', 'relation_id': relation_id,
        'relation_review_sha256': review['review_sha256'], 'parent_draft_sha256': draft['draft_sha256'],
        'parent_candidate_sha256': canonical_sha256(parent),
        'parent_review_sha256': draft['source_review']['review_sha256'],
        'allowed_paths': [PATH], 'confirm_model_calls': True}
    return data, draft, payload


@pytest.mark.parametrize('always_fail', [False, True])
def test_confirmed_relation_uses_shared_two_attempt_budget_and_preserves_parent(tmp_path, monkeypatch, always_fail):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'shadow')
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    data = prepared()
    calls = []
    repair_calls = 0

    def model(**kwargs):
        nonlocal repair_calls
        calls.append(kwargs)
        body = json.loads(kwargs['messages'][1]['content'])
        if 'source_agreement_request' in body:
            return _screen(body['source_agreement_request'])
        if kwargs['schema_name'] == 'layer1_language_repair':
            repair_calls += 1
            ctx = body['repair_context']
            result = proposal(data, ctx)
            if always_fail or repair_calls == 1:
                result['edits'][0]['path'] = '/structure/modules/interaction/facts/1'
                result['edits'][0]['op'] = 'remove'
            return _completion(result)
        return _completion(data[1])

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            _, draft, payload = start(runtime)
            identity = draft['clarification_id']
            with pytest.raises(ValueError, match='language_repair'):
                runtime.resolve_requirement_clarification(identity, payload)
            assert runtime._contract_store.load_clarification(identity, 'source-repair-1')['diagnostic']
            if always_fail:
                with pytest.raises(ValueError, match='language_repair'):
                    runtime.resolve_requirement_clarification(identity, payload)
                with pytest.raises(ValueError, match='limit'):
                    runtime.resolve_requirement_clarification(identity, payload)
                assert len(calls) == 4
            else:
                child = runtime.resolve_requirement_clarification(identity, payload)
                assert child['extraction']['authority'] == 'automatic_language_repair'
                assert child['source_review']['revision'] == 0
                assert not child['source_review']['handoff_ready']
                assert child['clarification_id'] != identity
                assert runtime.resolve_requirement_clarification(identity, payload) == child
                link = runtime._contract_store.load_clarification(identity, 'source-repair-2')
                assert link['receipt']['relation_review_sha256'] == payload['relation_review_sha256']
                assert link['receipt']['dependency_impact']['recheck_ids']
                assert len(calls) == 5
                from sylph_tr.runtime.api.runtime_clarification import _validate_committed_repair_child_draft
                altered = deepcopy(child)
                altered['source_sha256'] = '0' * 64
                with pytest.raises(ValueError, match='binding'):
                    _validate_committed_repair_child_draft(runtime, child['clarification_id'], altered)
            assert budget_count(runtime, identity) == 2
            assert runtime._contract_store.load_clarification(identity, 'draft') == draft
    finally:
        runtime.close()


def test_stale_language_review_does_not_invoke_provider(tmp_path, monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'shadow')
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    data = prepared()
    calls = []

    def model(**kwargs):
        calls.append(kwargs)
        body = json.loads(kwargs['messages'][1]['content'])
        return _screen(body['source_agreement_request']) if 'source_agreement_request' in body else _completion(data[1])

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            _, draft, payload = start(runtime)
            payload['relation_review_sha256'] = '0' * 64
            with pytest.raises(ValueError, match='binding'):
                runtime.resolve_requirement_clarification(draft['clarification_id'], payload)
        assert len(calls) == 2
        assert budget_count(runtime, draft['clarification_id']) == 0
    finally:
        runtime.close()
