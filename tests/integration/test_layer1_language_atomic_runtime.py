"""The native runtime binds local addition permissions before a model call."""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from integration.test_layer1_registry_runtime import valid_case
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_manual_revision_runtime import _screen
from integration.test_layer1_source_agreement_runtime import _completion
from unit.test_layer1_language_atomic_additions import prepared, patch as make_patch
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.api.layer1_workflow import budget_count


def test_native_atomic_addition_preserves_parent_and_reuses_the_committed_child(tmp_path, monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'shadow')
    data = prepared()
    source, parent, _, report, _, relation_id, statement, values, permissions = data
    request, _ = valid_case()
    request.update(natural_language=source, source_agreement_gate=True)
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    provider_contexts = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'source_agreement_request' in body:
            return _screen(body['source_agreement_request'])
        if kwargs['schema_name'] == 'layer1_language_repair':
            ctx = body['repair_context']
            provider_contexts.append(deepcopy(ctx))
            return _completion(make_patch(data, ctx))
        return _completion(parent)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
            identity = draft['clarification_id']
            current = runtime.get_requirement_clarification(identity)
            review = current['language_relation_preview']['review']
            diagnostic = next(d for d in report['diagnostics'] if d['source_statement_id'] == statement['statement_id'])
            review = runtime.resolve_requirement_clarification(identity, {
                'action': 'review_language_relation', 'review_sha256': review['review_sha256'], 'decisions': [{
                    'relation_id': relation_id, 'source_state': 'confirmed', 'alignment_state': 'confirmed_error',
                    'evidence_start': statement['start'], 'evidence_end': statement['end'], 'quote': statement['text'],
                    'candidate_path': diagnostic['candidate_path'], 'reason': 'Synthetic source requirement is unmapped.'}]})
            payload = {'action': 'repair_language_relation', 'relation_id': relation_id,
                'relation_review_sha256': review['review_sha256'], 'parent_draft_sha256': draft['draft_sha256'],
                'parent_candidate_sha256': canonical_sha256(parent),
                'parent_review_sha256': draft['source_review']['review_sha256'],
                'allowed_paths': sorted({p for p, *_ in values}), 'addition_permissions': permissions,
                'confirm_model_calls': True}
            child = runtime.resolve_requirement_clarification(identity, payload)
            assert child['extraction']['authority'] == 'automatic_language_repair'
            assert not child['source_review']['handoff_ready']
            assert runtime.resolve_requirement_clarification(identity, payload) == child
            assert budget_count(runtime, identity) == 1
            assert runtime._contract_store.load_clarification(identity, 'draft') == draft
            assert len(provider_contexts) == 1
            assert {p['id'] for p in provider_contexts[0]['addition_permissions']} == {
                'role_receipt_server', 'message_receipt', 'fact_receipt_check', 'fact_receipt_send',
                'statement_receipt', 'relation_receipt_order'}
    finally:
        runtime.close()


@pytest.mark.parametrize('manual', [False, True])
def test_confirmed_relation_can_repair_an_inspectable_failed_candidate_without_a_saved_draft(tmp_path, monkeypatch, manual):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'shadow')
    request, parent = valid_case()
    request['source_agreement_gate'] = True
    target = parent['structure']['modules']['interaction']['facts'][1]
    correct = deepcopy(target['fields']['inputs'])
    target['fields']['inputs'] = {'status': 'specified', 'value': ['value_missing'], 'question': ''}
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    contexts = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'source_agreement_request' in body:
            return _screen(body['source_agreement_request'])
        if kwargs['schema_name'] == 'layer1_local_repair':
            return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.2',
                'context_sha256': body['repair_context']['context_sha256'], 'decision': 'information_needed',
                'reason': 'Synthetic first repair cannot decide the referent.', 'edits': []})
        if kwargs['schema_name'] == 'layer1_language_repair':
            ctx = body['repair_context']
            contexts.append(ctx)
            statement = ctx['source_fragments'][0]
            return _completion({'schema_version': 'sylph-tr.layer1-language-repair-patch/1.0',
                'context_sha256': ctx['context_sha256'], 'decision': 'patch', 'reason': 'Restore the reviewed input.',
                'affected_entities': [{'kind': 'fact', 'id': target['id']}], 'edits': [{
                    'op': 'replace', 'path': '/structure/modules/interaction/facts/1/fields/inputs', 'value': correct,
                    'source_segment_ids': [statement['source_segment_id']], 'reason': 'Use the declared source-supported input.',
                    'evidence': [{'document_id': statement['source_document_id'], 'start': statement['start'],
                                 'end': statement['end'], 'quote': statement['text']}]}]})
        return _completion(parent)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='information_needed') as initial:
                runtime.prepare_requirement_clarification(request)
            identity = initial.value.clarification_id
            first = runtime._contract_store.load_extraction_attempt(identity, 0)
            assert runtime._contract_store.load_clarification(identity, 'draft') is None
            current = runtime.get_requirement_clarification(identity)
            preview = current['language_relation_preview']
            relation = next(r for r in preview['record']['relations']
                if next(s for s in preview['record']['statements'] if s['statement_id'] == r['statement_id'])['source_segment_id'] == 'source_0008')
            statement = next(s for s in preview['record']['statements'] if s['statement_id'] == relation['statement_id'])
            diagnostic = next(d for d in preview['alignment']['diagnostics'] if d['source_statement_id'] == statement['statement_id'])
            review = runtime.resolve_requirement_clarification(identity, {
                'action': 'review_language_relation', 'review_sha256': preview['review']['review_sha256'], 'decisions': [{
                    'relation_id': relation['relation_id'], 'source_state': 'confirmed', 'alignment_state': 'confirmed_error',
                    'evidence_start': statement['start'], 'evidence_end': statement['end'], 'quote': statement['text'],
                    'candidate_path': diagnostic['candidate_path'], 'reason': 'Synthetic wrong input in the cited rejection check.'}]})
            payload = {
                'action': 'submit_language_revision' if manual else 'repair_language_relation',
                'relation_id': relation['relation_id'],
                'relation_review_sha256': review['review_sha256'], 'parent_draft_sha256': None,
                'parent_candidate_sha256': canonical_sha256(parent), 'parent_review_sha256': None,
                'confirm_model_calls': True}
            if manual:
                revised = deepcopy(parent)
                revised['structure']['modules']['interaction']['facts'][1]['fields']['inputs'] = correct
                payload.update(candidate=revised, change_evidence=[{'kind': 'fact', 'id': target['id'],
                    'source_segment_ids': [statement['source_segment_id']], 'reason': 'Synthetic local source-supported input correction.'}])
            else:
                payload['allowed_paths'] = ['/structure/modules/interaction/facts/1/fields/inputs']
            child = runtime.resolve_requirement_clarification(identity, payload)
            assert child['extraction']['authority'] == ('manual_revision' if manual else 'automatic_language_repair')
            assert child['source_review']['handoff_ready'] is False
            if not manual:
                assert contexts[0]['round_index'] == 2
            else:
                assert contexts == []
            assert budget_count(runtime, identity) == (1 if manual else 2)
            assert runtime._contract_store.load_extraction_attempt(identity, 0) == first
            assert runtime._contract_store.load_clarification(identity, 'draft') is None
    finally:
        runtime.close()
