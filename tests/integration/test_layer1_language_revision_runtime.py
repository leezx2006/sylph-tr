"""A confirmed relation may drive only a source-bound manual child revision."""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from integration.test_layer1_registry_runtime import valid_case
from integration.test_layer1_manual_revision_runtime import _screen
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_language_alignment import check_language_alignment
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record


def test_confirmed_language_revision_rejects_unrelated_edit_then_creates_child(tmp_path, monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'shadow')
    request, complete = valid_case()
    request['source_agreement_gate'] = True
    incomplete = deepcopy(complete)
    target = incomplete['structure']['modules']['interaction']['facts'][1]
    original_cell = deepcopy(target['fields']['predicate'])
    target['fields']['predicate'] = {'status': 'not_stated', 'value': None,
                                     'question': 'What is the repeat rejection rule?'}
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        calls.append(kwargs)
        body = json.loads(kwargs['messages'][1]['content'])
        if 'source_agreement_request' in body:
            return _screen(body['source_agreement_request'])
        return _completion(incomplete)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            parent = runtime.prepare_requirement_clarification(request)
            identity = parent['clarification_id']
            current = runtime.get_requirement_clarification(identity)
            record = build_language_relation_record(request['natural_language'])
            report = check_language_alignment(record, incomplete,
                                              source=request['natural_language'])
            relation = record['relations'][0]
            statement = next(row for row in record['statements']
                             if row['statement_id'] == relation['statement_id'])
            diagnostic = next(row for row in report['diagnostics']
                              if row['source_statement_id'] == statement['statement_id'])
            review = current['language_relation_preview']['review']
            decision = {'relation_id': relation['relation_id'],
                'source_state': 'confirmed', 'alignment_state': 'confirmed_error',
                'evidence_start': statement['start'], 'evidence_end': statement['end'],
                'quote': statement['text'], 'candidate_path': diagnostic['candidate_path'],
                'reason': 'The repeat condition needs its explicit predicate.'}
            review = runtime.resolve_requirement_clarification(identity, {
                'action': 'review_language_relation', 'review_sha256': review['review_sha256'],
                'decisions': [decision]})

            revised = deepcopy(incomplete)
            revised['structure']['modules']['interaction']['facts'][1]['fields']['predicate'] = original_cell
            payload = {'action': 'submit_language_revision',
                'relation_id': relation['relation_id'],
                'relation_review_sha256': review['review_sha256'],
                'parent_draft_sha256': parent['draft_sha256'],
                'parent_candidate_sha256': canonical_sha256(incomplete),
                'parent_review_sha256': parent['source_review']['review_sha256'],
                'candidate': revised, 'confirm_model_calls': True,
                'change_evidence': [{'kind': 'fact', 'id': target['id'],
                    'source_segment_ids': target['source']['citation_ids'],
                    'reason': 'The cited text requires rejecting the second OTP.'}]}
            with pytest.raises(ValueError, match='binding'):
                runtime.resolve_requirement_clarification(identity, {
                    **payload, 'relation_review_sha256': '0' * 64})
            with pytest.raises(ValueError, match='binding'):
                runtime.resolve_requirement_clarification(identity, {
                    **payload, 'parent_candidate_sha256': '0' * 64})
            unrelated = deepcopy(payload)
            unrelated['candidate'] = deepcopy(incomplete)
            unrelated['candidate']['sections']['participants']['text'] += ' Unrelated.'
            unrelated['change_evidence'] = [{'kind': 'section', 'id': 'participants',
                'source_segment_ids': ['source_0001'], 'reason': 'Unrelated edit.'}]
            with pytest.raises(ValueError, match='scope'):
                runtime.resolve_requirement_clarification(identity, unrelated)
            assert runtime._contract_store.load_clarification(identity, 'manual-revision-1') is None

            child = runtime.resolve_requirement_clarification(identity, payload)
        assert child['clarification_id'] != identity
        receipt = runtime._contract_store.load_clarification(identity, 'language-revision-1')
        assert receipt['child_clarification_id'] == child['clarification_id']
        assert receipt['scope']['relation_review_sha256'] == review['review_sha256']
        assert len(calls) == 3
    finally:
        runtime.close()
