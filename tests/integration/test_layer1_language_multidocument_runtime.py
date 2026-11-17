"""A locally confirmed 2.4 relation repair uses the native durable loop."""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from integration.test_layer1_failed_candidates import failed_case
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_layer1_multi_source_agreement import _case, _response
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_source_versions import create_source_version, append_source_document
from sylph_tr.runtime.api.layer1_workflow import budget_count


PATH = '/structure/modules/interaction/facts/1/fields/predicate'


@pytest.mark.parametrize('failed_parent', [False, True])
@pytest.mark.parametrize('manual', [False, True])
def test_multidocument_language_repair_preserves_authority_parent_and_two_attempt_budget(tmp_path, monkeypatch, failed_parent, manual):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'shadow')
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, root_id, _ = failed_case(runtime)
        root = create_source_version(request['natural_language'])
        supplement = 'The new design shall name the replay-checking role guard.'
        version = append_source_document(root, document_id='user_req_1', source_kind='user_requirement',
            text=supplement, parent_candidate_sha256=canonical_sha256(bad))
        parent, _ = _case()
        parent['source_version_sha256'] = version['source_version_sha256']
        target = parent['structure']['modules']['interaction']['facts'][1]
        correct = deepcopy(target['fields']['predicate'])
        target['fields']['predicate'] = {'status': 'not_stated', 'value': None, 'question': 'Which rejection condition applies?'}
        contexts = []
        screens = []

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'source_agreement_request' in body:
                screens.append(body['source_agreement_request'])
                if failed_parent and len(screens) == 1:
                    raise RuntimeError('Synthetic source screener unavailable')
                return _completion(_response(body['source_agreement_request']))
            if kwargs['schema_name'] == 'layer1_language_repair':
                ctx = body['repair_context']
                contexts.append(deepcopy(ctx))
                statement = ctx['source_fragments'][0]
                return _completion({'schema_version': 'sylph-tr.layer1-language-repair-patch/1.0',
                    'context_sha256': ctx['context_sha256'], 'decision': 'patch', 'reason': 'Restore the rejection condition.',
                    'affected_entities': [{'kind': 'fact', 'id': target['id']}], 'edits': [{
                        'op': 'replace', 'path': PATH, 'value': correct,
                        'source_segment_ids': [statement['source_segment_id']], 'reason': 'Preserve the original behavior.',
                        'evidence': [{'document_id': statement['source_document_id'], 'start': statement['start'],
                                     'end': statement['end'], 'quote': statement['text']}]}]})
            return _completion(parent)

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            source_payload = {
                'action': 'submit_source_revision', 'source_kind': 'user_requirement',
                'parent_source_sha256': text_sha256(request['natural_language']),
                'parent_source_version_sha256': root['source_version_sha256'],
                'parent_candidate_sha256': canonical_sha256(bad), 'document_id': 'user_req_1',
                'text': supplement, 'reason': 'Supplemental design requirement', 'confirm_model_calls': True}
            if failed_parent:
                with pytest.raises(ValueError, match='source screener unavailable') as initial:
                    runtime.resolve_requirement_clarification(root_id, source_payload)
                identity = initial.value.clarification_id
                draft = runtime.get_requirement_clarification(identity)
                assert draft['status'] == 'working_candidate'
                assert runtime._contract_store.load_clarification(identity, 'draft') is None
            else:
                draft = runtime.resolve_requirement_clarification(root_id, source_payload)
            identity = draft['clarification_id']
            original_attempt = runtime._contract_store.load_extraction_attempt(identity, 0)
            current = runtime.get_requirement_clarification(identity)
            preview = current['language_relation_preview']
            relation = next(r for r in preview['record']['relations']
                if next(s for s in preview['record']['statements'] if s['statement_id'] == r['statement_id'])['source_segment_id']
                    == 'original__source_0008')
            statement = next(s for s in preview['record']['statements'] if s['statement_id'] == relation['statement_id'])
            diagnostic = next(d for d in preview['alignment']['diagnostics'] if d['source_statement_id'] == statement['statement_id'])
            review = runtime.resolve_requirement_clarification(identity, {
                'action': 'review_language_relation', 'review_sha256': preview['review']['review_sha256'], 'decisions': [{
                    'relation_id': relation['relation_id'], 'source_state': 'confirmed', 'alignment_state': 'confirmed_error',
                    'evidence_start': statement['start'], 'evidence_end': statement['end'], 'quote': statement['text'],
                    'candidate_path': diagnostic['candidate_path'], 'reason': 'Synthetic omission of the original rejection condition.'}]})
            payload = {'action': 'submit_language_revision' if manual else 'repair_language_relation',
                'relation_id': relation['relation_id'],
                'relation_review_sha256': review['review_sha256'], 'parent_draft_sha256': draft['draft_sha256'],
                'parent_candidate_sha256': canonical_sha256(parent),
                'parent_review_sha256': draft.get('source_review', {}).get('review_sha256'),
                'confirm_model_calls': True}
            if manual:
                revised = deepcopy(parent)
                revised['structure']['modules']['interaction']['facts'][1]['fields']['predicate'] = correct
                payload.update(candidate=revised, change_evidence=[{'kind': 'fact', 'id': target['id'],
                    'source_segment_ids': [statement['source_segment_id']], 'reason': 'Source-supported rejection condition.'}])
            else:
                payload['allowed_paths'] = [PATH]
            assert budget_count(runtime, identity) == 1  # inherited failed-root repair
            child = runtime.resolve_requirement_clarification(identity, payload)
            assert child['extraction']['authority'] == ('manual_revision' if manual else 'automatic_language_repair')
            assert not child['source_review']['handoff_ready']
            assert child['extraction']['source_version_sha256'] == version['source_version_sha256']
            assert runtime.resolve_requirement_clarification(identity, payload) == child
            assert budget_count(runtime, identity) == (1 if manual else 2)
            assert runtime._contract_store.load_clarification(identity, 'draft') == (None if failed_parent else draft)
            assert runtime._contract_store.load_extraction_attempt(identity, 0) == original_attempt
            assert len(contexts) == (0 if manual else 1)
            if not manual:
                assert contexts[0]['round_index'] == 2
                assert contexts[0]['source_version_sha256'] == version['source_version_sha256']
            child_current = runtime.get_requirement_clarification(child['clarification_id'])
            assert child_current['revision_editor']['candidate']['structure']['modules']['interaction']['facts'][1]['fields']['predicate'] == correct
    finally:
        runtime.close()
