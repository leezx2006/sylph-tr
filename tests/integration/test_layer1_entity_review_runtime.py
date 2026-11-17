"""The live Layer 1 entry screens entity fields and requires human review."""
from copy import deepcopy
import json
from unittest.mock import patch

from integration.test_layer1_registry_runtime import valid_case
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_layer1_source_agreement import _response


def test_source_screen_reviews_objects_relations_and_statements_before_entity_repair(tmp_path):
    request, candidate = valid_case(); request['source_agreement_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []
    first_name = candidate['structure']['objects'][0]['name']
    revised_name = first_name + ' (fixture corrected)'
    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'source_agreement_request' in body:
            query = body['source_agreement_request']
            response = _response(query, findings=[])
            if body['source_agreement_request']['entity_probes'][0]['fields']['name'] == first_name:
                probe = query['entity_probes'][0]
                response['entity_findings'] = [{
                    'entity_id': probe['id'], 'entity_kind': 'object',
                    'path': probe['path_prefix'] + '/name', 'verdict': 'contradicted',
                    'source_segment_ids': probe['source_segment_ids'],
                    'candidate_interpretation': 'Fixture object name',
                    'source_interpretation': 'Fixture corrected name', 'reason': 'Fixture-only finding'}]
            return _completion(response)
        if 'repair_context' in body:
            context = body['repair_context']
            path = context['allowed']['entity_paths'][0]
            target_id = body['candidate']['structure']['objects'][0]['id']
            affected = sorted({e['owner'] for e in context['dependency_graph']['edges'] if e['target'] == target_id})
            return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
                'context_sha256': context['context_sha256'], 'decision': 'patch',
                'reason': 'Fixture correction', 'edits': [{
                    'op': 'replace_entity_field', 'path': path, 'value': revised_name,
                    'affected_reference_ids': affected,
                    'source_segment_ids': body['candidate']['structure']['objects'][0]['source']['citation_ids'],
                    'reason': 'Reviewed fixture field'}]})
        return _completion(candidate)
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
            assert draft['extraction']['source_agreement']['screened_entity_count'] > 0
            assert draft['source_review']['findings'][0]['state'] == 'pending_review'
            assert draft['source_review']['findings'][0]['finding']['entity_kind'] == 'object'
            identity = draft['clarification_id']; review = draft['source_review']
            reviewed = runtime.resolve_requirement_clarification(identity, {
                'action': 'review_source', 'review_sha256': review['review_sha256'],
                'source_assessment': 'not_reviewed', 'decisions': [{
                    'id': review['findings'][0]['id'], 'state': 'confirmed_error',
                    'reason': 'Test fixture reviewer confirms source contradiction',
                    'source_segment_ids': review['findings'][0]['finding']['source_segment_ids']}]})
            child = runtime.resolve_requirement_clarification(identity, {
                'action': 'repair_source', 'review_sha256': reviewed['review_sha256'],
                'confirm_model_calls': True})
        assert child['structure']['objects'][0]['name'] == revised_name
        assert child['source_review']['revision'] == 0
        assert not child['source_review']['handoff_ready']
        assert not child['semantic_fidelity_passed']
        assert len(calls) == 4
    finally:
        runtime.close()


def test_reviewer_can_persist_model_missed_entity_suspicion(tmp_path):
    request, candidate = valid_case(); request['source_agreement_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    probe_holder = {}

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'source_agreement_request' in body:
            query = body['source_agreement_request']
            probe_holder['probe'] = query['entity_probes'][0]
            return _completion(_response(query, findings=[]))
        return _completion(candidate)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        probe = probe_holder['probe']
        finding = {'entity_id': probe['id'], 'entity_kind': 'object',
            'path': probe['path_prefix'] + '/name', 'verdict': 'contradicted',
            'source_segment_ids': probe['source_segment_ids'],
            'candidate_interpretation': 'Fixture candidate name',
            'source_interpretation': 'Fixture cited name', 'reason': 'Reviewer found model omission'}
        added = runtime.resolve_requirement_clarification(identity, {
            'action': 'review_source', 'review_sha256': draft['source_review']['review_sha256'],
            'source_assessment': 'not_reviewed', 'decisions': [],
            'added_findings': [{'category': 'entity', 'finding': finding}]})
        assert added['findings'][0]['state'] == 'pending_review'
        assert runtime.get_requirement_clarification(identity)['source_review_current'] == added
        confirmed = runtime.resolve_requirement_clarification(identity, {
            'action': 'review_source', 'review_sha256': added['review_sha256'],
            'source_assessment': 'not_reviewed', 'decisions': [{
                'id': added['findings'][0]['id'], 'state': 'confirmed_error',
                'reason': 'Separate review of cited text',
                'source_segment_ids': finding['source_segment_ids']}]})
        assert confirmed['findings'][0]['state'] == 'confirmed_error'
    finally:
        runtime.close()
