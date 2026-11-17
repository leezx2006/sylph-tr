"""Confirmed 2.4 source repair survives each child commit interruption."""

import json
from unittest.mock import patch

import pytest

from integration.test_layer1_failed_candidates import failed_case
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_layer1_multi_source_agreement import _case, _response
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.runtime.api.layer1_workflow import budget_count
from sylph_tr.requirements.layer1_source_versions import (
    append_source_document, create_source_version,
)


def _reviewed_parent(runtime):
    request, _, bad, identity, _ = failed_case(runtime)
    root = create_source_version(request['natural_language'])
    supplement = 'The new design shall name the replay-checking role guard.'
    version = append_source_document(root, document_id='user_req_1',
        source_kind='user_requirement', text=supplement,
        parent_candidate_sha256=canonical_sha256(bad))
    candidate, _ = _case()
    candidate['source_version_sha256'] = version['source_version_sha256']
    source_payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
        'parent_source_sha256': text_sha256(request['natural_language']),
        'parent_source_version_sha256': root['source_version_sha256'],
        'parent_candidate_sha256': canonical_sha256(bad), 'document_id': 'user_req_1',
        'text': supplement, 'reason': 'New design requirement', 'confirm_model_calls': True}
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        if 'source_agreement_request' in body:
            query = body['source_agreement_request']
            response = _response(query)
            probe = next(row for row in query['entity_probes']
                         if row['id'] == candidate['structure']['objects'][0]['id'])
            if probe['fields']['name'] == candidate['structure']['objects'][0]['name']:
                response['entity_findings'] = [{
                    'entity_id': probe['id'], 'entity_kind': 'object',
                    'path': probe['path_prefix'] + '/name',
                    'document_id': 'user_req_1', 'verdict': 'contradicted',
                    'source_segment_ids': ['user_req_1__source_0001'],
                    'candidate_interpretation': 'The role is named prover',
                    'source_interpretation': 'The added requirement names it guard',
                    'reason': 'The cited name differs'}]
            return _completion(response)
        if 'repair_context' in body:
            context = body['repair_context']
            target_id = candidate['structure']['objects'][0]['id']
            affected = sorted({edge['owner'] for edge in context['dependency_graph']['edges']
                               if edge['target'] == target_id})
            return _completion({'schema_version':
                'sylph-tr.layer1-multidocument-source-repair-patch/1.0',
                'context_sha256': context['context_sha256'], 'decision': 'patch',
                'reason': 'Use the reviewed document name', 'edits': [{
                    'op': 'replace_entity_field',
                    'path': context['allowed']['entity_paths'][0], 'value': 'guard',
                    'document_id': 'user_req_1',
                    'source_segment_ids': ['user_req_1__source_0001'],
                    'affected_reference_ids': affected,
                    'reason': 'Correct the confirmed name'}]})
        return _completion(candidate)

    with patch.object(runtime, '_call_generation_chat', side_effect=model):
        draft = runtime.resolve_requirement_clarification(identity, source_payload)
        pending = draft['source_review']
        reviewed = runtime.resolve_requirement_clarification(draft['clarification_id'], {
            'action': 'review_source', 'review_sha256': pending['review_sha256'],
            'source_assessment': 'not_reviewed', 'decisions': [{
                'id': pending['findings'][0]['id'], 'state': 'confirmed_error',
                'reason': 'The added document explicitly names guard',
                'source_segment_ids': ['user_req_1__source_0001']}]})
    assert len(calls) == 2
    return draft['clarification_id'], reviewed['review_sha256'], calls, model


@pytest.mark.parametrize('failure,expected_code', [
    ('document', 'layer1.multidocument_source_repair.document'),
    ('schema', 'schema.max_length'),
    ('patch_schema', 'schema.required'),
])
def test_rejected_reviewed_source_patch_exposes_edit_diagnostic(
        tmp_path, failure, expected_code):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        parent, review_hash, calls, model = _reviewed_parent(runtime)

        def wrong_document(**kwargs):
            response = model(**kwargs)
            body = json.loads(kwargs['messages'][1]['content'])
            if 'repair_context' in body:
                parsed = json.loads(response['choices'][0]['message']['content'])
                if failure == 'document':
                    parsed['edits'][0]['document_id'] = 'original'
                elif failure == 'schema':
                    parsed['edits'][0]['value'] = 'x' * 3001
                else:
                    del parsed['edits'][0]['reason']
                return _completion(parsed)
            return response

        with patch.object(runtime, '_call_generation_chat', side_effect=wrong_document):
            with pytest.raises(ValueError, match='document|schema'):
                runtime.resolve_requirement_clarification(parent, {
                    'action': 'repair_source', 'review_sha256': review_hash,
                    'confirm_model_calls': True})
        current = runtime.get_requirement_clarification(parent)
        failed = current['repair_operations'][-1]
        assert failed['status'] == 'failed'
        assert failed['diagnostic']['edit_index'] == 0
        assert failed['diagnostic']['path'] == '/structure/objects/0/name'
        assert failed['diagnostic']['current_value'] == 'prover'
        assert failed['diagnostic']['attempted_value'] == (
            'x' * 3001 if failure == 'schema' else 'guard')
        assert failed['diagnostic']['constraints'][0]['code'] == expected_code
        assert current.get('source_repair_child_id') is None
        assert len(calls) == 3
    finally:
        runtime.close()


@pytest.mark.parametrize('failure,expected_code', [
    ('incomplete', 'layer1.multidocument_source_repair.response_incomplete'),
    ('invalid_json', 'layer1.multidocument_source_repair.response_json'),
    ('downgrade', 'layer1.multidocument_source_repair.response_mode'),
    ('malformed_mode', 'layer1.multidocument_source_repair.response_mode'),
    ('malformed_envelope', 'layer1.multidocument_source_repair.response_incomplete'),
])
def test_reviewed_source_repair_records_failed_model_response_diagnostic(
        tmp_path, failure, expected_code):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        parent, review_hash, calls, model = _reviewed_parent(runtime)

        def bad_response(**kwargs):
            response = model(**kwargs)
            body = json.loads(kwargs['messages'][1]['content'])
            if 'repair_context' in body:
                if failure == 'incomplete':
                    response['choices'][0]['finish_reason'] = 'length'
                elif failure == 'invalid_json':
                    response['choices'][0]['message']['content'] = '{"edits":'
                elif failure == 'malformed_envelope':
                    response['choices'] = [None]
                elif failure == 'malformed_mode':
                    response['_sylph_structured_output'] = 'json_object'
                else:
                    response['_sylph_structured_output']['downgrade_reason'] = \
                        'provider_rejected_json_schema'
            return response

        with patch.object(runtime, '_call_generation_chat', side_effect=bad_response):
            with pytest.raises(ValueError):
                runtime.resolve_requirement_clarification(parent, {
                    'action': 'repair_source', 'review_sha256': review_hash,
                    'confirm_model_calls': True})
        operation = runtime.get_requirement_clarification(parent)['repair_operations'][-1]
        assert operation['status'] == 'failed'
        assert operation['diagnostic']['schema_version'] == \
            'sylph-tr.layer1-source-repair-diagnostic/1.0'
        assert operation['diagnostic']['code'] == expected_code
        assert operation['diagnostic']['stage'] == 'provider_response'
        assert operation['diagnostic']['path'] == (
            '/structured_output_mode' if failure in {'downgrade', 'malformed_mode'}
            else '/choices/0/message/content')
        saved = runtime._contract_store.load_clarification(
            parent, f"repair-op-{operation['operation_id']}-failed")
        assert saved['raw_patch_response'] is not None
        assert operation['diagnostic']['raw_response_sha256'] == \
            canonical_sha256(saved['raw_patch_response'])
        assert saved['patch'] is None
        assert len(calls) == 3
    finally:
        runtime.close()


def test_repeated_unusable_response_stops_at_shared_repair_budget(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        parent, review_hash, calls, model = _reviewed_parent(runtime)
        payload = {'action': 'repair_source', 'review_sha256': review_hash,
                   'confirm_model_calls': True}
        remaining = 2 - budget_count(runtime, parent)
        assert remaining == 1

        def unusable(**kwargs):
            response = model(**kwargs)
            body = json.loads(kwargs['messages'][1]['content'])
            if 'repair_context' in body:
                response['choices'][0]['message']['content'] = '{"edits":'
            return response

        with patch.object(runtime, '_call_generation_chat', side_effect=unusable):
            for _ in range(remaining):
                with pytest.raises(ValueError, match='response_json'):
                    runtime.resolve_requirement_clarification(parent, payload)
            with pytest.raises(ValueError, match='limit|both automatic repair'):
                runtime.resolve_requirement_clarification(parent, payload)
        assert len(calls) == 2 + remaining
        operations = runtime.get_requirement_clarification(parent)['repair_operations']
        assert len(operations) == remaining
        assert all(row['status'] == 'failed' and row['diagnostic']['code'].endswith(
            'response_json') for row in operations)
    finally:
        runtime.close()


@pytest.mark.parametrize('interruption', [
    'source-lineage', 'source-version', 'source-manifest-2', 'ready',
    'attempt', 'draft', 'source-repair-1', 'committed',
])
def test_reviewed_source_repair_resumes_child_commit_without_model_recall(tmp_path, interruption):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        parent, review_hash, calls, model = _reviewed_parent(runtime)
        payload = {'action': 'repair_source', 'review_sha256': review_hash,
                   'confirm_model_calls': True}
        store = runtime._contract_store
        save = store.save_clarification
        save_attempt = store.save_extraction_attempt

        def interrupt_save(identity, stage, record):
            hit = ((identity != parent and stage == interruption)
                   or (identity == parent and stage == interruption == 'source-repair-1')
                   or (identity == parent and interruption == 'ready' and stage.endswith('-ready'))
                   or (identity == parent and interruption == 'committed' and stage.endswith('-committed')))
            if hit:
                raise OSError('injected child commit interruption')
            return save(identity, stage, record)

        def interrupt_attempt(identity, round_index, record):
            if identity != parent and interruption == 'attempt' and round_index == 0:
                raise OSError('injected child commit interruption')
            return save_attempt(identity, round_index, record)

        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_save), \
             patch.object(store, 'save_extraction_attempt', side_effect=interrupt_attempt):
            with pytest.raises(OSError, match='injected child commit interruption'):
                runtime.resolve_requirement_clarification(parent, payload)
        assert len(calls) == 4
    finally:
        runtime.close()

    resumed_runtime = _runtime(tmp_path); resumed_runtime.deepseek_api_key = 'test-only'
    try:
        with patch.object(resumed_runtime, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            child = resumed_runtime.resolve_requirement_clarification(parent, payload)
        assert child['structure']['objects'][0]['name'] == 'guard'
        assert child['source_review']['handoff_ready'] is False
        assert resumed_runtime.get_requirement_clarification(parent)[
            'source_repair_child_id'] == child['clarification_id']
        assert len(calls) == 4
    finally:
        resumed_runtime.close()


@pytest.mark.parametrize('interruption,expected_calls', [
    ('generation-result', 3), ('screen-1-result', 4),
])
def test_reviewed_source_repair_unknown_model_result_does_not_recall(
        tmp_path, interruption, expected_calls):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        parent, review_hash, calls, model = _reviewed_parent(runtime)
        payload = {'action': 'repair_source', 'review_sha256': review_hash,
                   'confirm_model_calls': True}
        store = runtime._contract_store
        save = store.save_clarification

        def interrupt_save(identity, stage, record):
            if identity == parent and stage.endswith('-' + interruption):
                raise OSError('injected uncertain model result')
            return save(identity, stage, record)

        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_save):
            with pytest.raises(OSError, match='injected uncertain model result'):
                runtime.resolve_requirement_clarification(parent, payload)
        assert len(calls) == expected_calls
    finally:
        runtime.close()

    resumed_runtime = _runtime(tmp_path); resumed_runtime.deepseek_api_key = 'test-only'
    try:
        with patch.object(resumed_runtime, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            with pytest.raises(ValueError, match='uncertain'):
                resumed_runtime.resolve_requirement_clarification(parent, payload)
        current = resumed_runtime.get_requirement_clarification(parent)
        assert current.get('source_repair_child_id') is None
        assert len(calls) == expected_calls
    finally:
        resumed_runtime.close()


def test_reviewed_source_repair_retries_only_a_recorded_failed_screen(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        parent, review_hash, calls, model = _reviewed_parent(runtime)
        payload = {'action': 'repair_source', 'review_sha256': review_hash,
                   'confirm_model_calls': True}

        def first_run(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'source_agreement_request' in body:
                calls.append(body)
                response = _completion({})
                response['choices'][0]['message']['content'] = '{"findings":'
                return response
            return model(**kwargs)

        with patch.object(runtime, '_call_generation_chat', side_effect=first_run):
            with pytest.raises(ValueError, match='layer1.agreement.failed'):
                runtime.resolve_requirement_clarification(parent, payload)
        assert len(calls) == 4
        current = runtime.get_requirement_clarification(parent)
        assert current.get('source_repair_child_id') is None
        operation = current['repair_operations'][-1]
        screen = runtime._contract_store.load_clarification(parent,
            f"repair-op-{operation['operation_id']}-screen-1-result")
        diagnostic = screen['screen_response_diagnostic']
        assert diagnostic['code'] == 'layer1.source_screen.response_json'
        assert diagnostic['raw_response_sha256'] == canonical_sha256(screen['raw_response'])
        assert operation['screen_response_diagnostics'][0]['diagnostic'] == diagnostic
    finally:
        runtime.close()

    resumed_runtime = _runtime(tmp_path); resumed_runtime.deepseek_api_key = 'test-only'
    try:
        def screen_only(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            assert 'source_agreement_request' in body
            assert 'repair_context' not in body
            return model(**kwargs)

        with patch.object(resumed_runtime, '_call_generation_chat', side_effect=screen_only):
            child = resumed_runtime.resolve_requirement_clarification(parent, payload)
        assert len(calls) == 5
        assert child['structure']['objects'][0]['name'] == 'guard'
        assert child['source_review']['handoff_ready'] is False
    finally:
        resumed_runtime.close()
