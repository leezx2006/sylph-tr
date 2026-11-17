"""Session candidates retain their contract through native retry and revision.

Provider replies and reviewer evidence are synthetic; neither is an independent
source review or a semantic certificate.
"""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from integration.test_requirement_clarification_runtime import isolate_host_configuration
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_session_gated_runtime import _failed_parent, _session_fact
from unit._session_source_fixture import session_wire_inputs
from unit.test_layer1_source_agreement import _response
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_extraction import anchored_extraction_schema
from sylph_tr.requirements.layer1_multi_source_extraction import multidocument_extraction_schema


def _case(runtime, multidocument):
    if multidocument:
        request, identity, version, payload, candidate = _failed_parent(runtime)
        return request, identity, version, payload, candidate
    request, candidate = session_wire_inputs()
    request.update(provider='deepseek', source_agreement_gate=True)
    return request, None, None, None, candidate


def _prepare(runtime, request, identity, payload):
    if identity is not None:
        return runtime.resolve_requirement_clarification(identity, payload)
    return runtime.prepare_requirement_clarification(request)


def _schema_hash(request, version):
    schema = (multidocument_extraction_schema(version, revision='2.6') if version
              else anchored_extraction_schema(request['natural_language'], revision='2.5'))
    return canonical_sha256(schema)


def _intent(runtime, identity, action):
    operations = [row for row in runtime.get_requirement_clarification(identity)['repair_operations']
                  if row['action'] == action]
    assert len(operations) == 1
    return runtime._contract_store.load_clarification(
        identity, 'repair-op-' + operations[0]['operation_id'] + '-intent')


@pytest.mark.parametrize('multidocument', [False, True], ids=['single-2.5', 'multi-2.6'])
def test_session_failed_screen_retries_after_restart_without_reextracting(tmp_path, multidocument):
    runtime = _runtime(tmp_path)
    calls = []
    try:
        request, source_parent, version, source_payload, candidate = _case(runtime, multidocument)

        def initial_provider(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'source_agreement_request' in body:
                calls.append('initial-screen')
                raise RuntimeError('synthetic transient session screen outage')
            calls.append('extract')
            return _completion(candidate)

        with patch.object(runtime, '_call_generation_chat', side_effect=initial_provider):
            with pytest.raises(ValueError, match='agreement.failed') as caught:
                _prepare(runtime, request, source_parent, source_payload)
        identity = caught.value.clarification_id
        original_attempt = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert original_attempt['candidate'] == candidate
        assert original_attempt['draft_created'] is False
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        assert runtime.get_requirement_clarification(identity)['revision_editor']['candidate'] == candidate
    finally:
        runtime.close()

    restored = _runtime(tmp_path)
    try:
        def retry_provider(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            # Any second extraction or repair request is a regression.
            query = body['source_agreement_request']
            calls.append('retry-screen')
            if version:
                assert query['source_version_sha256'] == version['source_version_sha256']
            return _completion(_response(query, findings=[]))

        payload = {'action': 'retry_screen',
                   'parent_candidate_sha256': canonical_sha256(candidate),
                   'confirm_model_calls': True}
        with patch.object(restored, '_call_generation_chat', side_effect=retry_provider):
            child = restored.resolve_requirement_clarification(identity, payload)
        assert calls == ['extract', 'initial-screen', 'retry-screen']
        assert child['clarification_id'] != identity
        assert child['structure']['schema_version'] == 'sylph-tr.layer1-structure/1.4'
        assert _session_fact(child)['fields']['identity_values']['value'] == ['nonce']
        assert child['source_review']['handoff_ready'] is False
        assert child['semantic_fidelity_passed'] is False
        intent = _intent(restored, identity, 'retry_screen')
        assert intent['schema_sha256'] == _schema_hash(request, version)
        if version:
            assert intent['source_version_sha256'] == version['source_version_sha256']
            assert child['source_manifest'] == version
        assert restored._contract_store.load_extraction_attempt(identity, 0) == original_attempt
        with patch.object(restored, '_call_generation_chat', side_effect=AssertionError('retry must reuse durable child')):
            assert restored.resolve_requirement_clarification(identity, payload) == child
    finally:
        restored.close()


@pytest.mark.parametrize('multidocument', [False, True], ids=['single-2.5', 'multi-2.6'])
def test_session_manual_revision_changes_one_fact_and_keeps_schema_pin(tmp_path, multidocument):
    runtime = _runtime(tmp_path)
    calls = []
    try:
        request, source_parent, version, source_payload, complete = _case(runtime, multidocument)
        incomplete = deepcopy(complete)
        _session_fact(incomplete)['fields']['participants']['value'] = ['requester']

        def provider(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'source_agreement_request' in body:
                calls.append('screen')
                return _completion(_response(body['source_agreement_request'], findings=[]))
            calls.append('extract')
            return _completion(incomplete)

        with patch.object(runtime, '_call_generation_chat', side_effect=provider):
            parent = _prepare(runtime, request, source_parent, source_payload)
            identity = parent['clarification_id']
            original_attempt = runtime._contract_store.load_extraction_attempt(identity, 0)
            submission = {'action': 'submit_revision',
                'parent_draft_sha256': parent['draft_sha256'],
                'parent_candidate_sha256': canonical_sha256(incomplete),
                'parent_review_sha256': parent['source_review']['review_sha256'],
                'candidate': complete, 'confirm_model_calls': True,
                'change_evidence': [{'kind': 'fact', 'id': 'session_definition',
                    'source_segment_ids': _session_fact(complete)['source']['citation_ids'],
                    'reason': 'Synthetic reviewer restores the responder named in the session source'}]}
            child = runtime.resolve_requirement_clarification(identity, submission)
        assert calls == ['extract', 'screen', 'screen']
        assert child['clarification_id'] != identity
        assert child['extraction']['authority'] == 'manual_revision'
        assert child['structure']['schema_version'] == 'sylph-tr.layer1-structure/1.4'
        assert _session_fact(child)['fields']['participants']['value'] == ['requester', 'responder']
        assert _session_fact(child)['fields']['identity_values']['value'] == ['nonce']
        assert child['source_review']['handoff_ready'] is False
        assert child['source_review']['revision'] == 0
        assert child['semantic_fidelity_passed'] is False
        intent = _intent(runtime, identity, 'submit_revision')
        assert intent['schema_sha256'] == _schema_hash(request, version)
        if version:
            assert intent['source_version_sha256'] == version['source_version_sha256']
            assert child['source_manifest'] == version
            assert _session_fact(child)['source']['document_id'] == 'session_req'
        link = runtime._contract_store.load_clarification(identity, 'manual-revision-1')
        assert [(row['kind'], row['id']) for row in link['changed_entities']] == [('fact', 'session_definition')]
        assert runtime._contract_store.load_extraction_attempt(identity, 0) == original_attempt
        assert runtime.get_requirement_clarification(identity)['structure'] == parent['structure']
    finally:
        runtime.close()

    restored = _runtime(tmp_path)
    try:
        with patch.object(restored, '_call_generation_chat', side_effect=AssertionError('manual revision must reuse durable child')):
            replay = restored.resolve_requirement_clarification(identity, submission)
        assert replay == child
        assert _intent(restored, identity, 'submit_revision')['schema_sha256'] == _schema_hash(request, version)
    finally:
        restored.close()
