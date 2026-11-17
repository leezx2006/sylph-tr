"""A completed first extraction can be finalized after its draft write fails."""

from unittest.mock import patch

import pytest

from integration.test_layer1_registry_runtime import valid_case
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.api.runtime_clarification import _working_candidate_guard


@pytest.mark.parametrize('failed_stage', ['draft-prepared', 'draft'])
def test_first_extraction_finalizes_saved_candidate_without_another_model_call(tmp_path, failed_stage):
    request, candidate = valid_case()
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []
    def model(**kwargs):
        calls.append(kwargs)
        return _completion(candidate)
    try:
        save = runtime._contract_store.save_clarification
        def interrupted(who, stage, record):
            if stage == failed_stage:
                raise OSError('test-only initial draft interruption')
            return save(who, stage, record)
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with patch.object(runtime._contract_store, 'save_clarification', side_effect=interrupted):
                with pytest.raises(ValueError, match='initial draft interruption') as failure:
                    runtime.prepare_requirement_clarification(request)
            identity = failure.value.clarification_id
            working = runtime.get_requirement_clarification(identity)
            assert working['status'] == 'working_candidate'
            payload = {'action': 'retry_finalize',
                'parent_candidate_sha256': canonical_sha256(candidate)}
            before = len(calls)
            with pytest.raises(ValueError, match='binding'):
                runtime.resolve_requirement_clarification(identity, {
                    **payload, 'parent_candidate_sha256': '0' * 64})
            assert len(calls) == before
            draft = runtime.resolve_requirement_clarification(identity, payload)
            assert len(calls) == before
            assert draft['consistency']['consistent']
            assert runtime.resolve_requirement_clarification(identity, payload) == draft
            assert len(calls) == before
    finally:
        runtime.close()


def test_retry_finalize_survives_runtime_restart(tmp_path):
    request, candidate = valid_case()
    first = _runtime(tmp_path); first.deepseek_api_key = 'test-only'
    try:
        save = first._contract_store.save_clarification
        def interrupted(who, stage, record):
            if stage == 'draft-prepared':
                raise OSError('test-only prepared write interrupted')
            return save(who, stage, record)
        with patch.object(first, '_call_generation_chat', return_value=_completion(candidate)) as model:
            with patch.object(first._contract_store, 'save_clarification', side_effect=interrupted):
                with pytest.raises(ValueError, match='prepared write interrupted') as failure:
                    first.prepare_requirement_clarification(request)
            identity = failure.value.clarification_id
            assert model.call_count == 1
    finally:
        first.close()
    second = _runtime(tmp_path); second.deepseek_api_key = 'test-only'
    try:
        with patch.object(second, '_call_generation_chat', side_effect=AssertionError('unexpected model call')):
            draft = second.resolve_requirement_clarification(identity, {
                'action': 'retry_finalize', 'parent_candidate_sha256': canonical_sha256(candidate)})
        assert draft['consistency']['consistent']
        assert second.get_requirement_clarification(identity)['clarification_id'] == identity
    finally:
        second.close()


def test_retry_finalize_respects_cross_process_candidate_guard(tmp_path):
    request, candidate = valid_case()
    owner = _runtime(tmp_path); owner.deepseek_api_key = 'test-only'
    peer = _runtime(tmp_path); peer.deepseek_api_key = 'test-only'
    try:
        save = owner._contract_store.save_clarification

        def interrupted(who, stage, record):
            if stage == 'draft':
                raise OSError('test-only draft write interruption')
            return save(who, stage, record)

        with patch.object(owner, '_call_generation_chat', return_value=_completion(candidate)), \
             patch.object(owner._contract_store, 'save_clarification', side_effect=interrupted):
            with pytest.raises(ValueError, match='draft write interruption') as failure:
                owner.prepare_requirement_clarification(request)
        identity = failure.value.clarification_id
        payload = {'action': 'retry_finalize',
            'parent_candidate_sha256': canonical_sha256(candidate)}
        with _working_candidate_guard(owner, identity):
            with pytest.raises(ValueError, match='concurrent'):
                peer.resolve_requirement_clarification(identity, payload)
        assert peer._contract_store.load_clarification(identity, 'draft') is None
        with patch.object(peer, '_call_generation_chat',
                          side_effect=AssertionError('duplicate extraction call')):
            draft = peer.resolve_requirement_clarification(identity, payload)
        assert draft['consistency']['consistent']
    finally:
        peer.close()
        owner.close()


def test_prepared_draft_is_rechecked_against_current_acceptance_before_publish(tmp_path):
    request, candidate = valid_case()
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        save = runtime._contract_store.save_clarification
        def interrupted(who, stage, record):
            if stage == 'draft':
                raise OSError('test-only final write interrupted')
            return save(who, stage, record)
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(candidate)):
            with patch.object(runtime._contract_store, 'save_clarification', side_effect=interrupted):
                with pytest.raises(ValueError) as failure:
                    runtime.prepare_requirement_clarification(request)
        identity = failure.value.clarification_id
        payload = {'action': 'retry_finalize',
            'parent_candidate_sha256': canonical_sha256(candidate)}
        with patch('sylph_tr.runtime.api.runtime_clarification._accept_v23_candidate',
                   return_value=({'schema_passed': False}, None, None, None)):
            with pytest.raises(ValueError, match='no longer compiles'):
                runtime.resolve_requirement_clarification(identity, payload)
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        from sylph_tr.requirements import layer1_extraction
        original_schema = layer1_extraction.anchored_extraction_schema
        def drifted_schema(*args, **kwargs):
            schema = original_schema(*args, **kwargs)
            schema['$comment'] = 'test-only schema revision'
            return schema
        with patch.object(layer1_extraction, 'anchored_extraction_schema', side_effect=drifted_schema):
            with pytest.raises(ValueError, match='schema'):
                runtime.resolve_requirement_clarification(identity, payload)
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        draft = runtime.resolve_requirement_clarification(identity, payload)
        assert draft['consistency']['consistent']
    finally:
        runtime.close()
