"""A failed first provider call still leaves an addressable working candidate."""

from copy import deepcopy
from unittest.mock import patch

import pytest

from integration.test_layer1_registry_runtime import valid_case
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.api.runtime_clarification import Layer1CandidateError


def test_first_extraction_transport_error_is_saved_before_returning_candidate_id(tmp_path):
    request, _ = valid_case()
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=RuntimeError('test transport failure')):
            with pytest.raises(Layer1CandidateError, match='test transport failure') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first['role'] == 'first_pass'
        assert first['original_response'] is None
        assert first['candidate'] is None
        assert first['failure'] == 'test transport failure'
        current = runtime.get_requirement_clarification(identity)
        assert current['status'] == 'working_candidate'
        assert current['failure_stage'] == 'extraction'
        assert current['failure'] == 'test transport failure'
        diagnostic = current['extraction_call_diagnostic']
        assert diagnostic['code'] == 'provider.failed'
        assert diagnostic['phase'] == 'initial_extraction'
        assert diagnostic['request_sha256'] == canonical_sha256(request)
        assert diagnostic['raw_response_sha256'] is None
        assert diagnostic['error'] == 'test transport failure'
        result = runtime._contract_store.load_clarification(identity, 'extraction-result')
        assert result['extraction_call_diagnostic'] == diagnostic
        store = runtime._contract_store
        loaded = store.load_clarification

        def legacy_result(who, stage):
            record = loaded(who, stage)
            if who == identity and stage == 'extraction-result':
                record = deepcopy(record)
                record.pop('extraction_call_diagnostic')
            return record

        with patch.object(store, 'load_clarification', side_effect=legacy_result):
            historical = runtime.get_requirement_clarification(identity)
        assert historical['extraction_call_diagnostic'] == diagnostic

        def altered_result(who, stage):
            record = loaded(who, stage)
            if who == identity and stage == 'extraction-result':
                record = deepcopy(record)
                record['extraction_call_diagnostic']['code'] = 'incorrect'
            return record

        with patch.object(store, 'load_clarification', side_effect=altered_result):
            with pytest.raises(ValueError, match='saved call diagnostic changed'):
                runtime.get_requirement_clarification(identity)
        assert current['provider_call_accounting']['observed_provider_attempts'] == 0
        assert 'lower_bound' in current['provider_call_accounting']['evidence_scope']
        assert 'outline-' + identity in current['provider_call_accounting']['unverified_workflow_ids']
    finally:
        runtime.close()


def test_initial_extraction_result_survives_raw_record_interruption(tmp_path):
    request, candidate = valid_case()
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []
    store = runtime._contract_store
    save = store.save_clarification

    def model(**kwargs):
        calls.append(kwargs)
        return _completion(candidate)

    def interrupt_raw(identity, stage, record):
        if stage == 'extraction-raw':
            raise OSError('injected first raw record interruption')
        return save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_raw):
            with pytest.raises(Layer1CandidateError, match='first raw record') as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        assert len(calls) == 1
        assert store.load_clarification(identity, 'extraction-request') is not None
        assert store.load_clarification(identity, 'extraction-result')['raw_response'] is not None
        assert store.load_clarification(identity, 'extraction-raw') is None
        working = runtime.get_requirement_clarification(identity)
        assert working['status'] == 'working_candidate'
        assert working['revision_editor']['candidate'] == candidate
        assert working['initial_extraction_recovery']['status'] == 'result_saved'
        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate first extraction')):
            draft = restarted.resolve_requirement_clarification(identity, {
                'action': 'retry_initial_extraction',
                'request_sha256': canonical_sha256(request),
                'confirm_model_calls': True})
        assert draft['consistency']['consistent']
        assert store.load_extraction_attempt(identity, 0)['candidate'] == candidate
        assert len(calls) == 1
    finally:
        if 'restarted' in locals():
            restarted.close()
        runtime.close()


def test_initial_extraction_unknown_result_is_not_called_again(tmp_path):
    request, candidate = valid_case()
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []
    store = runtime._contract_store
    save = store.save_clarification

    def model(**kwargs):
        calls.append(kwargs)
        return _completion(candidate)

    def interrupt_result(identity, stage, record):
        if stage == 'extraction-result':
            raise OSError('injected first result interruption')
        return save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_result):
            with pytest.raises(Layer1CandidateError, match='first result interruption') as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        assert len(calls) == 1
        assert store.load_clarification(identity, 'extraction-request') is not None
        assert store.load_clarification(identity, 'extraction-result') is None
        assert store.load_clarification(identity, 'extraction-raw') is None
        current = runtime.get_requirement_clarification(identity)
        assert current['initial_extraction_recovery']['status'] == 'result_unknown'
        assert current['extraction_call_diagnostic'] is None
        assert current['initial_extraction_recovery']['next_action'] is None
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('duplicate first extraction')):
            with pytest.raises(ValueError, match='uncertain'):
                runtime.resolve_requirement_clarification(identity, {
                    'action': 'retry_initial_extraction',
                    'request_sha256': canonical_sha256(request),
                    'confirm_model_calls': True})
        assert len(calls) == 1
    finally:
        runtime.close()


def test_initial_extraction_recovery_rejects_changed_schema(tmp_path):
    request, candidate = valid_case()
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    store = runtime._contract_store
    save = store.save_clarification

    def interrupt_raw(identity, stage, record):
        if stage == 'extraction-raw':
            raise OSError('injected raw interruption')
        return save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(candidate)), \
             patch.object(store, 'save_clarification', side_effect=interrupt_raw):
            with pytest.raises(Layer1CandidateError) as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        from sylph_tr.runtime.api import runtime_clarification as api
        original_schema = api.anchored_extraction_schema

        def changed_schema(*args, **kwargs):
            return {**original_schema(*args, **kwargs), 'x-test-schema-change': True}

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(api, 'anchored_extraction_schema', side_effect=changed_schema), \
             patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate first extraction')):
            with pytest.raises(ValueError, match='extraction.binding'):
                restarted.resolve_requirement_clarification(identity, {
                    'action': 'retry_initial_extraction',
                    'request_sha256': canonical_sha256(request),
                    'confirm_model_calls': True})
        assert store.load_extraction_attempt(identity, 0) is None
    finally:
        if 'restarted' in locals():
            restarted.close()
        runtime.close()
