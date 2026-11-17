"""A refused session contract must not spend the bounded repair budget.

Only provider replies and one durable-write interruption are synthetic. The
source revision, schema checks, repair scheduling and recovery are native.
"""
from copy import deepcopy
from unittest.mock import patch

import pytest

from integration.test_requirement_clarification_runtime import isolate_host_configuration
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_session_gated_runtime import _failed_parent, _legacy_candidate
from sylph_tr.hashing import canonical_sha256


def _malformed_old_candidate(candidate):
    old = _legacy_candidate(candidate, multidocument=True)
    # This is locally repairable under 2.4, but the host requested 2.6. The
    # version refusal must take precedence over this unrelated shape defect.
    old['sections']['participants']['question'] = None
    return old


def _assert_terminal_version_record(runtime, identity, candidate, raw_response, version):
    store = runtime._contract_store
    first = store.load_extraction_attempt(identity, 0)
    assert first['candidate'] == candidate
    assert first['original_response'] == raw_response
    assert first['original_response_sha256'] == canonical_sha256(raw_response)
    assert first['error'].startswith('layer1.extraction.version:')
    assert first['draft_created'] is False
    assert store.load_clarification(identity, 'source-manifest-2') == version
    assert store.load_clarification(identity, 'extraction-raw')['original_response'] == raw_response
    assert store.load_clarification(identity, 'extraction-result')['raw_response'] == raw_response
    assert store.load_extraction_attempt(identity, 1) is None
    assert store.load_extraction_attempt(identity, 2) is None
    assert store.load_clarification(identity, 'source-screen-request') is None
    assert store.load_clarification(identity, 'source-screen-result') is None
    assert store.load_clarification(identity, 'draft') is None
    assert list((store.root / 'clarifications' / identity).glob('repair-op-*-intent.json')) == []
    current = runtime.get_requirement_clarification(identity)
    assert current['automatic_repair_count'] == 0
    assert current['semantic_fidelity_passed'] is False


def test_wrong_multidocument_revision_is_rejected_before_shape_repair(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        _, parent_id, version, payload, current = _failed_parent(runtime)
        candidate = _malformed_old_candidate(current)
        raw_response = _completion(candidate)
        calls = []

        def provider(**kwargs):
            calls.append(kwargs['schema_name'])
            if len(calls) != 1:
                raise AssertionError('a refused contract must not trigger repair or screening')
            assert kwargs['response_schema']['properties']['schema_version']['const'] == 'sylph-tr.layer1-extraction/2.6'
            return deepcopy(raw_response)

        with patch.object(runtime, '_call_generation_chat', side_effect=provider):
            with pytest.raises(ValueError) as caught:
                runtime.resolve_requirement_clarification(parent_id, payload)
        identity = caught.value.clarification_id
        # A final failure is insufficient: the provider may already have been
        # called again and a repair slot consumed by the wrong contract.
        assert len(calls) == 1, f'version refusal caused extra provider calls: {calls}'
        _assert_terminal_version_record(runtime, identity, candidate, raw_response, version)
        assert 'layer1.extraction.version:' in str(caught.value)
    finally:
        runtime.close()


def test_raw_recovery_keeps_version_refusal_ahead_of_shape_repair(tmp_path):
    runtime = _runtime(tmp_path)
    calls = []
    try:
        _, parent_id, version, payload, current = _failed_parent(runtime)
        candidate = _malformed_old_candidate(current)
        raw_response = _completion(candidate)

        def provider(**kwargs):
            calls.append(kwargs['schema_name'])
            if len(calls) != 1:
                raise AssertionError('only the original extraction is authorized here')
            assert kwargs['response_schema']['properties']['schema_version']['const'] == 'sylph-tr.layer1-extraction/2.6'
            return deepcopy(raw_response)

        save_attempt = runtime._contract_store.save_extraction_attempt

        def interrupted(identity, round_index, record):
            if identity != parent_id and round_index == 0:
                raise OSError('synthetic version-refusal attempt interruption')
            return save_attempt(identity, round_index, record)

        with patch.object(runtime, '_call_generation_chat', side_effect=provider):
            with patch.object(runtime._contract_store, 'save_extraction_attempt', side_effect=interrupted):
                with pytest.raises(ValueError, match='attempt interruption') as caught:
                    runtime.resolve_requirement_clarification(parent_id, payload)
        identity = caught.value.clarification_id
        assert len(calls) == 1
        assert runtime._contract_store.load_extraction_attempt(identity, 0) is None
        saved_raw = runtime._contract_store.load_clarification(identity, 'extraction-raw')
        assert saved_raw['original_response'] == raw_response
    finally:
        runtime.close()

    restored = _runtime(tmp_path)
    try:
        def forbidden_provider(**kwargs):
            calls.append(kwargs['schema_name'])
            raise AssertionError('durable version refusal must not trigger any provider call')

        recovery_error = None
        with patch.object(restored, '_call_generation_chat', side_effect=forbidden_provider):
            try:
                recovered = restored.resolve_requirement_clarification(parent_id, payload)
            except ValueError as exc:
                recovery_error = exc
        assert len(calls) == 1, f'raw recovery caused extra provider calls: {calls}'
        _assert_terminal_version_record(restored, identity, candidate, raw_response, version)
        assert recovery_error is None, str(recovery_error)
        assert recovered['status'] == 'working_candidate'
        assert recovered['clarification_id'] == identity
        assert restored._contract_store.load_clarification(identity, 'extraction-raw') == saved_raw
    finally:
        restored.close()
