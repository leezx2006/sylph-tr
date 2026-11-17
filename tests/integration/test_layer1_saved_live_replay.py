"""Replay saved real Layer 1 responses without contacting the provider.

These tests check the host workflow, not semantic fidelity or real model success.
"""
from copy import deepcopy
import json
from pathlib import Path
from shutil import copytree
from unittest.mock import patch

import pytest

from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from sylph_tr.hashing import canonical_sha256
from tools.evaluation.prepare_totp_provisioning_revision import build as totp_analyst_revision
from tools.evaluation.run_rfc_v21_observed_extraction import classify_failure_status
from unit.test_layer1_source_agreement import _response


BASE = Path(__file__).resolve().parents[2] / 'artifacts/layer1-backend-repair-20260925'
CURRENT_BASE = Path(__file__).resolve().parents[2] / 'artifacts/layer1-backend-audit-20260925'
CASES = {
    'totp': (
        'live-totp-post-english-20260926', '58a86551c4d24d149a3a8387',
        'b5ca579142ddc6b0ac5c67f1dc29823156c053539cbb4ef3009d58c59f288ea6'),
    'dpop': (
        'live-dpop-post-english-20260926', '54be64c2ff0644369b0b4d61',
        'a79603228d60f553f640973d339e0137b3d52f4904ab477dac8d2b5ef6fd1ff3'),
}


@pytest.mark.parametrize('case,folder,expected_sha,expected_error', [
    ('totp', 'live-totp-current-20260927',
     '06de860aa4fc60b78cd88100a1ef313c0c6b02931f15add31b97db52c6a77bc5',
     'no_progress'),
    ('dpop', 'live-dpop-current-20260927',
     '87f3d8c91ef74c307497dde702727d064a9c289aa22f9cb737773ff5f2b9db7f',
     'outline.incomplete'),
])
def test_current_saved_real_responses_replay_with_structured_failure(tmp_path, case,
                                                                  folder, expected_sha,
                                                                  expected_error):
    saved = CURRENT_BASE / folder
    source_request = json.loads((saved / 'request.json').read_text(encoding='utf8'))
    root = next((saved / 'runtime/host-trust-v1/clarifications').iterdir())

    def record(name):
        return json.loads((root / name).read_text(encoding='utf8'))['record']

    responses = {
        'layer1_object_registry': record('registry-proposal-result.json')['raw_response'],
        'protocol_requirement_outline': record('extraction-result.json')['raw_response'],
    }
    if case == 'dpop':
        responses['layer1_object_registry_repair'] = record(
            'object-registry-repair-1.json')['raw_patch_response']
    else:
        response_file = next(root.glob('repair-op-*-generation-result.json'))
        responses['layer1_local_repair'] = record(response_file.name)['raw_response']

    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    stages = []

    def replay(**kwargs):
        stage = kwargs['schema_name']; stages.append(stage)
        if stage not in responses:
            raise AssertionError(f'unexpected provider stage: {stage}')
        return deepcopy(responses[stage])

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=replay):
            with pytest.raises(ValueError, match=expected_error) as failure:
                runtime.prepare_requirement_clarification(source_request)
        identity = failure.value.clarification_id
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first['original_response_sha256'] == expected_sha
        assert first['draft_created'] is False
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        current = runtime.get_requirement_clarification(identity)
        assert current['status'] == 'working_candidate'
        if case == 'dpop':
            assert any(row['code'] == 'output.truncated'
                       for row in first['inspection']['diagnostics'])
            assert stages == ['layer1_object_registry', 'layer1_object_registry_repair',
                              'protocol_requirement_outline']
        else:
            second = runtime._contract_store.load_extraction_attempt(identity, 1)
            assert second['original_response_sha256'] == expected_sha
            # This is a frozen old-context patch, not a fresh model response to
            # the revised checker. It must be rejected, never rebound by hash.
            assert second['error'] == 'layer1.repair.binding: invalid or stale patch'
            assert second['candidate'] == first['candidate']
            third = runtime._contract_store.load_extraction_attempt(identity, 2)
            assert third['error'].startswith('layer1.repair.no_progress')
            assert third['candidate'] == first['candidate']
            assert stages == ['layer1_object_registry', 'protocol_requirement_outline',
                              'layer1_local_repair', 'layer1_local_repair']
    finally:
        runtime.close()


def test_saved_real_insufficient_balance_remains_queryable_without_retry(tmp_path):
    saved = CURRENT_BASE / 'live-totp-post-fix-20260927'
    report = json.loads((saved / 'report.json').read_text(encoding='utf8'))
    ledger = json.loads((saved / 'call-ledger.json').read_text(encoding='utf8'))
    assert report['provider_transport_attempts'] == 1
    assert classify_failure_status(report['status'], report['attempts'], ledger) == 'provider_call_failed'
    copytree(saved / 'runtime', tmp_path / 'artifacts')
    identity = next((saved / 'runtime/host-trust-v1/clarifications').iterdir()).name
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('saved provider failure triggered a retry')):
            working = runtime.get_requirement_clarification(identity)
        assert working['status'] == 'working_candidate'
        assert working['proposal_response_diagnostic']['code'] == 'provider.failed'
        assert working['failure_stage'] == 'object_registry'
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        assert runtime._contract_store.load_extraction_attempt(identity, 0) is None
    finally:
        runtime.close()


def _saved(case):
    folder, identity, expected_response_sha = CASES[case]
    root = BASE / folder / 'runtime/host-trust-v1/clarifications' / identity

    def record(name):
        return json.loads((root / name).read_text(encoding='utf-8'))['record']

    raw = record('extraction-raw.json')
    first = record('extraction-0.json')
    registry = record('object-registry.json')
    registry_repair = record('object-registry-repair-1.json')
    assert canonical_sha256(first['original_response']) == expected_response_sha
    assert raw['original_response_sha256'] == expected_response_sha
    return raw['request'], first, {
        'layer1_object_registry': registry['raw_response'],
        'layer1_object_registry_repair': registry_repair['raw_patch_response'],
        'protocol_requirement_outline': first['original_response'],
    }


@pytest.mark.parametrize('case', ['totp', 'dpop'])
def test_saved_historical_failed_records_remain_readable(tmp_path, case):
    folder, identity, expected_response_sha = CASES[case]
    copytree(BASE / folder / 'runtime', tmp_path / 'artifacts')
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('historical read contacted model')):
            current = runtime.get_requirement_clarification(identity)
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert current['status'] == 'working_candidate'
        assert first['original_response_sha256'] == expected_response_sha
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        accounting = current['provider_call_accounting']
        assert accounting['schema_version'] == 'sylph-tr.layer1-provider-call-accounting/1.1'
        assert accounting['observed_provider_attempts'] == {'totp': 5, 'dpop': 3}[case]
        assert accounting['unverified_request_stages'] == []
        assert accounting['stage_request_deficits'] == []
    finally:
        runtime.close()


@pytest.mark.parametrize('case', ['totp', 'dpop'])
def test_saved_real_first_responses_keep_failed_candidate_without_provider_calls(
        tmp_path, case):
    request, saved_first, responses = _saved(case)
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    simulated_stages = []

    def saved_response(**kwargs):
        stage = kwargs['schema_name']
        simulated_stages.append(stage)
        if stage not in responses:
            raise AssertionError(f'unexpected model stage: {stage}')
        return deepcopy(responses[stage])

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=saved_response):
            with pytest.raises(ValueError):
                runtime.prepare_requirement_clarification(request)
        ids = list((runtime._contract_store.root / 'clarifications').iterdir())
        assert len(ids) == 1
        identity = ids[0].name
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first['original_response_sha256'] == saved_first['original_response_sha256']
        assert first['original_response'] == saved_first['original_response']
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        assert simulated_stages == [
            'layer1_object_registry', 'layer1_object_registry_repair',
            'protocol_requirement_outline']

        current = runtime.get_requirement_clarification(identity)
        assert current['status'] == 'working_candidate'
        if case == 'totp':
            assert first['inspection']['schema_passed'] is True
            assert first['inspection']['nonlocal_error_paths'] == [
                '/structure/logic_groups/0/alternatives/1/text']
            assert any(row['code'] == 'source.logic_alternative_not_cited'
                       for row in first['inspection']['diagnostics'])
            key_errors = [row for row in first['inspection']['diagnostics']
                          if row['code'] == 'reference.kind'
                          and row['path'].endswith('/fields/key')]
            assert len(key_errors) == 2
            assert all(row['repairable'] is False
                       and row['resolution'] == 'information_needed'
                       and row['source_support']['same_citation_eligible_object_ids'] == []
                       for row in key_errors)
            assert first['inspection']['allowed']['cell_paths'] == []
            assert runtime._contract_store.load_extraction_attempt(identity, 1) is None
        else:
            assert first['inspection']['json_passed'] is False
            probe = current['shape_recovery_suggestion']
            adoption = {'action': 'adopt_shape_probe',
                'shape_probe_sha256': probe['record_sha256'],
                'parent_candidate_sha256': probe['parent_candidate_sha256']}
            with patch.object(runtime, '_call_generation_chat',
                              side_effect=AssertionError('adoption contacted model')):
                current = runtime.resolve_requirement_clarification(identity, adoption)
            assert first['candidate'] is None
            assert current['working_candidate_origin'] == 'host_shape_adoption'
            assert current['inspection']['schema_passed'] is True
            assert len(current['inspection']['structural_conflicts']) == 18
            packet = json.loads((BASE / 'dpop-coverage-review-phase90.json').read_text(
                encoding='utf-8'))
            assert current['revision_editor']['candidate_sha256'] == packet['shape_candidate_sha256']
            # The historical packet remains immutable. Adopting its candidate
            # runs today's checker; it cannot reuse the old inspection hash.
            from sylph_tr.requirements.layer1_source_repair import inspect_candidate
            assert current['inspection'] == inspect_candidate(
                current['revision_editor']['candidate'], source_text=request['natural_language'])
            assert canonical_sha256(current['inspection']) != packet['inspection_sha256']
            assert runtime._contract_store.load_clarification(identity, 'draft') is None
    finally:
        runtime.close()


def test_real_totp_failure_accepts_source_cited_manual_child_without_relabeling_model(tmp_path):
    request, saved_first, responses = _saved('totp')
    analyst = totp_analyst_revision()
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    stages = []

    def replay_and_simulate_screen(**kwargs):
        stage = kwargs['schema_name']; stages.append(stage)
        if stage == 'layer1_source_agreement':
            query = json.loads(kwargs['messages'][1]['content'])['source_agreement_request']
            return _completion(_response(query, findings=[]))
        if stage not in responses:
            raise AssertionError(f'unexpected provider stage: {stage}')
        return deepcopy(responses[stage])

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=replay_and_simulate_screen):
            with pytest.raises(ValueError, match='layer1.repair.unscoped'):
                runtime.prepare_requirement_clarification(request)
        identity = next((runtime._contract_store.root / 'clarifications').iterdir()).name
        submission = {'action': 'submit_revision', 'parent_draft_sha256': None,
            'parent_candidate_sha256': saved_first['candidate_sha256'],
            'parent_review_sha256': None, 'candidate': analyst['candidate'],
            'change_evidence': analyst['change_evidence'], 'confirm_model_calls': True}
        with patch.object(runtime, '_call_generation_chat', side_effect=replay_and_simulate_screen):
            child = runtime.resolve_requirement_clarification(identity, submission)
        assert child['clarification_id'] != identity
        assert child['extraction']['authority'] == 'manual_revision'
        assert child['semantic_fidelity_passed'] is False
        assert child['source_review']['handoff_ready'] is False
        assert len(runtime._contract_store.load_clarification(
            identity, 'manual-revision-1')['changed_entities']) == 6
        assert runtime._contract_store.load_extraction_attempt(identity, 0)[
            'original_response_sha256'] == saved_first['original_response_sha256']
        assert stages == ['layer1_object_registry', 'layer1_object_registry_repair',
                          'protocol_requirement_outline', 'layer1_source_agreement']
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            assert runtime.resolve_requirement_clarification(identity, submission) == child
    finally:
        runtime.close()
