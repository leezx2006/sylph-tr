"""Sigfox source exercises the production first-layer repair entry offline."""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_layer1_sigfox_repair_boundary import cell, sigfox_signing_case
from sylph_tr.runtime.api.layer1_workflow import budget_count


def test_sigfox_wrong_kind_is_repaired_without_rewriting_first_pass(tmp_path):
    request, correct = sigfox_signing_case()
    wrong = deepcopy(correct)
    wrong['structure']['modules']['cryptography']['facts'][0]['fields']['key'][
        'value'] = 'data_ciphertext'
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        if 'repair_context' not in body:
            return _completion(wrong)
        context = body['repair_context']
        return _completion({
            'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Replace the wrongly typed signing key reference',
            'edits': [{'op': 'replace_cell',
                       'path': '/structure/modules/cryptography/facts/0/fields/key',
                       'value': cell('key_ltk_a'),
                       'source_segment_ids': ['source_0003'],
                       'reason': 'The source says A signs with ltkA'}]})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        repaired = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert first['candidate'] == wrong
        assert first['original_response'] is not None
        assert first['inspection']['structural_conflicts']
        assert repaired['candidate'] == correct
        assert repaired['draft_created'] is True
        assert draft['extraction']['repair_rounds'] == 1
        assert budget_count(runtime, identity) == 1
        assert draft['semantic_fidelity_passed'] is False
        assert len(calls) == 2
        queried = runtime.get_requirement_clarification(identity)
        assert queried['draft_sha256'] == draft['draft_sha256']
        assert queried['automatic_repair_count'] == 1
    finally:
        runtime.close()


def test_sigfox_multi_edit_failure_feedback_reaches_second_repair_round(tmp_path):
    request, correct = sigfox_signing_case()
    wrong = deepcopy(correct)
    operation = wrong['structure']['modules']['cryptography']['facts'][0]
    operation['fields']['actor']['value'] = 'data_ciphertext'
    operation['fields']['key']['value'] = 'data_ciphertext'
    actor_path = '/structure/modules/cryptography/facts/0/fields/actor'
    key_path = '/structure/modules/cryptography/facts/0/fields/key'
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        if 'repair_context' not in body:
            return _completion(wrong)
        context = body['repair_context']
        round_index = context['round_index']
        if round_index == 2:
            prior = body['previous_repair']['diagnostic']
            assert prior['edit_index'] == 1
            assert prior['path'] == key_path
            assert prior['constraints'][0]['code'] == 'layer1.repair.preservation'
        return _completion({
            'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Use source-cited actor and signing key',
            'edits': [
                {'op': 'replace_cell', 'path': actor_path, 'value': cell('role_a'),
                 'source_segment_ids': operation['source']['citation_ids'],
                 'reason': 'The cited server is the actor'},
                {'op': 'replace_cell', 'path': key_path,
                 'value': cell('key_ltk_a') if round_index == 2 else {
                     'status': 'not_stated', 'value': None,
                     'question': 'Which signing key?'},
                 'source_segment_ids': operation['source']['citation_ids'],
                 'reason': 'Use the cited signing key'},
            ]})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        failed = runtime._contract_store.load_extraction_attempt(identity, 1)
        repaired = runtime._contract_store.load_extraction_attempt(identity, 2)
        assert first['candidate'] == wrong
        assert failed['candidate'] == wrong
        assert failed['repair_diagnostic']['edit_index'] == 1
        assert failed['repair_diagnostic']['path'] == key_path
        assert repaired['candidate'] == correct
        assert draft['extraction']['repair_rounds'] == 2
        assert len(calls) == 3
    finally:
        runtime.close()


def test_sigfox_weakening_patch_remains_a_queryable_failed_candidate(tmp_path):
    request, correct = sigfox_signing_case()
    wrong = deepcopy(correct)
    wrong['structure']['modules']['cryptography']['facts'][0]['fields']['key'][
        'value'] = 'data_ciphertext'
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        if 'repair_context' not in body:
            return _completion(wrong)
        return _completion({
            'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': body['repair_context']['context_sha256'],
            'decision': 'patch', 'reason': 'Incorrectly weaken the operation',
            'edits': [{'op': 'replace_cell',
                       'path': '/structure/modules/cryptography/facts/0/fields/key',
                       'value': {'status': 'not_stated', 'value': None,
                                 'question': 'Which key?'},
                       'source_segment_ids': ['source_0003'],
                       'reason': 'Test-only invalid degradation'}]})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError) as failed:
                runtime.prepare_requirement_clarification(request)
        identity = failed.value.clarification_id
        current = runtime.get_requirement_clarification(identity)
        assert current['status'] == 'working_candidate'
        assert current['ready_to_resolve'] is False
        assert current['revision_editor']['candidate'] == wrong
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        assert runtime._contract_store.load_extraction_attempt(identity, 0)[
            'candidate'] == wrong
        assert any('layer1.repair.preservation' in (row.get('error') or '')
                   for row in (runtime._contract_store.load_extraction_attempt(
                       identity, round_index) for round_index in (1, 2)) if row)
        assert len(calls) <= 3  # First extraction plus at most two repair rounds.
    finally:
        runtime.close()


def test_sigfox_malformed_patch_feedback_is_saved_and_used_by_second_round(tmp_path):
    request, correct = sigfox_signing_case()
    wrong = deepcopy(correct)
    wrong['structure']['modules']['cryptography']['facts'][0]['fields'][
        'key']['value'] = 'data_ciphertext'
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    phases = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'repair_context' not in body:
            phases.append('extract')
            return _completion(wrong)
        phases.append('repair')
        context = body['repair_context']
        if phases.count('repair') == 1:
            return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
                'context_sha256': context['context_sha256'], 'decision': 'patch',
                'reason': 'Malformed first patch fixture', 'edits': None})
        feedback = body['previous_repair']['diagnostic']
        assert feedback['schema_version'] == (
            'sylph-tr.layer1-repair-patch-binding-diagnostic/1.0')
        assert feedback['code'] == 'layer1.repair.binding'
        assert feedback['path'] == '/edits'
        assert feedback['attempted_value'] is None
        assert feedback['constraints'][0]['code'] == 'schema.type'
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Use the cited signing key',
            'edits': [{'op': 'replace_cell',
                'path': '/structure/modules/cryptography/facts/0/fields/key',
                'value': cell('key_ltk_a'),
                'source_segment_ids': wrong['structure']['modules']['cryptography'][
                    'facts'][0]['source']['citation_ids'],
                'reason': 'A signs with ltkA'}]})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        assert phases == ['extract', 'repair', 'repair']
        assert runtime._contract_store.load_extraction_attempt(identity, 0)[
            'candidate'] == wrong
        first_repair = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert first_repair['repair_diagnostic']['path'] == '/edits'
        assert first_repair['candidate'] == wrong
        assert runtime._contract_store.load_extraction_attempt(identity, 2)[
            'draft_created'] is True
        assert runtime.get_requirement_clarification(identity)[
            'content_repair_history']['rounds'][0]['repair_diagnostic'] == (
                first_repair['repair_diagnostic'])
        assert draft['structure']['modules']['cryptography']['facts'][0][
            'fields']['key']['value'] == 'key_ltk_a'
        assert draft['semantic_fidelity_passed'] is False
    finally:
        runtime.close()
