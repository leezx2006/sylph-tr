"""The production Layer 1 entry can recover a frozen failed proposal in one bounded round."""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_registry_runtime import valid_case
from integration.test_layer1_source_agreement_runtime import _completion
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.api.runtime_clarification import (
    Layer1CandidateError, _working_candidate_guard,
)
from unit.test_layer1_source_repair import original, patch_for
from unit.test_layer1_source_agreement import _response


def test_wrong_kind_list_reference_saves_first_attempt_and_queryable_diagnostic(tmp_path):
    request, candidate = valid_case()
    broken = deepcopy(candidate)
    operation = broken['structure']['modules']['cryptography']['facts'][0]
    operation['fields']['inputs']['value'].append(operation['id'])
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    stages = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        context = body.get('repair_context')
        stages.append('extract' if context is None else 'repair')
        if context is None:
            return _completion(broken)
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'],
            'decision': 'information_needed', 'edits': [],
            'reason': 'A source-grounded replacement is not known'})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='information_needed') as failure:
                runtime.prepare_requirement_clarification(request)
        identity = failure.value.clarification_id
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        current = runtime.get_requirement_clarification(identity)
        assert first['candidate'] == broken
        assert first['original_response'] is not None
        assert current['status'] == 'working_candidate'
        assert any(row.get('invalid_reference_id') == operation['id']
                   for row in current['inspection']['diagnostics'])
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        assert stages == ['extract', 'repair']
    finally:
        runtime.close()


def test_malformed_patch_decision_is_saved_with_field_diagnostic(tmp_path):
    request, candidate = valid_case()
    broken = deepcopy(candidate)
    broken['structure']['modules']['cryptography']['facts'][0][
        'fields']['key']['value'] = 'missing_key'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    stages = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        context = body.get('repair_context')
        stages.append('extract' if context is None else f"repair-{context['round_index']}")
        if context is None:
            return _completion(broken)
        if context['round_index'] == 1:
            return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
                'context_sha256': context['context_sha256'], 'decision': [],
                'edits': [], 'reason': 'Malformed model output'})
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'],
            'decision': 'information_needed', 'edits': [],
            'reason': 'No source-supported replacement'})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='information_needed') as failure:
                runtime.prepare_requirement_clarification(request)
        identity = failure.value.clarification_id
        first_repair = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert first_repair['repair_diagnostic']['path'] == '/decision'
        assert first_repair['repair_diagnostic']['edit_index'] is None
        assert first_repair['candidate'] == broken
        assert first_repair['draft_created'] is False
        current = runtime.get_requirement_clarification(identity)
        assert current['content_repair_history']['rounds'][0][
            'repair_diagnostic']['path'] == '/decision'
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        assert stages == ['extract', 'repair-1', 'repair-2']
    finally:
        runtime.close()


def test_malformed_first_patch_resumes_without_repeating_its_model_call(tmp_path):
    request, candidate = valid_case()
    broken = deepcopy(candidate)
    broken['structure']['modules']['cryptography']['facts'][0][
        'fields']['key']['value'] = 'missing_key'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    model_stages = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        context = body.get('repair_context')
        model_stages.append('extract' if context is None else f"repair-{context['round_index']}")
        if context is None:
            return _completion(broken)
        if context['round_index'] == 1:
            return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
                'context_sha256': context['context_sha256'], 'decision': [],
                'edits': [], 'reason': 'Malformed model output'})
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'],
            'decision': 'information_needed', 'edits': [],
            'reason': 'No source-supported replacement'})

    store = runtime._contract_store
    save = store.save_clarification
    reservations = 0

    def interrupted(who, stage, record):
        nonlocal reservations
        if stage.endswith('-generation-request'):
            reservations += 1
            if reservations == 2:
                raise OSError('test-only second reservation interrupted')
        return save(who, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupted):
            with pytest.raises((ValueError, OSError), match='interrupted'):
                runtime.prepare_requirement_clarification(request)
        identity = next((store.root / 'clarifications').iterdir()).name
        first = store.load_extraction_attempt(identity, 0)
        saved_bad_patch = store.load_extraction_attempt(identity, 1)
        assert saved_bad_patch['repair_diagnostic']['path'] == '/decision'
        assert model_stages == ['extract', 'repair-1']
        recovery = runtime.get_requirement_clarification(identity)[
            'content_repair_recovery']
        assert recovery['schema_version'] == 'sylph-tr.layer1-content-repair-recovery/1.1'
        assert recovery['status'] == 'request_not_started'
        assert recovery['budget_slot'] == 2
        assert recovery['next_action'] == 'retry_content_repair'
        assert recovery['model_result_uncertain'] is False
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='information_needed'):
                runtime.resolve_requirement_clarification(identity, {
                    'action': 'retry_content_repair',
                    'parent_candidate_sha256': first['candidate_sha256'],
                    'confirm_model_calls': True})
        assert model_stages == ['extract', 'repair-1', 'repair-2']
        assert store.load_extraction_attempt(identity, 1)[
            'repair_diagnostic']['path'] == '/decision'
        assert store.load_clarification(identity, 'draft') is None
    finally:
        runtime.close()


def test_first_repair_reservation_without_model_request_can_resume(tmp_path):
    request, candidate = valid_case()
    broken = deepcopy(candidate)
    broken['structure']['modules']['cryptography']['facts'][0][
        'fields']['key']['value'] = 'missing_key'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    model_stages = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        context = body.get('repair_context')
        model_stages.append('extract' if context is None else 'repair')
        if context is None:
            return _completion(broken)
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'],
            'decision': 'information_needed', 'edits': [],
            'reason': 'The source does not identify a legal replacement'})

    store = runtime._contract_store
    save = store.save_clarification

    def interrupted(who, stage, record):
        if stage.endswith('-generation-request'):
            raise OSError('test-only first reservation interrupted')
        return save(who, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupted):
            with pytest.raises((ValueError, OSError), match='interrupted'):
                runtime.prepare_requirement_clarification(request)
        identity = next((store.root / 'clarifications').iterdir()).name
        first = store.load_extraction_attempt(identity, 0)
        assert first is not None
        assert store.load_extraction_attempt(identity, 1) is None
        assert model_stages == ['extract']
        recovery = runtime.get_requirement_clarification(identity)[
            'content_repair_recovery']
        assert recovery['status'] == 'request_not_started'
        assert recovery['budget_slot'] == 1
        assert recovery['next_action'] == 'retry_content_repair'
        load = store.load_clarification

        def tampered(who, stage):
            row = load(who, stage)
            if stage == 'repair-budget-1' and isinstance(row, dict):
                return {**row, 'candidate_id': 'forged-parent'}
            return row

        with patch.object(store, 'load_clarification', side_effect=tampered):
            with pytest.raises(ValueError, match='layer1.budget.binding'):
                runtime.get_requirement_clarification(identity)
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='information_needed'):
                runtime.resolve_requirement_clarification(identity, {
                    'action': 'retry_content_repair',
                    'parent_candidate_sha256': first['candidate_sha256'],
                    'confirm_model_calls': True})
        assert model_stages == ['extract', 'repair']
        assert store.load_clarification(identity, 'draft') is None
    finally:
        runtime.close()


def test_manual_revision_supersedes_unstarted_content_repair_reservation(tmp_path):
    request, candidate = valid_case()
    broken = deepcopy(candidate)
    fact = broken['structure']['modules']['cryptography']['facts'][0]
    fact['fields']['key']['value'] = 'missing_key'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    store = runtime._contract_store
    save = store.save_clarification
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'source_agreement_request' in body:
            calls.append('screen')
            return _completion(_response(body['source_agreement_request'], findings=[]))
        calls.append('extract')
        return _completion(broken)

    def interrupted(who, stage, record):
        if stage.endswith('-generation-request'):
            raise OSError('test-only content request interrupted')
        return save(who, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupted):
            with pytest.raises(ValueError, match='pre_call_interrupted'):
                runtime.prepare_requirement_clarification(request)
        identity = next((store.root / 'clarifications').iterdir()).name
        first = store.load_extraction_attempt(identity, 0)
        assert runtime.get_requirement_clarification(identity)[
            'content_repair_recovery']['next_action'] == 'retry_content_repair'
        payload = {'action': 'submit_revision', 'parent_draft_sha256': None,
            'parent_candidate_sha256': first['candidate_sha256'],
            'parent_review_sha256': None, 'candidate': candidate,
            'change_evidence': [{'kind': 'fact', 'id': fact['id'],
                'source_segment_ids': fact['source']['citation_ids'],
                'reason': 'Reviewer restores the cited key reference'}],
            'confirm_model_calls': True}
        def interrupted_manual(who, stage, record):
            result = save(who, stage, record)
            if stage.endswith('-intent') and record.get('action') == 'submit_revision':
                raise OSError('test-only manual intent interrupted')
            return result

        with patch.object(store, 'save_clarification', side_effect=interrupted_manual):
            with pytest.raises(OSError, match='manual intent interrupted'):
                runtime.resolve_requirement_clarification(identity, payload)
        assert store.load_clarification(identity, 'manual-revision-1') is None
        assert 'content_repair_recovery' not in runtime.get_requirement_clarification(identity)
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('pending manual revision called model')):
            with pytest.raises(ValueError, match='manual revision must finish'):
                runtime.resolve_requirement_clarification(identity, {
                    'action': 'retry_content_repair',
                    'parent_candidate_sha256': first['candidate_sha256'],
                    'confirm_model_calls': True})
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            child = runtime.resolve_requirement_clarification(identity, payload)
        assert child['clarification_id'] != identity
        assert store.load_clarification(identity, 'manual-revision-1') is not None
        assert 'content_repair_recovery' not in runtime.get_requirement_clarification(identity)
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('superseded repair called model')):
            with pytest.raises(ValueError, match='manual revision'):
                runtime.resolve_requirement_clarification(identity, {
                    'action': 'retry_content_repair',
                    'parent_candidate_sha256': first['candidate_sha256'],
                    'confirm_model_calls': True})
        assert calls == ['extract', 'screen']
    finally:
        runtime.close()


def test_manual_revision_retains_unknown_content_repair_call_for_audit(tmp_path):
    request, candidate = valid_case()
    broken = deepcopy(candidate)
    fact = broken['structure']['modules']['cryptography']['facts'][0]
    fact['fields']['key']['value'] = 'missing_key'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    store = runtime._contract_store
    save = store.save_clarification
    stages = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'source_agreement_request' in body:
            stages.append('screen')
            return _completion(_response(body['source_agreement_request'], findings=[]))
        if 'repair_context' in body:
            stages.append('repair')
            return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
                'context_sha256': body['repair_context']['context_sha256'],
                'decision': 'information_needed', 'edits': [],
                'reason': 'The source does not identify a replacement'})
        stages.append('extract')
        return _completion(broken)

    def interrupted(who, stage, record):
        if stage.endswith('-generation-result'):
            raise OSError('test-only content result interrupted')
        return save(who, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupted):
            with pytest.raises(ValueError, match='content result interrupted'):
                runtime.prepare_requirement_clarification(request)
        identity = next((store.root / 'clarifications').iterdir()).name
        first = store.load_extraction_attempt(identity, 0)
        before = runtime.get_requirement_clarification(identity)[
            'content_repair_recovery']
        assert before['status'] == 'repair_result_unknown'
        payload = {'action': 'submit_revision', 'parent_draft_sha256': None,
            'parent_candidate_sha256': first['candidate_sha256'],
            'parent_review_sha256': None, 'candidate': candidate,
            'change_evidence': [{'kind': 'fact', 'id': fact['id'],
                'source_segment_ids': fact['source']['citation_ids'],
                'reason': 'Reviewer restores the cited key reference'}],
            'confirm_model_calls': True}
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            runtime.resolve_requirement_clarification(identity, payload)
        after = runtime.get_requirement_clarification(identity)[
            'content_repair_recovery']
        assert after['status'] == 'repair_result_unknown'
        assert after['model_result_uncertain'] is True
        assert after['next_action'] is None
        assert stages == ['extract', 'repair', 'screen']
    finally:
        runtime.close()


def test_persisted_reservation_write_error_does_not_create_fake_model_attempt(tmp_path):
    request, candidate = valid_case()
    broken = deepcopy(candidate)
    broken['structure']['modules']['cryptography']['facts'][0][
        'fields']['key']['value'] = 'missing_key'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        context = json.loads(kwargs['messages'][1]['content']).get('repair_context')
        calls.append('extract' if context is None else 'repair')
        if context is None:
            return _completion(broken)
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'],
            'decision': 'information_needed', 'edits': [],
            'reason': 'The source does not identify a legal replacement'})

    store = runtime._contract_store
    save = store.save_clarification

    def interrupted(who, stage, record):
        result = save(who, stage, record)
        if stage == 'repair-budget-1':
            raise OSError('test-only reservation write completed then interrupted')
        return result

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupted):
            with pytest.raises((ValueError, OSError), match='interrupted'):
                runtime.prepare_requirement_clarification(request)
        identity = next((store.root / 'clarifications').iterdir()).name
        first = store.load_extraction_attempt(identity, 0)
        assert first is not None
        assert store.load_extraction_attempt(identity, 1) is None
        assert calls == ['extract']
        recovery = runtime.get_requirement_clarification(identity)[
            'content_repair_recovery']
        assert recovery['status'] == 'request_not_started'
        assert recovery['budget_slot'] == 1
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='information_needed'):
                runtime.resolve_requirement_clarification(identity, {
                    'action': 'retry_content_repair',
                    'parent_candidate_sha256': first['candidate_sha256'],
                    'confirm_model_calls': True})
        assert calls == ['extract', 'repair']
    finally:
        runtime.close()


def test_unwritten_reservation_can_resume_from_saved_first_attempt(tmp_path):
    request, candidate = valid_case()
    broken = deepcopy(candidate)
    broken['structure']['modules']['cryptography']['facts'][0][
        'fields']['key']['value'] = 'missing_key'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        context = json.loads(kwargs['messages'][1]['content']).get('repair_context')
        calls.append('extract' if context is None else 'repair')
        if context is None:
            return _completion(broken)
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'],
            'decision': 'information_needed', 'edits': [],
            'reason': 'The source does not identify a legal replacement'})

    store = runtime._contract_store
    save = store.save_clarification

    def interrupted(who, stage, record):
        if stage == 'repair-budget-1':
            raise OSError('test-only reservation not written')
        return save(who, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupted):
            with pytest.raises(Layer1CandidateError, match='reservation not written'):
                runtime.prepare_requirement_clarification(request)
        identity = next((store.root / 'clarifications').iterdir()).name
        first = store.load_extraction_attempt(identity, 0)
        assert first is not None
        assert store.load_extraction_attempt(identity, 1) is None
        assert store.load_clarification(identity, 'repair-budget-1') is None
        assert calls == ['extract']
        recovery = runtime.get_requirement_clarification(identity)[
            'content_repair_recovery']
        assert recovery['status'] == 'reservation_not_started'
        assert recovery['budget_slot'] is None
        assert recovery['model_result_uncertain'] is False
        assert recovery['next_action'] == 'retry_content_repair'
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='information_needed'):
                runtime.resolve_requirement_clarification(identity, {
                    'action': 'retry_content_repair',
                    'parent_candidate_sha256': first['candidate_sha256'],
                    'confirm_model_calls': True})
        assert calls == ['extract', 'repair']
        assert store.load_clarification(identity, 'repair-budget-1') is not None
        assert store.load_extraction_attempt(identity, 1) is not None
    finally:
        runtime.close()


def test_v23_first_extraction_uses_provider_output_capacity_without_accepting_truncation(tmp_path):
    request, _ = valid_case()
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    observed = []

    def truncated(**kwargs):
        observed.append((kwargs['schema_name'], kwargs['max_tokens']))
        return {'choices': [{'finish_reason': 'length',
                             'message': {'content': '{"sections":'}}]}

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=truncated):
            with pytest.raises(ValueError, match='outline.incomplete') as failure:
                runtime.prepare_requirement_clarification(request)
        assert observed == [('protocol_requirement_outline', 32000)]
        first = runtime._contract_store.load_extraction_attempt(
            failure.value.clarification_id, 0)
        assert first['original_response']['choices'][0]['finish_reason'] == 'length'
        assert any(row['code'] == 'output.truncated'
                   and row['finish_reason'] == 'length'
                   for row in first['inspection']['diagnostics'])
        assert first['draft_created'] is False
        assert runtime._contract_store.load_clarification(
            failure.value.clarification_id, 'draft') is None
    finally:
        runtime.close()


def test_single_document_repair_provider_failure_has_queryable_diagnostic(tmp_path):
    request, good = valid_case()
    bad = deepcopy(good)
    bad['structure']['modules']['cryptography']['facts'][0][
        'fields']['key']['value'] = 'missing_key'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append('repair' if 'repair_context' in body else 'extract')
        if 'repair_context' in body:
            raise RuntimeError('fixture repair provider outage')
        return _completion(bad)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(Layer1CandidateError, match='provider outage') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        attempt = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert calls == ['extract', 'repair']
        assert attempt['candidate'] == bad
        assert attempt['repair_diagnostic']['code'] == 'provider.failed'
        current = runtime.get_requirement_clarification(identity)
        assert current['status'] == 'working_candidate'
        assert current['content_repair_history']['rounds'][0][
            'repair_diagnostic']['code'] == 'provider.failed'
    finally:
        runtime.close()


def test_missing_section_questions_use_one_bounded_repair_round(tmp_path):
    request, correct = valid_case()
    broken = deepcopy(correct)
    for section in broken['sections'].values():
        del section['question']
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'repair_context' not in body:
            return _completion(broken)
        context = body['repair_context']
        assert len(context['allowed']['section_question_paths']) == 6
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore missing clarification question fields only',
            'edits': [{'op': 'replace_section_question', 'path': f'/sections/{name}/question',
                       'value': '', 'source_segment_ids': row['citation_ids'],
                       'reason': 'No additional question is proposed'}
                      for name, row in broken['sections'].items()]})
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        assert draft['consistency']['consistent']
        assert draft['extraction']['repair_rounds'] == 1
        assert len(calls) == 2
        first = runtime._contract_store.load_extraction_attempt(draft['clarification_id'], 0)
        second = runtime._contract_store.load_extraction_attempt(draft['clarification_id'], 1)
        assert first['candidate'] == broken and not first['inspection']['schema_passed']
        for name, row in broken['sections'].items():
            assert second['candidate']['sections'][name] == {**row, 'question': ''}
    finally:
        runtime.close()


@pytest.mark.parametrize('bad_question', [None, [], {}, 7])
def test_malformed_section_question_is_saved_then_boundedly_repaired(
        tmp_path, bad_question):
    request, correct = valid_case()
    broken = deepcopy(correct)
    broken['sections']['participants']['question'] = bad_question
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'repair_context' not in body:
            return _completion(broken)
        context = body['repair_context']
        path = '/sections/participants/question'
        assert context['allowed']['section_question_paths'] == [path]
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore the malformed question field', 'edits': [{
                'op': 'replace_section_question', 'path': path, 'value': '',
                'source_segment_ids': broken['sections']['participants']['citation_ids'],
                'reason': 'The cited section needs a valid clarification field'}]})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        assert draft['extraction']['repair_rounds'] == 1
        assert len(calls) == 2
        first = runtime._contract_store.load_extraction_attempt(draft['clarification_id'], 0)
        second = runtime._contract_store.load_extraction_attempt(draft['clarification_id'], 1)
        assert first['candidate'] == broken
        assert first['original_response'] is not None
        assert first['inspection']['schema_passed'] is False
        assert second['candidate']['sections']['participants']['question'] == ''
        assert second['draft_created'] is True
    finally:
        runtime.close()


def test_wrong_kind_patch_feedback_reaches_second_round_with_legal_key_ids(tmp_path):
    request, correct = valid_case()
    broken = deepcopy(correct)
    operation = broken['structure']['modules']['cryptography']['facts'][0]
    good_key = operation['fields']['key']['value']
    wrong_data = next(o['id'] for o in broken['structure']['objects'] if o['kind'] == 'data')
    operation['fields']['key']['value'] = 'missing_key'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []
    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'repair_context' not in body:
            return _completion(broken)
        context = body['repair_context']
        if context['round_index'] == 2:
            diagnostic = body['previous_repair']['diagnostic']
            assert diagnostic['edit_index'] == 0
            assert diagnostic['path'] == '/structure/modules/cryptography/facts/0/fields/key'
            assert any(row['id'] == good_key for row in diagnostic['related_objects'])
            assert diagnostic['constraints'][0]['code'] == 'reference.kind'
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore the declared signing key reference', 'edits': [{
                'op': 'replace_cell',
                'path': '/structure/modules/cryptography/facts/0/fields/key',
                'value': {'status': 'specified',
                          'value': wrong_data if context['round_index'] == 1 else good_key,
                          'question': ''},
                'source_segment_ids': operation['source']['citation_ids'],
                'reason': 'Use an object from the original requirement'}]})
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        assert draft['consistency']['consistent']
        assert draft['extraction']['repair_rounds'] == 2
        first_failure = runtime._contract_store.load_extraction_attempt(draft['clarification_id'], 1)
        assert first_failure['repair_diagnostic']['constraints'][0]['code'] == 'reference.kind'
        assert len(calls) == 3
    finally:
        runtime.close()


def test_source_grounded_wrong_kind_data_does_not_prompt_arbitrary_key_choice(tmp_path):
    request, correct = valid_case()
    broken = deepcopy(correct)
    operation = broken['structure']['modules']['cryptography']['facts'][0]
    data = next(row for row in broken['structure']['objects']
                if row['id'] == 'data_time_step_x')
    operation['source'] = deepcopy(data['source'])
    operation['fields']['key']['value'] = data['id']
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        calls.append(kwargs['schema_name'])
        if kwargs['schema_name'] != 'protocol_requirement_outline':
            raise AssertionError('no source-supported automatic key replacement')
        return _completion(broken)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='layer1.repair.information_needed') as failure:
                runtime.prepare_requirement_clarification(request)
        identity = failure.value.clarification_id
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        diagnostic = next(row for row in first['inspection']['diagnostics']
                          if row['code'] == 'reference.kind')
        assert diagnostic['repairable'] is False
        assert diagnostic['resolution'] == 'information_needed'
        assert first['candidate'] == broken
        assert runtime._contract_store.load_extraction_attempt(identity, 1) is None
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        assert calls == ['protocol_requirement_outline']
    finally:
        runtime.close()


def test_unscoped_late_source_failure_is_saved_without_wasting_second_call(tmp_path):
    from sylph_tr.requirements.layer1_source_repair import RepairOutcomeError, inspect_candidate
    from sylph_tr.runtime.api import runtime_clarification

    request, correct = valid_case()
    broken = deepcopy(correct)
    operation = broken['structure']['modules']['cryptography']['facts'][0]
    good_key = operation['fields']['key']['value']
    operation['fields']['key']['value'] = 'missing_key'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'repair_context' not in body:
            return _completion(broken)
        context = body['repair_context']
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore cited key', 'edits': [{
                'op': 'replace_cell',
                'path': '/structure/modules/cryptography/facts/0/fields/key',
                'value': {'status': 'specified', 'value': good_key, 'question': ''},
                'source_segment_ids': operation['source']['citation_ids'],
                'reason': 'Use the declared key'}]})

    def fail_late_source(proposal, proposed_patch, context, *, source_text, original_response):
        inspection = inspect_candidate(proposal, source_text=source_text)
        raise RepairOutcomeError(
            'layer1.repair.transaction: full source validation failed; parent unchanged',
            stage='source_validation', parent=proposal, candidate=proposal,
            patch=proposed_patch, before=inspection, after=inspection,
            compiler_error=ValueError('layer1.logic: uncited alternative'))

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
                patch.object(runtime_clarification, 'apply_repair_patch',
                             side_effect=fail_late_source):
            with pytest.raises(ValueError, match='source_validation') as failure:
                runtime.prepare_requirement_clarification(request)
        identity = failure.value.clarification_id
        first_repair = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert first_repair['repair_diagnostic']['stage'] == 'source_validation'
        assert first_repair['repair_diagnostic']['constraints'][0]['code'] == 'source.compilation_failed'
        assert runtime._contract_store.load_extraction_attempt(identity, 2) is None
        assert len(calls) == 2
        retry = {'action': 'retry_content_repair',
                 'parent_candidate_sha256': canonical_sha256(broken),
                 'confirm_model_calls': True}
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            with pytest.raises(ValueError, match='source_validation'):
                runtime.resolve_requirement_clarification(identity, retry)
        assert runtime._contract_store.load_extraction_attempt(identity, 2) is None
    finally:
        runtime.close()


def test_partial_patch_advances_working_candidate_before_second_round(tmp_path):
    request, correct = valid_case()
    broken = deepcopy(correct)
    operation = broken['structure']['modules']['cryptography']['facts'][0]
    good_key = operation['fields']['key']['value']
    good_inputs = deepcopy(operation['fields']['inputs']['value'])
    operation['fields']['key']['value'] = 'missing_key'
    operation['fields']['inputs']['value'] = ['missing_input']
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'repair_context' not in body:
            return _completion(broken)
        context = body['repair_context']
        if context['round_index'] == 2:
            assert body['previous_repair']['error'] is None
            assert context['allowed']['cell_paths'] == [
                '/structure/modules/cryptography/facts/0/fields/inputs']
            assert '/structure/modules/cryptography/facts/0/fields/inputs' in [
                row['path'] for row in body['previous_repair']['remaining_diagnostics']]
            edits = [{'op': 'replace_cell',
                'path': '/structure/modules/cryptography/facts/0/fields/inputs',
                'value': {'status': 'specified', 'value': good_inputs, 'question': ''},
                'source_segment_ids': operation['source']['citation_ids'],
                'reason': 'Use the declared input'}]
        else:
            edits = [{'op': 'replace_cell',
                'path': '/structure/modules/cryptography/facts/0/fields/key',
                'value': {'status': 'specified', 'value': good_key, 'question': ''},
                'source_segment_ids': operation['source']['citation_ids'],
                'reason': 'Use the declared key'}]
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Repair diagnosed references', 'edits': edits})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        assert draft['extraction']['repair_rounds'] == 2
        assert len(calls) == 3
        first = runtime._contract_store.load_extraction_attempt(draft['clarification_id'], 1)
        assert first['receipt']['candidate_status'] == 'working_candidate'
        assert first['candidate']['structure']['modules']['cryptography']['facts'][0]['fields']['key']['value'] == good_key
        assert first['repair_diagnostic'] is None
        history = runtime.get_requirement_clarification(draft['clarification_id'])['content_repair_history']
        assert history['rounds'][0]['candidate_sha256'] == first['candidate_sha256']
        assert history['rounds'][0]['error'] is None
        assert any(row['path'].endswith('/fields/inputs') for row in
                   history['rounds'][0]['remaining_diagnostics'])
    finally:
        runtime.close()


@pytest.mark.parametrize('failure,expected_code', [
    ('incomplete', 'layer1.repair.response_incomplete'),
    ('invalid_json', 'layer1.repair.response_json'),
    ('downgrade', 'layer1.repair.response_mode'),
    ('malformed_mode', 'layer1.repair.response_mode'),
    ('malformed_envelope', 'layer1.repair.response_incomplete'),
])
def test_initial_content_repair_saves_unusable_response_diagnostic(
        tmp_path, failure, expected_code):
    request, correct = valid_case()
    broken = deepcopy(correct)
    operation = broken['structure']['modules']['cryptography']['facts'][0]
    good_key = operation['fields']['key']['value']
    operation['fields']['key']['value'] = 'missing_key'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'repair_context' not in body:
            return _completion(broken)
        context = body['repair_context']
        if context['round_index'] == 1:
            response = _completion({'placeholder': True})
            if failure == 'incomplete':
                response['choices'][0]['finish_reason'] = 'length'
            elif failure == 'invalid_json':
                response['choices'][0]['message']['content'] = '{"edits":'
            elif failure == 'downgrade':
                response['_sylph_structured_output']['downgrade_reason'] = \
                    'provider_rejected_json_schema'
            elif failure == 'malformed_mode':
                response['_sylph_structured_output'] = 'json_object'
            else:
                response['choices'] = [None]
            return response
        assert body['previous_repair']['diagnostic']['code'] == expected_code
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore the declared signing key reference', 'edits': [{
                'op': 'replace_cell',
                'path': '/structure/modules/cryptography/facts/0/fields/key',
                'value': {'status': 'specified', 'value': good_key, 'question': ''},
                'source_segment_ids': operation['source']['citation_ids'],
                'reason': 'Use the key cited in the source'}]})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        first = runtime._contract_store.load_extraction_attempt(draft['clarification_id'], 1)
        diagnostic = first['repair_diagnostic']
        assert diagnostic['code'] == expected_code
        assert diagnostic['stage'] == 'provider_response'
        assert diagnostic['raw_response_sha256'] == canonical_sha256(first['raw_patch_response'])
        assert first['patch'] is None
        assert len(calls) == 3
    finally:
        runtime.close()


def test_saved_initial_repair_response_recovers_after_attempt_write_interruption(tmp_path):
    request, correct = valid_case()
    broken = deepcopy(correct)
    for section in broken['sections'].values():
        del section['question']
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    model_calls = 0

    def model(**kwargs):
        nonlocal model_calls
        model_calls += 1
        body = json.loads(kwargs['messages'][1]['content'])
        if 'repair_context' not in body:
            return _completion(broken)
        context = body['repair_context']
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore missing question fields',
            'edits': [{'op': 'replace_section_question',
                       'path': f'/sections/{name}/question', 'value': '',
                       'source_segment_ids': row['citation_ids'],
                       'reason': 'No additional question is proposed'}
                      for name, row in broken['sections'].items()]})

    store = runtime._contract_store
    original_save = store.save_extraction_attempt

    def interrupt_attempt(identity, round_index, record):
        if round_index == 1:
            raise OSError('injected repair attempt write interruption')
        return original_save(identity, round_index, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_extraction_attempt', side_effect=interrupt_attempt):
            with pytest.raises(Layer1CandidateError, match='injected repair attempt') as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        assert model_calls == 2
        assert store.load_extraction_attempt(identity, 1) is None
        operation_id = canonical_sha256([identity, 'initial_content_repair', 1])[:24]
        result = store.load_clarification(identity,
            f'repair-op-{operation_id}-generation-result')
        assert result['raw_response'] is not None
        pending = runtime.get_requirement_clarification(identity)['content_repair_recovery']
        assert pending['schema_version'] == 'sylph-tr.layer1-content-repair-recovery/1.0'
        assert pending['status'] == 'repair_result_saved'
        assert pending['operation_id'] == operation_id
        assert pending['raw_response_sha256'] == canonical_sha256(result['raw_response'])
        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        from sylph_tr.runtime.api import runtime_clarification as api
        inspect = api.inspect_candidate
        build_context = api.build_repair_context

        def changed_diagnostic(*args, **kwargs):
            result = inspect(*args, **kwargs)
            result['diagnostics'] = [*result['diagnostics'],
                {'code': 'test.changed_diagnostic', 'path': '$'}]
            return result

        def changed_context(*args, **kwargs):
            result = build_context(*args, **kwargs)
            result['test_changed_context'] = True
            return result

        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            retry = {
                'action': 'retry_content_repair',
                'parent_candidate_sha256': canonical_sha256(broken),
                'confirm_model_calls': True}
            with patch.object(api, 'inspect_candidate', side_effect=changed_diagnostic):
                with pytest.raises(ValueError, match='recovery_binding'):
                    restarted.resolve_requirement_clarification(identity, retry)
            with patch.object(api, 'build_repair_context', side_effect=changed_context):
                with pytest.raises(ValueError, match='operation.binding'):
                    restarted.resolve_requirement_clarification(identity, retry)
            assert restarted._contract_store.load_extraction_attempt(identity, 1) is None
            recovered = restarted.resolve_requirement_clarification(identity, retry)
            assert restarted.resolve_requirement_clarification(identity, retry) == recovered
            with pytest.raises(ValueError, match='recovery_binding'):
                restarted.resolve_requirement_clarification(identity, {
                    **retry, 'parent_candidate_sha256': '0' * 64})
        assert recovered['consistency']['consistent']
        assert recovered['extraction']['repair_rounds'] == 1
        assert restarted.get_requirement_clarification(identity)['status'] != 'working_candidate'
        assert model_calls == 2
    finally:
        if 'restarted' in locals():
            restarted.close()
        runtime.close()


def test_initial_repair_unknown_generation_result_is_never_recalled(tmp_path):
    request, correct = valid_case()
    broken = deepcopy(correct)
    for section in broken['sections'].values():
        del section['question']
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'repair_context' not in body:
            return _completion(broken)
        context = body['repair_context']
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore missing questions',
            'edits': [{'op': 'replace_section_question',
                       'path': f'/sections/{name}/question', 'value': '',
                       'source_segment_ids': row['citation_ids'],
                       'reason': 'No additional question is proposed'}
                      for name, row in broken['sections'].items()]})

    store = runtime._contract_store
    original_save = store.save_clarification

    def interrupt_result(identity, stage, record):
        if stage.endswith('-generation-result'):
            raise OSError('injected generation result interruption')
        return original_save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_result):
            with pytest.raises(Layer1CandidateError, match='injected generation result') as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        assert len(calls) == 2
        assert store.load_extraction_attempt(identity, 1) is None
        operation_id = canonical_sha256([identity, 'initial_content_repair', 1])[:24]
        assert store.load_clarification(identity,
            f'repair-op-{operation_id}-generation-request') is not None
        assert store.load_clarification(identity,
            f'repair-op-{operation_id}-generation-result') is None
        pending = runtime.get_requirement_clarification(identity)['content_repair_recovery']
        assert pending['status'] == 'repair_result_unknown'
        assert pending['operation_id'] == operation_id
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            with pytest.raises(ValueError, match='uncertain'):
                runtime.resolve_requirement_clarification(identity, {
                    'action': 'retry_content_repair',
                    'parent_candidate_sha256': canonical_sha256(broken),
                    'confirm_model_calls': True})
        assert store.load_extraction_attempt(identity, 1) is None
        assert len(calls) == 2
    finally:
        runtime.close()


@pytest.mark.parametrize('stage', ['draft-prepared', 'draft'])
def test_initial_repair_draft_commit_resumes_without_model_call(tmp_path, stage):
    request, correct = valid_case()
    broken = deepcopy(correct)
    for section in broken['sections'].values():
        del section['question']
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'repair_context' not in body:
            return _completion(broken)
        context = body['repair_context']
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore missing questions',
            'edits': [{'op': 'replace_section_question',
                       'path': f'/sections/{name}/question', 'value': '',
                       'source_segment_ids': row['citation_ids'],
                       'reason': 'No additional question is proposed'}
                      for name, row in broken['sections'].items()]})

    store = runtime._contract_store
    original_save = store.save_clarification

    def interrupt_commit(identity, actual_stage, record):
        if actual_stage == stage:
            raise OSError('injected draft commit interruption')
        return original_save(identity, actual_stage, record)

    restarted = None
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_commit):
            with pytest.raises(Layer1CandidateError, match='injected draft commit') as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        assert len(calls) == 2
        assert store.load_extraction_attempt(identity, 1)['draft_created'] is True
        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            recovered = restarted.resolve_requirement_clarification(identity, {
                'action': 'retry_content_repair',
                'parent_candidate_sha256': canonical_sha256(broken),
                'confirm_model_calls': True})
        assert recovered['consistency']['consistent']
        assert recovered['extraction']['repair_rounds'] == 1
        assert len(calls) == 2
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


def test_second_initial_repair_round_recovers_from_saved_response(tmp_path):
    request, correct = valid_case()
    broken = deepcopy(correct)
    operation = broken['structure']['modules']['cryptography']['facts'][0]
    good_key = operation['fields']['key']['value']
    wrong_data = next(row['id'] for row in broken['structure']['objects']
                      if row['kind'] == 'data')
    operation['fields']['key']['value'] = 'missing_key'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'repair_context' not in body:
            return _completion(broken)
        context = body['repair_context']
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore the cited key', 'edits': [{
                'op': 'replace_cell',
                'path': '/structure/modules/cryptography/facts/0/fields/key',
                'value': {'status': 'specified',
                          'value': wrong_data if context['round_index'] == 1 else good_key,
                          'question': ''},
                'source_segment_ids': operation['source']['citation_ids'],
                'reason': 'Use a cited object ID'}]})

    store = runtime._contract_store
    original_save = store.save_extraction_attempt

    def interrupt_second(identity, round_index, record):
        if round_index == 2:
            raise OSError('injected second attempt interruption')
        return original_save(identity, round_index, record)

    restarted = None
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_extraction_attempt', side_effect=interrupt_second):
            with pytest.raises(Layer1CandidateError, match='second attempt interruption') as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        assert len(calls) == 3
        assert store.load_extraction_attempt(identity, 1)['repair_diagnostic'] is not None
        assert store.load_extraction_attempt(identity, 2) is None
        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            draft = restarted.resolve_requirement_clarification(identity, {
                'action': 'retry_content_repair',
                'parent_candidate_sha256': canonical_sha256(broken),
                'confirm_model_calls': True})
        assert draft['consistency']['consistent']
        assert draft['extraction']['repair_rounds'] == 2
        assert len(calls) == 3
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


@pytest.mark.parametrize('failure', ['invalid_json', 'no_response'])
def test_initial_content_repair_screen_failure_has_machine_diagnostic(tmp_path, failure):
    request, correct = valid_case()
    request['source_agreement_gate'] = True
    broken = deepcopy(correct)
    for section in broken['sections'].values():
        del section['question']
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        if 'source_agreement_request' in body:
            if failure == 'no_response':
                raise RuntimeError('fixture screen provider unavailable')
            response = _completion(_response(body['source_agreement_request'], findings=[]))
            response['choices'][0]['message']['content'] = '{invalid-json'
            return response
        if 'repair_context' not in body:
            return _completion(broken)
        context = body['repair_context']
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore missing question fields',
            'edits': [{'op': 'replace_section_question',
                       'path': f'/sections/{name}/question', 'value': '',
                       'source_segment_ids': row['citation_ids'],
                       'reason': 'No additional question is proposed'}
                      for name, row in broken['sections'].items()]})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='agreement.failed') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        op = canonical_sha256([identity, 'initial_content_repair', 1])[:24]
        screen = runtime._contract_store.load_clarification(identity,
            f'repair-op-{op}-screen-1-result')
        field = ('screen_call_diagnostic' if failure == 'no_response'
                 else 'screen_response_diagnostic')
        diagnostic = screen[field]
        assert diagnostic['code'] == ('layer1.source_screen.no_response'
            if failure == 'no_response' else 'layer1.source_screen.response_json')
        assert diagnostic['raw_response_sha256'] == (None if failure == 'no_response'
            else canonical_sha256(screen['raw_response']))
        if failure == 'no_response':
            assert diagnostic['request_sha256'] == canonical_sha256(screen['request'])
        attempt = runtime._contract_store.load_extraction_attempt(identity, 1)
        if failure == 'no_response':
            assert diagnostic['candidate_sha256'] == attempt['candidate_sha256']
        assert attempt[field] == diagnostic
        history = runtime.get_requirement_clarification(identity)['content_repair_history']
        assert history['rounds'][0][field] == diagnostic
        load = runtime._contract_store.load_clarification

        def changed_screen_diagnostic(candidate_id, stage):
            record = load(candidate_id, stage)
            if stage == f'repair-op-{op}-screen-1-result':
                record = deepcopy(record)
                record[field]['raw_response_sha256'] = '0' * 64
            return record

        with patch.object(runtime._contract_store, 'load_clarification',
                          side_effect=changed_screen_diagnostic):
            with pytest.raises(ValueError, match='screen_binding'):
                runtime.get_requirement_clarification(identity)
        assert len(calls) == 3
    finally:
        runtime.close()


@pytest.mark.parametrize('failure', ['invalid_json', 'no_response'])
def test_initial_content_repair_screen_diagnostic_survives_attempt_interruption(
        tmp_path, failure):
    request, correct = valid_case()
    request['source_agreement_gate'] = True
    broken = deepcopy(correct)
    for section in broken['sections'].values():
        del section['question']
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []
    save_attempt = runtime._contract_store.save_extraction_attempt

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        if 'source_agreement_request' in body:
            if failure == 'no_response':
                raise RuntimeError('fixture screen provider unavailable')
            response = _completion(_response(body['source_agreement_request'], findings=[]))
            response['choices'][0]['message']['content'] = '{invalid-json'
            return response
        if 'repair_context' not in body:
            return _completion(broken)
        context = body['repair_context']
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore missing question fields',
            'edits': [{'op': 'replace_section_question',
                       'path': f'/sections/{name}/question', 'value': '',
                       'source_segment_ids': row['citation_ids'],
                       'reason': 'No additional question is proposed'}
                      for name, row in broken['sections'].items()]})

    def interrupt_attempt(identity, round_index, record):
        if round_index == 1:
            raise OSError('injected repair attempt interruption')
        return save_attempt(identity, round_index, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(runtime._contract_store, 'save_extraction_attempt',
                          side_effect=interrupt_attempt):
            with pytest.raises(Layer1CandidateError, match='attempt interruption') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        assert runtime._contract_store.load_extraction_attempt(identity, 1) is None
        recovery = runtime.get_requirement_clarification(identity)['content_repair_recovery']
        assert recovery['status'] == 'screen_result_failed'
        field = ('screen_call_diagnostic' if failure == 'no_response'
                 else 'screen_response_diagnostic')
        assert recovery[field]['code'] == ('layer1.source_screen.no_response'
            if failure == 'no_response' else 'layer1.source_screen.response_json')
        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate repair or screen')):
            with pytest.raises(ValueError, match='agreement.failed'):
                restarted.resolve_requirement_clarification(identity, {
                    'action': 'retry_content_repair',
                    'parent_candidate_sha256': canonical_sha256(broken),
                    'confirm_model_calls': True})
        assert len(calls) == 3
        attempt = restarted._contract_store.load_extraction_attempt(identity, 1)
        assert attempt[field] == recovery[field]
    finally:
        if 'restarted' in locals():
            restarted.close()
        runtime.close()


@pytest.mark.parametrize('interruption', ['attempt', 'screen_result'])
def test_initial_repair_screen_checkpoint_avoids_duplicate_calls(tmp_path, interruption):
    request, correct = valid_case()
    request['source_agreement_gate'] = True
    broken = deepcopy(correct)
    for section in broken['sections'].values():
        del section['question']
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'source_agreement_request' in body:
            return _completion(_response(body['source_agreement_request'], findings=[]))
        if 'repair_context' not in body:
            return _completion(broken)
        context = body['repair_context']
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore missing question fields',
            'edits': [{'op': 'replace_section_question',
                       'path': f'/sections/{name}/question', 'value': '',
                       'source_segment_ids': row['citation_ids'],
                       'reason': 'No additional question is proposed'}
                      for name, row in broken['sections'].items()]})

    store = runtime._contract_store
    original_attempt = store.save_extraction_attempt
    original_clarification = store.save_clarification

    def interrupt_attempt(identity, round_index, record):
        if interruption == 'attempt' and round_index == 1:
            raise OSError('injected checkpoint interruption')
        return original_attempt(identity, round_index, record)

    def interrupt_clarification(identity, stage, record):
        if interruption == 'screen_result' and stage.endswith('-screen-1-result'):
            raise OSError('injected checkpoint interruption')
        return original_clarification(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_extraction_attempt', side_effect=interrupt_attempt), \
             patch.object(store, 'save_clarification', side_effect=interrupt_clarification):
            with pytest.raises(Layer1CandidateError, match='injected checkpoint') as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        operation_id = canonical_sha256([identity, 'initial_content_repair', 1])[:24]
        assert store.load_clarification(identity,
            f'repair-op-{operation_id}-generation-result') is not None
        assert store.load_clarification(identity,
            f'repair-op-{operation_id}-screen-1-request') is not None
        assert len(calls) == 3
        pending = runtime.get_requirement_clarification(identity)['content_repair_recovery']
        assert pending['status'] == ('screen_result_saved' if interruption == 'attempt'
                                      else 'screen_result_unknown')
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            retry = {'action': 'retry_content_repair',
                'parent_candidate_sha256': canonical_sha256(broken),
                'confirm_model_calls': True}
            if interruption == 'attempt':
                load = store.load_clarification

                def stale_screen_result(candidate_id, stage_name):
                    result = load(candidate_id, stage_name)
                    if stage_name.endswith('-screen-1-result'):
                        result = {**result, 'request': {'stale': True}}
                    return result

                with patch.object(store, 'load_clarification', side_effect=stale_screen_result):
                    with pytest.raises(ValueError, match='screen_binding'):
                        runtime.resolve_requirement_clarification(identity, retry)
                recovered = runtime.resolve_requirement_clarification(identity, retry)
                assert recovered['consistency']['consistent']
                assert recovered['extraction']['source_agreement'][
                    'initial_agreement_sha256'] is None
                assert recovered['extraction']['source_agreement'][
                    'latest_agreement_sha256'] is not None
            else:
                with pytest.raises(ValueError, match='screen_uncertain'):
                    runtime.resolve_requirement_clarification(identity, retry)
        assert len(calls) == 3
    finally:
        runtime.close()


@pytest.mark.parametrize('interruption', ['attempt', 'screen_result'])
def test_first_pass_screen_checkpoint_recovers_without_duplicate_call(tmp_path, interruption):
    request, candidate = valid_case()
    request['source_agreement_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'source_agreement_request' in body:
            return _completion(_response(body['source_agreement_request'], findings=[]))
        return _completion(candidate)

    store = runtime._contract_store
    save_attempt = store.save_extraction_attempt
    save_clarification = store.save_clarification

    def interrupt_attempt(identity, round_index, record):
        if interruption == 'attempt' and round_index == 0:
            raise OSError('injected first screen interruption')
        return save_attempt(identity, round_index, record)

    def interrupt_result(identity, stage, record):
        if interruption == 'screen_result' and stage == 'source-screen-result':
            raise OSError('injected first screen interruption')
        return save_clarification(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_extraction_attempt', side_effect=interrupt_attempt), \
             patch.object(store, 'save_clarification', side_effect=interrupt_result):
            with pytest.raises(Layer1CandidateError, match='injected first screen') as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        assert len(calls) == 2
        assert store.load_extraction_attempt(identity, 0) is None
        assert store.load_clarification(identity, 'source-screen-request') is not None
        saved_result = store.load_clarification(identity, 'source-screen-result')
        assert (saved_result is not None) is (interruption == 'attempt')
        working = runtime.get_requirement_clarification(identity)
        assert working['revision_editor']['candidate'] == candidate
        assert working['revision_editor']['candidate_sha256'] == canonical_sha256(candidate)
        assert working['failure_stage'] == 'source_screen'
        pending = working['initial_screen_recovery']
        assert pending['status'] == ('screen_result_saved' if interruption == 'attempt'
                                      else 'screen_result_unknown')
        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            retry = {'action': 'retry_content_repair',
                'parent_candidate_sha256': canonical_sha256(candidate),
                'confirm_model_calls': True}
            if interruption == 'attempt':
                from sylph_tr.runtime.api import runtime_clarification as api

                inspect = api.inspect_candidate

                def changed_inspection(*args, **kwargs):
                    result = inspect(*args, **kwargs)
                    result['diagnostics'] = [*result['diagnostics'],
                        {'code': 'test.changed_diagnostic', 'path': '$'}]
                    return result

                with patch.object(api, 'inspect_candidate', side_effect=changed_inspection):
                    with pytest.raises(ValueError, match='initial_screen.binding'):
                        restarted.resolve_requirement_clarification(identity, retry)
                load = restarted._contract_store.load_clarification

                def changed_result(candidate_id, stage):
                    result = load(candidate_id, stage)
                    if stage == 'source-screen-result':
                        return {**result, 'raw_response_sha256': '0' * 64}
                    return result

                with patch.object(restarted._contract_store, 'load_clarification',
                                  side_effect=changed_result):
                    with pytest.raises(ValueError, match='initial_screen.binding'):
                        restarted.resolve_requirement_clarification(identity, retry)
                assert store.load_extraction_attempt(identity, 0) is None
                draft = restarted.resolve_requirement_clarification(identity, retry)
                assert draft['consistency']['consistent']
                assert restarted.resolve_requirement_clarification(identity, retry) == draft
            else:
                with pytest.raises(ValueError, match='screen_uncertain'):
                    restarted.resolve_requirement_clarification(identity, retry)
                assert store.load_extraction_attempt(identity, 0) is None
        assert len(calls) == 2
    finally:
        if 'restarted' in locals():
            restarted.close()
        runtime.close()


@pytest.mark.parametrize('failure,expected_code', [
    ('incomplete', 'layer1.source_screen.response_incomplete'),
    ('invalid_json', 'layer1.source_screen.response_json'),
    ('downgrade', 'layer1.source_screen.response_mode'),
    ('malformed_mode', 'layer1.source_screen.response_mode'),
    ('malformed_envelope', 'layer1.source_screen.response_incomplete'),
    ('invalid_contract', 'layer1.source_screen.response_contract'),
])
def test_initial_source_screen_exposes_durable_response_diagnostic(
        tmp_path, failure, expected_code):
    request, candidate = valid_case()
    request['source_agreement_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'source_agreement_request' not in body:
            return _completion(candidate)
        response = _completion(_response(body['source_agreement_request'], findings=[]))
        if failure == 'incomplete':
            response['choices'][0]['finish_reason'] = 'length'
        elif failure == 'invalid_json':
            response['choices'][0]['message']['content'] = '{invalid-json'
        elif failure == 'downgrade':
            response['_sylph_structured_output']['downgrade_reason'] = \
                'provider_rejected_json_schema'
        elif failure == 'malformed_mode':
            response['_sylph_structured_output'] = 'json_object'
        elif failure == 'invalid_contract':
            response = _completion({})
        else:
            response['choices'] = [None]
        return response

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError) as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        saved = runtime._contract_store.load_clarification(identity, 'source-screen-result')
        diagnostic = saved['screen_response_diagnostic']
        assert diagnostic['schema_version'] == \
            'sylph-tr.layer1-source-screen-response-diagnostic/1.0'
        assert diagnostic['code'] == expected_code
        assert diagnostic['raw_response_sha256'] == saved['raw_response_sha256']
        current = runtime.get_requirement_clarification(identity)
        assert current['source_screen_response_diagnostic'] == diagnostic
        assert current['status'] == 'working_candidate'
        assert not current['semantic_fidelity_passed']
    finally:
        runtime.close()


def test_invalid_first_screen_diagnostic_survives_attempt_interruption(tmp_path):
    request, candidate = valid_case()
    request['source_agreement_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []
    save_attempt = runtime._contract_store.save_extraction_attempt

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        if 'source_agreement_request' not in body:
            return _completion(candidate)
        response = _completion(_response(body['source_agreement_request'], findings=[]))
        response['choices'][0]['message']['content'] = '{invalid-json'
        return response

    def interrupt_attempt(identity, round_index, record):
        if round_index == 0:
            raise OSError('injected first screen attempt interruption')
        return save_attempt(identity, round_index, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(runtime._contract_store, 'save_extraction_attempt',
                          side_effect=interrupt_attempt):
            with pytest.raises(Layer1CandidateError, match='attempt interruption') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        result = runtime._contract_store.load_clarification(identity, 'source-screen-result')
        assert runtime._contract_store.load_extraction_attempt(identity, 0) is None
        current = runtime.get_requirement_clarification(identity)
        diagnostic = current['source_screen_response_diagnostic']
        assert diagnostic['code'] == 'layer1.source_screen.response_json'
        assert diagnostic['raw_response_sha256'] == result['raw_response_sha256']
        assert current['initial_screen_recovery']['status'] == 'screen_result_failed'
        load = runtime._contract_store.load_clarification

        def changed_diagnostic(candidate_id, stage):
            saved = load(candidate_id, stage)
            if stage == 'source-screen-result':
                altered = deepcopy(saved)
                altered['screen_response_diagnostic']['raw_response_sha256'] = '0' * 64
                return altered
            return saved

        with patch.object(runtime._contract_store, 'load_clarification',
                          side_effect=changed_diagnostic):
            with pytest.raises(ValueError, match='diagnostic changed'):
                runtime.get_requirement_clarification(identity)

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate source screening')):
            with pytest.raises(ValueError, match='agreement.failed'):
                restarted.resolve_requirement_clarification(identity, {
                    'action': 'retry_content_repair',
                    'parent_candidate_sha256': canonical_sha256(candidate),
                    'confirm_model_calls': True})
        assert len(calls) == 2
        assert restarted.get_requirement_clarification(identity)[
            'source_screen_response_diagnostic'] == diagnostic
    finally:
        if 'restarted' in locals():
            restarted.close()
        runtime.close()


def test_first_pass_screen_reservation_race_does_not_call_model_twice(tmp_path):
    request, candidate = valid_case()
    request['source_agreement_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        return _completion(candidate)

    store = runtime._contract_store
    save = store.save_clarification

    def competing_reservation(identity, stage, record):
        if stage == 'source-screen-request':
            save(identity, stage, record)
            raise FileExistsError('another worker reserved screening')
        return save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=competing_reservation):
            with pytest.raises(Layer1CandidateError, match='screen_uncertain') as error:
                runtime.prepare_requirement_clarification(request)
        assert len(calls) == 1
        assert store.load_extraction_attempt(error.value.clarification_id, 0) is None
    finally:
        runtime.close()


def test_reworded_reason_does_not_repeat_identical_failed_content_edits(tmp_path):
    request, correct = valid_case()
    broken = deepcopy(correct)
    operation = broken['structure']['modules']['cryptography']['facts'][0]
    operation['fields']['key']['value'] = 'missing_key'
    wrong_data = next(o['id'] for o in broken['structure']['objects'] if o['kind'] == 'data')
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'repair_context' not in body:
            return _completion(broken)
        context = body['repair_context']
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Try a source-cited key', 'edits': [{
                'op': 'replace_cell',
                'path': '/structure/modules/cryptography/facts/0/fields/key',
                'value': {'status': 'specified', 'value': wrong_data, 'question': ''},
                'source_segment_ids': operation['source']['citation_ids'],
                'reason': f'Reworded explanation on round {context["round_index"]}'}]})
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='no_progress') as failure:
                runtime.prepare_requirement_clarification(request)
        identity = failure.value.clarification_id
        second = runtime._contract_store.load_extraction_attempt(identity, 2)
        assert second['error'].startswith('layer1.repair.no_progress')
        assert second['repair_diagnostic']['schema_version'] == (
            'sylph-tr.layer1-repair-no-progress-diagnostic/1.0')
        assert second['repair_diagnostic']['repeated_edit_paths'] == [
            '/structure/modules/cryptography/facts/0/fields/key']
        assert len(calls) == 3
    finally:
        runtime.close()


def test_no_declared_state_object_returns_information_needed_without_repair_call(tmp_path):
    request, correct = valid_case()
    _, _, original_proposal = original('totp')
    candidate = deepcopy(correct)
    candidate['structure']['modules']['state_and_threat']['state_facts'].append(
        deepcopy(original_proposal['structure']['modules']['state_and_threat']['state_facts'][0]))
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []
    try:
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=lambda **kwargs: (calls.append(kwargs), _completion(candidate))[1]):
            with pytest.raises(ValueError, match='information_needed') as failure:
                runtime.prepare_requirement_clarification(request)
        assert len(calls) == 1
        identity = failure.value.clarification_id
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first['candidate'] == candidate
        assert runtime._contract_store.load_extraction_attempt(identity, 1) is None
        assert 'content_repair_recovery' not in runtime.get_requirement_clarification(identity)
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('must not call')):
            with pytest.raises(ValueError, match='no recorded repair request'):
                runtime.resolve_requirement_clarification(identity, {
                    'action': 'retry_content_repair',
                    'parent_candidate_sha256': first['candidate_sha256'],
                    'confirm_model_calls': True})
    finally:
        runtime.close()


@pytest.mark.parametrize("broken_field", ["structure", "sections"])
@pytest.mark.parametrize("malformed", [None, [], "broken", 7, "missing"])
@pytest.mark.parametrize("source_gate", [False, True])
def test_json_object_with_malformed_top_level_is_recorded_before_safe_diagnostics(
        tmp_path, broken_field, malformed, source_gate):
    request, raw, candidate = original("totp")
    request = {**request, "source_agreement_gate": source_gate}
    candidate = deepcopy(candidate)
    if malformed == 'missing':
        del candidate[broken_field]
    else:
        candidate[broken_field] = malformed
    response = deepcopy(raw)
    response["choices"][0]["message"]["content"] = json.dumps(candidate)
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    calls = []
    try:
        def model(**kwargs):
            calls.append(kwargs)
            body = json.loads(kwargs['messages'][1]['content'])
            context = body.get('repair_context')
            if context is None:
                return response
            assert context['repair_mode'] == 'shape'
            return _completion({'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
                'context_sha256': context['context_sha256'],
                'decision': 'information_needed', 'edits': [],
                'reason': 'This fixture does not provide a supported reconstruction'})
        with patch.object(runtime, "_call_generation_chat", side_effect=model):
            with pytest.raises(ValueError, match="information_needed"):
                runtime.prepare_requirement_clarification(request)
        assert len(calls) == 2
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        raw_record = runtime._contract_store.load_clarification(identity, "extraction-raw")
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert raw_record["original_response"] == response
        assert first["original_response"] == response
        assert first["candidate"] == candidate
        assert first["inspection"]["json_passed"] is True
        assert first["inspection"]["schema_passed"] is False
        assert any(row["path"] == f"$.{broken_field}" for row in first["inspection"]["diagnostics"])
        assert not first["draft_created"]
        shape_attempt = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert shape_attempt['context']['repair_mode'] == 'shape'
        assert shape_attempt['decision'] == 'information_needed'
    finally:
        runtime.close()


def test_unexpected_checker_failure_still_preserves_raw_and_first_attempt(tmp_path):
    request, response, candidate = original("totp")
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    def fail_after_raw_is_saved(*args, **kwargs):
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        assert runtime._contract_store.load_clarification(identity, "extraction-raw")["original_response"] == response
        raise RuntimeError("synthetic checker failure")
    try:
        with patch.object(runtime, "_call_generation_chat", return_value=response), patch(
                "sylph_tr.runtime.api.runtime_clarification.inspect_candidate",
                side_effect=fail_after_raw_is_saved):
            with pytest.raises(ValueError, match="layer1.inspect.failed"):
                runtime.prepare_requirement_clarification(request)
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        raw = runtime._contract_store.load_clarification(identity, "extraction-raw")
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert raw["original_response"] == response
        assert first["original_response"] == response
        assert first["candidate"] == candidate
        assert first["inspection"]["diagnostics"][0]["code"] == "checker.failed"
        assert first["draft_created"] is False
    finally:
        runtime.close()


@pytest.mark.parametrize("case", ["totp", "dpop"])
def test_unreviewed_fact_deletion_exhausts_repair_without_overwriting_first_pass(tmp_path, case):
    request, original_response, _ = original(case)
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    calls = []

    def model(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            return original_response
        message = json.loads(kwargs["messages"][1]["content"])
        candidate = message["candidate"]
        context = message["repair_context"]
        repair = patch_for(case, context, candidate)
        return {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(repair)}}],
                "_sylph_structured_output": {"requested": "json_object", "used": "json_object",
                                              "strict": False, "downgrade_reason": None}}

    try:
        with patch.object(runtime, "_call_generation_chat", side_effect=model):
            with pytest.raises(ValueError, match="layer1.repair.no_progress"):
                runtime.prepare_requirement_clarification(request)
        assert len(calls) == 3
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first["role"] == "first_pass" and first["inspection"]["schema_passed"] is False
        for round_index in (1, 2):
            attempt = runtime._contract_store.load_extraction_attempt(identity, round_index)
            assert attempt["role"] == "automatic_repair"
            assert attempt["error"].startswith("layer1.repair.scope" if round_index == 1 else "layer1.repair.no_progress")
            assert attempt["candidate_sha256"] == first["candidate_sha256"]
            assert attempt["context"]["original_response_sha256"] == first["original_response_sha256"]
        assert runtime._contract_store.load_clarification(identity, "draft") is None
    finally:
        runtime.close()


def test_information_needed_stops_and_preserves_first_pass(tmp_path):
    request, original_response, _ = original("totp")
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    identity = None
    calls = []

    def model(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            return original_response
        message = json.loads(kwargs["messages"][1]["content"])
        context = message["repair_context"]
        result = {"schema_version": "sylph-tr.layer1-repair-patch/1.0",
                  "context_sha256": context["context_sha256"], "decision": "information_needed",
                  "edits": [], "reason": "The source does not say how the verifier stores prior OTPs"}
        return {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(result)}}]}

    try:
        with patch.object(runtime, "_call_generation_chat", side_effect=model):
            with pytest.raises(ValueError, match="layer1.repair.information_needed"):
                runtime.prepare_requirement_clarification(request)
        assert len(calls) == 2
        root = runtime._contract_store.root / "clarifications"
        attempt_dirs = list(root.iterdir())
        assert len(attempt_dirs) == 1
        identity = attempt_dirs[0].name
        assert runtime._contract_store.load_extraction_attempt(identity, 0)["role"] == "first_pass"
        assert runtime._contract_store.load_extraction_attempt(identity, 1)["decision"] == "information_needed"
        assert runtime._contract_store.load_clarification(identity, "draft") is None
    finally:
        runtime.close()


def test_two_out_of_scope_repairs_exhaust_budget_and_keep_each_attempt(tmp_path):
    request, original_response, _ = original("dpop")
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    calls = []

    def model(**kwargs):
        calls.append(kwargs)
        if len(calls) == 1:
            return original_response
        message = json.loads(kwargs["messages"][1]["content"])
        context = message["repair_context"]
        invalid = patch_for("dpop", context, message["candidate"])
        invalid["edits"][0]["fact_id"] = "fact_not_in_diagnostic"
        return {"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(invalid)}}]}

    try:
        with patch.object(runtime, "_call_generation_chat", side_effect=model):
            with pytest.raises(ValueError, match="layer1.repair.no_progress"):
                runtime.prepare_requirement_clarification(request)
        assert len(calls) == 3
        root = runtime._contract_store.root / "clarifications"
        identity = next(root.iterdir()).name
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        for round_index in (1, 2):
            row = runtime._contract_store.load_extraction_attempt(identity, round_index)
            assert row["error"].startswith("layer1.repair.scope" if round_index == 1 else "layer1.repair.no_progress")
            assert row["context"]["original_response_sha256"] == first["original_response_sha256"]
            assert row["candidate_sha256"] == first["candidate_sha256"]
            if round_index == 1:
                diagnostic = row['repair_diagnostic']
                assert diagnostic['schema_version'] == \
                    'sylph-tr.layer1-patch-boundary-diagnostic/1.0'
                assert diagnostic['edit_index'] == 0
                assert diagnostic['path'] == '/edits/0/fact_id'
                assert diagnostic['attempted_value'] == 'fact_not_in_diagnostic'
                assert diagnostic['constraints'][0]['code'] == 'layer1.repair.scope'
                assert diagnostic['parent_candidate_sha256'] == first['candidate_sha256']
                assert diagnostic['patch_sha256'] == row['patch_sha256']
        assert runtime._contract_store.load_extraction_attempt(identity, 2)['previous_repair']['error'].startswith('layer1.repair.scope')
        history = runtime.get_requirement_clarification(identity)['content_repair_history']
        assert history['rounds'][0]['repair_diagnostic'] == diagnostic
        assert runtime._contract_store.load_clarification(identity, "draft") is None
    finally:
        runtime.close()


def test_strict_schema_fallback_is_recorded_and_rejected(tmp_path):
    request, original_response, _ = original("totp")
    original_response = {**original_response,
        "_sylph_structured_output": {"requested": "json_schema", "used": "json_object",
            "strict": False, "downgrade_reason": "provider_rejected_json_schema"}}
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    try:
        with patch.object(runtime, "_call_generation_chat", return_value=original_response):
            with pytest.raises(ValueError, match="layer1.output_mode"):
                runtime.prepare_requirement_clarification(request)
        root = runtime._contract_store.root / "clarifications"
        identity = next(root.iterdir()).name
        saved = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert saved["original_response"] == original_response
        assert saved["structured_output_mode"]["downgrade_reason"] == "provider_rejected_json_schema"
    finally:
        runtime.close()


def test_malformed_json_is_preserved_with_machine_readable_position(tmp_path):
    request, original_response, _ = original("dpop")
    broken = json.loads(json.dumps(original_response))
    broken["choices"][0]["message"]["content"] += "}"
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    try:
        with patch.object(runtime, "_call_generation_chat", return_value=broken):
            with pytest.raises(ValueError, match="layer1.json.invalid") as failure:
                runtime.prepare_requirement_clarification(request)
        assert 'valid JSON object' in str(failure.value)
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first["original_response"] == broken
        assert first["inspection"]["json_passed"] is False
        assert first["inspection"]["diagnostics"][0]["code"] == "json.syntax"
        assert first["inspection"]["diagnostics"][0]["position"] > 0
        assert runtime._contract_store.load_clarification(identity, "draft") is None
        probe = runtime._contract_store.load_clarification(identity, "format-probe")
        assert probe["schema_version"] == "sylph-tr.layer1-format-probe/1.0"
        assert probe["first_attempt_sha256"] == first["attempt_sha256"]
        assert probe["original_response_sha256"] == canonical_sha256(broken)
        assert probe["candidate_sha256"] == canonical_sha256(
            json.loads(original_response["choices"][0]["message"]["content"]))
        assert probe["transformation"] == "remove_one_trailing_right_brace"
        current = runtime.get_requirement_clarification(identity)
        assert current["revision_editor"]["candidate"] is None
        assert current["format_recovery_suggestion"]["candidate_sha256"] == probe["candidate_sha256"]
        assert current["format_recovery_suggestion"]["authority"] == "format_probe_not_accepted_candidate"
        assert runtime._contract_store.load_clarification(identity, "shape-probe") is None
        assert current["status"] == "working_candidate"
    finally:
        runtime.close()


@pytest.mark.parametrize("suffix", ["}}", "} extra", "garbage"])
def test_format_probe_rejects_ambiguous_trailing_content(tmp_path, suffix):
    request, original_response, _ = original("dpop")
    broken = json.loads(json.dumps(original_response))
    broken["choices"][0]["message"]["content"] += suffix
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    try:
        with patch.object(runtime, "_call_generation_chat", return_value=broken):
            with pytest.raises(ValueError, match="layer1.json.invalid"):
                runtime.prepare_requirement_clarification(request)
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        assert runtime._contract_store.load_clarification(identity, "format-probe") is None
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first["candidate"] is None
        assert first["inspection"]["json_passed"] is False
        assert runtime._contract_store.load_clarification(identity, "draft") is None
    finally:
        runtime.close()


def test_format_probe_write_interruption_recovers_without_model_call(tmp_path):
    request, original_response, _ = original("dpop")
    broken = json.loads(json.dumps(original_response))
    broken["choices"][0]["message"]["content"] += "}"
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    save = runtime._contract_store.save_clarification

    def interrupt(identity, stage, record):
        if stage == "format-probe":
            raise OSError("format probe write interrupted")
        return save(identity, stage, record)

    try:
        with patch.object(runtime, "_call_generation_chat", return_value=broken) as model:
            with patch.object(runtime._contract_store, "save_clarification", side_effect=interrupt):
                with pytest.raises(ValueError, match="write interrupted"):
                    runtime.prepare_requirement_clarification(request)
        assert model.call_count == 1
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first["candidate"] is None
        assert runtime._contract_store.load_clarification(identity, "format-probe") is None
    finally:
        runtime.close()

    restarted = _runtime(tmp_path)
    restarted.deepseek_api_key = "test-only"
    try:
        with patch.object(restarted, "_call_generation_chat", side_effect=AssertionError("duplicate model call")):
            recovered = restarted.resolve_requirement_clarification(identity, {
                "action": "retry_initial_extraction",
                "request_sha256": canonical_sha256(request),
                "confirm_model_calls": True})
        assert recovered["status"] == "working_candidate"
        assert recovered["revision_editor"]["candidate"] is None
        assert recovered["format_recovery_suggestion"]["candidate"] == json.loads(
            original_response["choices"][0]["message"]["content"])
        assert restarted._contract_store.load_clarification(identity, "draft") is None
    finally:
        restarted.close()


def test_format_probe_read_rederives_edit_from_immutable_response(tmp_path):
    request, original_response, _ = original("dpop")
    broken = json.loads(json.dumps(original_response))
    broken["choices"][0]["message"]["content"] += "}"
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    try:
        with patch.object(runtime, "_call_generation_chat", return_value=broken):
            with pytest.raises(ValueError, match="layer1.json.invalid"):
                runtime.prepare_requirement_clarification(request)
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        altered = deepcopy(runtime._contract_store.load_clarification(identity, "format-probe"))
        altered["removed_char_position"] -= 1
        altered["allowed_change_sha256"] = canonical_sha256({
            "transformation": altered["transformation"],
            "removed_char_position": altered["removed_char_position"]})
        altered["record_sha256"] = canonical_sha256({
            key: value for key, value in altered.items() if key != "record_sha256"})
        load = runtime._contract_store.load_clarification
        with patch.object(runtime._contract_store, "load_clarification",
                          side_effect=lambda cid, stage: altered if stage == "format-probe"
                          else load(cid, stage)):
            with pytest.raises(ValueError, match="layer1.format_probe.binding"):
                runtime.get_requirement_clarification(identity)
    finally:
        runtime.close()


def test_valid_json_misplaced_logic_groups_gets_bounded_shape_probe(tmp_path):
    request, proposal = valid_case()
    misplaced = deepcopy(proposal)
    misplaced["logic_groups"] = misplaced["structure"].pop("logic_groups")
    response = _completion(misplaced)
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    try:
        with patch.object(runtime, "_call_generation_chat", return_value=response) as model:
            with pytest.raises(ValueError, match="layer1.repair.unscoped"):
                runtime.prepare_requirement_clarification(request)
        assert model.call_count == 1
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first["candidate"] == misplaced
        assert first["inspection"]["schema_passed"] is False
        assert runtime._contract_store.load_clarification(identity, "format-probe") is None
        shape = runtime._contract_store.load_clarification(identity, "shape-probe")
        assert shape["origin"] == "first_pass"
        assert shape["parent_candidate_sha256"] == canonical_sha256(misplaced)
        assert shape["candidate"] == proposal
        assert shape["inspection"]["schema_passed"] is True
        assert runtime._contract_store.load_clarification(identity, "draft") is None
    finally:
        runtime.close()


def test_shape_probe_refuses_to_overwrite_existing_logic_groups():
    from sylph_tr.runtime.api.runtime_clarification import _misplaced_logic_groups_candidate

    _, proposal = valid_case()
    ambiguous = deepcopy(proposal)
    ambiguous["logic_groups"] = deepcopy(ambiguous["structure"]["logic_groups"])
    assert _misplaced_logic_groups_candidate(ambiguous) is None


def test_invalid_json_then_misplaced_logic_groups_exposes_both_probes(tmp_path):
    request, proposal = valid_case()
    misplaced = deepcopy(proposal)
    misplaced["logic_groups"] = misplaced["structure"].pop("logic_groups")
    broken = _completion(misplaced)
    broken["choices"][0]["message"]["content"] += "}"
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = "test-only"
    try:
        with patch.object(runtime, "_call_generation_chat", return_value=broken):
            with pytest.raises(ValueError, match="layer1.json.invalid"):
                runtime.prepare_requirement_clarification(request)
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first["candidate"] is None
        format_probe = runtime._contract_store.load_clarification(identity, "format-probe")
        shape_probe = runtime._contract_store.load_clarification(identity, "shape-probe")
        assert format_probe["candidate"] == misplaced
        assert shape_probe["origin"] == "format_probe"
        assert shape_probe["parent_candidate_sha256"] == format_probe["candidate_sha256"]
        assert shape_probe["candidate"] == proposal
        assert shape_probe["inspection"]["schema_passed"] is True
        current = runtime.get_requirement_clarification(identity)
        assert current["shape_recovery_suggestion"]["candidate_sha256"] == shape_probe["candidate_sha256"]
        assert current["revision_editor"]["candidate"] is None
        assert runtime._contract_store.load_clarification(identity, "draft") is None
    finally:
        runtime.close()


def test_shape_probe_write_interruption_recovers_from_first_response(tmp_path):
    request, proposal = valid_case()
    misplaced = deepcopy(proposal)
    misplaced["logic_groups"] = misplaced["structure"].pop("logic_groups")
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = "test-only"
    save = runtime._contract_store.save_clarification

    def interrupt(identity, stage, record):
        if stage == "shape-probe":
            raise OSError("shape probe write interrupted")
        return save(identity, stage, record)

    try:
        with patch.object(runtime, "_call_generation_chat", return_value=_completion(misplaced)):
            with patch.object(runtime._contract_store, "save_clarification", side_effect=interrupt):
                with pytest.raises(ValueError, match="shape probe write interrupted"):
                    runtime.prepare_requirement_clarification(request)
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        assert runtime._contract_store.load_extraction_attempt(identity, 0)["candidate"] == misplaced
        assert runtime._contract_store.load_clarification(identity, "shape-probe") is None
    finally:
        runtime.close()

    restarted = _runtime(tmp_path); restarted.deepseek_api_key = "test-only"
    try:
        with patch.object(restarted, "_call_generation_chat", side_effect=AssertionError("duplicate call")):
            current = restarted.resolve_requirement_clarification(identity, {
                "action": "retry_initial_extraction",
                "request_sha256": canonical_sha256(request),
                "confirm_model_calls": True})
        assert current["status"] == "working_candidate"
        assert current["shape_recovery_suggestion"]["candidate"] == proposal
        assert restarted._contract_store.load_clarification(identity, "draft") is None
    finally:
        restarted.close()


def test_adopt_shape_probe_keeps_first_pass_and_can_screen_valid_candidate(tmp_path):
    request, proposal = valid_case()
    misplaced = deepcopy(proposal)
    misplaced["logic_groups"] = misplaced["structure"].pop("logic_groups")
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = "test-only"
    try:
        with patch.object(runtime, "_call_generation_chat", return_value=_completion(misplaced)):
            with pytest.raises(ValueError, match="layer1.repair.unscoped"):
                runtime.prepare_requirement_clarification(request)
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        probe = runtime._contract_store.load_clarification(identity, "shape-probe")
        adoption = {"action": "adopt_shape_probe",
            "shape_probe_sha256": probe["record_sha256"],
            "parent_candidate_sha256": probe["parent_candidate_sha256"]}
        other = _runtime(tmp_path)
        try:
            with _working_candidate_guard(other, identity):
                with pytest.raises(ValueError, match='working_review.concurrent'):
                    runtime.resolve_requirement_clarification(identity, adoption)
        finally:
            other.close()
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("adoption called model")):
            working = runtime.resolve_requirement_clarification(identity, adoption)
            repeated = runtime.resolve_requirement_clarification(identity, adoption)
        assert repeated == working
        assert working["revision_editor"]["candidate"] == proposal
        assert working["inspection"]["schema_passed"] is True
        assert working["first_pass_inspection"]["schema_passed"] is False
        assert working["ready_to_resolve"] is False
        assert runtime._contract_store.load_extraction_attempt(identity, 0)["candidate"] == misplaced
        assert runtime._contract_store.load_clarification(identity, "draft") is None
        with pytest.raises(ValueError, match="shape_probe.binding"):
            runtime.resolve_requirement_clarification(identity, {
                **adoption, "shape_probe_sha256": "0" * 64})

        submit = {"action": "submit_revision", "parent_draft_sha256": None,
            "parent_candidate_sha256": canonical_sha256(proposal),
            "parent_review_sha256": None, "candidate": proposal,
            "change_evidence": [], "confirm_model_calls": True}
        def screen(**kwargs):
            query = json.loads(kwargs["messages"][1]["content"])["source_agreement_request"]
            return _completion(_response(query, findings=[]))
        with patch.object(runtime, "_call_generation_chat", side_effect=screen) as model:
            child = runtime.resolve_requirement_clarification(identity, submit)
        assert model.call_count == 1
        assert child["extraction"]["authority"] == "host_shape_repair"
        assert child["extraction"]["first_pass_is_repair_success"] is False
        assert child["semantic_fidelity_passed"] is False
        assert runtime._contract_store.load_extraction_attempt(identity, 0)["candidate"] == misplaced
    finally:
        runtime.close()


def test_shape_adoption_cannot_handoff_candidate_with_remaining_errors(tmp_path):
    request, _, proposal = original("dpop")
    misplaced = deepcopy(proposal)
    misplaced["logic_groups"] = misplaced["structure"].pop("logic_groups")
    broken = _completion(misplaced)
    broken["choices"][0]["message"]["content"] += "}"
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = "test-only"
    try:
        with patch.object(runtime, "_call_generation_chat", return_value=broken):
            with pytest.raises(ValueError, match="layer1.json.invalid"):
                runtime.prepare_requirement_clarification(request)
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        shape = runtime._contract_store.load_clarification(identity, "shape-probe")
        adopted = runtime.resolve_requirement_clarification(identity, {
            "action": "adopt_shape_probe",
            "shape_probe_sha256": shape["record_sha256"],
            "parent_candidate_sha256": shape["parent_candidate_sha256"]})
        assert adopted["inspection"]["schema_passed"] is False
        assert adopted["ready_to_resolve"] is False
        assert runtime._contract_store.load_clarification(identity, "draft") is None
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("screen should not run")):
            with pytest.raises(ValueError, match="layer1.manual.schema"):
                runtime.resolve_requirement_clarification(identity, {
                    "action": "submit_revision", "parent_draft_sha256": None,
                    "parent_candidate_sha256": shape["candidate_sha256"],
                    "parent_review_sha256": None, "candidate": shape["candidate"],
                    "change_evidence": [], "confirm_model_calls": True})
        assert runtime._contract_store.load_clarification(identity, "draft") is None
        assert runtime._contract_store.load_extraction_attempt(identity, 0)["candidate"] is None
    finally:
        runtime.close()


def test_scoped_coverage_conflict_keeps_errors_when_model_returns_no_valid_patch(tmp_path):
    request, response, proposal = original("totp")
    proposal["structure"]["statements"][0]["fact_ids"] = []
    proposal["structure"]["statements"][0]["status"] = "mapped"
    response["choices"][0]["message"]["content"] = json.dumps(proposal)
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = "test-only"
    try:
        with patch.object(runtime, "_call_generation_chat", return_value=response) as model:
            with pytest.raises(ValueError, match="layer1.repair.exhausted"):
                runtime.prepare_requirement_clarification(request)
        assert model.call_count == 3  # extraction plus the shared two-attempt repair budget
        identity = next((runtime._contract_store.root / "clarifications").iterdir()).name
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert not first["inspection"]["nonlocal_error_paths"]
        coverage = next(row for row in first["inspection"]["diagnostics"]
                        if row["code"] == "coverage.mapped_without_fact")
        assert coverage["repairable"] is True and coverage["source_positions"]
        assert coverage["path"] == "/structure/statements/0/fact_ids"
        assert coverage["statement_id"] == proposal["structure"]["statements"][0]["id"]
        assert coverage["actual"] == [] and coverage["resolution"] == "source_bound_mapping"
        assert first['candidate'] == proposal
        assert runtime._contract_store.load_extraction_attempt(identity, 1) is not None
        assert runtime._contract_store.load_extraction_attempt(identity, 2) is not None
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
    finally:
        runtime.close()
