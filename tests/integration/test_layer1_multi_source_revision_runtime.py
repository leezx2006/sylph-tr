"""A supplemental source creates a distinct child without changing the original."""

from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
import json
from threading import Event
from unittest.mock import patch

import pytest

from integration.test_layer1_failed_candidates import failed_case
from integration.test_layer1_registry_runtime import valid_case as registry_valid_case
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_layer1_multi_source_agreement import _case, _response
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_bundle import validate_handoff
from sylph_tr.requirements.layer1_source_versions import (
    append_source_document, create_source_version,
)


def test_multidocument_repair_provider_failure_waits_for_explicit_retry(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _ = registry_valid_case()
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(None)):
            with pytest.raises(ValueError) as parent_error:
                runtime.prepare_requirement_clarification(request)
        parent_id = parent_error.value.clarification_id
        parent = runtime.get_requirement_clarification(parent_id)
        parent_hash = canonical_sha256(parent['revision_editor']['candidate'])
        root = create_source_version(request['natural_language'])
        version = append_source_document(root, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=parent_hash)
        good, _ = _case()
        good['source_version_sha256'] = version['source_version_sha256']
        candidate = deepcopy(good)
        candidate['sections'] = None
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': root['source_version_sha256'],
            'parent_candidate_sha256': parent_hash, 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        phases = []
        outage = {'active': True}

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'repair_context' in body:
                phases.append('repair')
                if outage['active']:
                    raise RuntimeError('fixture repair provider outage')
                context = body['repair_context']
                return _completion({
                    'schema_version': 'sylph-tr.layer1-multidocument-shape-repair-patch/1.0',
                    'context_sha256': context['context_sha256'],
                    'decision': 'patch', 'reason': 'Restore cited sections',
                    'edits': [{'op': 'replace_malformed_container', 'path': '/sections',
                        'value': good['sections'], 'change_evidence': [{
                            'kind': 'section', 'id': name,
                            'source_segment_ids': row['citation_ids'],
                            'reason': 'Restore this cited section'}
                            for name, row in good['sections'].items()]}]})
            if 'source_agreement_request' in body:
                phases.append('screen')
                return _completion(_response(body['source_agreement_request']))
            phases.append('extract')
            return _completion(candidate)

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='provider_failed') as caught:
                runtime.resolve_requirement_clarification(parent_id, payload)
            child_id = caught.value.clarification_id
            assert phases == ['extract', 'repair']
            first_repair = runtime._contract_store.load_extraction_attempt(child_id, 1)
            assert first_repair['candidate'] == candidate
            assert 'fixture repair provider outage' in first_repair['error']
            assert first_repair['repair_diagnostic']['code'] == 'provider.failed'
            assert first_repair['repair_diagnostic']['next_action'] == (
                'explicit_retry_with_remaining_budget')
            assert runtime._contract_store.load_extraction_attempt(child_id, 2) is None
            current = runtime.get_requirement_clarification(child_id)
            assert current['status'] == 'working_candidate'
            assert current['content_repair_history']['rounds'][0][
                'repair_diagnostic']['code'] == 'provider.failed'

            outage['active'] = False
            draft = runtime.resolve_requirement_clarification(parent_id, payload)
            assert draft['consistency']['consistent'] is True
            assert phases == ['extract', 'repair', 'repair', 'screen']
            assert runtime._contract_store.load_extraction_attempt(child_id, 2)['draft_created'] is True
    finally:
        runtime.close()


@pytest.mark.parametrize('broken_key,attempt_interruption,question_mode,bad_first_patch', [
    (False, False, False, False), (False, True, False, False),
    (True, False, False, False), (False, False, True, False),
    (False, False, True, True),
])
def test_multidocument_first_pass_repairs_malformed_sections_with_source_evidence(
        tmp_path, broken_key, attempt_interruption, question_mode, bad_first_patch):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        if broken_key or bad_first_patch:
            request, _ = registry_valid_case()
            with patch.object(runtime, '_call_generation_chat',
                              return_value=_completion(None)):
                with pytest.raises(ValueError) as parent_error:
                    runtime.prepare_requirement_clarification(request)
            identity = parent_error.value.clarification_id
            bad = None
        else:
            request, _, bad, identity, _ = failed_case(runtime)
        root = create_source_version(request['natural_language'])
        parent_hash = canonical_sha256(bad)
        version = append_source_document(root, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=parent_hash)
        good, _ = _case()
        good['source_version_sha256'] = version['source_version_sha256']
        candidate = deepcopy(good)
        if question_mode:
            candidate['sections']['participants']['question'] = None
        else:
            candidate['sections'] = None
        if broken_key:
            candidate['structure']['modules']['cryptography']['facts'][0][
                'fields']['key']['value'] = 'missing_key'
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': root['source_version_sha256'],
            'parent_candidate_sha256': parent_hash, 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        phases = []

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'repair_context' in body:
                context = body['repair_context']
                if context.get('repair_mode') != 'shape':
                    phases.append('reference_repair')
                    assert broken_key
                    fact = good['structure']['modules']['cryptography']['facts'][0]
                    return _completion({
                        'schema_version': 'sylph-tr.layer1-multidocument-repair-patch/1.0',
                        'context_sha256': context['context_sha256'], 'decision': 'patch',
                        'reason': 'Restore declared key reference', 'edits': [{
                            'op': 'replace_reference',
                            'path': context['allowed']['reference_paths'][0],
                            'value': fact['fields']['key']['value'],
                            'document_id': fact['source']['document_id'],
                            'source_segment_ids': fact['source']['citation_ids'],
                            'reason': 'The cited fact uses this declared key'}]})
                phases.append('shape_repair')
                assert kwargs['max_tokens'] == 12000
                path = ('/sections/participants/question' if question_mode
                        else '/sections')
                assert context['allowed_shape_paths'] == [path]
                if question_mode:
                    assert context['schema_version'] == (
                        'sylph-tr.layer1-multidocument-shape-repair-context/1.1')
                    if bad_first_patch and phases.count('shape_repair') == 2:
                        previous = body['previous_repair']
                        assert previous['diagnostic']['code'] == (
                            'layer1.multidocument_shape_repair.preservation')
                        assert previous['diagnostic']['path'] == (
                            '/sections/participants/question')
                        assert previous['diagnostic']['attempted_value'] == ''
                    section = good['sections']['participants']
                    return _completion({'schema_version':
                        'sylph-tr.layer1-multidocument-shape-repair-patch/1.1',
                        'context_sha256': context['context_sha256'], 'decision': 'patch',
                        'reason': 'Restore cited section question', 'edits': [{
                            'op': 'replace_malformed_question', 'path': path,
                            'value': ('' if bad_first_patch and
                                      phases.count('shape_repair') == 1
                                      else section['question']), 'change_evidence': [{
                                'kind': 'section', 'id': 'participants',
                                'source_segment_ids': section['citation_ids'],
                                'reason': 'Restore the question from the cited section'}]}]})
                return _completion({
                    'schema_version': 'sylph-tr.layer1-multidocument-shape-repair-patch/1.0',
                    'context_sha256': context['context_sha256'], 'decision': 'patch',
                    'reason': 'Restore source-cited sections', 'edits': [{
                        'op': 'replace_malformed_container', 'path': '/sections',
                        'value': good['sections'], 'change_evidence': [{
                            'kind': 'section', 'id': name,
                            'source_segment_ids': row['citation_ids'],
                            'reason': 'Restore this cited section'}
                            for name, row in good['sections'].items()]}]})
            if 'source_agreement_request' in body:
                phases.append('screen')
                return _completion(_response(body['source_agreement_request']))
            phases.append('extract')
            return _completion(candidate)

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            if attempt_interruption:
                original_save = runtime._contract_store.save_extraction_attempt

                def interrupt(who, round_index, record):
                    if who != identity and round_index == 1:
                        raise OSError('fixture shape attempt write interruption')
                    return original_save(who, round_index, record)

                with patch.object(runtime._contract_store, 'save_extraction_attempt',
                                  side_effect=interrupt):
                    with pytest.raises(ValueError, match='attempt write interruption'):
                        runtime.resolve_requirement_clarification(identity, payload)
                observed = list(phases)
                draft = runtime.resolve_requirement_clarification(identity, payload)
                assert phases == observed
            else:
                draft = runtime.resolve_requirement_clarification(identity, payload)
        assert phases == (['extract', 'shape_repair', 'reference_repair', 'screen']
                          if broken_key else
                          ['extract', 'shape_repair', 'shape_repair', 'screen']
                          if bad_first_patch else ['extract', 'shape_repair', 'screen'])
        child_id = draft['clarification_id']
        first = runtime._contract_store.load_extraction_attempt(child_id, 0)
        repaired = runtime._contract_store.load_extraction_attempt(child_id,
            2 if broken_key or bad_first_patch else 1)
        assert first['candidate'] == candidate
        assert first['draft_created'] is False
        if broken_key:
            intermediate = runtime._contract_store.load_extraction_attempt(child_id, 1)
            assert intermediate['candidate']['sections'] == good['sections']
            assert intermediate['draft_created'] is False
        if bad_first_patch:
            intermediate = runtime._contract_store.load_extraction_attempt(child_id, 1)
            assert intermediate['candidate'] == candidate
            assert intermediate['repair_diagnostic']['edit_index'] == 0
            assert intermediate['repair_diagnostic']['attempted_value'] == ''
        assert repaired['candidate'] == good
        assert repaired['receipt']['candidate_status'] == 'structurally_valid'
        assert draft['source_review']['handoff_ready'] is False
        current = runtime.get_requirement_clarification(child_id)
        assert len(current['content_repair_history']['rounds']) == (
            2 if broken_key or bad_first_patch else 1)
        assert all(row['decision'] == 'patch'
                   for row in current['content_repair_history']['rounds'])
    finally:
        runtime.close()


def test_multidocument_source_local_preflight_does_not_call_unjustified_repair(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        root = create_source_version(request['natural_language'])
        parent_hash = canonical_sha256(bad)
        version = append_source_document(root, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=parent_hash)
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        fact = candidate['structure']['modules']['cryptography']['facts'][0]
        wrong = next(row for row in candidate['structure']['objects']
                     if row['id'] == 'data_otp')
        key = next(row for row in candidate['structure']['objects']
                   if row['id'] == 'key_shared_secret')
        key['source']['citation_ids'] = ['original__source_0001']
        fact['fields']['key']['value'] = wrong['id']
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': root['source_version_sha256'],
            'parent_candidate_sha256': parent_hash, 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            assert 'repair_context' not in body
            assert 'source_agreement_request' not in body
            return _completion(candidate)

        with patch.object(runtime, '_call_generation_chat', side_effect=model) as called:
            with pytest.raises(ValueError, match='layer1.multidocument_repair.information_needed') as failure:
                runtime.resolve_requirement_clarification(identity, payload)
            child_id = failure.value.clarification_id
            child = runtime.get_requirement_clarification(child_id)
            assert runtime.resolve_requirement_clarification(identity, payload) == child
        assert called.call_count == 1
        first = runtime._contract_store.load_extraction_attempt(child_id, 0)
        assert first['error'].startswith('layer1.consistency:')
        path = '/structure/modules/cryptography/facts/0/fields/key'
        diagnostic = next(row for row in first['inspection']['diagnostics']
                          if row['path'] == path)
        assert diagnostic['resolution'] == 'information_needed'
        assert first['inspection']['allowed']['reference_paths'] == []
        assert first['candidate'] == candidate
        assert child['status'] == 'working_candidate'
        assert runtime._contract_store.load_extraction_attempt(child_id, 1) is None
    finally:
        runtime.close()


def test_multidocument_coverage_conflict_reports_unsupported_automatic_repair(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        root = create_source_version(request['natural_language'])
        parent_hash = canonical_sha256(bad)
        version = append_source_document(root, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=parent_hash)
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        candidate['structure']['statements'][0]['fact_ids'] = []
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': root['source_version_sha256'],
            'parent_candidate_sha256': parent_hash, 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}

        with patch.object(runtime, '_call_generation_chat',
                          return_value=_completion(candidate)) as called:
            with pytest.raises(ValueError,
                               match='layer1.multidocument_repair.unsupported') as failure:
                runtime.resolve_requirement_clarification(identity, payload)
            child_id = failure.value.clarification_id
            child = runtime.get_requirement_clarification(child_id)
            assert runtime.resolve_requirement_clarification(identity, payload) == child
        assert called.call_count == 1
        first = runtime._contract_store.load_extraction_attempt(child_id, 0)
        assert first['candidate'] == candidate
        assert first['error'].startswith('layer1.consistency:')
        assert first['inspection']['allowed']['reference_paths'] == []
        assert any(row['code'] == 'coverage.mapped_without_fact'
                   for row in first['inspection']['diagnostics'])
        assert runtime._contract_store.load_extraction_attempt(child_id, 1) is None
        assert child['status'] == 'working_candidate'
    finally:
        runtime.close()


@pytest.mark.parametrize('interrupt_attempt', [False, True])
def test_multidocument_compiler_error_is_saved_with_full_candidate_path(
        tmp_path, interrupt_attempt):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        root = create_source_version(request['natural_language'])
        parent_hash = canonical_sha256(bad)
        version = append_source_document(root, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=parent_hash)
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        group = candidate['structure']['logic_groups'][0]
        group['statement_ids'].append(group['statement_ids'][0])
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': root['source_version_sha256'],
            'parent_candidate_sha256': parent_hash, 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        store = runtime._contract_store
        save_attempt = store.save_extraction_attempt

        def interrupted_save(who, round_index, record):
            if interrupt_attempt and who != identity and round_index == 0:
                raise OSError('fixture compiler attempt write interruption')
            return save_attempt(who, round_index, record)

        with patch.object(runtime, '_call_generation_chat',
                          return_value=_completion(candidate)) as called:
            with patch.object(store, 'save_extraction_attempt',
                              side_effect=interrupted_save):
                with pytest.raises(ValueError, match=(
                        'compiler attempt write interruption' if interrupt_attempt
                        else 'layer1.logic: duplicate statement reference')) as failure:
                    runtime.resolve_requirement_clarification(identity, payload)
            child_id = failure.value.clarification_id
            if interrupt_attempt:
                assert store.load_extraction_attempt(child_id, 0) is None
                with patch.object(runtime, '_call_generation_chat',
                                  side_effect=AssertionError('duplicate extraction')):
                    runtime.resolve_requirement_clarification(identity, payload)
            child = runtime.get_requirement_clarification(child_id)
            assert runtime.resolve_requirement_clarification(identity, payload) == child
        assert called.call_count == 1
        first = runtime._contract_store.load_extraction_attempt(child_id, 0)
        path = '/structure/logic_groups/0/statement_ids/1'
        assert first['candidate'] == candidate
        assert first['inspection']['diagnostics'][0]['code'] == (
            'layer1.logic.duplicate_statement_reference')
        assert first['inspection']['diagnostics'][0]['path'] == path
        assert first['inspection']['nonlocal_error_paths'] == [path]
        assert child['inspection']['diagnostics'][0]['path'] == path
        assert runtime._contract_store.load_extraction_attempt(child_id, 1) is None
    finally:
        runtime.close()


@pytest.mark.parametrize('restart', [False, True])
def test_multidocument_consistency_recovery_preserves_reference_preflight(
        tmp_path, restart):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        root = create_source_version(request['natural_language'])
        parent_hash = canonical_sha256(bad)
        version = append_source_document(root, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=parent_hash)
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        fact = candidate['structure']['modules']['cryptography']['facts'][0]
        fact['fields']['key']['value'] = 'missing_key'
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': root['source_version_sha256'],
            'parent_candidate_sha256': parent_hash, 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        store = runtime._contract_store
        saved_attempt = store.save_extraction_attempt

        def interrupt(who, round_index, record):
            if who != identity and round_index == 0:
                raise OSError('fixture consistency attempt write interruption')
            return saved_attempt(who, round_index, record)

        with patch.object(runtime, '_call_generation_chat',
                          return_value=_completion(candidate)) as model:
            with patch.object(store, 'save_extraction_attempt', side_effect=interrupt):
                with pytest.raises(ValueError, match='consistency attempt write interruption') as failure:
                    runtime.resolve_requirement_clarification(identity, payload)
            child_id = failure.value.clarification_id
            assert store.load_clarification(child_id, 'extraction-raw') is not None
            assert store.load_extraction_attempt(child_id, 0) is None
        assert model.call_count == 1
        if restart:
            runtime.close()
            runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
            store = runtime._contract_store
        from sylph_tr.runtime.api.runtime_clarification import (
            _recover_multidocument_attempt_from_raw,
        )
        new_request = deepcopy(request)
        new_request['source_agreement_gate'] = True
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('raw replay called provider')):
            _recover_multidocument_attempt_from_raw(
                runtime, new_request, child_id, version, identity)
            child = runtime.get_requirement_clarification(child_id)
        first = store.load_extraction_attempt(child_id, 0)
        path = '/structure/modules/cryptography/facts/0/fields/key'
        assert first['candidate'] == candidate
        assert first['inspection']['diagnostics'][0]['path'] == path
        assert first['inspection']['allowed']['reference_paths'] == [path]
        assert first['inspection']['nonlocal_error_paths'] == []
        assert child['status'] == 'working_candidate'
        assert child['inspection']['diagnostics'][0]['path'] == path
        assert store.load_extraction_attempt(child_id, 1) is None
    finally:
        runtime.close()


@pytest.mark.parametrize('remaining', ['source_local_reference', 'coverage'])
def test_multidocument_shape_patch_stops_when_no_automatic_action_remains(
        tmp_path, remaining):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        root = create_source_version(request['natural_language'])
        parent_hash = canonical_sha256(bad)
        version = append_source_document(root, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=parent_hash)
        good, _ = _case()
        good['source_version_sha256'] = version['source_version_sha256']
        candidate = deepcopy(good)
        candidate['sections']['participants']['question'] = None
        if remaining == 'source_local_reference':
            fact = candidate['structure']['modules']['cryptography']['facts'][0]
            key = next(row for row in candidate['structure']['objects']
                       if row['id'] == 'key_shared_secret')
            key['source']['citation_ids'] = ['original__source_0001']
            fact['fields']['key']['value'] = 'data_otp'
        else:
            candidate['structure']['statements'][0]['fact_ids'] = []
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': root['source_version_sha256'],
            'parent_candidate_sha256': parent_hash, 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        phases = []

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'repair_context' in body:
                phases.append('shape_repair')
                context = body['repair_context']
                assert context['repair_mode'] == 'shape'
                section = good['sections']['participants']
                return _completion({
                    'schema_version': 'sylph-tr.layer1-multidocument-shape-repair-patch/1.1',
                    'context_sha256': context['context_sha256'], 'decision': 'patch',
                    'reason': 'Restore cited question', 'edits': [{
                        'op': 'replace_malformed_question',
                        'path': '/sections/participants/question',
                        'value': section['question'], 'change_evidence': [{
                            'kind': 'section', 'id': 'participants',
                            'source_segment_ids': section['citation_ids'],
                            'reason': 'Restore from this section'}]}]})
            phases.append('extract')
            return _completion(candidate)

        with patch.object(runtime, '_call_generation_chat', side_effect=model) as called:
            with pytest.raises(ValueError,
                               match='layer1.multidocument_repair.' + (
                                   'information_needed' if remaining == 'source_local_reference'
                                   else 'unsupported')) as failure:
                runtime.resolve_requirement_clarification(identity, payload)
            child_id = failure.value.clarification_id
            child = runtime.get_requirement_clarification(child_id)
            assert runtime.resolve_requirement_clarification(identity, payload) == child
        assert called.call_count == 2
        assert phases == ['extract', 'shape_repair']
        first = runtime._contract_store.load_extraction_attempt(child_id, 0)
        second = runtime._contract_store.load_extraction_attempt(child_id, 1)
        assert first['candidate'] == candidate
        assert first['error'].startswith('extraction.schema:')
        assert second['candidate']['sections']['participants']['question'] == (
            good['sections']['participants']['question'])
        assert second['candidate']['structure'] == candidate['structure']
        assert second['draft_created'] is False
        assert runtime._contract_store.load_extraction_attempt(child_id, 2) is None
        assert child['status'] == 'working_candidate'
    finally:
        runtime.close()


@pytest.mark.parametrize('failure,expected_code', [
    ('incomplete', 'layer1.multidocument_repair.response_incomplete'),
    ('invalid_json', 'layer1.multidocument_repair.response_json'),
    ('downgrade', 'layer1.multidocument_repair.response_mode'),
    ('malformed_mode', 'layer1.multidocument_repair.response_mode'),
    ('malformed_envelope', 'layer1.multidocument_repair.response_incomplete'),
])
def test_multidocument_first_pass_records_unusable_repair_response(
        tmp_path, failure, expected_code):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        root = create_source_version(request['natural_language'])
        parent_hash = canonical_sha256(bad)
        version = append_source_document(root, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=parent_hash)
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        candidate['structure']['modules']['cryptography']['facts'][0][
            'fields']['key']['value'] = 'missing_key'
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': root['source_version_sha256'],
            'parent_candidate_sha256': parent_hash, 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        calls = []

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            calls.append(body)
            if 'repair_context' not in body:
                return _completion(candidate)
            response = _completion({'decision': 'information_needed'})
            if failure == 'incomplete':
                response['choices'][0]['finish_reason'] = 'length'
            elif failure == 'invalid_json':
                response['choices'][0]['message']['content'] = '{"edits":'
            elif failure == 'malformed_mode':
                response['_sylph_structured_output'] = 'json_object'
            elif failure == 'malformed_envelope':
                response['choices'] = [None]
            else:
                response['_sylph_structured_output']['downgrade_reason'] = \
                    'provider_rejected_json_schema'
            return response

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError) as caught:
                runtime.resolve_requirement_clarification(identity, payload)
        child_id = caught.value.clarification_id
        attempt = runtime._contract_store.load_extraction_attempt(child_id, 1)
        assert attempt['raw_patch_response'] is not None
        assert attempt['repair_diagnostic']['code'] == expected_code
        assert attempt['repair_diagnostic']['stage'] == 'provider_response'
        assert attempt['repair_diagnostic']['raw_response_sha256'] == \
            canonical_sha256(attempt['raw_patch_response'])
        current = runtime.get_requirement_clarification(child_id)
        assert current['content_repair_history']['rounds'][0][
            'repair_diagnostic']['code'] == expected_code
        assert len(calls) == 2
    finally:
        runtime.close()


@pytest.mark.parametrize('interruption', [
    'none', 'finalize', 'attempt', 'repair_result', 'screen_result',
    'screen_invalid_json', 'screen_no_response'])
def test_multidocument_first_pass_repairs_wrong_key_id_with_document_bound_patch(
        tmp_path, interruption):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        parent_hash = canonical_sha256(bad)
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=parent_hash)
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        key = next(row['id'] for row in candidate['structure']['objects'] if row['kind'] == 'key')
        fact = candidate['structure']['modules']['cryptography']['facts'][0]
        fact['fields']['key']['value'] = 'missing_key'
        original = deepcopy(candidate)
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': parent_hash, 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        phases = []

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'repair_context' in body:
                phases.append('repair')
                context = body['repair_context']
                assert context['source_version_sha256'] == version['source_version_sha256']
                assert context['allowed']['reference_paths'] == [
                    '/structure/modules/cryptography/facts/0/fields/key']
                return _completion({'schema_version':
                    'sylph-tr.layer1-multidocument-repair-patch/1.0',
                    'context_sha256': context['context_sha256'], 'decision': 'patch',
                    'reason': 'Use the declared key ID', 'edits': [{
                        'op': 'replace_reference',
                        'path': context['allowed']['reference_paths'][0], 'value': key,
                        'document_id': 'original',
                        'source_segment_ids': fact['source']['citation_ids'],
                        'reason': 'Correct the diagnosed reference'}]})
            if 'source_agreement_request' in body:
                phases.append('screen')
                if interruption == 'screen_no_response':
                    raise RuntimeError('fixture screen provider unavailable')
                if interruption == 'screen_invalid_json':
                    response = _completion(_response(body['source_agreement_request']))
                    response['choices'][0]['message']['content'] = '{"findings":'
                    return response
                return _completion(_response(body['source_agreement_request']))
            phases.append('extract')
            return _completion(candidate)

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            if interruption in {'screen_invalid_json', 'screen_no_response'}:
                with pytest.raises(ValueError, match='agreement.failed') as caught:
                    runtime.resolve_requirement_clarification(identity, payload)
                child_id = caught.value.clarification_id
                current = runtime.get_requirement_clarification(child_id)
                operation = current['repair_operations'][-1]
                screen = runtime._contract_store.load_clarification(child_id,
                    f"repair-op-{operation['operation_id']}-screen-1-result")
                field = ('screen_call_diagnostic' if interruption == 'screen_no_response'
                         else 'screen_response_diagnostic')
                diagnostic = screen[field]
                assert diagnostic['code'] == ('layer1.source_screen.no_response'
                    if interruption == 'screen_no_response'
                    else 'layer1.source_screen.response_json')
                assert diagnostic['raw_response_sha256'] == (
                    None if interruption == 'screen_no_response'
                    else canonical_sha256(screen['raw_response']))
                if interruption == 'screen_no_response':
                    assert diagnostic['request_sha256'] == canonical_sha256(screen['request'])
                    assert operation['screen_call_diagnostics'][0]['diagnostic'] == diagnostic
                    from sylph_tr.runtime.api.runtime_clarification import (
                        _checked_source_screen_response_diagnostic)
                    altered = deepcopy(screen)
                    altered['request_sha256'] = '0' * 64
                    with pytest.raises(ValueError, match='binding'):
                        _checked_source_screen_response_diagnostic(
                            runtime, altered, 'layer1.operation.binding')
                    wrong_absent_hash = deepcopy(screen)
                    wrong_absent_hash['raw_response_sha256'] = canonical_sha256(None)
                    with pytest.raises(ValueError, match='binding'):
                        _checked_source_screen_response_diagnostic(
                            runtime, wrong_absent_hash, 'layer1.operation.binding')
                    legacy = deepcopy(screen)
                    for key_name in ('schema_version', 'request_sha256',
                                     'candidate_sha256', 'screen_call_diagnostic'):
                        legacy.pop(key_name)
                    legacy['raw_response_sha256'] = canonical_sha256(None)
                    legacy['agreement_sha256'] = canonical_sha256(None)
                    assert _checked_source_screen_response_diagnostic(
                        runtime, legacy, 'layer1.operation.binding') is None
                    from sylph_tr.runtime.api.runtime_clarification import (
                        _source_screen_call_diagnostic)
                    pre_call = deepcopy(screen)
                    pre_call['request'] = None
                    pre_call['request_sha256'] = None
                    pre_call['screen_call_diagnostic'] = (
                        _source_screen_call_diagnostic(pre_call))
                    assert _checked_source_screen_response_diagnostic(
                        runtime, pre_call, 'layer1.operation.binding') is None
                else:
                    assert operation['screen_response_diagnostics'][0]['diagnostic'] == diagnostic
                attempt = runtime._contract_store.load_extraction_attempt(child_id, 1)
                if interruption == 'screen_no_response':
                    assert diagnostic['candidate_sha256'] == attempt['candidate_sha256']
                assert attempt[field] == diagnostic
                assert current['content_repair_history']['rounds'][0][field] == diagnostic
                assert current['status'] == 'working_candidate'
                assert runtime._contract_store.load_clarification(child_id, 'draft') is None
                return
            if interruption == 'attempt':
                saved_attempt = runtime._contract_store.save_extraction_attempt

                def interrupt_attempt(who, round_index, record):
                    if who != identity and round_index == 1:
                        raise OSError('fixture repaired attempt write interruption')
                    return saved_attempt(who, round_index, record)

                with patch.object(runtime._contract_store, 'save_extraction_attempt',
                                  side_effect=interrupt_attempt):
                    with pytest.raises(ValueError, match='attempt write interruption'):
                        runtime.resolve_requirement_clarification(identity, payload)
                before = list(phases)
                saved_load = runtime._contract_store.load_clarification

                def stale_screen_request(who, stage):
                    record = saved_load(who, stage)
                    if stage.endswith('-screen-1-result') and record is not None:
                        return {**record, 'request': {'stale': True}}
                    return record

                with patch.object(runtime._contract_store, 'load_clarification',
                                  side_effect=stale_screen_request):
                    with pytest.raises(ValueError, match='screen_binding'):
                        runtime.resolve_requirement_clarification(identity, payload)
                assert phases == before
                draft = runtime.resolve_requirement_clarification(identity, payload)
                assert phases == before
            elif interruption != 'none':
                saved = runtime._contract_store.save_clarification

                def interrupt(who, stage, record):
                    if who != identity and interruption == 'finalize' and stage == 'draft':
                        raise OSError('fixture repaired draft write interruption')
                    if (who != identity and interruption == 'repair_result'
                            and stage.endswith('-generation-result')):
                        raise OSError('fixture repair result write interruption')
                    if (who != identity and interruption == 'screen_result'
                            and stage.endswith('-screen-1-result')):
                        raise OSError('fixture screen result write interruption')
                    return saved(who, stage, record)

                with patch.object(runtime._contract_store, 'save_clarification',
                                  side_effect=interrupt):
                    with pytest.raises(ValueError, match=(
                            'draft write interruption' if interruption == 'finalize'
                            else 'uncertain')):
                        runtime.resolve_requirement_clarification(identity, payload)
                before = list(phases)
                recovered = runtime.resolve_requirement_clarification(identity, payload)
                assert phases == before
                if interruption in {'repair_result', 'screen_result'}:
                    assert recovered['status'] == 'working_candidate'
                    assert runtime._contract_store.load_extraction_attempt(
                        recovered['clarification_id'], 1)['model_result_uncertain'] is True
                    return
                draft = recovered
            else:
                draft = runtime.resolve_requirement_clarification(identity, payload)
        assert phases == ['extract', 'repair', 'screen']
        assert draft['extraction']['authority'] == 'automatic_multidocument_repair'
        assert draft['extraction']['repair_rounds'] == 1
        assert draft['extraction']['first_pass_is_repair_success'] is False
        assert draft['draft_sha256'] == canonical_sha256({
            key: value for key, value in draft.items()
            if key not in ('clarification_id', 'draft_sha256', 'extraction')})
        child_id = draft['clarification_id']
        first = runtime._contract_store.load_extraction_attempt(child_id, 0)
        repaired = runtime._contract_store.load_extraction_attempt(child_id, 1)
        assert first['candidate'] == original
        assert first['draft_created'] is False
        assert repaired['candidate']['structure']['modules']['cryptography']['facts'][0]['fields']['key']['value'] == key
        assert repaired['receipt']['source_version_sha256'] == version['source_version_sha256']
        assert draft['source_review']['handoff_ready'] is False
        current = runtime.get_requirement_clarification(child_id)
        assert current['automatic_repair_count'] == 2
        assert current['repair_operations'][-1]['status'] == 'committed'
        assert current['repair_operations'][-1]['child_clarification_id'] == child_id
        if interruption == 'none':
            from sylph_tr.runtime.api.layer1_workflow import operation_summaries
            store = runtime._contract_store
            original_load = store.load_clarification
            screen_request_stage = ('repair-op-'
                + current['repair_operations'][-1]['operation_id'] + '-screen-1-request')

            def altered_request(who, stage):
                record = original_load(who, stage)
                if who == child_id and stage == screen_request_stage:
                    record = deepcopy(record)
                    record['source_version_sha256'] = '0' * 64
                return record

            with patch.object(store, 'load_clarification', side_effect=altered_request):
                with pytest.raises(ValueError, match='operation.binding'):
                    operation_summaries(runtime, child_id)
    finally:
        runtime.close()


@pytest.mark.parametrize('first_attempt_durable', [False, True])
def test_multidocument_saved_first_attempt_starts_unreserved_repair_on_retry(
        tmp_path, first_attempt_durable):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    restarted = None
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        parent_hash = canonical_sha256(bad)
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=parent_hash)
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        key = next(row['id'] for row in candidate['structure']['objects']
                   if row['kind'] == 'key')
        fact = candidate['structure']['modules']['cryptography']['facts'][0]
        fact['fields']['key']['value'] = 'missing_key'
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': parent_hash, 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        phases = []

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'repair_context' in body:
                phases.append('repair')
                context = body['repair_context']
                return _completion({'schema_version':
                    'sylph-tr.layer1-multidocument-repair-patch/1.0',
                    'context_sha256': context['context_sha256'], 'decision': 'patch',
                    'reason': 'Use the declared key', 'edits': [{
                        'op': 'replace_reference',
                        'path': context['allowed']['reference_paths'][0], 'value': key,
                        'document_id': 'original',
                        'source_segment_ids': fact['source']['citation_ids'],
                        'reason': 'Correct the diagnosed reference'}]})
            if 'source_agreement_request' in body:
                phases.append('screen')
                return _completion(_response(body['source_agreement_request']))
            phases.append('extract')
            return _completion(candidate)

        store = runtime._contract_store
        save_attempt = store.save_extraction_attempt

        def interrupt_first_attempt(who, round_index, record):
            if who != identity and round_index == 0:
                if first_attempt_durable:
                    save_attempt(who, round_index, record)
                raise OSError('fixture first attempt write interrupted')
            return save_attempt(who, round_index, record)

        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_extraction_attempt', side_effect=interrupt_first_attempt):
            with pytest.raises(ValueError, match='first attempt write interrupted') as failure:
                runtime.resolve_requirement_clarification(identity, payload)
        child_id = failure.value.clarification_id
        assert phases == ['extract']
        assert (store.load_extraction_attempt(child_id, 0) is not None) is first_attempt_durable
        assert not list((store.root / 'clarifications' / child_id).glob(
            'repair-op-*-intent.json'))
        if not first_attempt_durable:
            original_load = store.load_clarification

            def stale_parent_request(who, stage):
                record = original_load(who, stage)
                if (who == identity and stage.endswith('-generation-request')
                        and isinstance(record, dict)
                        and 'source_version_sha256' in record):
                    record = deepcopy(record)
                    record['source_version_sha256'] = '0' * 64
                return record

            with patch.object(store, 'load_clarification', side_effect=stale_parent_request), \
                 patch.object(runtime, '_call_generation_chat',
                              side_effect=AssertionError('stale parent called provider')):
                with pytest.raises(ValueError, match='source_revision.binding'):
                    runtime.resolve_requirement_clarification(identity, payload)
            assert store.load_extraction_attempt(child_id, 0) is None

            def orphan_screen_result(who, stage):
                if who == child_id and stage == 'source-screen-result':
                    return {'error': None}
                return original_load(who, stage)

            with patch.object(store, 'load_clarification', side_effect=orphan_screen_result), \
                 patch.object(runtime, '_call_generation_chat',
                              side_effect=AssertionError('orphan screen called provider')):
                with pytest.raises(ValueError, match='source_revision.binding'):
                    runtime.resolve_requirement_clarification(identity, payload)
            assert store.load_extraction_attempt(child_id, 0) is None

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat', side_effect=model):
            draft = restarted.resolve_requirement_clarification(identity, payload)
        assert phases == ['extract', 'repair', 'screen']
        assert draft['clarification_id'] == child_id
        assert draft['extraction']['authority'] == 'automatic_multidocument_repair'
        assert restarted._contract_store.load_extraction_attempt(child_id, 0)[
            'candidate'] == candidate
        assert restarted._contract_store.load_extraction_attempt(child_id, 1)[
            'candidate']['structure']['modules']['cryptography']['facts'][0][
                'fields']['key']['value'] == key
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            assert restarted.resolve_requirement_clarification(identity, payload) == draft
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


def test_multidocument_manual_revision_uses_repaired_draft_candidate_as_parent(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        extracted, _ = _case()
        extracted['source_version_sha256'] = version['source_version_sha256']
        key = next(row['id'] for row in extracted['structure']['objects'] if row['kind'] == 'key')
        fact = extracted['structure']['modules']['cryptography']['facts'][0]
        fact['fields']['key']['value'] = 'missing_key'
        source_payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad), 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'repair_context' in body:
                context = body['repair_context']
                return _completion({'schema_version':
                    'sylph-tr.layer1-multidocument-repair-patch/1.0',
                    'context_sha256': context['context_sha256'], 'decision': 'patch',
                    'reason': 'Use declared key', 'edits': [{
                        'op': 'replace_reference',
                        'path': context['allowed']['reference_paths'][0], 'value': key,
                        'document_id': 'original',
                        'source_segment_ids': fact['source']['citation_ids'],
                        'reason': 'Correct diagnosed key reference'}]})
            if 'source_agreement_request' in body:
                return _completion(_response(body['source_agreement_request']))
            return _completion(extracted)

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.resolve_requirement_clarification(identity, source_payload)
        draft_id = draft['clarification_id']
        first = runtime._contract_store.load_extraction_attempt(draft_id, 0)
        repaired = runtime._contract_store.load_extraction_attempt(draft_id, 1)
        assert first['candidate_sha256'] != repaired['candidate_sha256']
        assert runtime.get_requirement_clarification(draft_id)[
            'revision_editor']['candidate_sha256'] == repaired['candidate_sha256']
        revised = deepcopy(repaired['candidate'])
        revised['sections']['participants']['question'] = 'Which roles reject replay?'
        manual = {'action': 'submit_revision',
            'parent_draft_sha256': draft['draft_sha256'],
            'parent_candidate_sha256': repaired['candidate_sha256'],
            'parent_review_sha256': draft['source_review']['review_sha256'],
            'candidate': revised, 'confirm_model_calls': True,
            'change_evidence': [{'kind': 'section', 'id': 'participants',
                'source_segment_ids': ['original__source_0001'],
                'reason': 'Clarify the section question without changing protocol facts'}]}
        with patch.object(runtime, '_call_generation_chat', side_effect=model) as revision_model:
            with pytest.raises(ValueError, match='stale source version or parent candidate'):
                runtime.resolve_requirement_clarification(draft_id, {
                    **manual, 'parent_candidate_sha256': first['candidate_sha256']})
            assert revision_model.call_count == 0
            child = runtime.resolve_requirement_clarification(draft_id, manual)
            assert revision_model.call_count == 1
        assert child['extraction']['parent_candidate_sha256'] == repaired['candidate_sha256']
        assert child['draft_sha256'] == canonical_sha256({
            key: value for key, value in child.items()
            if key not in ('clarification_id', 'draft_sha256', 'extraction')})
        intent = next(row for row in runtime.get_requirement_clarification(
            draft_id)['repair_operations'] if row['action'] == 'submit_revision')
        durable = runtime._contract_store.load_clarification(
            draft_id, f"repair-op-{intent['operation_id']}-intent")
        assert durable['parent_attempt_sha256'] == repaired['attempt_sha256']
    finally:
        runtime.close()


@pytest.mark.parametrize('malformed', [{'broken': True}, None, 'provider_failure'],
                         ids=['object', 'null', 'provider_failure'])
def test_multidocument_malformed_first_candidate_can_be_manually_rebuilt(tmp_path, malformed):
    from sylph_tr.requirements.layer1_manual_revision import _entities

    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        corrected, _ = _case()
        corrected['source_version_sha256'] = version['source_version_sha256']
        source_payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad), 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        provider_error = malformed == 'provider_failure'
        response = None if provider_error else _completion(malformed)
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=RuntimeError('fixture provider unavailable') if provider_error else None,
                          return_value=response):
            with pytest.raises(ValueError) as caught:
                runtime.resolve_requirement_clarification(identity, source_payload)
        failed_id = caught.value.clarification_id
        failed = runtime.get_requirement_clarification(failed_id)
        assert failed['status'] == 'working_candidate'
        assert failed['revision_editor']['candidate'] == (None if provider_error else malformed)

        evidence = []
        for (kind, entity_id), entity in _entities(corrected).items():
            row = entity['fact'] if kind == 'fact' else entity
            citations = (row['citation_ids'] if kind == 'section'
                         else [row['id']] if kind == 'citation'
                         else row['source']['citation_ids'])
            evidence.append({'kind': kind, 'id': entity_id,
                'source_segment_ids': [citations[0]],
                'reason': 'Restore this entity from its cited source'})
        manual = {'action': 'submit_revision', 'parent_draft_sha256': None,
            'parent_candidate_sha256': canonical_sha256(None if provider_error else malformed),
            'parent_review_sha256': None, 'candidate': corrected,
            'change_evidence': evidence, 'confirm_model_calls': True}

        def screen(**kwargs):
            query = json.loads(kwargs['messages'][1]['content'])['source_agreement_request']
            return _completion(_response(query))

        with patch.object(runtime, '_call_generation_chat', side_effect=screen):
            child = runtime.resolve_requirement_clarification(failed_id, manual)
        assert child['extraction']['authority'] == 'manual_revision'
        assert child['source_manifest'] == version
        assert child['extraction']['parent_candidate_sha256'] == canonical_sha256(
            None if provider_error else malformed)
        assert child['source_review']['handoff_ready'] is False
    finally:
        runtime.close()


def test_multidocument_confirmed_source_error_gets_bounded_post_draft_patch(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        supplement = 'The new design shall name the replay-checking role guard.'
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text=supplement,
            parent_candidate_sha256=canonical_sha256(bad))
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        source_payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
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
                path = context['allowed']['entity_paths'][0]
                target_id = candidate['structure']['objects'][0]['id']
                affected = sorted({edge['owner'] for edge in context['dependency_graph']['edges']
                                   if edge['target'] == target_id})
                return _completion({'schema_version':
                    'sylph-tr.layer1-multidocument-source-repair-patch/1.0',
                    'context_sha256': context['context_sha256'], 'decision': 'patch',
                    'reason': 'Use the reviewed document name', 'edits': [{
                        'op': 'replace_entity_field', 'path': path, 'value': 'guard',
                        'document_id': 'user_req_1',
                        'source_segment_ids': ['user_req_1__source_0001'],
                        'affected_reference_ids': affected,
                        'reason': 'Correct the confirmed name'}]})
            return _completion(candidate)

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.resolve_requirement_clarification(identity, source_payload)
            draft_id = draft['clarification_id']
            pending = draft['source_review']
            with pytest.raises(ValueError, match='confirmed'):
                runtime.resolve_requirement_clarification(draft_id, {
                    'action': 'repair_source', 'review_sha256': pending['review_sha256'],
                    'confirm_model_calls': True})
            assert len(calls) == 2
            reviewed = runtime.resolve_requirement_clarification(draft_id, {
                'action': 'review_source', 'review_sha256': pending['review_sha256'],
                'source_assessment': 'not_reviewed', 'decisions': [{
                    'id': pending['findings'][0]['id'], 'state': 'confirmed_error',
                    'reason': 'The added document explicitly names guard',
                    'source_segment_ids': ['user_req_1__source_0001']}]})
            child = runtime.resolve_requirement_clarification(draft_id, {
                'action': 'repair_source', 'review_sha256': reviewed['review_sha256'],
                'confirm_model_calls': True})
        assert child['structure']['objects'][0]['name'] == 'guard'
        assert child['extraction']['authority'] == 'automatic_source_repair'
        assert child['source_review']['revision'] == 0
        assert child['source_review']['handoff_ready'] is False
        assert not child['semantic_fidelity_passed']
        assert runtime.get_requirement_clarification(draft_id)['source_repair_child_id'] == child['clarification_id']
        assert len(calls) == 4
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('duplicate model call')):
            resumed = runtime.resolve_requirement_clarification(draft_id, {
                'action': 'repair_source', 'review_sha256': reviewed['review_sha256'],
                'confirm_model_calls': True})
        assert resumed['clarification_id'] == child['clarification_id']
        assert resumed['draft_sha256'] == child['draft_sha256']
    finally:
        runtime.close()


@pytest.mark.parametrize('interrupt_second_attempt,repeat_bad,first_failure', [
    (False, False, 'wrong_kind'), (True, False, 'wrong_kind'),
    (False, True, 'wrong_kind'), (False, False, 'unauthorized_path'),
    (False, False, 'malformed_op'), (False, False, 'non_object'),
    (False, False, 'bad_edits_container')])
def test_multidocument_second_round_receives_structured_patch_feedback(
        tmp_path, interrupt_second_attempt, repeat_bad, first_failure):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, base = registry_valid_case()
        malformed = deepcopy(base)
        malformed['sections']['participants']['text'] = 'x' * 3001
        with patch.object(runtime, '_call_generation_chat',
                          return_value=_completion(malformed)):
            with pytest.raises(ValueError) as error:
                runtime.prepare_requirement_clarification(request)
        parent_id = error.value.clarification_id
        parent_hash = canonical_sha256(malformed)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=parent_hash)
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        fact = candidate['structure']['modules']['cryptography']['facts'][0]
        fact['fields']['key']['value'] = 'missing_key'
        key = next(row['id'] for row in candidate['structure']['objects'] if row['kind'] == 'key')
        data = next(row['id'] for row in candidate['structure']['objects'] if row['kind'] == 'data')
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': parent_hash, 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        phases = []

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'repair_context' in body:
                phases.append('repair')
                context = body['repair_context']
                if len(phases) == 3:
                    feedback = body['previous_repair']['diagnostic']
                    assert feedback['edit_index'] == (
                        None if first_failure == 'bad_edits_container' else 0)
                    assert feedback['path'] == (
                        '/edits' if first_failure == 'bad_edits_container' else
                        '/edits/0' if first_failure == 'non_object' else
                        '/structure/modules/cryptography/facts/0/fields/inputs'
                        if first_failure == 'unauthorized_path' else
                        '/structure/modules/cryptography/facts/0/fields/key')
                    assert feedback['attempted_value'] == (
                        None if first_failure in {'non_object', 'bad_edits_container'} else
                        key if first_failure != 'wrong_kind' else data)
                    if first_failure not in {'non_object', 'bad_edits_container'}:
                        assert any(row['id'] == key for row in feedback['related_objects'])
                    if first_failure == 'bad_edits_container':
                        assert any(row['code'] == 'schema.type'
                                   for row in feedback['constraints'])
                    if first_failure == 'unauthorized_path':
                        assert feedback['allowed_reference_paths'] == (
                            context['allowed']['reference_paths'])
                    if first_failure == 'malformed_op':
                        assert feedback['schema_version'] == (
                            'sylph-tr.layer1-multidocument-patch-diagnostic/1.0')
                        assert any(row['code'] == 'schema.const'
                                   for row in feedback['constraints'])
                    if first_failure == 'non_object':
                        assert feedback['schema_version'] == (
                            'sylph-tr.layer1-multidocument-patch-diagnostic/1.0')
                        assert any(row['path'] == '$.edits[0]'
                                   for row in feedback['constraints'])
                if first_failure in {'non_object', 'bad_edits_container'} and len(phases) == 2:
                    return _completion({'schema_version':
                        'sylph-tr.layer1-multidocument-repair-patch/1.0',
                        'context_sha256': context['context_sha256'],
                        'decision': 'patch', 'reason': 'Malformed edit fixture',
                        'edits': (None if first_failure == 'bad_edits_container'
                                  else [None])})
                return _completion({'schema_version':
                    'sylph-tr.layer1-multidocument-repair-patch/1.0',
                    'context_sha256': context['context_sha256'], 'decision': 'patch',
                    'reason': 'Correct the key ID', 'edits': [{
                    'op': ('erase_fact' if first_failure == 'malformed_op'
                        and len(phases) == 2 else 'replace_reference'),
                    'path': ('/structure/modules/cryptography/facts/0/fields/inputs'
                        if first_failure == 'unauthorized_path' and len(phases) == 2
                        else context['allowed']['reference_paths'][0]),
                    'value': (key if first_failure != 'wrong_kind'
                        else data) if len(phases) == 2 else data if repeat_bad else key,
                        'document_id': 'original',
                        'source_segment_ids': fact['source']['citation_ids'],
                        'reason': ('Reworded failed choice on round ' + str(len(phases))
                                   if repeat_bad else 'Use the cited object')}]})
            if 'source_agreement_request' in body:
                phases.append('screen')
                return _completion(_response(body['source_agreement_request']))
            phases.append('extract')
            return _completion(candidate)

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            if repeat_bad:
                with pytest.raises(ValueError, match='no_progress') as failure:
                    runtime.resolve_requirement_clarification(parent_id, payload)
                child_id = failure.value.clarification_id
                stopped = runtime._contract_store.load_extraction_attempt(child_id, 2)
                assert stopped['error'].startswith('layer1.multidocument_repair.no_progress')
                assert stopped['repair_diagnostic']['schema_version'] == (
                    'sylph-tr.layer1-repair-no-progress-diagnostic/1.0')
                assert stopped['repair_diagnostic']['repeated_edit_paths'] == [
                    stopped['patch']['edits'][0]['path']]
                assert phases == ['extract', 'repair', 'repair']
                return
            if interrupt_second_attempt:
                saved_attempt = runtime._contract_store.save_extraction_attempt

                def interrupt_attempt(who, round_index, record):
                    if who != parent_id and round_index == 2:
                        raise OSError('fixture second attempt write interruption')
                    return saved_attempt(who, round_index, record)

                with patch.object(runtime._contract_store, 'save_extraction_attempt',
                                  side_effect=interrupt_attempt):
                    with pytest.raises(ValueError, match='second attempt write interruption'):
                        runtime.resolve_requirement_clarification(parent_id, payload)
                before = list(phases)
                draft = runtime.resolve_requirement_clarification(parent_id, payload)
                assert phases == before
            else:
                draft = runtime.resolve_requirement_clarification(parent_id, payload)
        assert phases == ['extract', 'repair', 'repair', 'screen']
        child_id = draft['clarification_id']
        assert draft['extraction']['repair_rounds'] == 2
        assert runtime._contract_store.load_extraction_attempt(child_id, 1)[
            'repair_diagnostic']['attempted_value'] == (
            None if first_failure in {'non_object', 'bad_edits_container'} else
            key if first_failure != 'wrong_kind' else data)
        assert runtime._contract_store.load_extraction_attempt(child_id, 2)['draft_created']
        current = runtime.get_requirement_clarification(child_id)
        assert current['content_repair_history']['schema_version'] == (
            'sylph-tr.layer1-content-repair-history/1.1')
        assert [row['round_index'] for row in current['content_repair_history']['rounds']] == [1, 2]
        assert current['content_repair_history']['rounds'][0][
            'repair_diagnostic']['attempted_value'] == (
            None if first_failure in {'non_object', 'bad_edits_container'} else
            key if first_failure != 'wrong_kind' else data)
    finally:
        runtime.close()


def test_multidocument_second_round_receives_cross_fact_transaction_conflict(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, base = registry_valid_case()
        malformed = deepcopy(base)
        malformed['sections']['participants']['text'] = 'x' * 3001
        with patch.object(runtime, '_call_generation_chat',
                          return_value=_completion(malformed)):
            with pytest.raises(ValueError) as error:
                runtime.prepare_requirement_clarification(request)
        parent_id = error.value.clarification_id
        parent_hash = canonical_sha256(malformed)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=parent_hash)
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        facts = candidate['structure']['modules']['cryptography']['facts'][:2]
        for fact in facts:
            fact['fields']['binds'].update(status='specified', value=['missing_bind'])
        candidate['structure']['relations'][0].update(
            kind='verifies', from_id=facts[0]['id'], to_id=facts[1]['id'])
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': parent_hash, 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        phases = []

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'repair_context' in body:
                phases.append('repair')
                context = body['repair_context']
                if phases.count('repair') == 2:
                    feedback = body['previous_repair']['diagnostic']
                    assert feedback['code'] == 'layer1.multidocument_repair.transaction'
                    assert feedback['edit_index'] is None
                    assert feedback['changed_paths'] == context['allowed']['reference_paths']
                    assert any(row['code'] == 'binding.mismatch'
                               for row in feedback['new_conflicts'])
                values = (['data_otp', 'data_time_value_t']
                          if phases.count('repair') == 1 else ['data_otp', 'data_otp'])
                return _completion({'schema_version':
                    'sylph-tr.layer1-multidocument-repair-patch/1.0',
                    'context_sha256': context['context_sha256'],
                    'decision': 'patch', 'reason': 'Correct the binding IDs',
                    'edits': [{'op': 'replace_reference', 'path': path,
                        'value': [value], 'document_id': fact['source']['document_id'],
                        'source_segment_ids': fact['source']['citation_ids'],
                        'reason': 'Use a declared data object'}
                        for path, value, fact in zip(context['allowed']['reference_paths'],
                            values, facts)]})
            if 'source_agreement_request' in body:
                phases.append('screen')
                return _completion(_response(body['source_agreement_request']))
            phases.append('extract')
            return _completion(candidate)

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.resolve_requirement_clarification(parent_id, payload)
        child_id = draft['clarification_id']
        assert phases == ['extract', 'repair', 'repair', 'screen']
        first = runtime._contract_store.load_extraction_attempt(child_id, 1)
        assert first['repair_diagnostic']['code'] == (
            'layer1.multidocument_repair.transaction')
        assert first['repair_diagnostic']['new_conflicts'][0]['code'] == 'binding.mismatch'
        assert runtime._contract_store.load_extraction_attempt(child_id, 2)['draft_created']
        assert draft['semantic_fidelity_passed'] is False
        assert runtime.get_requirement_clarification(child_id)[
            'content_repair_history']['rounds'][0]['repair_diagnostic'] == (
                first['repair_diagnostic'])
    finally:
        runtime.close()


@pytest.mark.parametrize('repair_mode', [
    'none', 'automatic', 'manual', 'manual_interrupted',
    'manual_raw_interrupted', 'manual_content_attempt_interrupted',
    'manual_lineage_interrupted', 'manual_manifest_interrupted',
    'manual_registry_interrupted', 'manual_link_interrupted',
    'manual_commit_interrupted',
    'registry_attempt_interrupted', 'repair_attempt_interrupted',
    'registry_preflight_interrupted',
    'provider_retry', 'provider_budget_exhausted',
    'shape_null', 'objects_null',
    'tampered_extraction'])
def test_multidocument_revision_uses_document_scoped_object_registry(tmp_path, repair_mode):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        checkpoint_modes = {
            'manual_lineage_interrupted', 'manual_manifest_interrupted',
            'manual_registry_interrupted', 'manual_link_interrupted',
            'manual_commit_interrupted'}
        manual_modes = {'manual', 'manual_interrupted',
            'manual_raw_interrupted', 'manual_content_attempt_interrupted'} | checkpoint_modes
        request, original = registry_valid_case()
        request['object_registry_gate'] = True
        if repair_mode in {'manual_content_attempt_interrupted', 'provider_retry'}:
            request['source_agreement_gate'] = True

        def remap(value, mapping):
            if isinstance(value, dict):
                return {key: remap(item, mapping) for key, item in value.items()}
            if isinstance(value, list):
                return [remap(item, mapping) for item in value]
            return mapping.get(value, value) if isinstance(value, str) else value

        def first_model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if ('source_agreement_request' in body
                    and repair_mode in {'manual_content_attempt_interrupted',
                                        'provider_retry'}):
                return _completion({})
            if 'repair_context' in body:
                return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
                    'context_sha256': body['repair_context']['context_sha256'],
                    'decision': 'information_needed', 'reason': 'Fixture needs new source', 'edits': []})
            if 'object_registry' not in body:
                return _completion({'objects': original['structure']['objects']})
            registry = body['object_registry']
            bad = remap(original, registry['handle_to_id'])
            bad['structure']['objects'] = registry['objects']
            if repair_mode not in {'manual_content_attempt_interrupted',
                                   'provider_retry'}:
                bad['structure']['modules']['cryptography']['facts'][0][
                    'fields']['key']['value'] = 'missing_key'
            return _completion(bad)

        with patch.object(runtime, '_call_generation_chat', side_effect=first_model):
            with pytest.raises(ValueError, match=(
                    'agreement.failed' if repair_mode in {
                        'manual_content_attempt_interrupted', 'provider_retry'}
                    else 'information_needed')) as caught:
                runtime.prepare_requirement_clarification(request)
        parent_id = caught.value.clarification_id
        parent = runtime.get_requirement_clarification(parent_id)
        parent_hash = canonical_sha256(parent['revision_editor']['candidate'])
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=parent_hash)
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': parent_hash, 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        phases = []
        registered_structure = {}

        def revised_model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'repair_context' in body:
                phases.append('repair')
                context = body['repair_context']
                if repair_mode in {'shape_null', 'objects_null'}:
                    path = ('/structure' if repair_mode == 'shape_null'
                            else '/structure/objects')
                    assert context['allowed_shape_paths'] == [path]
                    structure = registered_structure['value']
                    evidence = []
                    groups = ((('objects', 'object'),) if repair_mode == 'objects_null'
                              else (('objects', 'object'), ('relations', 'relation'),
                                    ('statements', 'statement'),
                                    ('logic_groups', 'logic_group')))
                    for name, kind in groups:
                        evidence.extend({'kind': kind, 'id': row['id'],
                            'source_segment_ids': row['source']['citation_ids'],
                            'reason': 'Restore this cited entity'} for row in structure[name])
                    if repair_mode == 'shape_null':
                        for buckets in structure['modules'].values():
                            for facts in buckets.values():
                                evidence.extend({'kind': 'fact', 'id': row['id'],
                                    'source_segment_ids': row['source']['citation_ids'],
                                    'reason': 'Restore this cited fact'} for row in facts)
                    return _completion({'schema_version':
                        'sylph-tr.layer1-multidocument-shape-repair-patch/1.0',
                        'context_sha256': context['context_sha256'],
                        'decision': 'patch', 'reason': 'Restore cited structure',
                        'edits': [{'op': 'replace_malformed_container',
                            'path': path,
                            'value': (structure if repair_mode == 'shape_null'
                                      else structure['objects']),
                            'change_evidence': evidence}]})
                assert repair_mode == 'manual_content_attempt_interrupted'
                assert context['allowed']['reference_paths'] == [
                    '/structure/modules/cryptography/facts/0/fields/key']
                return _completion({'schema_version':
                    'sylph-tr.layer1-multidocument-repair-patch/1.0',
                    'context_sha256': context['context_sha256'], 'decision': 'patch',
                    'reason': 'Restore the declared key reference', 'edits': [{
                        'op': 'replace_reference',
                        'path': context['allowed']['reference_paths'][0],
                        'value': next(row['id'] for row in context['objects']
                                      if row['kind'] == 'key'),
                        'document_id': 'original',
                        'source_segment_ids': candidate['structure']['modules'][
                            'cryptography']['facts'][0]['source']['citation_ids'],
                        'reason': 'The source names the key used by this operation'}]})
            if 'source_agreement_request' in body:
                phases.append('screen')
                return _completion(_response(body['source_agreement_request']))
            if 'object_registry_repair_context' in body:
                phases.append('objects_repair')
                context = body['object_registry_repair_context']
                if repair_mode in {'provider_retry', 'provider_budget_exhausted'} \
                        and phases.count('objects_repair') == 1:
                    raise RuntimeError('fixture registry provider outage')
                if repair_mode in manual_modes:
                    return _completion({'schema_version': 'sylph-tr.object-registry-patch/1.2',
                        'context_sha256': context['context_sha256'],
                        'decision': 'information_needed',
                        'reason': 'Human source review required', 'edits': []})
                return _completion({'schema_version': 'sylph-tr.object-registry-patch/1.2',
                    'context_sha256': context['context_sha256'], 'decision': 'patch',
                    'reason': 'Restore the source-cited object kind', 'edits': [{
                        'op': 'replace_kind', 'path': '/objects/0/kind',
                        'value': candidate['structure']['objects'][0]['kind'],
                        'source_segment_ids': ['user_req_1__source_0001'],
                        'reason': 'Fixture document-local object kind'}]})
            if 'object_registry' not in body:
                phases.append('objects')
                assert body['source_version']['source_version_sha256'] == version['source_version_sha256']
                assert body['source_documents'][1]['source_kind'] == 'user_requirement'
                objects = deepcopy(candidate['structure']['objects'])
                if repair_mode in {'automatic', 'repair_attempt_interrupted', 'provider_retry',
                                   'provider_budget_exhausted'} | manual_modes:
                    objects[0]['kind'] = 'unknown_kind'
                return _completion({'objects': objects})
            phases.append('extract')
            registry = body['object_registry']
            assert registry['source_version_sha256'] == version['source_version_sha256']
            result = remap(candidate, registry['handle_to_id'])
            result['structure']['objects'] = registry['objects']
            if repair_mode in {'shape_null', 'objects_null'}:
                registered_structure['value'] = deepcopy(result['structure'])
                if repair_mode == 'shape_null':
                    result['structure'] = None
                else:
                    result['structure']['objects'] = None
            if repair_mode == 'manual_content_attempt_interrupted':
                result['structure']['modules']['cryptography']['facts'][0][
                    'fields']['key']['value'] = 'missing_key'
            if repair_mode == 'tampered_extraction':
                current_kind = result['structure']['objects'][0]['kind']
                result['structure']['objects'][0]['kind'] = (
                    'role' if current_kind != 'role' else 'data')
            return _completion(result)

        with patch.object(runtime, '_call_generation_chat', side_effect=revised_model):
            if repair_mode in manual_modes:
                with pytest.raises(ValueError, match='information_needed') as caught:
                    runtime.resolve_requirement_clarification(parent_id, payload)
                failed_id = caught.value.clarification_id
                failed = runtime.get_requirement_clarification(failed_id)
                assert failed['failure_stage'] == 'object_registry'
                before_parent_retry = list(phases)
                recovered_from_parent = runtime.resolve_requirement_clarification(
                    parent_id, payload)
                assert recovered_from_parent['clarification_id'] == failed_id
                assert recovered_from_parent['status'] == 'working_candidate'
                assert phases == before_parent_retry
                corrected = {'objects': deepcopy(candidate['structure']['objects'])}
                manual = {'action': 'submit_registry_revision',
                    'parent_candidate_sha256': failed['registry_candidate_sha256'],
                    'candidate': corrected, 'change_evidence': [{
                        'kind': 'object', 'id': corrected['objects'][0]['id'],
                        'source_segment_ids': ['user_req_1__source_0001'],
                        'reason': 'Restore the documented object type'}],
                    'confirm_model_calls': True}
                if repair_mode == 'manual_interrupted':
                    save_attempt = runtime._contract_store.save_extraction_attempt

                    def interrupted(who, round_index, record):
                        if who not in {parent_id, failed_id} and round_index == 0:
                            raise OSError('fixture manual registry child attempt interruption')
                        return save_attempt(who, round_index, record)

                    with patch.object(runtime._contract_store, 'save_extraction_attempt',
                                      side_effect=interrupted):
                        with pytest.raises(ValueError, match='attempt interruption'):
                            runtime.resolve_requirement_clarification(failed_id, manual)
                    before_retry = list(phases)
                    draft = runtime.resolve_requirement_clarification(failed_id, manual)
                    assert phases == before_retry
                elif repair_mode == 'manual_raw_interrupted':
                    save = runtime._contract_store.save_clarification

                    def interrupted_raw(who, stage, record):
                        if who not in {parent_id, failed_id} and stage == 'extraction-raw':
                            raise OSError('fixture manual registry child raw interruption')
                        return save(who, stage, record)

                    with patch.object(runtime._contract_store, 'save_clarification',
                                      side_effect=interrupted_raw):
                        with pytest.raises(ValueError, match='raw interruption'):
                            runtime.resolve_requirement_clarification(failed_id, manual)
                    before_retry = list(phases)
                    draft = runtime.resolve_requirement_clarification(failed_id, manual)
                    assert phases == before_retry + ['screen']
                elif repair_mode == 'manual_content_attempt_interrupted':
                    save_attempt = runtime._contract_store.save_extraction_attempt

                    def interrupted_repair(who, round_index, record):
                        if who not in {parent_id, failed_id} and round_index == 1:
                            raise OSError('fixture manual child repair attempt interruption')
                        return save_attempt(who, round_index, record)

                    with patch.object(runtime._contract_store, 'save_extraction_attempt',
                                      side_effect=interrupted_repair):
                        with pytest.raises(ValueError, match='repair attempt interruption'):
                            runtime.resolve_requirement_clarification(failed_id, manual)
                    before_retry = list(phases)
                    draft = runtime.resolve_requirement_clarification(failed_id, manual)
                    assert phases == before_retry
                    assert draft['consistency']['consistent'] is True
                    assert runtime.resolve_requirement_clarification(failed_id, manual) == draft
                    first = runtime._contract_store.load_extraction_attempt(
                        draft['clarification_id'], 0)
                    assert first['inspection']['schema_passed'] is False
                    assert first['inspection']['base_schema_passed'] is True
                    assert first['inspection']['allowed']['reference_paths'] == [
                        '/structure/modules/cryptography/facts/0/fields/key']
                elif repair_mode in checkpoint_modes:
                    saved = runtime._contract_store.save_clarification
                    interrupted_link = {}
                    checkpoint_stage = {
                        'manual_lineage_interrupted': 'registry-lineage',
                        'manual_manifest_interrupted': 'source-manifest-2',
                        'manual_registry_interrupted': 'object-registry',
                        'manual_link_interrupted': 'registry-manual-revision-1',
                        'manual_commit_interrupted': 'committed'}[repair_mode]

                    def interrupted_checkpoint(who, stage, record):
                        child_stage = who not in {parent_id, failed_id}
                        hit = (who == failed_id and stage.endswith('-committed')
                               if repair_mode == 'manual_commit_interrupted' else
                               who == failed_id and stage == checkpoint_stage
                               if repair_mode == 'manual_link_interrupted' else
                               child_stage and stage == checkpoint_stage)
                        if hit:
                            if repair_mode == 'manual_link_interrupted':
                                interrupted_link['record'] = deepcopy(record)
                            raise OSError('fixture manual registry checkpoint interruption')
                        return saved(who, stage, record)

                    with patch.object(runtime._contract_store, 'save_clarification',
                                      side_effect=interrupted_checkpoint):
                        with pytest.raises((ValueError, OSError),
                                           match='checkpoint interruption'):
                            runtime.resolve_requirement_clarification(failed_id, manual)
                    if repair_mode == 'manual_link_interrupted':
                        orphan = runtime.get_requirement_clarification(
                            interrupted_link['record']['child_clarification_id'])
                        assert orphan['status'] == 'working_candidate'
                    before_retry = list(phases)
                    draft = runtime.resolve_requirement_clarification(failed_id, manual)
                    assert phases == (before_retry if repair_mode ==
                                      'manual_commit_interrupted' else
                                      before_retry + ['extract', 'screen'])
                    assert runtime.resolve_requirement_clarification(failed_id, manual) == draft
                else:
                    draft = runtime.resolve_requirement_clarification(failed_id, manual)
            else:
                if repair_mode == 'tampered_extraction':
                    with pytest.raises(ValueError, match='object_registry.binding') as caught:
                        runtime.resolve_requirement_clarification(parent_id, payload)
                    failed = runtime.get_requirement_clarification(caught.value.clarification_id)
                    assert failed['status'] == 'working_candidate'
                    assert failed['failure_stage'] == 'source_revision_extraction'
                    assert failed['revision_editor']['candidate']['structure']['objects'] != (
                        runtime._contract_store.load_clarification(
                            failed['clarification_id'], 'object-registry')['registry']['objects'])
                    assert phases == ['objects', 'extract']
                    return
                if repair_mode in {'provider_retry', 'provider_budget_exhausted'}:
                    with pytest.raises(ValueError, match='repair_provider_failed') as interrupted:
                        runtime.resolve_requirement_clarification(parent_id, payload)
                    child_id = interrupted.value.clarification_id
                    failed = runtime.get_requirement_clarification(child_id)
                    assert failed['registry_repair_history']['attempts'][0][
                        'repair_diagnostic']['code'] == 'provider.failed'
                    assert phases == ['objects', 'objects_repair']
                    retry = {'action': 'retry_registry_repair',
                        'request_sha256': canonical_sha256(
                            runtime._contract_store.load_clarification(
                                child_id, 'object-registry')['request']),
                        'parent_candidate_sha256': failed['registry_candidate_sha256'],
                        'confirm_model_calls': True}
                    if repair_mode == 'provider_budget_exhausted':
                        assert failed['registry_repair_history']['attempts'][0][
                            'repair_diagnostic']['next_action'] == 'manual_registry_revision'
                        with pytest.raises(ValueError, match='source_review.limit'):
                            runtime.resolve_requirement_clarification(child_id, retry)
                        assert phases == ['objects', 'objects_repair']
                        return
                    draft = runtime.resolve_requirement_clarification(child_id, retry)
                    assert runtime.resolve_requirement_clarification(child_id, retry) == draft
                elif repair_mode == 'repair_attempt_interrupted':
                    save = runtime._contract_store.save_clarification

                    def interrupted_repair(who, stage, record):
                        if who != parent_id and stage == 'object-registry-repair-1':
                            raise OSError('fixture child registry repair attempt interruption')
                        return save(who, stage, record)

                    with patch.object(runtime._contract_store, 'save_clarification',
                                      side_effect=interrupted_repair):
                        with pytest.raises(ValueError, match='repair attempt interruption') as interrupted:
                            runtime.resolve_requirement_clarification(parent_id, payload)
                    child_id = interrupted.value.clarification_id
                    assert phases == ['objects', 'objects_repair']
                    op = canonical_sha256([child_id, 'object_registry_repair', 1])[:24]
                    assert runtime._contract_store.load_clarification(
                        child_id, f'repair-op-{op}-generation-result')['raw_response']
                    draft = runtime.resolve_requirement_clarification(parent_id, payload)
                    assert runtime.resolve_requirement_clarification(parent_id, payload) == draft
                elif repair_mode == 'registry_preflight_interrupted':
                    with patch('sylph_tr.runtime.api.runtime_clarification.'
                               'constrained_extraction_schema',
                               side_effect=OSError('fixture child extraction preflight interruption')):
                        with pytest.raises(ValueError, match='preflight interruption') as interrupted:
                            runtime.resolve_requirement_clarification(parent_id, payload)
                    child_id = interrupted.value.clarification_id
                    assert phases == ['objects']
                    assert runtime._contract_store.load_clarification(
                        child_id, 'object-registry')['registry'] is not None
                    assert runtime._contract_store.load_clarification(
                        child_id, 'extraction-request') is None
                    working = runtime.get_requirement_clarification(child_id)
                    assert working['failure_stage'] == 'source_revision_extraction'
                    assert working['initial_extraction_recovery']['status'] == 'not_started'
                    assert working['initial_extraction_recovery']['next_action'] == (
                        'submit_source_revision')
                    assert working['initial_extraction_recovery'][
                        'parent_clarification_id'] == parent_id
                    loaded = runtime._contract_store.load_clarification

                    def changed_registry(who, stage):
                        record = loaded(who, stage)
                        if who == child_id and stage == 'object-registry':
                            record = deepcopy(record)
                            record['candidate_sha256'] = '0' * 64
                        return record

                    with patch.object(runtime._contract_store, 'load_clarification',
                                      side_effect=changed_registry), \
                         patch.object(runtime, '_call_generation_chat',
                                      side_effect=AssertionError('tampered child must not call model')):
                        with pytest.raises(ValueError, match='object_registry.binding'):
                            runtime.resolve_requirement_clarification(parent_id, payload)
                    draft = runtime.resolve_requirement_clarification(parent_id, payload)
                elif repair_mode == 'registry_attempt_interrupted':
                    save = runtime._contract_store.save_clarification

                    def interrupted_registry(who, stage, record):
                        if who != parent_id and stage == 'object-registry':
                            raise OSError('fixture multidocument registry attempt interruption')
                        return save(who, stage, record)

                    with patch.object(runtime._contract_store, 'save_clarification',
                                      side_effect=interrupted_registry):
                        with pytest.raises(ValueError, match='registry attempt interruption'):
                            runtime.resolve_requirement_clarification(parent_id, payload)
                    assert phases == ['objects']
                    draft = runtime.resolve_requirement_clarification(parent_id, payload)
                else:
                    draft = runtime.resolve_requirement_clarification(parent_id, payload)
        assert phases == (['objects', 'objects_repair', 'objects_repair', 'extract', 'screen']
                          if repair_mode == 'provider_retry' else
                          ['objects', 'objects_repair', 'extract', 'screen']
                          if repair_mode in {'automatic', 'repair_attempt_interrupted'} else
                          ['objects', 'objects_repair', 'extract', 'repair', 'screen']
                          if repair_mode == 'manual_content_attempt_interrupted' else
                          ['objects', 'objects_repair', 'extract', 'screen']
                          if repair_mode in (manual_modes - {
                              'manual_content_attempt_interrupted'})
                          else ['objects', 'extract', 'repair', 'screen']
                          if repair_mode in {'shape_null', 'objects_null'}
                          else ['objects', 'extract', 'screen'])
        assert draft['extraction']['initial_object_registry']['schema_version'] == (
            'sylph-tr.object-registry/2.0')
        assert draft['extraction']['object_registry']['source_version_sha256'] == (
            version['source_version_sha256'])
        assert draft['source_manifest'] == version
        assert draft['source_review']['handoff_ready'] is False
        if repair_mode in {'shape_null', 'objects_null'}:
            first = runtime._contract_store.load_extraction_attempt(
                draft['clarification_id'], 0)
            path = ('/structure' if repair_mode == 'shape_null'
                    else '/structure/objects')
            assert (first['candidate']['structure'] if repair_mode == 'shape_null'
                    else first['candidate']['structure']['objects']) is None
            assert any(row['path'] == path
                       for row in first['inspection']['diagnostics'])
            assert runtime._contract_store.load_extraction_attempt(
                draft['clarification_id'], 1)['candidate']['structure'] == (
                    registered_structure['value'])
        registry_record = runtime._contract_store.load_clarification(draft['clarification_id'],
            'object-registry')
        assert registry_record['raw_response'] is None if repair_mode in manual_modes else (
            registry_record['raw_response'] is not None)
        if repair_mode == 'automatic':
            repair = runtime._contract_store.load_clarification(draft['clarification_id'],
                'object-registry-repair-1')
            assert repair['context']['source_version_sha256'] == version['source_version_sha256']
            assert repair['receipt']['schema_version'] == 'sylph-tr.object-registry-repair-receipt/1.3'
            assert draft['extraction']['automatic_repair_count'] == 2
            assert runtime.get_requirement_clarification(parent_id)['automatic_repair_count'] == 2
        if repair_mode in {'manual', 'manual_interrupted',
                           'manual_raw_interrupted',
                           'manual_content_attempt_interrupted'}:
            assert draft['extraction']['authority'] == (
                'automatic_multidocument_repair'
                if repair_mode == 'manual_content_attempt_interrupted'
                else 'manual_registry_revision_child')
            assert draft['extraction']['automatic_repair_count'] == 2
    finally:
        runtime.close()


@pytest.mark.parametrize('source_kind', [
    'original_addendum', 'user_requirement', 'modeling_choice'])
def test_source_revision_reextracts_from_separate_document_and_is_idempotent(tmp_path, source_kind):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        parent = runtime.get_requirement_clarification(identity)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind=source_kind, text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        candidate, _ = _case(source_kind)
        candidate['source_version_sha256'] = version['source_version_sha256']
        payload = {'action': 'submit_source_revision', 'source_kind': source_kind,
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad),
            'document_id': 'user_req_1', 'text': 'The new design shall reject replay.',
            'reason': 'New design requirement from the user', 'confirm_model_calls': True}
        calls = []

        def model(**kwargs):
            calls.append(kwargs)
            body = json.loads(kwargs['messages'][1]['content'])
            if 'source_agreement_request' in body:
                query = body['source_agreement_request']
                assert query['source_version_sha256'] == version['source_version_sha256']
                return _completion(_response(query))
            assert kwargs['response_schema']['properties']['schema_version']['const'] == candidate['schema_version']
            assert body['source_version']['source_version_sha256'] == version['source_version_sha256']
            assert body['source_documents'][1]['source_kind'] == source_kind
            return _completion(candidate)

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.resolve_requirement_clarification(identity, payload)
            assert runtime.resolve_requirement_clarification(identity, payload) == draft
        assert len(calls) == 2
        tampered = deepcopy(draft)
        tampered['sections']['participants']['text'] = 'forged persisted section'
        tampered['draft_sha256'] = canonical_sha256({
            key: value for key, value in tampered.items() if key != 'draft_sha256'})
        load = runtime._contract_store.load_clarification

        def changed_child_draft(who, stage):
            if who == draft['clarification_id'] and stage == 'draft':
                return deepcopy(tampered)
            return load(who, stage)

        with patch.object(runtime._contract_store, 'load_clarification',
                          side_effect=changed_child_draft), \
             patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('tampered child must not call model')):
            with pytest.raises(ValueError, match='binding|changed'):
                runtime.get_requirement_clarification(draft['clarification_id'])
            with pytest.raises(ValueError, match='binding|changed'):
                runtime.resolve_requirement_clarification(identity, payload)
        assert draft['source_manifest'] == version
        assert draft['source_sha256'] == text_sha256(request['natural_language'])
        assert draft['structure']['objects'][0]['source']['document_id'] == 'user_req_1'
        assert draft['extraction']['parent_clarification_id'] == identity
        assert draft['extraction']['automatic_repair_count'] == 1
        assert draft['source_review']['handoff_ready'] is False
        assert draft['ready_to_resolve'] is False
        assert runtime.get_requirement_clarification(identity)['revision_editor']['candidate'] == bad
        assert runtime.get_requirement_clarification(identity)['source_revision_child_id'] == draft['clarification_id']
        source_operation = next(row for row in runtime.get_requirement_clarification(
            identity)['repair_operations'] if row['action'] == 'submit_source_revision')
        assert source_operation['status'] == 'committed'
        assert source_operation['child_clarification_id'] == draft['clarification_id']
        assert runtime.get_requirement_clarification(draft['clarification_id'])['source_manifest'] == version
        attempt = runtime._contract_store.load_extraction_attempt(draft['clarification_id'], 0)
        assert attempt['original_response'] is not None
        assert attempt['candidate_sha256'] == canonical_sha256(candidate)
        assert attempt['semantic_fidelity_passed'] is False
        assert parent['revision_editor']['candidate'] == bad

        confirmation = {'draft_sha256': draft['draft_sha256'], 'confirmed': True,
            'sections': {name: {'text': row['text'], 'retain_unknown': bool(row['question'])}
                         for name, row in draft['sections'].items()},
            'structure_review': {'decisions': [], 'supplements': []}}
        with pytest.raises(ValueError, match='source_review.required'):
            runtime.resolve_requirement_clarification(draft['clarification_id'], confirmation)
        review = runtime.resolve_requirement_clarification(draft['clarification_id'], {
            'action': 'review_source', 'review_sha256': draft['source_review']['review_sha256'],
            'source_assessment': 'reviewed', 'decisions': []})
        assert review['handoff_ready'] is True
        resolved = runtime.resolve_requirement_clarification(draft['clarification_id'], confirmation)
        bundle = validate_handoff(resolved['generation_input']['layer1_output'])
        assert {row['id'] for row in bundle['source_documents']} == {'original', 'user_req_1'}
        assert resolved['source_version_sha256'] == version['source_version_sha256']
        assert resolved['semantic_fidelity_passed'] is False

        stale = deepcopy(payload)
        stale['parent_source_version_sha256'] = 'f' * 64
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('stale must not call')):
            try:
                runtime.resolve_requirement_clarification(identity, stale)
            except ValueError as exc:
                assert 'binding' in str(exc)
            else:
                raise AssertionError('stale source version accepted')
    finally:
        runtime.close()


def test_source_revision_pending_parent_link_exposes_child_and_resumes_after_restart(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        root = create_source_version(request['natural_language'])
        version = append_source_document(root, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': root['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad),
            'document_id': 'user_req_1', 'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        store = runtime._contract_store
        original_save = store.save_clarification

        def interrupt_link(who, stage, record):
            if who == identity and stage == 'source-revision-1':
                raise OSError('fixture source parent link interruption')
            return original_save(who, stage, record)

        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('pre-call interruption must not call')):
            with patch.object(store, 'save_clarification', side_effect=interrupt_link):
                with pytest.raises(OSError, match='parent link interruption'):
                    runtime.resolve_requirement_clarification(identity, payload)
        operation = next(row for row in runtime.get_requirement_clarification(
            identity)['repair_operations'] if row['action'] == 'submit_source_revision')
        assert operation['status'] == 'pending'
        child_id = operation['child_clarification_id']
        assert child_id
        assert store.load_clarification(child_id, 'source-manifest-2') == version
    finally:
        runtime.close()

    resumed = _runtime(tmp_path); resumed.deepseek_api_key = 'test-only'
    try:
        calls = []

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            calls.append('screen' if 'source_agreement_request' in body else 'extract')
            return _completion(_response(body['source_agreement_request'])
                if 'source_agreement_request' in body else candidate)

        with patch.object(resumed, '_call_generation_chat', side_effect=model):
            draft = resumed.resolve_requirement_clarification(identity, payload)
        assert draft['clarification_id'] == child_id
        assert calls == ['extract', 'screen']
        operation = next(row for row in resumed.get_requirement_clarification(
            identity)['repair_operations'] if row['action'] == 'submit_source_revision')
        assert operation['status'] == 'committed'
        assert operation['child_clarification_id'] == child_id
        original_load = resumed._contract_store.load_clarification

        def altered_commit(who, stage):
            record = original_load(who, stage)
            if (who == identity and stage ==
                    f"repair-op-{operation['operation_id']}-committed"):
                record = deepcopy(record)
                record['child_clarification_id'] = 'f' * 24
            return record

        with patch.object(resumed._contract_store, 'load_clarification',
                          side_effect=altered_commit):
            with pytest.raises(ValueError, match='child identity changed'):
                resumed.get_requirement_clarification(identity)
    finally:
        resumed.close()


def test_wrong_document_citation_preserves_failed_child_and_supplement_segments(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        candidate['structure']['objects'][0]['source']['document_id'] = 'original'
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad),
            'document_id': 'user_req_1', 'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(candidate)) as model:
            with pytest.raises(ValueError, match='document') as caught:
                runtime.resolve_requirement_clarification(identity, payload)
            child_id = caught.value.clarification_id
            child = runtime.get_requirement_clarification(child_id)
            assert child['status'] == 'working_candidate'
            assert child['revision_editor']['candidate'] == candidate
            assert child['inspection']['diagnostics'][0]['path'] == (
                '/structure/objects/0/source/citation_ids/0')
            assert child['inspection']['diagnostics'][0]['code'] == 'extraction.citation.document'
            assert any(row['document_id'] == 'user_req_1'
                       for row in child['revision_editor']['source_segments'])
            assert child['source_manifest'] == version
            assert runtime.resolve_requirement_clarification(identity, payload) == child
            assert model.call_count == 1
            assert runtime._contract_store.load_clarification(child_id, 'draft') is None
            assert runtime._contract_store.load_extraction_attempt(child_id, 0)['original_response'] is not None
    finally:
        runtime.close()


@pytest.mark.parametrize('interrupt_attempt', [False, True])
def test_multidocument_malformed_question_is_queryable_with_source_bound_path(
        tmp_path, interrupt_attempt):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        candidate['sections']['participants']['question'] = None
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad),
            'document_id': 'user_req_1', 'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        store = runtime._contract_store
        save_attempt = store.save_extraction_attempt

        def interrupted_save(who, round_index, record):
            if interrupt_attempt and who != identity and round_index == 0:
                raise OSError('fixture first attempt write interruption')
            return save_attempt(who, round_index, record)

        def model_response(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'repair_context' in body:
                context = body['repair_context']
                assert context['allowed_question_paths'] == [
                    '/sections/participants/question']
                return _completion({'schema_version':
                    'sylph-tr.layer1-multidocument-shape-repair-patch/1.1',
                    'context_sha256': context['context_sha256'],
                    'decision': 'information_needed', 'edits': [],
                    'reason': 'Fixture declines to infer the source question'})
            return _completion(candidate)

        with patch.object(runtime, '_call_generation_chat',
                          side_effect=model_response) as model:
            with patch.object(store, 'save_extraction_attempt',
                              side_effect=interrupted_save):
                with pytest.raises(ValueError) as failure:
                    runtime.resolve_requirement_clarification(identity, payload)
            child_id = failure.value.clarification_id
            if interrupt_attempt:
                assert store.load_clarification(child_id, 'extraction-raw') is not None
                assert store.load_extraction_attempt(child_id, 0) is None
                runtime.resolve_requirement_clarification(identity, payload)
            child = runtime.get_requirement_clarification(child_id)
            assert child['status'] == 'working_candidate'
            assert child['revision_editor']['candidate'] == candidate
            assert child['inspection']['diagnostics'], child['inspection']
            assert '/sections/participants/question' in [row['path'] for row in
                child['inspection']['diagnostics']], child['inspection']['diagnostics'][:3]
            diagnostic = next(row for row in child['inspection']['diagnostics']
                if row['path'] == '/sections/participants/question')
            assert diagnostic['code'] == 'schema.type'
            assert diagnostic['source_segment_ids']
            assert diagnostic['repairable'] is True
            assert diagnostic['resolution'] == 'bounded_shape_repair'
            assert runtime._contract_store.load_extraction_attempt(child_id, 0)[
                'original_response'] is not None
            retried = runtime.resolve_requirement_clarification(identity, payload)
            if interrupt_attempt:
                # The same authorized parent retry restores the first attempt
                # and then starts the previously unreserved bounded repair.
                assert retried['status'] == 'working_candidate'
                assert retried['failure_stage'] == 'automatic_repair'
                assert runtime._contract_store.load_extraction_attempt(child_id, 1)[
                    'error'].startswith('layer1.multidocument_repair.information_needed')
            else:
                assert retried == child
            assert model.call_count == 2
    finally:
        runtime.close()


@pytest.mark.parametrize('interrupted_stage', ['draft-prepared', 'draft'])
def test_multidocument_child_draft_write_resumes_without_model_recall(tmp_path, interrupted_stage):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad),
            'document_id': 'user_req_1', 'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        calls = []

        def model(**kwargs):
            calls.append(kwargs)
            body = json.loads(kwargs['messages'][1]['content'])
            if 'source_agreement_request' in body:
                return _completion(_response(body['source_agreement_request']))
            return _completion(candidate)

        save = runtime._contract_store.save_clarification

        def interrupted(who, stage, record):
            if who != identity and stage == interrupted_stage:
                raise OSError('fixture child draft interruption')
            return save(who, stage, record)

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with patch.object(runtime._contract_store, 'save_clarification', side_effect=interrupted):
                with pytest.raises(ValueError, match='child draft interruption'):
                    runtime.resolve_requirement_clarification(identity, payload)
            before = len(calls)
            draft = runtime.resolve_requirement_clarification(identity, payload)
        assert len(calls) == before == 2
        assert draft['source_manifest'] == version
        assert runtime.get_requirement_clarification(identity)['source_revision_child_id'] == draft['clarification_id']
    finally:
        runtime.close()


def test_multidocument_raw_and_screen_result_without_attempt_recover_draft(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad), 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        calls = []

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'source_agreement_request' in body:
                calls.append('screen')
                return _completion(_response(body['source_agreement_request']))
            calls.append('extract')
            return _completion(candidate)

        save_attempt = runtime._contract_store.save_extraction_attempt

        def interrupted(who, round_index, record):
            if who != identity and round_index == 0:
                raise OSError('fixture attempt interruption')
            return save_attempt(who, round_index, record)

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with patch.object(runtime._contract_store, 'save_extraction_attempt',
                              side_effect=interrupted):
                with pytest.raises(ValueError, match='attempt interruption') as caught:
                    runtime.resolve_requirement_clarification(identity, payload)
            child_id = caught.value.clarification_id
            assert runtime._contract_store.load_clarification(child_id, 'extraction-raw') is not None
            assert runtime._contract_store.load_clarification(child_id, 'source-screen-result') is not None
            assert runtime._contract_store.load_extraction_attempt(child_id, 0) is None
            load = runtime._contract_store.load_clarification

            def stale_schema(who, stage):
                record = load(who, stage)
                if who == child_id and stage == 'extraction-raw':
                    record['extraction_schema_sha256'] = 'f' * 64
                return record

            with patch.object(runtime._contract_store, 'load_clarification',
                              side_effect=stale_schema):
                with pytest.raises(ValueError, match='saved raw response changed'):
                    runtime.resolve_requirement_clarification(identity, payload)
            def stale_screen(who, stage):
                record = load(who, stage)
                if who == child_id and stage == 'source-screen-result':
                    record['raw_response_sha256'] = 'f' * 64
                return record

            with patch.object(runtime._contract_store, 'load_clarification',
                              side_effect=stale_screen):
                with pytest.raises(ValueError, match='saved screening result hash changed'):
                    runtime.resolve_requirement_clarification(identity, payload)
            assert calls == ['extract', 'screen']
            runtime.close()
            runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
            with patch.object(runtime, '_call_generation_chat',
                              side_effect=AssertionError('recovery must not call provider')):
                recovered = runtime.resolve_requirement_clarification(identity, payload)
            assert calls == ['extract', 'screen']
        assert recovered['clarification_id'] == child_id
        assert recovered['source_manifest'] == version
        assert recovered['source_review']['handoff_ready'] is False
    finally:
        runtime.close()


@pytest.mark.parametrize('source_kind', [
    'original_addendum', 'user_requirement', 'modeling_choice'])
def test_multidocument_first_result_survives_raw_record_interruption(
        tmp_path, source_kind):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    restarted = None
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind=source_kind, text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        candidate, _ = _case(source_kind)
        candidate['source_version_sha256'] = version['source_version_sha256']
        payload = {'action': 'submit_source_revision', 'source_kind': source_kind,
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad), 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        calls = []

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'source_agreement_request' in body:
                calls.append('screen')
                return _completion(_response(body['source_agreement_request']))
            calls.append('extract')
            return _completion(candidate)

        store = runtime._contract_store
        save = store.save_clarification

        def interrupt_raw(who, stage, record):
            if who != identity and stage == 'extraction-raw':
                raise OSError('injected multidocument raw write failure')
            return save(who, stage, record)

        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_raw):
            with pytest.raises(ValueError, match='multidocument raw write failure') as failure:
                runtime.resolve_requirement_clarification(identity, payload)
        child_id = failure.value.clarification_id
        assert calls == ['extract']
        assert store.load_clarification(child_id, 'extraction-raw') is None
        assert store.load_clarification(child_id, 'extraction-result') is not None
        working = runtime.get_requirement_clarification(child_id)
        assert working['status'] == 'working_candidate'
        assert working['failure_stage'] == 'source_revision_extraction'
        assert working['source_manifest'] == version
        assert any(row['document_id'] == 'user_req_1' for row in
                   working['revision_editor']['source_segments'])

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        from sylph_tr.runtime.api import runtime_clarification as api
        original_schema = api.multidocument_extraction_schema

        def changed_schema(*args, **kwargs):
            return {**original_schema(*args, **kwargs), 'x-test-schema-change': True}

        with patch.object(api, 'multidocument_extraction_schema',
                          side_effect=changed_schema), \
             patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('stale schema must not call model')):
            with pytest.raises(ValueError, match='extraction.binding'):
                restarted.resolve_requirement_clarification(identity, payload)
        assert calls == ['extract']
        with patch.object(restarted, '_call_generation_chat', side_effect=model):
            recovered = restarted.resolve_requirement_clarification(identity, payload)
        assert calls == ['extract', 'screen']
        assert recovered['clarification_id'] == child_id
        assert recovered['source_manifest'] == version
        assert store.load_extraction_attempt(child_id, 0) is not None
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


def test_multidocument_unknown_first_result_does_not_repeat_model_call(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    restarted = None
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad), 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        calls = []
        store = runtime._contract_store
        save = store.save_clarification

        def model(**kwargs):
            calls.append(kwargs)
            return _completion(candidate)

        def interrupt_result(who, stage, record):
            if who != identity and stage == 'extraction-result':
                raise OSError('injected multidocument result write failure')
            return save(who, stage, record)

        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_result):
            with pytest.raises(ValueError, match='multidocument result write failure') as failure:
                runtime.resolve_requirement_clarification(identity, payload)
        child_id = failure.value.clarification_id
        assert len(calls) == 1
        assert store.load_clarification(child_id, 'extraction-request') is not None
        assert store.load_clarification(child_id, 'extraction-result') is None
        assert store.load_clarification(child_id, 'extraction-raw') is None
        current = runtime.get_requirement_clarification(child_id)
        assert current['initial_extraction_recovery']['status'] == 'result_unknown'
        assert current['initial_extraction_recovery']['next_action'] is None

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate multidocument extraction')):
            still_working = restarted.resolve_requirement_clarification(identity, payload)
        assert still_working['clarification_id'] == child_id
        assert still_working['status'] == 'working_candidate'
        assert len(calls) == 1
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


def test_multidocument_provider_error_recovers_missing_first_attempt(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    restarted = None
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad), 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        store = runtime._contract_store
        save_attempt = store.save_extraction_attempt
        calls = []

        def unavailable(**kwargs):
            calls.append(kwargs)
            raise RuntimeError('simulated multidocument provider failure')

        def interrupt_attempt(who, round_index, record):
            if who != identity and round_index == 0:
                raise OSError('injected provider failure attempt interruption')
            return save_attempt(who, round_index, record)

        with patch.object(runtime, '_call_generation_chat', side_effect=unavailable), \
             patch.object(store, 'save_extraction_attempt', side_effect=interrupt_attempt):
            with pytest.raises(ValueError, match='attempt interruption') as failure:
                runtime.resolve_requirement_clarification(identity, payload)
        child_id = failure.value.clarification_id
        assert len(calls) == 1
        assert store.load_clarification(child_id, 'extraction-result')['error'] == (
            'simulated multidocument provider failure')
        assert store.load_clarification(child_id, 'extraction-raw')['original_response'] is None
        assert store.load_extraction_attempt(child_id, 0) is None

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate failed call')):
            current = restarted.resolve_requirement_clarification(identity, payload)
        assert current['clarification_id'] == child_id
        assert current['status'] == 'working_candidate'
        assert current['failure_stage'] == 'source_revision_extraction'
        assert current['extraction_call_diagnostic']['code'] == 'provider.failed'
        assert current['extraction_call_diagnostic']['phase'] == 'initial_extraction'
        assert store.load_extraction_attempt(child_id, 0)['error'] == (
            'simulated multidocument provider failure')
        assert len(calls) == 1
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


@pytest.mark.parametrize('interrupted_stage', ['source-screen-request', 'source-screen-result'])
def test_multidocument_screen_checkpoint_interruption_keeps_candidate_for_explicit_retry(
        tmp_path, interrupted_stage):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        candidate, _ = _case()
        candidate['source_version_sha256'] = version['source_version_sha256']
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad), 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        calls = []

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'source_agreement_request' in body:
                calls.append('screen')
                return _completion(_response(body['source_agreement_request']))
            calls.append('extract')
            return _completion(candidate)

        save = runtime._contract_store.save_clarification

        def interrupted(who, stage, record):
            if who != identity and stage == interrupted_stage:
                raise OSError('fixture screen checkpoint interruption')
            return save(who, stage, record)

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with patch.object(runtime._contract_store, 'save_clarification',
                              side_effect=interrupted):
                with pytest.raises(ValueError, match='screen checkpoint interruption') as caught:
                    runtime.resolve_requirement_clarification(identity, payload)
            child_id = caught.value.clarification_id
            assert (runtime._contract_store.load_clarification(child_id, 'source-screen-request')
                    is not None) == (interrupted_stage == 'source-screen-result')
            assert runtime._contract_store.load_clarification(child_id, 'source-screen-result') is None
            pending = runtime.resolve_requirement_clarification(identity, payload)
            assert pending['status'] == 'working_candidate'
            assert pending['revision_editor']['candidate'] == candidate
            assert calls == (['extract', 'screen'] if interrupted_stage == 'source-screen-result'
                             else ['extract'])
            recovered = runtime.resolve_requirement_clarification(child_id, {
                'action': 'retry_screen',
                'parent_candidate_sha256': canonical_sha256(candidate),
                'confirm_model_calls': True})
        assert calls == (['extract', 'screen', 'screen']
                         if interrupted_stage == 'source-screen-result'
                         else ['extract', 'screen'])
        assert recovered['source_manifest'] == version
    finally:
        runtime.close()


@pytest.mark.parametrize('response_mode', ['invalid_json', 'no_response'])
def test_multidocument_initial_screen_saves_machine_response_diagnostic(
        tmp_path, response_mode):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        candidate, _ = _case(); candidate['source_version_sha256'] = version['source_version_sha256']
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad), 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'source_agreement_request' in body:
                if response_mode == 'no_response':
                    raise RuntimeError('fixture multidocument screen outage')
                response = _completion(_response(body['source_agreement_request']))
                response['choices'][0]['message']['content'] = '{invalid-json'
                return response
            return _completion(candidate)

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='agreement.failed') as caught:
                runtime.resolve_requirement_clarification(identity, payload)
        child_id = caught.value.clarification_id
        saved = runtime._contract_store.load_clarification(child_id, 'source-screen-result')
        field = ('screen_call_diagnostic' if response_mode == 'no_response'
                 else 'screen_response_diagnostic')
        diagnostic = saved[field]
        assert diagnostic['code'] == ('layer1.source_screen.no_response'
            if response_mode == 'no_response' else 'layer1.source_screen.response_json')
        assert diagnostic['raw_response_sha256'] == saved['raw_response_sha256']
        working = runtime.get_requirement_clarification(child_id)
        assert working['source_screen_' + ('call' if response_mode == 'no_response'
            else 'response') + '_diagnostic'] == diagnostic
        assert working['source_manifest'] == version
        assert working['status'] == 'working_candidate'
        load = runtime._contract_store.load_clarification

        def stale_diagnostic(who, stage):
            result = load(who, stage)
            if who == child_id and stage == 'source-screen-result':
                result = deepcopy(result)
                result[field]['raw_response_sha256'] = '0' * 64
            return result

        with patch.object(runtime._contract_store, 'load_clarification',
                          side_effect=stale_diagnostic):
            with pytest.raises(ValueError, match='diagnostic changed'):
                runtime.get_requirement_clarification(child_id)
    finally:
        runtime.close()


@pytest.mark.parametrize('retry_invalid_json', [False, True])
def test_multidocument_screen_failure_recovers_without_reextracting(tmp_path, retry_invalid_json):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        candidate, _ = _case(); candidate['source_version_sha256'] = version['source_version_sha256']
        payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad), 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        calls = []

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'source_agreement_request' in body:
                calls.append('screen')
                if calls.count('screen') == 1:
                    raise RuntimeError('fixture transient screen failure')
                if retry_invalid_json:
                    response = _completion(_response(body['source_agreement_request']))
                    response['choices'][0]['message']['content'] = '{"findings":'
                    return response
                return _completion(_response(body['source_agreement_request']))
            calls.append('extract')
            return _completion(candidate)

        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='agreement.failed') as caught:
                runtime.resolve_requirement_clarification(identity, payload)
            child_id = caught.value.clarification_id
            failed = runtime.get_requirement_clarification(child_id)
            assert failed['revision_editor']['candidate'] == candidate
            retry_payload = {
                'action': 'retry_screen',
                'parent_candidate_sha256': canonical_sha256(candidate),
                'confirm_model_calls': True}
            if retry_invalid_json:
                with pytest.raises(ValueError, match='screen.failed'):
                    runtime.resolve_requirement_clarification(child_id, retry_payload)
                operation = next(row for row in runtime.get_requirement_clarification(
                    child_id)['repair_operations'] if row['action'] == 'retry_screen')
                screen = runtime._contract_store.load_clarification(child_id,
                    f"repair-op-{operation['operation_id']}-screen-1-result")
                diagnostic = screen['screen_response_diagnostic']
                assert diagnostic['code'] == 'layer1.source_screen.response_json'
                assert diagnostic['raw_response_sha256'] == canonical_sha256(screen['raw_response'])
                assert operation['screen_response_diagnostics'][0]['diagnostic'] == diagnostic
            else:
                recovered = runtime.resolve_requirement_clarification(child_id, retry_payload)
        assert calls == ['extract', 'screen', 'screen']
        if retry_invalid_json:
            assert runtime._contract_store.load_clarification(child_id, 'draft') is None
            return
        assert recovered['source_manifest'] == version
        assert recovered['source_review']['handoff_ready'] is False
        assert runtime.get_requirement_clarification(recovered['clarification_id'])['source_manifest'] == version
        assert runtime.get_requirement_clarification(child_id)['screen_recovery_child_id'] == recovered['clarification_id']
    finally:
        runtime.close()


@pytest.mark.parametrize('screen_failure', [
    False, True, 'invalid_json', 'twice', 'ready_after_retry',
    'second_result_interrupt', 'concurrent_retry'])
def test_multidocument_failed_candidate_accepts_cited_manual_revision(tmp_path, screen_failure):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        original_version = create_source_version(request['natural_language'])
        version = append_source_document(original_version, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        corrected, _ = _case(); corrected['source_version_sha256'] = version['source_version_sha256']
        wrong = deepcopy(corrected)
        wrong['structure']['objects'][0]['source']['document_id'] = 'original'
        source_payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': original_version['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad), 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(wrong)):
            with pytest.raises(ValueError, match='document') as caught:
                runtime.resolve_requirement_clarification(identity, source_payload)
        failed_id = caught.value.clarification_id
        object_id = corrected['structure']['objects'][0]['id']
        manual = {'action': 'submit_revision', 'parent_draft_sha256': None,
            'parent_candidate_sha256': canonical_sha256(wrong),
            'parent_review_sha256': None, 'candidate': corrected,
            'confirm_model_calls': True, 'change_evidence': [{
                'kind': 'object', 'id': object_id,
                'source_segment_ids': ['user_req_1__source_0001'],
                'reason': 'Correct the document ID from the cited user requirement'}]}

        invalid = deepcopy(manual)
        invalid['change_evidence'][0]['source_segment_ids'] = ['original__source_0001']
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('invalid evidence must not call')):
            with pytest.raises(ValueError, match='manual.source'):
                runtime.resolve_requirement_clarification(failed_id, invalid)
        rejected = runtime.get_requirement_clarification(failed_id)['manual_revision_attempt']
        assert rejected['candidate'] == corrected
        assert rejected['change_evidence'] == invalid['change_evidence']
        assert rejected['status'] == 'failed'

        def screen(**kwargs):
            if screen_failure == 'invalid_json':
                response = _completion(_response(json.loads(kwargs['messages'][1][
                    'content'])['source_agreement_request']))
                response['choices'][0]['message']['content'] = '{"findings":'
                return response
            if screen_failure:
                raise RuntimeError('fixture manual screen unavailable')
            query = json.loads(kwargs['messages'][1]['content'])['source_agreement_request']
            return _completion(_response(query))

        with patch.object(runtime, '_call_generation_chat', side_effect=screen) as model:
            if screen_failure:
                with pytest.raises(ValueError, match='manual.screen'):
                    runtime.resolve_requirement_clarification(failed_id, manual)
                current = runtime.get_requirement_clarification(failed_id)
                assert current['manual_revision_attempt']['candidate'] == corrected
                assert current['manual_revision_attempt']['change_evidence'] == manual['change_evidence']
                assert current['manual_revision_attempt']['error']
                operation = next(row for row in current['repair_operations']
                                 if row['action'] == 'submit_revision'
                                 and row['status'] == 'failed'
                                 and runtime._contract_store.load_clarification(
                                     failed_id, 'repair-op-' + row['operation_id'] +
                                     '-screen-1-result') is not None)
                if screen_failure == 'invalid_json':
                    assert operation['screen_call_diagnostics'] == []
                    record = runtime._contract_store.load_clarification(
                        failed_id, 'repair-op-' + operation['operation_id'] + '-screen-1-result')
                    diagnostic = record['screen_response_diagnostic']
                    assert diagnostic['code'] == 'layer1.source_screen.response_json'
                    assert diagnostic['raw_response_sha256'] == canonical_sha256(record['raw_response'])
                    assert operation['screen_response_diagnostics'][0]['diagnostic'] == diagnostic
                else:
                    assert operation['screen_response_diagnostics'] == []
                    assert operation['screen_call_diagnostics'][0]['diagnostic'][
                        'code'] == 'layer1.source_screen.no_response'
                    record = runtime._contract_store.load_clarification(
                        failed_id, 'repair-op-' + operation['operation_id'] + '-screen-1-result')
                    assert record['screen_call_diagnostic'] == operation[
                        'screen_call_diagnostics'][0]['diagnostic']
            else:
                child = runtime.resolve_requirement_clarification(failed_id, manual)
                assert runtime.resolve_requirement_clarification(failed_id, manual) == child
        assert model.call_count == 1
        if screen_failure:
            assert runtime._contract_store.load_clarification(failed_id, 'draft') is None
            store = runtime._contract_store
            load = store.load_clarification
            first_screen_stage = 'repair-op-' + operation['operation_id'] + '-screen-1-result'
            def altered_first_screen(who, stage):
                saved = load(who, stage)
                if who == failed_id and stage == first_screen_stage:
                    saved = deepcopy(saved)
                    saved['candidate_sha256'] = '0' * 64
                return saved
            with patch.object(store, 'load_clarification', side_effect=altered_first_screen), \
                    patch.object(runtime, '_call_generation_chat',
                                 side_effect=AssertionError('tampered screen caused a model call')):
                with pytest.raises(ValueError, match='binding'):
                    runtime.get_requirement_clarification(failed_id)
                with pytest.raises(ValueError, match='binding'):
                    runtime.resolve_requirement_clarification(failed_id, manual)
            if screen_failure == 'concurrent_retry':
                entered = Event(); release = Event(); calls = []
                second_runtime = _runtime(tmp_path); second_runtime.deepseek_api_key = 'test-only'
                def delayed_screen(**kwargs):
                    calls.append(kwargs)
                    entered.set()
                    if not release.wait(20):
                        raise TimeoutError('fixture concurrent screen not released')
                    query = json.loads(kwargs['messages'][1]['content'])['source_agreement_request']
                    return _completion(_response(query))
                try:
                    with patch.object(runtime, '_call_generation_chat', side_effect=delayed_screen), \
                            patch.object(second_runtime, '_call_generation_chat',
                                         side_effect=delayed_screen):
                        with ThreadPoolExecutor(max_workers=2) as pool:
                            first = pool.submit(runtime.resolve_requirement_clarification,
                                                failed_id, manual)
                            assert entered.wait(20)
                            second = pool.submit(second_runtime.resolve_requirement_clarification,
                                                 failed_id, manual)
                            try:
                                with pytest.raises(ValueError, match='concurrent|uncertain'):
                                    second.result(timeout=15)
                            finally:
                                release.set()
                            child = first.result(timeout=30)
                    assert len(calls) == 1
                    assert child['source_review']['handoff_ready'] is False
                    assert second_runtime.resolve_requirement_clarification(failed_id, manual) == child
                finally:
                    release.set()
                    second_runtime.close()
                return
            def recovered_screen(**kwargs):
                if screen_failure == 'twice':
                    raise RuntimeError('fixture second manual screen unavailable')
                query = json.loads(kwargs['messages'][1]['content'])['source_agreement_request']
                return _completion(_response(query))
            with patch.object(runtime, '_call_generation_chat', side_effect=recovered_screen) as retry_model:
                if screen_failure == 'twice':
                    with pytest.raises(ValueError, match='manual.screen'):
                        runtime.resolve_requirement_clarification(failed_id, manual)
                elif screen_failure == 'ready_after_retry':
                    save = store.save_clarification
                    def interrupted_ready(who, stage, record):
                        if who == failed_id and stage.endswith('-ready'):
                            raise OSError('fixture manual ready interrupted')
                        return save(who, stage, record)
                    with patch.object(store, 'save_clarification', side_effect=interrupted_ready):
                        with pytest.raises(OSError, match='manual ready interrupted'):
                            runtime.resolve_requirement_clarification(failed_id, manual)
                elif screen_failure == 'second_result_interrupt':
                    save = store.save_clarification
                    def interrupted_result(who, stage, record):
                        if who == failed_id and stage.endswith('-screen-2-result'):
                            raise OSError('fixture second screen result interrupted')
                        return save(who, stage, record)
                    with patch.object(store, 'save_clarification', side_effect=interrupted_result):
                        with pytest.raises(OSError, match='second screen result interrupted'):
                            runtime.resolve_requirement_clarification(failed_id, manual)
                else:
                    child = runtime.resolve_requirement_clarification(failed_id, manual)
                    assert runtime.resolve_requirement_clarification(failed_id, manual) == child
            assert retry_model.call_count == 1
            if screen_failure == 'twice':
                current = runtime.get_requirement_clarification(failed_id)
                operation = next(row for row in current['repair_operations']
                                 if row['action'] == 'submit_revision' and row['status'] == 'failed'
                                 and store.load_clarification(failed_id,
                                     'repair-op-' + row['operation_id'] + '-screen-2-result') is not None)
                assert operation['error'] == 'fixture second manual screen unavailable'
                assert current['manual_revision_attempt']['error'] == operation['error']
                second_stage = 'repair-op-' + operation['operation_id'] + '-screen-2-result'
                load = store.load_clarification
                def malformed_second(who, stage):
                    return [] if who == failed_id and stage == second_stage else load(who, stage)
                with patch.object(store, 'load_clarification', side_effect=malformed_second), \
                        patch.object(runtime, '_call_generation_chat',
                                     side_effect=AssertionError('malformed screen called model')):
                    with pytest.raises(ValueError, match='binding'):
                        runtime.resolve_requirement_clarification(failed_id, manual)
                with patch.object(runtime, '_call_generation_chat',
                                  side_effect=AssertionError('third screen call')):
                    with pytest.raises(ValueError, match='screen.limit'):
                        runtime.resolve_requirement_clarification(failed_id, manual)
                return
            if screen_failure == 'second_result_interrupt':
                assert store.load_clarification(failed_id,
                    'repair-op-' + operation['operation_id'] + '-screen-2-request') is not None
                assert store.load_clarification(failed_id,
                    'repair-op-' + operation['operation_id'] + '-screen-2-result') is None
                current = runtime.get_requirement_clarification(failed_id)
                pending = next(row for row in current['repair_operations']
                               if row['operation_id'] == operation['operation_id'])
                assert pending['screen_result_uncertain'] is True
                with patch.object(runtime, '_call_generation_chat',
                                  side_effect=AssertionError('uncertain result caused a third call')):
                    with pytest.raises(ValueError, match='manual.uncertain'):
                        runtime.resolve_requirement_clarification(failed_id, manual)
                return
            if screen_failure == 'ready_after_retry':
                pending = next(row for row in runtime.get_requirement_clarification(
                    failed_id)['repair_operations'] if row['operation_id'] == operation['operation_id'])
                assert pending['status'] == 'awaiting_commit'
                assert pending['error'] is None
                assert pending['screen_result_uncertain'] is False
                restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
                try:
                    with patch.object(restarted, '_call_generation_chat',
                                      side_effect=AssertionError('saved second screen called again')):
                        child = restarted.resolve_requirement_clarification(failed_id, manual)
                        assert restarted.resolve_requirement_clarification(failed_id, manual) == child
                finally:
                    restarted.close()
            operation = next(row for row in runtime.get_requirement_clarification(failed_id)[
                'repair_operations'] if row['action'] == 'submit_revision' and row['status'] == 'committed')
            assert runtime._contract_store.load_clarification(failed_id,
                'repair-op-' + operation['operation_id'] + '-screen-2-result')['error'] is None
            assert operation['error'] is None
            assert runtime.get_requirement_clarification(failed_id)[
                'manual_revision_attempt']['error'] is None
        assert child['extraction']['authority'] == 'manual_revision'
        assert child['source_manifest'] == version
        assert child['source_review']['handoff_ready'] is False
        assert runtime.get_requirement_clarification(failed_id)['manual_revision_child_id'] == child['clarification_id']
        assert runtime.get_requirement_clarification(failed_id)['revision_editor']['candidate'] == wrong
        operation = next(row for row in runtime.get_requirement_clarification(failed_id)['repair_operations']
                         if row['action'] == 'submit_revision' and row['status'] == 'committed')
        assert 'layer1-manual-' + operation['operation_id'] in runtime.get_requirement_clarification(
            failed_id)['provider_call_accounting']['workflow_ids']
    finally:
        runtime.close()


def test_multidocument_coverage_review_binds_following_manual_revision(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        root = create_source_version(request['natural_language'])
        version = append_source_document(root, document_id='user_req_1',
            source_kind='user_requirement', text='The new design shall reject replay.',
            parent_candidate_sha256=canonical_sha256(bad))
        corrected, _ = _case(); corrected['source_version_sha256'] = version['source_version_sha256']
        wrong = deepcopy(corrected)
        statement = wrong['structure']['statements'][0]
        statement['fact_ids'] = []
        source_payload = {'action': 'submit_source_revision', 'source_kind': 'user_requirement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_source_version_sha256': root['source_version_sha256'],
            'parent_candidate_sha256': canonical_sha256(bad), 'document_id': 'user_req_1',
            'text': 'The new design shall reject replay.',
            'reason': 'New design requirement', 'confirm_model_calls': True}
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(wrong)):
            with pytest.raises(ValueError) as failure:
                runtime.resolve_requirement_clarification(identity, source_payload)
        failed_id = failure.value.clarification_id
        review_payload = {'action': 'review_working_statement',
            'parent_candidate_sha256': canonical_sha256(wrong),
            'parent_review_sha256': None,
            'source_version_sha256': version['source_version_sha256'],
            'document_id': statement['source']['document_id'],
            'statement_id': statement['id'], 'decision': 'needs_new_fact',
            'target_fact_id': None,
            'source_segment_ids': statement['source']['citation_ids'],
            'reason': 'This statement needs its cited fact mapping.'}
        review = runtime.resolve_requirement_clarification(failed_id, review_payload)
        assert review['schema_version'] == 'sylph-tr.layer1-working-review/1.1'
        assert runtime.resolve_requirement_clarification(failed_id, review_payload) == review
        latest_review = runtime.resolve_requirement_clarification(failed_id, {
            **review_payload, 'parent_review_sha256': review['review_sha256'],
            'decision': 'insufficient_source',
            'reason': 'The source needs a closer reviewer reading.'})
        assert latest_review['revision'] == 2
        assert runtime.get_requirement_clarification(failed_id)[
            'working_statement_review_current'] == latest_review
        manual = {'action': 'submit_revision', 'parent_draft_sha256': None,
            'parent_candidate_sha256': canonical_sha256(wrong),
            'parent_review_sha256': None, 'candidate': corrected,
            'confirm_model_calls': True, 'change_evidence': [{
                'kind': 'statement', 'id': statement['id'],
                'source_segment_ids': statement['source']['citation_ids'],
                'reason': 'Restore the fact mapping supported by the cited document'}]}
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('stale review must not call')):
            with pytest.raises(ValueError, match='working_review.binding'):
                runtime.resolve_requirement_clarification(failed_id, manual)
            with pytest.raises(ValueError, match='working_review.binding'):
                runtime.resolve_requirement_clarification(failed_id, {
                    **manual, 'parent_working_review_sha256': review['review_sha256']})
        def screen(**kwargs):
            query = json.loads(kwargs['messages'][1]['content'])['source_agreement_request']
            return _completion(_response(query))
        with patch.object(runtime, '_call_generation_chat', side_effect=screen) as model:
            child = runtime.resolve_requirement_clarification(failed_id, {
                **manual, 'parent_working_review_sha256': latest_review['review_sha256']})
        assert model.call_count == 1
        assert child['extraction']['parent_working_review_sha256'] == latest_review['review_sha256']
        child_attempt = runtime._contract_store.load_extraction_attempt(child['clarification_id'], 0)
        assert child_attempt['parent_working_review_sha256'] == latest_review['review_sha256']
        link = runtime._contract_store.load_clarification(failed_id, 'manual-revision-1')
        assert link['parent_working_review_sha256'] == latest_review['review_sha256']
        assert child['semantic_fidelity_passed'] is False
    finally:
        runtime.close()
    reopened = _runtime(tmp_path)
    try:
        assert reopened.get_requirement_clarification(failed_id)[
            'working_statement_review_current'] == latest_review
    finally:
        reopened.close()
