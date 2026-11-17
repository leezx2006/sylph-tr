"""Failed first-layer candidates remain recoverable without being valid drafts."""
from copy import deepcopy
import json
from pathlib import Path
from threading import Event, Thread
from unittest.mock import patch

import pytest

from integration.test_layer1_registry_runtime import valid_case
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_layer1_source_agreement import _response
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_bundle import build_handoff, review_structure
from sylph_tr.requirements.layer1_gaps import assess_task_sufficiency
from sylph_tr.requirements.layer1_extraction import source_catalog, compile_anchored_extraction
from sylph_tr.requirements.layer1_source_repair import inspect_candidate
from sylph_tr.runtime.api.runtime_clarification import _working_statement_review_target


FROZEN_V23 = Path(__file__).resolve().parents[1] / 'fixtures' / 'layer1_repair_v23'


def failed_case(runtime):
    request, good = valid_case()
    bad = deepcopy(good)
    bad['structure']['modules']['cryptography']['facts'][0]['fields']['key']['value'] = 'missing_key'
    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'repair_context' not in body:
            return _completion(bad)
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': body['repair_context']['context_sha256'],
            'decision': 'information_needed', 'reason': 'Test fixture needs review', 'edits': []})
    with patch.object(runtime, '_call_generation_chat', side_effect=model):
        with pytest.raises(ValueError, match='information_needed') as error:
            runtime.prepare_requirement_clarification(request)
    identity = next((runtime._contract_store.root / 'clarifications').iterdir()).name
    return request, good, bad, identity, error.value


def test_failed_extraction_returns_queryable_identity_and_cannot_be_resolved(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        _, _, bad, identity, error = failed_case(runtime)
        assert getattr(error, 'clarification_id', None) == identity
        current = runtime.get_requirement_clarification(identity)
        assert current['status'] == 'working_candidate'
        assert current['revision_editor']['candidate'] == bad
        assert current['inspection']['structural_conflicts']
        assert not current['ready_to_resolve']
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        with pytest.raises(ValueError, match='candidate.not_ready'):
            runtime.resolve_requirement_clarification(identity, {'confirmed': True})
    finally:
        runtime.close()


@pytest.mark.parametrize('invalid_status', ['not_stated', None, 42, []])
def test_invalid_statement_status_needs_source_review_without_content_repair(
        tmp_path, invalid_status):
    request, valid = valid_case()
    bad = deepcopy(valid)
    statement = bad['structure']['statements'][0]
    statement['status'] = invalid_status
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(bad)) as model:
            with pytest.raises(ValueError, match='layer1.repair.information_needed') as failure:
                runtime.prepare_requirement_clarification(request)
        assert model.call_count == 1
        identity = failure.value.clarification_id
        current = runtime.get_requirement_clarification(identity)
        assert current['status'] == 'working_candidate'
        assert current['revision_editor']['candidate'] == bad
        assert current['ready_to_resolve'] is False
        assert current['inspection']['nonlocal_error_paths'] == []
        diagnostic = next(row for row in current['inspection']['diagnostics']
                          if row.get('statement_id') == statement['id']
                          and row['code'] == 'schema.enum')
        assert diagnostic['path'] == '/structure/statements/0/status'
        assert diagnostic['original_path'] == '$.structure.statements[0].status'
        assert diagnostic['actual'] == invalid_status
        assert diagnostic['resolution'] == 'information_needed'
        assert diagnostic['repairable'] is False
        assert diagnostic['source_segment_ids'] == statement['source']['citation_ids']
        assert diagnostic['source_positions']
        assert current['inspection']['allowed']['entity_paths'] == []
        assert runtime._contract_store.load_extraction_attempt(identity, 0)['candidate'] == bad
        assert runtime._contract_store.load_clarification(identity, 'draft') is None

        submission = {'action': 'submit_revision', 'parent_draft_sha256': None,
            'parent_candidate_sha256': canonical_sha256(bad),
            'parent_review_sha256': None, 'candidate': valid,
            'confirm_model_calls': True, 'change_evidence': [{
                'kind': 'statement', 'id': statement['id'],
                'source_segment_ids': statement['source']['citation_ids'],
                'reason': 'A reviewer classified this cited statement against the source'}]}
        def screen(**kwargs):
            query = json.loads(kwargs['messages'][1]['content'])['source_agreement_request']
            return _completion(_response(query, findings=[]))
        with patch.object(runtime, '_call_generation_chat', side_effect=screen) as model:
            child = runtime.resolve_requirement_clarification(identity, submission)
        assert model.call_count == 1
        assert child['extraction']['authority'] == 'manual_revision'
        assert child['source_review']['source_assessment'] == 'not_reviewed'
        assert child['semantic_fidelity_passed'] is False
        assert runtime._contract_store.load_extraction_attempt(identity, 0)['candidate'] == bad
    finally:
        runtime.close()


def test_historical_failed_candidate_exposes_new_read_only_diagnostics(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        _, _, bad, identity, _ = failed_case(runtime)
        baseline = runtime.get_requirement_clarification(identity)
        saved_attempt = runtime._contract_store.load_extraction_attempt(
            identity, baseline['extraction']['repair_rounds'])
        saved_inspection = deepcopy(saved_attempt['inspection'])
        improved = deepcopy(saved_inspection)
        improved['deterministic_diagnostics'].append({
            'code': 'coverage.mapped_without_fact',
            'path': '/structure/statements/0/fact_ids',
            'statement_id': bad['structure']['statements'][0]['id'],
            'repairable': False, 'resolution': 'manual_revision',
            'source_positions': []})
        improved['diagnostics'] = deepcopy(improved['deterministic_diagnostics'])
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('GET called the provider')):
            with patch('sylph_tr.runtime.api.runtime_clarification.inspect_candidate',
                       return_value=improved):
                current = runtime.get_requirement_clarification(identity)
        preview = current['reinspection_preview']
        assert preview['schema_version'] == 'sylph-tr.layer1-reinspection-preview/1.0'
        assert preview['authority'] == 'read_only_diagnostics_not_repair_or_source_review'
        assert preview['source_sha256'] == runtime._contract_store.load_extraction_attempt(
            identity, 0)['source_sha256']
        assert preview['candidate_sha256'] == saved_attempt['candidate_sha256']
        assert preview['saved_attempt_sha256'] == saved_attempt['attempt_sha256']
        assert preview['saved_inspection_sha256'] == canonical_sha256(saved_inspection)
        assert preview['current_inspection_sha256'] == canonical_sha256(improved)
        assert any(row['code'] == 'coverage.mapped_without_fact'
                   for row in preview['diagnostics'])
        assert 'allowed' not in preview
        assert current['inspection'] == saved_inspection
        assert current['revision_editor']['candidate'] == bad
        assert current['ready_to_resolve'] is False
        assert current['semantic_fidelity_passed'] is False
        assert runtime._contract_store.load_extraction_attempt(
            identity, baseline['extraction']['repair_rounds']) == saved_attempt
        with patch('sylph_tr.runtime.api.runtime_clarification.inspect_candidate',
                   side_effect=ValueError('checker cannot interpret historical shape')):
            unavailable = runtime.get_requirement_clarification(identity)
        assert unavailable['status'] == 'working_candidate'
        assert unavailable['reinspection_preview']['status'] == 'unavailable'
        assert unavailable['reinspection_preview']['repair_authorized'] is False
        assert unavailable['inspection'] == saved_inspection
        assert 'reinspection_preview' not in runtime.get_requirement_clarification(identity)
    finally:
        runtime.close()


def test_preview_coverage_opinion_binds_checker_version_and_remains_readable(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        _, _, bad, identity, _ = failed_case(runtime)
        saved = runtime.get_requirement_clarification(identity)['inspection']
        statement = bad['structure']['statements'][0]
        new_report = deepcopy(saved)
        finding = {'code': 'coverage.mapped_without_fact',
            'path': '/structure/statements/0/fact_ids',
            'statement_id': statement['id'], 'repairable': False,
            'resolution': 'manual_revision',
            'source_segment_ids': statement['source']['citation_ids'],
            'source_positions': []}
        new_report['deterministic_diagnostics'].append(finding)
        new_report['diagnostics'].append(finding)
        with patch('sylph_tr.runtime.api.runtime_clarification.inspect_candidate',
                   return_value=new_report):
            preview = runtime.get_requirement_clarification(identity)['reinspection_preview']
            assert runtime.get_requirement_clarification(identity)[
                'reinspection_preview_sha256'] == canonical_sha256(preview)
            opinion = {'action': 'review_working_statement',
                'parent_candidate_sha256': canonical_sha256(bad),
                'parent_review_sha256': None,
                'reinspection_preview_sha256': canonical_sha256(preview),
                'statement_id': statement['id'], 'decision': 'needs_new_fact',
                'target_fact_id': None,
                'source_segment_ids': statement['source']['citation_ids'],
                'reason': 'The cited statement needs a separately reviewed fact.'}
            with patch.object(runtime, '_call_generation_chat',
                              side_effect=AssertionError('opinion called provider')):
                review = runtime.resolve_requirement_clarification(identity, opinion)
                assert runtime.resolve_requirement_clarification(identity, opinion) == review
            current = runtime.get_requirement_clarification(identity)
            assert current['working_statement_review_current']['review_sha256'] == review['review_sha256']
            assert current['working_statement_review_stale'] is False
            saved_load = runtime._contract_store.load_clarification
            def missing_snapshot(candidate_id, stage):
                record = saved_load(candidate_id, stage)
                if candidate_id == identity and stage == 'working-review-1':
                    record = deepcopy(record)
                    del record['reinspection_preview']
                    record['review_sha256'] = canonical_sha256({
                        key: value for key, value in record.items()
                        if key != 'review_sha256'})
                return record
            with patch.object(runtime._contract_store, 'load_clarification',
                              side_effect=missing_snapshot):
                with pytest.raises(ValueError, match='working_review.binding'):
                    runtime.get_requirement_clarification(identity)
            changed_report = deepcopy(new_report)
            changed_report['deterministic_diagnostics'][-1]['reason'] = 'Checker revision changed'
            changed_report['diagnostics'][-1]['reason'] = 'Checker revision changed'
            with patch('sylph_tr.runtime.api.runtime_clarification.inspect_candidate',
                       return_value=changed_report):
                changed = runtime.get_requirement_clarification(identity)
                assert changed['working_statement_review_stale'] is True
                with pytest.raises(ValueError, match='working_review.binding'):
                    runtime.resolve_requirement_clarification(identity, {
                        **opinion, 'parent_review_sha256': review['review_sha256']})
                next_opinion = {**opinion,
                    'parent_review_sha256': review['review_sha256'],
                    'reinspection_preview_sha256': canonical_sha256(
                        changed['reinspection_preview']),
                    'reason': 'Updated checker diagnosis still needs a source review.'}
                next_review = runtime.resolve_requirement_clarification(identity, next_opinion)
                assert next_review['revision'] == 2
                assert runtime.get_requirement_clarification(identity)[
                    'working_statement_review_stale'] is False
        stale = runtime.get_requirement_clarification(identity)
        assert stale['status'] == 'working_candidate'
        assert stale['working_statement_review_current']['review_sha256'] == next_review['review_sha256']
        assert stale['working_statement_review_stale'] is True
        assert stale['inspection'] == saved
        assert runtime._contract_store.load_extraction_attempt(identity, 0)['candidate'] == bad
        with pytest.raises(ValueError, match='working_review.binding'):
            runtime.resolve_requirement_clarification(identity, opinion)
    finally:
        runtime.close()


@pytest.mark.parametrize('broken_structure', [None, [], 'bad', 4])
def test_working_statement_opinion_rejects_malformed_structure_cleanly(broken_structure):
    request, candidate = valid_case()
    candidate['structure'] = broken_structure
    current = {'status': 'working_candidate',
        'input': request, 'revision_editor': {'candidate': candidate},
        'inspection': {'diagnostics': []}}
    payload = {'action': 'review_working_statement',
        'parent_candidate_sha256': canonical_sha256(candidate),
        'parent_review_sha256': None, 'statement_id': 'stmt_missing',
        'decision': 'needs_new_fact', 'target_fact_id': None,
        'source_segment_ids': ['source_0001'], 'reason': 'Source review required.'}
    with pytest.raises(ValueError, match='layer1.working_review.target'):
        _working_statement_review_target(current, payload)


def test_frozen_dpop_wrong_kind_can_be_manually_revised_without_rewriting_first_pass(tmp_path):
    request = json.loads((FROZEN_V23 / 'dpop_request.json').read_text(encoding='utf8'))
    original = json.loads((FROZEN_V23 / 'dpop_original_proposal.json').read_text(encoding='utf8'))
    raw = json.loads((FROZEN_V23 / 'dpop_original_response.json').read_text(encoding='utf8'))
    request['source_agreement_gate'] = True
    revised = deepcopy(original)
    revised['structure']['objects'].append({
        'id': 'msg_dpop_proof', 'kind': 'message', 'name': 'DPoP proof JWT',
        'aliases': [], 'scope': {'status': 'specified', 'value': 'protocol',
                                'question': 'What is its scope?'},
        'source': {'kind': 'original_explicit', 'citation_ids': ['source_0003']}})
    revised['structure']['modules']['interaction']['facts'][0]['fields']['message'][
        'value'] = 'msg_dpop_proof'
    revised['structure']['modules']['interaction']['facts'] = [
        fact for fact in revised['structure']['modules']['interaction']['facts']
        if fact['id'] != 'fact_key_dpop_nonce']
    for statement in revised['structure']['statements']:
        statement['fact_ids'] = [fact_id for fact_id in statement['fact_ids']
                                 if fact_id != 'fact_key_dpop_nonce']
        if statement['id'] == 'stmt_nonce_required':
            statement['fact_ids'].append('fact_check_nonce')
    evidence = [
        {'kind': kind, 'id': identity, 'source_segment_ids': citations,
         'reason': 'Analyst proposal requiring independent source review'}
        for kind, identity, citations in (
            ('object', 'msg_dpop_proof', ['source_0003']),
            ('fact', 'fact_message_dpop_proof', ['source_0003']),
            ('fact', 'fact_key_dpop_nonce', ['source_0021', 'source_0022']),
            ('statement', 'stmt_nonce_required', ['source_0021', 'source_0022']),
            ('statement', 'stmt_nonce_reuse', ['source_0062']))]

    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        if 'source_agreement_request' in body:
            return _completion(_response(body['source_agreement_request'], findings=[]))
        if 'repair_context' in body:
            return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
                'context_sha256': body['repair_context']['context_sha256'],
                'decision': 'information_needed', 'reason': 'Nonce fact requires source review',
                'edits': []})
        return raw

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError) as failed:
                runtime.prepare_requirement_clarification(request)
            parent_id = failed.value.clarification_id
            parent = runtime.get_requirement_clarification(parent_id)
            assert parent['status'] == 'working_candidate'
            assert parent['revision_editor']['candidate'] == original
            assert not parent['ready_to_resolve']
            child = runtime.resolve_requirement_clarification(parent_id, {
                'action': 'submit_revision', 'parent_draft_sha256': None,
                'parent_candidate_sha256': canonical_sha256(original),
                'parent_review_sha256': None, 'candidate': revised,
                'change_evidence': evidence, 'confirm_model_calls': True})
        assert child['extraction']['authority'] == 'manual_revision'
        assert child['consistency']['consistent'] is True
        assert child['semantic_fidelity_passed'] is False
        assert not child['source_review']['handoff_ready']
        header = next(row for row in child['structure']['statements']
                      if row['id'] == 'stmt_authorization_header')
        assert header['status'] == 'unmapped' and header['fact_ids'] == []
        original_header = next(row for row in original['structure']['statements']
                               if row['id'] == 'stmt_authorization_header')
        catalog = source_catalog(request['natural_language'], granularity='sentence')
        cited = [row['text'] for row in catalog['segments']
                 if row['id'] in original_header['source']['citation_ids']]
        assert any('access token is sent using the Authorization request' in row
                   for row in cited)
        assert any('credentials = "DPoP" 1*SP token68' in row for row in cited)
        documents = [{'id': 'original', 'kind': 'original',
                      'text': request['natural_language']}]
        structure_review = review_structure(child['structure'], documents,
                                            decisions=[], supplements=[])
        sections = {key: {'text': row['text'], 'retain_unknown': bool(row['question']),
                          'origin': 'confirmed_proposal'}
                    for key, row in child['sections'].items()}
        handoff = build_handoff(draft=child, reviewed_sections=sections,
                                review=structure_review, answers_sha256='0' * 64)
        sufficiency = assess_task_sufficiency(
            handoff, task_id='dpop_authorization_header',
            required_targets=['statement/stmt_authorization_header'])
        assert sufficiency['status'] == 'incomplete'
        assert sufficiency['blocking_targets'] == ['statement/stmt_authorization_header']
        assert sufficiency['runtime_admission_granted'] is False
        # A source-cited message fact can express the transport requirement.
        # This is an analyst proposal, not an accepted source interpretation.
        mapped = deepcopy(revised)
        header_citations = original_header['source']['citation_ids']
        mapped['structure']['objects'].append({
            'id': 'msg_dpop_authorization', 'kind': 'message',
            'name': 'Authorization request header with DPoP credentials',
            'aliases': [], 'scope': {'status': 'specified', 'value': 'protocol',
                                    'question': 'What is its scope?'},
            'source': {'kind': 'original_explicit', 'citation_ids': header_citations}})
        header_fact = deepcopy(revised['structure']['modules']['interaction']['facts'][0])
        header_fact['id'] = 'fact_message_dpop_authorization'
        header_fact['source'] = {'kind': 'original_explicit',
                                 'citation_ids': header_citations}
        header_fact['fields']['message']['value'] = 'msg_dpop_authorization'
        header_fact['fields']['contents']['value'] = ['data_access_token']
        for field in ('sender', 'receiver', 'checks', 'on_success', 'on_failure'):
            header_fact['fields'][field]['status'] = 'not_stated'
            header_fact['fields'][field]['value'] = None
        mapped['structure']['modules']['interaction']['facts'].append(header_fact)
        next(row for row in mapped['structure']['statements']
             if row['id'] == 'stmt_authorization_header')['status'] = 'mapped'
        next(row for row in mapped['structure']['statements']
             if row['id'] == 'stmt_authorization_header')['fact_ids'] = [header_fact['id']]
        mapped_inspection = inspect_candidate(mapped,
                                              source_text=request['natural_language'])
        assert mapped_inspection['schema_passed']
        assert 'stmt_authorization_header' not in mapped_inspection['unmapped_statement_ids']
        assert not mapped_inspection['structural_conflicts']
        compile_anchored_extraction(mapped, source_text=request['natural_language'])
        mapped_evidence = [
            {'kind': kind, 'id': identity, 'source_segment_ids': header_citations,
             'reason': 'Analyst proposal based on the cited Authorization transport clause'}
            for kind, identity in (
                ('object', 'msg_dpop_authorization'),
                ('fact', 'fact_message_dpop_authorization'),
                ('statement', 'stmt_authorization_header'))]
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            mapped_child = runtime.resolve_requirement_clarification(
                child['clarification_id'], {
                    'action': 'submit_revision',
                    'parent_draft_sha256': child['draft_sha256'],
                    'parent_candidate_sha256': canonical_sha256(revised),
                    'parent_review_sha256': child['source_review']['review_sha256'],
                    'candidate': mapped, 'change_evidence': mapped_evidence,
                    'confirm_model_calls': True})
        assert mapped_child['clarification_id'] not in {
            parent_id, child['clarification_id']}
        assert mapped_child['extraction']['authority'] == 'manual_revision'
        assert not mapped_child['source_review']['handoff_ready']
        assert not mapped_child['semantic_fidelity_passed']
        assert next(row for row in mapped_child['structure']['statements']
                    if row['id'] == 'stmt_authorization_header')['status'] == 'mapped'
        assert runtime._contract_store.load_extraction_attempt(
            parent_id, 0)['candidate'] == original
        assert runtime.get_requirement_clarification(
            child['clarification_id'])['manual_revision_child_id'] == mapped_child['clarification_id']
        assert len(calls) == 4  # Initial extraction, refusal, and two distinct source screens.
        assert runtime._contract_store.load_extraction_attempt(parent_id, 0)[
            'candidate'] == original
        assert runtime._contract_store.load_extraction_attempt(parent_id, 0)[
            'original_response'] == raw
    finally:
        runtime.close()


@pytest.mark.parametrize('malformation', [
    'sections_null', 'sections_missing', 'structure_null', 'fact_row_null',
    'object_row_null', 'relation_row_null', 'statement_row_null',
    'logic_group_row_null'])
def test_malformed_container_uses_bounded_cited_manual_shape_revision(
        tmp_path, malformation):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    request, good = valid_case()
    malformed = deepcopy(good)
    entity_rows = {'object_row_null': ('objects', 'object'),
                   'relation_row_null': ('relations', 'relation'),
                   'statement_row_null': ('statements', 'statement'),
                   'logic_group_row_null': ('logic_groups', 'logic_group')}
    if malformation == 'sections_missing':
        malformed.pop('sections')
    elif malformation == 'structure_null':
        malformed['structure'] = None
    elif malformation == 'fact_row_null':
        malformed['structure']['modules']['cryptography']['facts'][0] = None
    elif malformation in entity_rows:
        bucket, _ = entity_rows[malformation]
        malformed['structure'][bucket][0] = None
    else:
        malformed['sections'] = None
    try:
        def cannot_restore(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            context = body.get('repair_context')
            if context is None:
                return _completion(malformed)
            assert context['repair_mode'] == 'shape'
            return _completion({'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
                'context_sha256': context['context_sha256'],
                'decision': 'information_needed', 'edits': [],
                'reason': 'Fixture deliberately requires human source-cited revision'})
        with patch.object(runtime, '_call_generation_chat', side_effect=cannot_restore):
            with pytest.raises(ValueError, match='information_needed') as failed:
                runtime.prepare_requirement_clarification(request)
        parent_id = failed.value.clarification_id
        current = runtime.get_requirement_clarification(parent_id)
        assert current['revision_editor']['candidate'] == malformed
        assert current['inspection']['consistency_status'] == 'uninspectable'
        assert runtime._contract_store.load_clarification(parent_id, 'draft') is None

        if malformation in entity_rows:
            bucket, kind = entity_rows[malformation]
            entity = good['structure'][bucket][0]
            evidence = [{'kind': kind, 'id': entity['id'],
                'source_segment_ids': entity['source']['citation_ids'],
                'reason': 'Restore this source-cited entity row'}]
            expected_path = f'/structure/{bucket}/0'
        elif malformation == 'fact_row_null':
            fact = good['structure']['modules']['cryptography']['facts'][0]
            evidence = [{'kind': 'fact', 'id': fact['id'],
                'source_segment_ids': fact['source']['citation_ids'],
                'reason': 'Restore this source-cited fact row'}]
            expected_path = '/structure/modules/cryptography/facts/0'
        elif malformation == 'structure_null':
            from sylph_tr.requirements.layer1_manual_revision import _entities

            evidence = []
            for (kind, entity_id), entity in _entities(good).items():
                if kind in {'section', 'citation'}:
                    continue
                row = entity['fact'] if kind == 'fact' else entity
                evidence.append({'kind': kind, 'id': entity_id,
                    'source_segment_ids': row['source']['citation_ids'],
                    'reason': 'Restore this source-cited structure entity'})
            expected_path = '/structure'
        else:
            evidence = [{'kind': 'section', 'id': name,
                'source_segment_ids': section['citation_ids'],
                'reason': 'Restore this source-cited section container'}
                for name, section in good['sections'].items()]
            expected_path = '/sections'
        revision = {'action': 'submit_revision', 'parent_draft_sha256': None,
            'parent_candidate_sha256': canonical_sha256(malformed),
            'parent_review_sha256': None, 'candidate': good,
            'change_evidence': evidence, 'confirm_model_calls': True}

        def screen(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            return _completion(_response(body['source_agreement_request'], findings=[]))

        with patch.object(runtime, '_call_generation_chat', side_effect=screen) as model:
            child = runtime.resolve_requirement_clarification(parent_id, revision)
            assert runtime.resolve_requirement_clarification(parent_id, revision) == child
        assert model.call_count == 1
        assert child['consistency']['consistent'] is True
        assert child['semantic_fidelity_passed'] is False
        assert runtime._contract_store.load_extraction_attempt(parent_id, 0)['candidate'] == malformed
        operation = next(row for row in runtime.get_requirement_clarification(parent_id)[
            'repair_operations'] if row['action'] == 'submit_revision')
        prepared = runtime._contract_store.load_clarification(
            parent_id, f"repair-op-{operation['operation_id']}-prepared")
        assert prepared['evidence']['shape_scope_paths'] == [expected_path]
        assert prepared['evidence']['full_reconstruction'] is False
    finally:
        runtime.close()


def test_failed_statement_review_is_bound_and_does_not_authorize_repair(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    request, good = valid_case()
    bad = deepcopy(good)
    statement = bad['structure']['statements'][0]
    fact_id = statement['fact_ids'][0]
    statement['fact_ids'] = []
    try:
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(bad)) as model:
            with pytest.raises(ValueError, match='layer1.repair.exhausted'):
                runtime.prepare_requirement_clarification(request)
        assert model.call_count == 3  # Extraction plus two invalid patch responses.
        identity = next((runtime._contract_store.root / 'clarifications').iterdir()).name
        current = runtime.get_requirement_clarification(identity)
        assert current['status'] == 'working_candidate'
        assert current['inspection']['allowed']['cell_paths'] == []
        payload = {'action': 'review_working_statement',
            'parent_candidate_sha256': canonical_sha256(bad),
            'parent_review_sha256': None, 'statement_id': statement['id'],
            'decision': 'link_existing_fact', 'target_fact_id': fact_id,
            'source_segment_ids': statement['source']['citation_ids'],
            'reason': 'The cited claim appears to correspond to this declared fact; verify before linking.'}
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('review called model')):
            review = runtime.resolve_requirement_clarification(identity, payload)
            assert runtime.resolve_requirement_clarification(identity, payload) == review
        assert review['revision'] == 1
        assert review['semantic_fidelity_passed'] is False
        assert runtime.get_requirement_clarification(identity)['working_statement_review_current'] == review
        assert runtime._contract_store.load_extraction_attempt(identity, 0)['candidate'] == bad
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        with pytest.raises(ValueError, match='working_review.binding'):
            runtime.resolve_requirement_clarification(identity, {
                **payload, 'parent_candidate_sha256': '0' * 64})
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('reviewed candidate changed')):
            with pytest.raises(ValueError, match='working_review.binding'):
                runtime.resolve_requirement_clarification(identity, {
                    'action': 'retry_content_repair',
                    'parent_candidate_sha256': canonical_sha256(bad),
                    'confirm_model_calls': True})

        evidence = [{'kind': 'statement', 'id': statement['id'],
            'source_segment_ids': statement['source']['citation_ids'],
            'reason': 'Restore the source-supported mapping after separate review.'}]
        manual = {'action': 'submit_revision', 'parent_draft_sha256': None,
            'parent_candidate_sha256': canonical_sha256(bad),
            'parent_review_sha256': None, 'candidate': good,
            'change_evidence': evidence, 'confirm_model_calls': True}
        with pytest.raises(ValueError, match='working_review.binding'):
            runtime.resolve_requirement_clarification(identity, manual)
        manual['parent_working_review_sha256'] = review['review_sha256']
        def screen(**kwargs):
            query = json.loads(kwargs['messages'][1]['content'])['source_agreement_request']
            return _completion(_response(query, findings=[]))
        with patch.object(runtime, '_call_generation_chat', side_effect=screen) as model:
            child = runtime.resolve_requirement_clarification(identity, manual)
        assert model.call_count == 1
        assert child['extraction']['parent_working_review_sha256'] == review['review_sha256']
        assert child['draft_sha256'] == canonical_sha256({
            key: value for key, value in child.items()
            if key not in ('clarification_id', 'draft_sha256', 'extraction')})
        assert child['semantic_fidelity_passed'] is False
    finally:
        runtime.close()


def test_working_review_cannot_overtake_concurrent_or_pending_manual_revision(tmp_path):
    first = _runtime(tmp_path); first.deepseek_api_key = 'test-only'
    request, good = valid_case()
    bad = deepcopy(good)
    statement = bad['structure']['statements'][0]
    statement['fact_ids'] = []
    try:
        with patch.object(first, '_call_generation_chat', return_value=_completion(bad)) as model:
            with pytest.raises(ValueError, match='layer1.repair.exhausted'):
                first.prepare_requirement_clarification(request)
        assert model.call_count == 3
        identity = next((first._contract_store.root / 'clarifications').iterdir()).name
        second = _runtime(tmp_path); second.deepseek_api_key = 'test-only'
        try:
            review = {'action': 'review_working_statement',
                'parent_candidate_sha256': canonical_sha256(bad),
                'parent_review_sha256': None, 'statement_id': statement['id'],
                'decision': 'needs_new_fact', 'target_fact_id': None,
                'source_segment_ids': statement['source']['citation_ids'],
                'reason': 'Review the missing cited fact.'}
            entered, release = Event(), Event()
            operation_id = 'a' * 24
            errors = []

            def pending_revision(*_args, **_kwargs):
                first._contract_store.save_clarification(identity,
                    f'repair-op-{operation_id}-intent',
                    {'operation_id': operation_id, 'action': 'submit_revision',
                     'payload_sha256': canonical_sha256({'action': 'submit_revision'})})
                entered.set()
                assert release.wait(10)
                raise ValueError('fixture manual interruption')

            def run():
                try:
                    first.resolve_requirement_clarification(identity,
                        {'action': 'submit_revision'})
                except ValueError as exc:
                    errors.append(str(exc))

            with patch('sylph_tr.runtime.api.layer1_workflow.run_revision',
                       side_effect=pending_revision):
                worker = Thread(target=run)
                worker.start()
                try:
                    assert entered.wait(10)
                    with pytest.raises(ValueError, match='working_review.concurrent'):
                        second.resolve_requirement_clarification(identity, review)
                finally:
                    release.set()
                    worker.join(10)
            assert not worker.is_alive()
            assert errors == ['fixture manual interruption']
            with pytest.raises(ValueError, match='working_review.pending'):
                second.resolve_requirement_clarification(identity, review)
            first._contract_store.save_clarification(identity,
                f'repair-op-{operation_id}-failed',
                {'operation_id': operation_id, 'error': 'fixture terminal failure'})
            assert second.resolve_requirement_clarification(identity, review)['revision'] == 1
        finally:
            second.close()
    finally:
        first.close()


def test_failed_statement_review_chain_rejects_stale_and_invalid_evidence(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    request, good = valid_case()
    bad = deepcopy(good)
    statement = bad['structure']['statements'][0]
    statement['fact_ids'] = []
    try:
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(bad)) as model:
            with pytest.raises(ValueError, match='layer1.repair.exhausted'):
                runtime.prepare_requirement_clarification(request)
        assert model.call_count == 3
        identity = next((runtime._contract_store.root / 'clarifications').iterdir()).name
        base = {'action': 'review_working_statement',
            'parent_candidate_sha256': canonical_sha256(bad),
            'parent_review_sha256': None, 'statement_id': statement['id'],
            'decision': 'needs_new_fact', 'target_fact_id': None,
            'source_segment_ids': statement['source']['citation_ids'],
            'reason': 'A source-supported modeling fact may be missing.'}
        with pytest.raises(ValueError, match='working_review.source'):
            runtime.resolve_requirement_clarification(identity, {
                **base, 'source_segment_ids': [{}]})
        with pytest.raises(ValueError, match='working_review.target'):
            runtime.resolve_requirement_clarification(identity, {
                **base, 'decision': 'link_existing_fact', 'target_fact_id': 'missing_fact'})
        first = runtime.resolve_requirement_clarification(identity, base)
        second_payload = {**base, 'parent_review_sha256': first['review_sha256'],
            'decision': 'insufficient_source',
            'reason': 'The current source excerpt does not settle which operation expresses the claim.'}
        second = runtime.resolve_requirement_clarification(identity, second_payload)
        assert second['revision'] == 2 and second['parent_review_sha256'] == first['review_sha256']
        assert runtime._contract_store.load_clarification(identity, 'working-review-1') == first
        assert runtime.get_requirement_clarification(identity)['working_statement_review_current'] == second
        with pytest.raises(ValueError, match='working_review.binding'):
            runtime.resolve_requirement_clarification(identity, {
                **base, 'decision': 'representation_unsupported',
                'reason': 'The current representation cannot express this clause without an extension.'})
        assert runtime._contract_store.load_extraction_attempt(identity, 0)['candidate'] == bad
    finally:
        runtime.close()


def test_http_extraction_failure_returns_a_readable_candidate_url(tmp_path):
    import threading
    from urllib.request import Request, urlopen
    from urllib.error import HTTPError
    from sylph_tr.runtime.api.server import BenchmarkApiServer
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    runtime.security.console_token = 'candidate-test-only'
    server = BenchmarkApiServer(('127.0.0.1', 0), runtime)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    base = f'http://127.0.0.1:{server.server_port}'
    request, candidate = valid_case(); candidate['structure'] = None
    headers = {'Content-Type': 'application/json', 'X-Sylph-TR-Client': 'benchmark-console',
               'Authorization': 'Bearer candidate-test-only'}
    try:
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(candidate)):
            with pytest.raises(HTTPError) as caught:
                urlopen(Request(base + '/api/requirement-clarifications',
                    data=json.dumps(request).encode(), headers=headers), timeout=15)
        assert caught.value.code == 400
        failure = json.load(caught.value)
        assert failure.get('clarification_id')
        with urlopen(Request(base + failure['candidate_url'], headers=headers), timeout=10) as response:
            record = json.load(response)
        assert record['status'] == 'working_candidate'
        assert record['revision_editor']['candidate']['structure'] is None
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5); runtime.close()


def test_manual_revision_can_recover_a_failed_candidate_with_fresh_review(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, good, bad, identity, _ = failed_case(runtime)
        op = good['structure']['modules']['cryptography']['facts'][0]
        payload = {'action': 'submit_revision', 'parent_draft_sha256': None,
            'parent_candidate_sha256': canonical_sha256(bad), 'parent_review_sha256': None,
            'candidate': good, 'confirm_model_calls': True, 'change_evidence': [{
                'kind': 'fact', 'id': op['id'], 'source_segment_ids': op['source']['citation_ids'],
                'reason': 'Restore the original declared key; test fixture'}]}
        def screen(**kwargs):
            query = json.loads(kwargs['messages'][1]['content'])['source_agreement_request']
            return _completion(_response(query, findings=[]))
        with patch.object(runtime, '_call_generation_chat', side_effect=screen):
            child = runtime.resolve_requirement_clarification(identity, payload)
        assert child['extraction']['authority'] == 'manual_revision'
        assert child['extraction']['automatic_repair_count'] == 1
        assert not child['semantic_fidelity_passed'] and not child['ready_to_resolve']
        assert child['source_review']['source_assessment'] == 'not_reviewed'
        parent = runtime.get_requirement_clarification(identity)
        assert parent['manual_revision_child_id'] == child['clarification_id']
        assert runtime._contract_store.load_extraction_attempt(identity, 0)['candidate'] == bad
    finally:
        runtime.close()


def test_unparseable_first_response_can_receive_complete_source_cited_manual_candidate(tmp_path):
    from sylph_tr.requirements.layer1_manual_revision import _entities

    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    request, candidate = valid_case()
    malformed = {'choices': [{'finish_reason': 'stop',
        'message': {'content': '{invalid-json'}}]}
    try:
        with patch.object(runtime, '_call_generation_chat', return_value=malformed):
            with pytest.raises(ValueError, match='layer1.json.invalid'):
                runtime.prepare_requirement_clarification(request)
        identity = next((runtime._contract_store.root / 'clarifications').iterdir()).name
        failed = runtime.get_requirement_clarification(identity)
        assert failed['revision_editor']['candidate'] is None
        evidence = []
        for (kind, key), row in _entities(candidate).items():
            entity = row['fact'] if kind == 'fact' else row
            citations = (entity['citation_ids'] if kind == 'section' else
                         [entity['id']] if kind == 'citation' else entity['source']['citation_ids'])
            evidence.append({'kind': kind, 'id': key, 'source_segment_ids': citations,
                'reason': 'Test fixture full reconstruction from cited source'})
        payload = {'action': 'submit_revision', 'parent_draft_sha256': None,
            'parent_candidate_sha256': canonical_sha256(None), 'parent_review_sha256': None,
            'candidate': candidate, 'confirm_model_calls': True, 'change_evidence': evidence}
        def screen(**kwargs):
            query = json.loads(kwargs['messages'][1]['content'])['source_agreement_request']
            return _completion(_response(query, findings=[]))
        with patch.object(runtime, '_call_generation_chat', side_effect=screen):
            child = runtime.resolve_requirement_clarification(identity, payload)
        assert child['extraction']['authority'] == 'manual_revision'
        assert not child['semantic_fidelity_passed']
        assert runtime.get_requirement_clarification(identity)['manual_revision_child_id'] == child['clarification_id']
    finally:
        runtime.close()


def test_complete_original_source_revision_creates_new_bound_child_and_inherits_budget(tmp_path):
    from sylph_tr.hashing import text_sha256

    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, good, bad, identity, _ = failed_case(runtime)
        replacement = request['natural_language'] + '\n\nThe original source has a newly supplied appendix.'
        calls = []
        def model(**kwargs):
            calls.append(kwargs)
            return _completion(good)
        payload = {'action': 'submit_source_revision',
            'source_kind': 'original_replacement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_candidate_sha256': canonical_sha256(bad),
            'replacement_original_text': replacement,
            'reason': 'Complete corrected original supplied by reviewer',
            'confirm_model_calls': True}
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            stale = deepcopy(payload); stale['parent_candidate_sha256'] = '0' * 64
            with pytest.raises(ValueError, match='binding'):
                runtime.resolve_requirement_clarification(identity, stale)
            separate = deepcopy(payload); separate['source_kind'] = 'user_requirement'
            with pytest.raises(ValueError, match='unsupported'):
                runtime.resolve_requirement_clarification(identity, separate)
            assert len(calls) == 0
            child = runtime.resolve_requirement_clarification(identity, payload)
            assert child['input']['natural_language'] == replacement
            assert child['extraction']['parent_clarification_id'] == identity
            assert child['extraction']['automatic_repair_count'] == 1
            assert runtime.get_requirement_clarification(identity)['source_revision_child_id'] == child['clarification_id']
            assert runtime.resolve_requirement_clarification(identity, payload) == child
        assert len(calls) == 1
        tampered = deepcopy(child)
        tampered['sections']['participants']['text'] = 'forged persisted section'
        tampered['draft_sha256'] = canonical_sha256({
            key: value for key, value in tampered.items() if key != 'draft_sha256'})
        load = runtime._contract_store.load_clarification

        def changed_child_draft(who, stage):
            if who == child['clarification_id'] and stage == 'draft':
                return deepcopy(tampered)
            return load(who, stage)

        with patch.object(runtime._contract_store, 'load_clarification',
                          side_effect=changed_child_draft), \
             patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('tampered child must not call model')):
            with pytest.raises(ValueError, match='binding|changed'):
                runtime.get_requirement_clarification(child['clarification_id'])
            with pytest.raises(ValueError, match='binding|changed'):
                runtime.resolve_requirement_clarification(identity, payload)
        parent = runtime.get_requirement_clarification(identity)
        assert parent['revision_editor']['candidate'] == bad
        assert runtime._contract_store.load_clarification(identity, 'source-revision-1')['new_source_sha256'] == text_sha256(replacement)
        manifest = runtime._contract_store.load_clarification(child['clarification_id'], 'source-manifest-2')
        assert manifest['documents'][0]['text'] == replacement
        assert manifest['parent_candidate_sha256'] == canonical_sha256(bad)
        assert manifest['original_source_sha256'] == text_sha256(replacement)
        assert runtime.get_requirement_clarification(child['clarification_id'])['source_manifest'] == manifest
    finally:
        runtime.close()


@pytest.mark.parametrize('failure_point', ['extraction-raw', 'extraction-0'])
def test_source_revision_reuses_saved_child_first_extraction_after_write_failure(
        tmp_path, failure_point):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    restarted = None
    try:
        request, good, bad, identity, _ = failed_case(runtime)
        replacement = request['natural_language'] + '\n\nCorrected appendix.'
        payload = {'action': 'submit_source_revision',
            'source_kind': 'original_replacement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_candidate_sha256': canonical_sha256(bad),
            'replacement_original_text': replacement,
            'reason': 'Complete corrected original', 'confirm_model_calls': True}
        store = runtime._contract_store
        save = store.save_clarification
        save_attempt = store.save_extraction_attempt
        calls = []

        def model(**kwargs):
            calls.append(kwargs)
            return _completion(good)

        def interrupt_raw(candidate_id, stage, record):
            if stage == 'extraction-raw' and failure_point == stage:
                raise OSError('injected child first write failure')
            return save(candidate_id, stage, record)

        def interrupt_attempt(candidate_id, round_index, record):
            if candidate_id != identity and round_index == 0 and failure_point == 'extraction-0':
                raise OSError('injected child first write failure')
            return save_attempt(candidate_id, round_index, record)

        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_raw), \
             patch.object(store, 'save_extraction_attempt', side_effect=interrupt_attempt):
            with pytest.raises(ValueError, match='child first write failure') as failure:
                runtime.resolve_requirement_clarification(identity, payload)
        child_id = failure.value.clarification_id
        assert len(calls) == 1
        assert store.load_clarification(child_id, 'extraction-result') is not None
        assert (store.load_clarification(child_id, 'extraction-raw') is None) == (
            failure_point == 'extraction-raw')

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate child extraction')):
            child = restarted.resolve_requirement_clarification(identity, payload)
        assert child['clarification_id'] == child_id
        assert child['consistency']['consistent']
        assert len(calls) == 1
        assert store.load_extraction_attempt(child_id, 0) is not None
        assert store.load_clarification(child_id, 'draft') is not None
        parent_after = restarted.get_requirement_clarification(identity)
        source_op = next(row for row in parent_after['repair_operations']
                         if row['action'] == 'submit_source_revision')
        assert source_op['status'] == 'committed'
        assert store.load_clarification(identity,
            f"repair-op-{source_op['operation_id']}-failed") is not None
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate child extraction')):
            assert restarted.resolve_requirement_clarification(identity, payload) == child
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


def test_source_revision_resumes_saved_child_content_repair_without_model_recall(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    restarted = None
    try:
        request, good, bad, identity, _ = failed_case(runtime)
        broken = deepcopy(good)
        for section in broken['sections'].values():
            del section['question']
        replacement = request['natural_language'] + '\n\nCorrected appendix.'
        payload = {'action': 'submit_source_revision',
            'source_kind': 'original_replacement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_candidate_sha256': canonical_sha256(bad),
            'replacement_original_text': replacement,
            'reason': 'Complete replacement source', 'confirm_model_calls': True}
        calls = []

        def model(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            calls.append(body)
            if 'repair_context' not in body:
                return _completion(broken)
            context = body['repair_context']
            return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
                'context_sha256': context['context_sha256'], 'decision': 'patch',
                'reason': 'Restore missing question fields', 'edits': [{
                    'op': 'replace_section_question',
                    'path': f'/sections/{name}/question', 'value': '',
                    'source_segment_ids': row['citation_ids'],
                    'reason': 'Restore the cited section shape'}
                    for name, row in broken['sections'].items()]})

        store = runtime._contract_store
        save_attempt = store.save_extraction_attempt

        def interrupt_attempt(who, round_index, record):
            if who != identity and round_index == 1:
                raise OSError('injected source child repair attempt interruption')
            return save_attempt(who, round_index, record)

        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_extraction_attempt', side_effect=interrupt_attempt):
            with pytest.raises(ValueError, match='source child repair attempt') as caught:
                runtime.resolve_requirement_clarification(identity, payload)
        child_id = caught.value.clarification_id
        assert len(calls) == 2
        assert store.load_extraction_attempt(child_id, 0) is not None
        assert store.load_extraction_attempt(child_id, 1) is None
        repair_op = canonical_sha256([child_id, 'initial_content_repair', 1])[:24]
        assert store.load_clarification(child_id,
            f'repair-op-{repair_op}-generation-result') is not None

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        child_retry = {'action': 'retry_content_repair',
            'parent_candidate_sha256': canonical_sha256(broken),
            'confirm_model_calls': True}
        loaded = restarted._contract_store.load_clarification

        def altered_source_version(who, stage):
            record = loaded(who, stage)
            if who == child_id and stage == 'source-version':
                record = deepcopy(record)
                record['new_source_sha256'] = '0' * 64
            return record

        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate child model call')):
            with patch.object(restarted._contract_store, 'load_clarification',
                              side_effect=altered_source_version):
                with pytest.raises(ValueError, match='source child version changed'):
                    restarted.resolve_requirement_clarification(child_id, child_retry)
            child = restarted.resolve_requirement_clarification(identity, payload)
            assert restarted.resolve_requirement_clarification(identity, payload) == child
        assert child['clarification_id'] == child_id
        assert child['consistency']['consistent']
        assert child['extraction']['repair_rounds'] == 1
        assert len(calls) == 2
        assert restarted.get_requirement_clarification(identity)[
            'source_revision_child_id'] == child_id
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


def test_source_revision_provider_failure_remains_queryable_without_duplicate_call(tmp_path):
    from sylph_tr.hashing import text_sha256

    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        payload = {'action': 'submit_source_revision', 'source_kind': 'original_replacement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_candidate_sha256': canonical_sha256(bad),
            'replacement_original_text': request['natural_language'] + '\n\nCorrected appendix.',
            'reason': 'Complete replacement source', 'confirm_model_calls': True}
        calls = []
        def unavailable(**kwargs):
            calls.append(kwargs)
            raise RuntimeError('test-only provider unavailable')
        with patch.object(runtime, '_call_generation_chat', side_effect=unavailable):
            with pytest.raises(ValueError, match='provider unavailable') as failure:
                runtime.resolve_requirement_clarification(identity, payload)
            child_id = failure.value.clarification_id
            child = runtime.get_requirement_clarification(child_id)
            assert child['failure_stage'] == 'source_revision_extraction'
            assert child['source_version']['new_source_sha256'] == text_sha256(payload['replacement_original_text'])
            assert runtime.get_requirement_clarification(identity)['source_revision_child_id'] == child_id
            assert runtime.resolve_requirement_clarification(identity, payload) == child
        assert len(calls) == 1
    finally:
        runtime.close()


@pytest.mark.parametrize('failed_stage', ['draft-prepared', 'draft'])
def test_source_revision_child_draft_write_resumes_from_saved_extraction(tmp_path, failed_stage):
    from sylph_tr.hashing import text_sha256

    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, good, bad, identity, _ = failed_case(runtime)
        payload = {'action': 'submit_source_revision', 'source_kind': 'original_replacement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_candidate_sha256': canonical_sha256(bad),
            'replacement_original_text': request['natural_language'] + '\n\nCorrected appendix.',
            'reason': 'Complete corrected original', 'confirm_model_calls': True}
        calls = []
        def model(**kwargs):
            calls.append(kwargs)
            return _completion(good)
        save = runtime._contract_store.save_clarification
        def interrupted(who, stage, record):
            if who != identity and stage == failed_stage:
                raise OSError('test-only child draft interruption')
            return save(who, stage, record)
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with patch.object(runtime._contract_store, 'save_clarification', side_effect=interrupted):
                with pytest.raises(ValueError, match='child draft interruption'):
                    runtime.resolve_requirement_clarification(identity, payload)
            before = len(calls)
            child = runtime.resolve_requirement_clarification(identity, payload)
        assert len(calls) == before
        assert child['structure'] and child['consistency']['consistent']
        assert child['extraction']['parent_clarification_id'] == identity
        assert runtime.get_requirement_clarification(identity)['source_revision_child_id'] == child['clarification_id']
    finally:
        runtime.close()


@pytest.mark.parametrize('failure_point', [
    'source-lineage', 'source-version', 'source-manifest-2',
    'source-revision-1', 'generation-request', 'committed',
])
def test_source_revision_checkpoint_writes_resume_without_duplicate_extraction(tmp_path, failure_point):
    from sylph_tr.hashing import text_sha256

    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, good, bad, identity, _ = failed_case(runtime)
        payload = {'action': 'submit_source_revision', 'source_kind': 'original_replacement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_candidate_sha256': canonical_sha256(bad),
            'replacement_original_text': request['natural_language'] + '\n\nCorrected appendix.',
            'reason': 'Complete corrected original', 'confirm_model_calls': True}
        calls = []
        def model(**kwargs):
            calls.append(kwargs)
            return _completion(good)
        save = runtime._contract_store.save_clarification
        def interrupted(who, stage, record):
            matches = (stage == failure_point if failure_point not in {'generation-request', 'committed'}
                       else who == identity and stage.startswith('repair-op-')
                       and stage.endswith('-' + failure_point))
            if matches:
                raise OSError('test-only source checkpoint interrupted')
            return save(who, stage, record)
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with patch.object(runtime._contract_store, 'save_clarification', side_effect=interrupted):
                with pytest.raises((OSError, ValueError), match='source checkpoint interrupted'):
                    runtime.resolve_requirement_clarification(identity, payload)
            child = runtime.resolve_requirement_clarification(identity, payload)
        assert child['consistency']['consistent']
        assert len(calls) == 1
        assert runtime.get_requirement_clarification(identity)['source_revision_child_id'] == child['clarification_id']
    finally:
        runtime.close()


def test_source_revision_does_not_replace_an_existing_valid_draft(tmp_path):
    from sylph_tr.hashing import text_sha256

    request, candidate = valid_case()
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        with patch.object(runtime, '_call_generation_chat', return_value=_completion(candidate)) as model:
            draft = runtime.prepare_requirement_clarification(request)
            count = model.call_count
            with pytest.raises(ValueError, match='source_revision.binding'):
                runtime.resolve_requirement_clarification(draft['clarification_id'], {
                    'action': 'submit_source_revision', 'source_kind': 'original_replacement',
                    'parent_source_sha256': text_sha256(request['natural_language']),
                    'parent_candidate_sha256': canonical_sha256(candidate),
                    'replacement_original_text': request['natural_language'] + '\n\nNew text.',
                    'reason': 'Attempted revision of a valid draft', 'confirm_model_calls': True})
            assert model.call_count == count
    finally:
        runtime.close()


def test_competing_source_revisions_do_not_publish_orphan_child(tmp_path):
    first = _runtime(tmp_path); first.deepseek_api_key = 'test-only'
    second = None
    try:
        request, good, bad, identity, _ = failed_case(first)
        second = _runtime(tmp_path); second.deepseek_api_key = 'test-only'
        base = {'action': 'submit_source_revision',
            'source_kind': 'original_replacement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_candidate_sha256': canonical_sha256(bad),
            'reason': 'Complete corrected original', 'confirm_model_calls': True}
        first_payload = {**base, 'replacement_original_text':
            request['natural_language'] + '\n\nFirst corrected appendix.'}
        second_payload = {**base, 'replacement_original_text':
            request['natural_language'] + '\n\nCompeting corrected appendix.'}
        entered, release = Event(), Event()
        errors = []
        second_calls = []
        save = first._contract_store.save_clarification

        def pause_before_child_lineage(who, stage, record):
            if stage == 'source-lineage' and who != identity:
                entered.set()
                assert release.wait(10)
            return save(who, stage, record)

        def run_first():
            try:
                first.resolve_requirement_clarification(identity, first_payload)
            except Exception as exc:
                errors.append(str(exc))

        with patch.object(first._contract_store, 'save_clarification',
                          side_effect=pause_before_child_lineage), \
             patch.object(first, '_call_generation_chat',
                          return_value=_completion(good)):
            worker = Thread(target=run_first)
            worker.start()
            try:
                assert entered.wait(10)
                with patch.object(second, '_call_generation_chat',
                                  side_effect=lambda **kw: second_calls.append(kw) or _completion(good)):
                    with pytest.raises(ValueError, match='working_review.concurrent'):
                        second.resolve_requirement_clarification(identity, second_payload)
            finally:
                release.set()
                worker.join(10)
        assert not worker.is_alive()
        assert not errors
        assert second_calls == []
        children = [p for p in (first._contract_store.root / 'clarifications').iterdir()
                    if p.name != identity]
        assert len(children) == 1
    finally:
        if second is not None:
            second.close()
        first.close()


def test_source_revision_waits_for_pending_manual_revision(tmp_path):
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    try:
        request, _, bad, identity, _ = failed_case(runtime)
        operation_id = 'b' * 24
        runtime._contract_store.save_clarification(identity,
            f'repair-op-{operation_id}-intent',
            {'operation_id': operation_id, 'action': 'submit_revision',
             'payload_sha256': canonical_sha256({'action': 'submit_revision'})})
        payload = {'action': 'submit_source_revision',
            'source_kind': 'original_replacement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_candidate_sha256': canonical_sha256(bad),
            'replacement_original_text': request['natural_language'] + '\n\nNew appendix.',
            'reason': 'Complete corrected original', 'confirm_model_calls': True}
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('source revision called provider')):
            with pytest.raises(ValueError, match='source_revision.pending'):
                runtime.resolve_requirement_clarification(identity, payload)
        assert runtime._contract_store.load_clarification(identity, 'source-revision-1') is None
        assert len(list((runtime._contract_store.root / 'clarifications').iterdir())) == 1
    finally:
        runtime.close()


def test_initial_extraction_accumulates_two_scoped_batches_before_creating_draft(tmp_path):
    from unit.test_layer1_repair_boundaries import nine_reference_case
    request, candidate, edits = nine_reference_case()
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        context = body.get('repair_context')
        if context is None:
            return _completion(candidate)
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore declared IDs in bounded batches',
            'edits': edits[:8] if context['round_index'] == 1 else edits[8:]})
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        middle = runtime._contract_store.load_extraction_attempt(identity, 1)
        last = runtime._contract_store.load_extraction_attempt(identity, 2)
        assert first['candidate'] == candidate and not first['draft_created']
        assert not middle['draft_created'] and middle['receipt']['candidate_status'] == 'working_candidate'
        assert middle['candidate_sha256'] != first['candidate_sha256']
        assert last['draft_created'] and draft['extraction']['repair_rounds'] == 2
        assert not draft['semantic_fidelity_passed']
    finally:
        runtime.close()
