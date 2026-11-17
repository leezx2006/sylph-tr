"""The first extraction can spend one bounded repair round on container shape."""

from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from integration.test_layer1_registry_runtime import valid_case
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_layer1_source_agreement import _response
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_manual_revision import _entities
from sylph_tr.runtime.api.runtime_clarification import Layer1CandidateError


def _section_evidence(candidate):
    return [{'kind': 'section', 'id': name,
             'source_segment_ids': section['citation_ids'],
             'reason': 'Restore the section from its cited source'}
            for name, section in candidate['sections'].items()]


def _structure_evidence(candidate):
    rows = []
    for (kind, identity), entity in _entities(candidate).items():
        if kind in {'section', 'citation'}:
            continue
        value = entity['fact'] if kind == 'fact' else entity
        rows.append({'kind': kind, 'id': identity,
            'source_segment_ids': value['source']['citation_ids'],
            'reason': 'Restore this source-cited structure entity'})
    return rows


@pytest.mark.parametrize('broken_field', ['sections', 'structure'])
def test_first_pass_null_container_uses_one_durable_shape_repair_round(tmp_path,
                                                                       broken_field):
    request, good = valid_case()
    malformed = deepcopy(good)
    malformed[broken_field] = None
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        context = body.get('repair_context')
        if context is None:
            return _completion(malformed)
        assert context['repair_mode'] == 'shape'
        return _completion({'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore only the malformed container',
            'edits': [{'op': 'replace_malformed_container',
                'path': '/' + broken_field,
                'value': good[broken_field],
                'change_evidence': (_section_evidence(good) if broken_field == 'sections'
                                    else _structure_evidence(good))}]})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        repaired = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert len(calls) == 2
        assert first['candidate'] == malformed and first['draft_created'] is False
        assert repaired['candidate'] == good and repaired['draft_created'] is True
        assert repaired['context']['allowed_shape_paths'] == ['/' + broken_field]
        assert repaired['receipt']['semantic_fidelity_passed'] is False
        assert draft['semantic_fidelity_passed'] is False
    finally:
        runtime.close()


@pytest.mark.parametrize('missing', [False, True])
def test_first_pass_section_row_uses_source_cited_shape_repair(tmp_path, missing):
    request, good = valid_case()
    malformed = deepcopy(good)
    name = next(iter(good['sections']))
    if missing:
        del malformed['sections'][name]
    else:
        malformed['sections'][name] = None
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        context = body.get('repair_context')
        if context is None:
            return _completion(malformed)
        path = f'/sections/{name}'
        assert context['repair_mode'] == 'shape'
        assert context['allowed_shape_paths'] == [path]
        section = good['sections'][name]
        return _completion({'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'edits': [{'op': 'replace_malformed_container', 'path': path,
                'value': section, 'change_evidence': [{'kind': 'section', 'id': name,
                    'source_segment_ids': section['citation_ids'],
                    'reason': 'Restore this source-cited section'}]}],
            'reason': 'Restore the malformed section row'})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        repaired = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert len(calls) == 2
        assert first['candidate'] == malformed
        assert repaired['candidate'] == good
        assert repaired['context']['allowed_shape_paths'] == [f'/sections/{name}']
        assert repaired['receipt']['semantic_fidelity_passed'] is False
        assert draft['semantic_fidelity_passed'] is False
    finally:
        runtime.close()


@pytest.mark.parametrize('kind', ['object', 'fact'])
def test_first_pass_entity_source_uses_one_bounded_shape_round(tmp_path, kind):
    request, good = valid_case()
    malformed = deepcopy(good)
    if kind == 'object':
        entity = good['structure']['objects'][0]
        malformed['structure']['objects'][0]['source'] = None
        path = '/structure/objects/0/source'
    else:
        entity = good['structure']['modules']['cryptography']['facts'][0]
        malformed['structure']['modules']['cryptography']['facts'][0]['source'] = None
        path = '/structure/modules/cryptography/facts/0/source'
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        context = body.get('repair_context')
        if context is None:
            return _completion(malformed)
        assert context['repair_mode'] == 'shape'
        assert context['allowed_shape_paths'] == [path]
        return _completion({'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'edits': [{'op': 'replace_malformed_container', 'path': path,
                'value': entity['source'], 'change_evidence': [{'kind': kind,
                    'id': entity['id'],
                    'source_segment_ids': entity['source']['citation_ids'],
                    'reason': 'Restore this entity source from the original'}]}],
            'reason': 'Restore malformed source metadata'})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        repaired = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert len(calls) == 2
        assert first['candidate'] == malformed
        assert repaired['candidate'] == good
        assert repaired['context']['allowed_shape_paths'] == [path]
        assert repaired['receipt']['semantic_fidelity_passed'] is False
        assert draft['semantic_fidelity_passed'] is False
    finally:
        runtime.close()


def test_shape_progress_is_saved_without_publishing_independently_invalid_draft(tmp_path):
    request, good = valid_case()
    malformed = deepcopy(good)
    entity = good['structure']['objects'][0]
    malformed['structure']['objects'][0]['source'] = None
    section = next(iter(good['sections']))
    malformed['sections'][section]['text'] = 'x' * 3001
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        context = body.get('repair_context')
        if context is None:
            return _completion(malformed)
        return _completion({'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'edits': [{'op': 'replace_malformed_container',
                'path': '/structure/objects/0/source',
                'value': entity['source'], 'change_evidence': [{'kind': 'object',
                    'id': entity['id'],
                    'source_segment_ids': entity['source']['citation_ids'],
                    'reason': 'Restore this entity source from the original'}]}],
            'reason': 'Restore the source without changing the section'})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='layer1.repair.exhausted'):
                runtime.prepare_requirement_clarification(request)
        identity = next((runtime._contract_store.root / 'clarifications').iterdir()).name
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        repaired = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert len(calls) == 2
        assert first['candidate'] == malformed
        assert repaired['candidate']['structure']['objects'][0]['source'] == entity['source']
        assert repaired['candidate']['sections'][section] == malformed['sections'][section]
        assert repaired['receipt']['candidate_status'] == 'working_candidate'
        assert repaired['error'] is None
        assert repaired['draft_created'] is False
        view = runtime.get_requirement_clarification(identity)
        assert view['status'] == 'working_candidate'
        assert view['revision_editor']['candidate']['structure']['objects'][0]['source'] == entity['source']
        assert view['content_repair_history']['rounds'][0]['error'] is None
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
    finally:
        runtime.close()


def test_first_pass_shape_patch_cannot_edit_healthy_structure(tmp_path):
    request, good = valid_case()
    malformed = deepcopy(good)
    malformed['sections'] = None
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        context = body.get('repair_context')
        if context is None:
            return _completion(malformed)
        return _completion({'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Attempt unrelated edit',
            'edits': [{'op': 'replace_malformed_container', 'path': '/structure',
                'value': good['structure'], 'change_evidence': []}]})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError):
                runtime.prepare_requirement_clarification(request)
        identity = next((runtime._contract_store.root / 'clarifications').iterdir()).name
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        attempted = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert first['candidate'] == malformed
        assert attempted['candidate'] == malformed
        assert 'shape_repair.scope' in attempted['error']
        diagnostic = attempted['repair_diagnostic']
        assert diagnostic['schema_version'] == (
            'sylph-tr.layer1-shape-repair-diagnostic/1.0')
        assert diagnostic['edit_index'] == 0
        assert diagnostic['path'] == '/structure'
        assert diagnostic['allowed_shape_paths'] == ['/sections']
        history = runtime.get_requirement_clarification(identity)[
            'content_repair_history']['rounds']
        assert history[0]['repair_diagnostic'] == diagnostic
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
    finally:
        runtime.close()


def test_shape_patch_schema_failure_is_saved_and_guides_second_round(tmp_path):
    request, good = valid_case()
    malformed = deepcopy(good)
    malformed['sections'] = None
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        context = body.get('repair_context')
        if context is None:
            return _completion(malformed)
        if len(calls) == 3:
            previous = body['previous_repair']
            diagnostic = previous['diagnostic']
            assert diagnostic['edit_index'] == 0
            assert diagnostic['patch_field_path'] == '$.edits[0].change_evidence'
            assert previous['error'].startswith('layer1.shape_repair.binding:')
        edit = {'op': 'replace_malformed_container', 'path': '/sections',
            'value': good['sections']}
        if len(calls) == 3:
            edit['change_evidence'] = _section_evidence(good)
        return _completion({'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'edits': [edit], 'reason': 'Restore source-cited sections'})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        failed = runtime._contract_store.load_extraction_attempt(identity, 1)
        repaired = runtime._contract_store.load_extraction_attempt(identity, 2)
        assert len(calls) == 3
        assert failed['candidate'] == malformed
        assert failed['repair_diagnostic']['patch_field_path'] == (
            '$.edits[0].change_evidence')
        assert repaired['candidate'] == good
        assert repaired['draft_created'] is True
        history = runtime.get_requirement_clarification(identity)[
            'content_repair_history']['rounds']
        assert history[0]['repair_diagnostic'] == failed['repair_diagnostic']
        assert draft['semantic_fidelity_passed'] is False
    finally:
        runtime.close()


def test_repeated_invalid_shape_edits_end_with_machine_no_progress_record(tmp_path):
    request, good = valid_case()
    malformed = deepcopy(good)
    malformed['sections'] = None
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        context = body.get('repair_context')
        if context is None:
            return _completion(malformed)
        return _completion({'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'edits': [{'op': 'replace_malformed_container', 'path': '/sections',
                'value': good['sections']}],
            'reason': f'Attempt {len(calls) - 1} with unchanged edits'})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='layer1.repair.no_progress'):
                runtime.prepare_requirement_clarification(request)
        identity = next((runtime._contract_store.root / 'clarifications').iterdir()).name
        first = runtime._contract_store.load_extraction_attempt(identity, 1)
        second = runtime._contract_store.load_extraction_attempt(identity, 2)
        assert len(calls) == 3
        assert first['repair_diagnostic']['code'] == 'layer1.shape_repair.binding'
        diagnostic = second['repair_diagnostic']
        assert diagnostic['schema_version'] == 'sylph-tr.layer1-repair-no-progress-diagnostic/1.0'
        assert diagnostic['code'] == 'layer1.repair.no_progress'
        assert diagnostic['previous_error'] == first['error']
        assert diagnostic['repeated_edit_paths'] == ['/sections']
        assert diagnostic['previous_patch_sha256'] == first['patch_sha256']
        assert second['candidate'] == malformed
        history = runtime.get_requirement_clarification(identity)[
            'content_repair_history']['rounds']
        assert history[1]['repair_diagnostic'] == diagnostic
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
    finally:
        runtime.close()


def test_first_pass_null_fact_row_restores_only_that_source_cited_fact(tmp_path):
    request, good = valid_case()
    malformed = deepcopy(good)
    fact = good['structure']['modules']['cryptography']['facts'][0]
    malformed['structure']['modules']['cryptography']['facts'][0] = None
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        context = body.get('repair_context')
        if context is None:
            return _completion(malformed)
        assert context['allowed_shape_paths'] == [
            '/structure/modules/cryptography/facts/0']
        return _completion({'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore the cited fact row',
            'edits': [{'op': 'replace_malformed_container',
                'path': '/structure/modules/cryptography/facts/0',
                'value': fact,
                'change_evidence': [{'kind': 'fact', 'id': fact['id'],
                    'source_segment_ids': fact['source']['citation_ids'],
                    'reason': 'Restore this source-cited fact'}]}]})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        restored = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert len(calls) == 2
        assert first['candidate'] == malformed
        assert restored['candidate'] == good
        assert restored['draft_created'] is True
        assert draft['semantic_fidelity_passed'] is False
    finally:
        runtime.close()


def test_unresolved_malformed_fact_row_remains_queryable_for_manual_review(tmp_path):
    request, good = valid_case()
    malformed = deepcopy(good)
    malformed['structure']['modules']['cryptography']['facts'][0] = None
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        context = body.get('repair_context')
        if context is None:
            return _completion(malformed)
        return _completion({'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
            'context_sha256': context['context_sha256'],
            'decision': 'information_needed', 'edits': [],
            'reason': 'The fact identity requires source review'})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(Layer1CandidateError,
                               match='information_needed') as failed:
                runtime.prepare_requirement_clarification(request)
        identity = failed.value.clarification_id
        current = runtime.get_requirement_clarification(identity)
        assert current['status'] == 'working_candidate'
        assert current['revision_editor']['candidate'] == malformed
        assert current['inspection']['consistency_status'] == 'uninspectable'
        assert runtime._contract_store.load_extraction_attempt(identity, 0)[
            'candidate'] == malformed
        assert runtime._contract_store.load_extraction_attempt(identity, 1)[
            'decision'] == 'information_needed'
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
    finally:
        runtime.close()


def test_too_many_unidentified_fact_rows_stop_before_repair_model_call(tmp_path):
    request, good = valid_case()
    rows = good['structure']['modules']['cryptography']['facts']
    template = deepcopy(rows[0])
    for index in range(16):
        extra = deepcopy(template)
        extra['id'] = f'fact_unidentified_{index}'
        rows.append(extra)
    malformed = deepcopy(good)
    malformed_rows = malformed['structure']['modules']['cryptography']['facts']
    for index in range(17):
        malformed_rows[index] = None
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = 0

    def model(**kwargs):
        nonlocal calls
        calls += 1
        return _completion(malformed)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(Layer1CandidateError,
                               match='shape_repair.unsupported') as failed:
                runtime.prepare_requirement_clarification(request)
        identity = failed.value.clarification_id
        assert calls == 1
        assert runtime._contract_store.load_extraction_attempt(identity, 0)[
            'candidate'] == malformed
        assert runtime._contract_store.load_extraction_attempt(identity, 1) is None
        assert runtime.get_requirement_clarification(identity)[
            'status'] == 'working_candidate'
    finally:
        runtime.close()


@pytest.mark.parametrize('bucket,kind', [
    ('objects', 'object'), ('relations', 'relation'),
    ('statements', 'statement'), ('logic_groups', 'logic_group'),
])
def test_first_pass_null_structure_entity_row_uses_cited_shape_patch(
        tmp_path, bucket, kind):
    request, good = valid_case()
    malformed = deepcopy(good)
    entity = good['structure'][bucket][0]
    malformed['structure'][bucket][0] = None
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = 0

    def model(**kwargs):
        nonlocal calls
        calls += 1
        body = json.loads(kwargs['messages'][1]['content'])
        context = body.get('repair_context')
        if context is None:
            return _completion(malformed)
        path = f'/structure/{bucket}/0'
        assert context['required_atomic_shape_paths'] == [path]
        return _completion({'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore source-cited entity row',
            'edits': [{'op': 'replace_malformed_container', 'path': path,
                'value': entity, 'change_evidence': [{'kind': kind, 'id': entity['id'],
                    'source_segment_ids': entity['source']['citation_ids'],
                    'reason': 'Restore this cited entity'}]}]})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        last = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert calls == 2
        assert first['candidate'] == malformed
        assert last['candidate'] == good and last['draft_created'] is True
        assert draft['semantic_fidelity_passed'] is False
    finally:
        runtime.close()


@pytest.mark.parametrize('screen_enabled', [False, True])
def test_shape_then_reference_repair_share_the_two_round_budget(tmp_path,
                                                               screen_enabled):
    request, good = valid_case()
    if screen_enabled:
        request['source_agreement_gate'] = True
    malformed = deepcopy(good)
    malformed['sections'] = None
    fact = malformed['structure']['modules']['cryptography']['facts'][0]
    fact['fields']['key']['value'] = 'missing_key'
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        context = body.get('repair_context')
        calls.append(body)
        if 'source_agreement_request' in body:
            return _completion(_response(body['source_agreement_request'], findings=[]))
        if context is None:
            return _completion(malformed)
        if context.get('repair_mode') == 'shape':
            return _completion({'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
                'context_sha256': context['context_sha256'], 'decision': 'patch',
                'reason': 'Restore cited sections',
                'edits': [{'op': 'replace_malformed_container', 'path': '/sections',
                    'value': good['sections'], 'change_evidence': _section_evidence(good)}]})
        assert context['round_index'] == 2
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Correct the diagnosed key reference',
            'edits': [{'op': 'replace_cell',
                'path': '/structure/modules/cryptography/facts/0/fields/key',
                'value': good['structure']['modules']['cryptography']['facts'][0]['fields']['key'],
                'source_segment_ids': fact['source']['citation_ids'],
                'reason': 'Use the declared key ID'}]})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        middle = runtime._contract_store.load_extraction_attempt(identity, 1)
        last = runtime._contract_store.load_extraction_attempt(identity, 2)
        assert len(calls) == (4 if screen_enabled else 3)
        if screen_enabled:
            assert 'source_agreement_request' in calls[-1]
            assert all('source_agreement_request' not in body for body in calls[:-1])
        assert middle['candidate']['sections'] == good['sections']
        assert middle['draft_created'] is False
        assert last['draft_created'] is True
        assert last['candidate'] == good
        assert draft['extraction']['repair_rounds'] == 2
        assert draft['semantic_fidelity_passed'] is False
    finally:
        runtime.close()


def test_saved_shape_patch_resumes_without_a_second_model_call(tmp_path):
    request, good = valid_case()
    malformed = deepcopy(good)
    malformed['sections'] = None
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    model_calls = 0

    def model(**kwargs):
        nonlocal model_calls
        model_calls += 1
        body = json.loads(kwargs['messages'][1]['content'])
        context = body.get('repair_context')
        if context is None:
            return _completion(malformed)
        return _completion({'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore cited sections',
            'edits': [{'op': 'replace_malformed_container', 'path': '/sections',
                'value': good['sections'], 'change_evidence': _section_evidence(good)}]})

    store = runtime._contract_store
    original_save = store.save_extraction_attempt

    def interrupt_attempt(identity, round_index, record):
        if round_index == 1:
            raise OSError('injected shape attempt interruption')
        return original_save(identity, round_index, record)

    restarted = None
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_extraction_attempt', side_effect=interrupt_attempt):
            with pytest.raises(Layer1CandidateError, match='injected shape attempt') as failed:
                runtime.prepare_requirement_clarification(request)
        identity = failed.value.clarification_id
        assert model_calls == 2
        assert store.load_extraction_attempt(identity, 1) is None
        operation_id = canonical_sha256([identity, 'initial_content_repair', 1])[:24]
        assert store.load_clarification(identity,
            f'repair-op-{operation_id}-generation-result') is not None
        restarted = _runtime(tmp_path)
        restarted.deepseek_api_key = 'test-only'
        payload = {'action': 'retry_content_repair',
            'parent_candidate_sha256': canonical_sha256(malformed),
            'confirm_model_calls': True}
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            draft = restarted.resolve_requirement_clarification(identity, payload)
        assert draft['extraction']['repair_rounds'] == 1
        assert restarted._contract_store.load_extraction_attempt(identity, 1)[
            'candidate'] == good
        assert model_calls == 2
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


def test_seventeen_independent_shape_paths_are_repaired_in_two_saved_rounds(tmp_path):
    request, good = valid_case()
    facts = good['structure']['modules']['cryptography']['facts']
    template = deepcopy(facts[0])
    for index in range(16):
        row = deepcopy(template)
        row['id'] = f'fact_shape_extra_{index}'
        facts.append(row)
    malformed = deepcopy(good)
    for row in malformed['structure']['modules']['cryptography']['facts']:
        row['fields'] = None
    runtime = _runtime(tmp_path)
    runtime.deepseek_api_key = 'test-only'
    calls = 0

    def model(**kwargs):
        nonlocal calls
        calls += 1
        body = json.loads(kwargs['messages'][1]['content'])
        context = body.get('repair_context')
        if context is None:
            return _completion(malformed)
        assert context['repair_mode'] == 'shape'
        selected = context['allowed_shape_paths'][:16]
        edits = []
        for path in selected:
            index = int(path.split('/')[5])
            fact = facts[index]
            edits.append({'op': 'replace_malformed_container', 'path': path,
                'value': fact['fields'],
                'change_evidence': [{'kind': 'fact', 'id': fact['id'],
                    'source_segment_ids': fact['source']['citation_ids'],
                    'reason': 'Restore cited fact fields'}]})
        return _completion({'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore this bounded batch', 'edits': edits})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        middle = runtime._contract_store.load_extraction_attempt(identity, 1)
        last = runtime._contract_store.load_extraction_attempt(identity, 2)
        assert calls == 3
        assert middle['receipt']['candidate_status'] == 'working_candidate'
        assert middle['inspection']['consistency_status'] == 'uninspectable'
        assert last['candidate'] == good
        assert last['draft_created'] is True
        assert draft['extraction']['repair_rounds'] == 2
        assert draft['semantic_fidelity_passed'] is False
    finally:
        runtime.close()
