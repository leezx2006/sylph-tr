"""Fault injection at persistence/transport boundaries of the real workflow."""
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import json
from threading import Event
from unittest.mock import patch

import pytest

from integration.test_layer1_registry_runtime import valid_case
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_layer1_source_agreement import _finding, _response
from unit.test_layer1_outline import response as outline_response
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.api.layer1_workflow import _patch_call, operation_summaries
from sylph_tr.runtime.api.runtime_clarification import _working_candidate_guard


class Model:
    def __init__(self, candidate):
        self.candidate = candidate
        self.fail_patch = False
        self.fail_screen = False
        self.repaired = False
        self.finding = _finding()
        self.calls = []

    def __call__(self, **kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        self.calls.append(body)
        if 'source_agreement_request' in body:
            if self.fail_screen:
                if self.fail_screen == 'invalid_json':
                    response = _completion(_response(
                        body['source_agreement_request'], findings=[]))
                    response['choices'][0]['message']['content'] = '{"findings":'
                    return response
                raise RuntimeError('test-only transport failure')
            return _completion(_response(body['source_agreement_request'], findings=[] if self.repaired else [self.finding]))
        if 'repair_context' in body:
            path = '/structure/modules/participants/facts/0/fields/duties' if self.fail_patch else self.finding['path']
            self.repaired = not self.fail_patch
            return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
                'context_sha256': body['repair_context']['context_sha256'], 'decision': 'patch',
                'reason': 'Fixture-only correction', 'edits': [{'op': 'replace_cell', 'path': path,
                    'value': {'status': 'specified', 'value': 'Reject reuse of the successfully verified OTP', 'question': ''},
                    'source_segment_ids': ['source_0008'], 'reason': 'Fixture-only source evidence'}]})
        return _completion(self.candidate)


def test_patch_generation_reservation_race_never_calls_provider_twice(tmp_path):
    runtime = _runtime(tmp_path)
    store = runtime._contract_store
    save = store.save_clarification
    called = []

    def competing_reservation(identity, stage, record):
        if stage.endswith('-generation-request'):
            save(identity, stage, record)
            raise FileExistsError('another worker reserved generation')
        return save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=lambda **kwargs: called.append(kwargs)), \
             patch.object(store, 'save_clarification', side_effect=competing_reservation):
            with pytest.raises(ValueError, match='uncertain'):
                _patch_call(runtime, 'repair-race', 'a' * 24,
                            messages=[{'role': 'user', 'content': 'test'}], model='test')
        assert called == []
        assert store.load_clarification('repair-race',
            'repair-op-' + 'a' * 24 + '-generation-request') is not None
    finally:
        runtime.close()


def confirm(runtime, draft):
    review = draft['source_review']
    return runtime.resolve_requirement_clarification(draft['clarification_id'], {
        'action': 'review_source', 'review_sha256': review['review_sha256'],
        'source_assessment': 'not_reviewed', 'decisions': [{
            'id': row['id'], 'state': 'confirmed_error', 'reason': 'Test fixture; not real source audit',
        'source_segment_ids': row['finding']['source_segment_ids']} for row in review['findings']]})


def test_source_review_respects_cross_process_candidate_guard(tmp_path):
    request, candidate = valid_case(); request['source_agreement_gate'] = True
    owner = _runtime(tmp_path); owner.deepseek_api_key = 'test-only'
    peer = _runtime(tmp_path); peer.deepseek_api_key = 'test-only'
    try:
        with patch.object(owner, '_call_generation_chat', side_effect=Model(candidate)):
            draft = owner.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        with _working_candidate_guard(owner, identity):
            with pytest.raises(ValueError, match='concurrent'):
                confirm(peer, draft)
        assert peer._contract_store.load_clarification(identity, 'source-review-1') is None
        reviewed = confirm(peer, draft)
        assert reviewed['revision'] == 1
        assert owner.get_requirement_clarification(identity)['source_review_current']['review_sha256'] == (
            reviewed['review_sha256'])
    finally:
        peer.close()
        owner.close()


def test_reviewed_source_repair_respects_cross_process_candidate_guard(workflow, tmp_path):
    owner, _, draft, review, _ = workflow
    identity = draft['clarification_id']
    peer = _runtime(tmp_path)
    peer.deepseek_api_key = 'test-only'
    calls = []
    try:
        with _working_candidate_guard(owner, identity):
            with patch.object(peer, '_call_generation_chat',
                              side_effect=lambda **kwargs: calls.append(kwargs)):
                with pytest.raises(ValueError, match='uncertain'):
                    peer.resolve_requirement_clarification(identity, source_payload(review))
        assert calls == []
    finally:
        peer.close()


def test_final_resolution_respects_cross_process_candidate_guard(tmp_path):
    request, candidate = valid_case(); request['source_agreement_gate'] = True
    owner = _runtime(tmp_path); owner.deepseek_api_key = 'test-only'
    peer = _runtime(tmp_path); peer.deepseek_api_key = 'test-only'
    try:
        model = Model(candidate); model.repaired = True
        with patch.object(owner, '_call_generation_chat', side_effect=model):
            draft = owner.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        reviewed = owner.resolve_requirement_clarification(identity, {
            'action': 'review_source',
            'review_sha256': draft['source_review']['review_sha256'],
            'source_assessment': 'reviewed', 'decisions': []})
        assert reviewed['handoff_ready']
        answer = outline_response(draft)
        with _working_candidate_guard(owner, identity):
            with pytest.raises(ValueError, match='concurrent'):
                peer.resolve_requirement_clarification(identity, answer)
        assert peer._contract_store.load_clarification(identity, 'resolution') is None
        resolved = peer.resolve_requirement_clarification(identity, answer)
        assert resolved['source_review_sha256'] == reviewed['review_sha256']
    finally:
        peer.close()
        owner.close()


def manual_payload(draft, review, candidate):
    revised = deepcopy(candidate)
    fact = revised['structure']['modules']['interaction']['facts'][1]
    fact['fields']['predicate']['value'] += ' (fixture revision)'
    return {'action': 'submit_revision', 'parent_draft_sha256': draft['draft_sha256'],
        'parent_review_sha256': review['review_sha256'], 'parent_candidate_sha256': canonical_sha256(candidate),
        'candidate': revised, 'confirm_model_calls': True, 'change_evidence': [{
            'kind': 'fact', 'id': fact['id'], 'source_segment_ids': fact['source']['citation_ids'],
            'reason': 'Test-only source-cited correction'}]}


@pytest.fixture
def workflow(tmp_path):
    request, candidate = valid_case(); request['source_agreement_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    model = Model(candidate)
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
            review = confirm(runtime, draft)
            yield runtime, model, draft, review, candidate
    finally:
        runtime.close()


def source_payload(review):
    return {'action': 'repair_source', 'review_sha256': review['review_sha256'], 'confirm_model_calls': True}


@pytest.mark.parametrize('manual', [False, True])
def test_get_rejects_changed_committed_repair_child_draft(workflow, manual):
    runtime, model, draft, review, candidate = workflow
    identity = draft['clarification_id']
    payload = manual_payload(draft, review, candidate) if manual else source_payload(review)
    with patch.object(runtime, '_call_generation_chat', side_effect=model):
        child = runtime.resolve_requirement_clarification(identity, payload)
    child_id = child['clarification_id']
    assert runtime._contract_store.load_clarification(child_id, 'draft-prepared') is None
    tampered = deepcopy(child)
    tampered['sections']['participants']['text'] = 'forged committed section'
    tampered['draft_sha256'] = canonical_sha256({
        key: value for key, value in tampered.items() if key != 'draft_sha256'})
    load = runtime._contract_store.load_clarification

    def changed_child_draft(who, stage):
        if who == child_id and stage == 'draft':
            return deepcopy(tampered)
        return load(who, stage)

    with patch.object(runtime._contract_store, 'load_clarification',
                      side_effect=changed_child_draft):
        with pytest.raises(ValueError, match='binding|changed'):
            runtime.get_requirement_clarification(child_id)


def test_manual_revision_rejects_review_changed_before_candidate_guard(workflow, tmp_path):
    owner, _, draft, review, candidate = workflow
    identity = draft['clarification_id']
    peer = _runtime(tmp_path)
    peer.deepseek_api_key = 'test-only'
    payload = manual_payload(draft, review, candidate)
    from sylph_tr.runtime.api import runtime_clarification as api

    original_guard = api._working_candidate_guard
    changed = []

    @contextmanager
    def change_review_before_lock(runtime, candidate_id):
        if runtime is peer and not changed:
            changed.append(owner.resolve_requirement_clarification(identity, {
                'action': 'review_source',
                'review_sha256': review['review_sha256'],
                'source_assessment': 'not_reviewed', 'decisions': [],
            }))
        with original_guard(runtime, candidate_id):
            yield

    try:
        with patch.object(api, '_working_candidate_guard', side_effect=change_review_before_lock), \
             patch.object(peer, '_call_generation_chat',
                          side_effect=AssertionError('stale manual revision called provider')):
            with pytest.raises(ValueError, match='stale draft, review'):
                peer.resolve_requirement_clarification(identity, payload)
        assert changed and changed[0]['revision'] == review['revision'] + 1
        assert peer._contract_store.load_clarification(identity, 'manual-revision-1') is None
    finally:
        peer.close()


def test_saved_patch_provider_failure_has_bound_machine_diagnostic(workflow):
    runtime, model, draft, review, _ = workflow
    identity = draft['clarification_id']

    def provider(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'repair_context' in body:
            raise RuntimeError('fixture patch provider outage')
        return model(**kwargs)

    with patch.object(runtime, '_call_generation_chat', side_effect=provider):
        with pytest.raises(ValueError, match='fixture patch provider outage'):
            runtime.resolve_requirement_clarification(identity, source_payload(review))

    operation = runtime.get_requirement_clarification(identity)['repair_operations'][-1]
    stage = 'repair-op-' + operation['operation_id'] + '-generation-result'
    result = runtime._contract_store.load_clarification(identity, stage)
    failed = runtime._contract_store.load_clarification(identity,
        'repair-op-' + operation['operation_id'] + '-failed')
    diagnostic = operation['diagnostic']
    assert operation['status'] == 'failed'
    assert diagnostic['code'] == 'provider.failed'
    assert diagnostic['phase'] == 'repair_patch_generation'
    assert diagnostic['request_sha256'] == result['request_sha256']
    assert diagnostic['raw_response_sha256'] is None
    assert result['generation_call_diagnostic'] == diagnostic
    assert failed['diagnostic'] == diagnostic

    store = runtime._contract_store
    loaded = store.load_clarification

    def legacy_result(who, name):
        record = loaded(who, name)
        if who == identity and name == stage:
            record = deepcopy(record)
            record.pop('generation_call_diagnostic')
            record.pop('request_sha256')
        return record

    with patch.object(store, 'load_clarification', side_effect=legacy_result):
        historical = operation_summaries(runtime, identity)[-1]
    assert historical['diagnostic']['code'] == 'provider.failed'

    def altered_result(who, name):
        record = loaded(who, name)
        if who == identity and name == stage:
            record = deepcopy(record)
            record['generation_call_diagnostic']['code'] = 'incorrect'
        return record

    with patch.object(store, 'load_clarification', side_effect=altered_result):
        with pytest.raises(ValueError, match='saved generation diagnostic changed'):
            operation_summaries(runtime, identity)

    def altered_request(who, name):
        record = loaded(who, name)
        if who == identity and name == stage:
            record = deepcopy(record)
            record['request_sha256'] = '0' * 64
        return record

    with patch.object(store, 'load_clarification', side_effect=altered_request):
        with pytest.raises(ValueError, match='saved generation request changed'):
            operation_summaries(runtime, identity)


@pytest.mark.parametrize('failure,expected_code', [
    ('incomplete', 'layer1.repair.response_incomplete'),
    ('invalid_json', 'layer1.repair.response_json'),
    ('downgrade', 'layer1.repair.response_mode'),
    ('malformed_mode', 'layer1.repair.response_mode'),
    ('malformed_envelope', 'layer1.repair.response_incomplete'),
])
def test_single_source_repair_saves_unusable_response_diagnostic(
        workflow, failure, expected_code):
    runtime, model, draft, review, _ = workflow

    def unusable(**kwargs):
        response = model(**kwargs)
        body = json.loads(kwargs['messages'][1]['content'])
        if 'repair_context' in body:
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

    identity = draft['clarification_id']
    with patch.object(runtime, '_call_generation_chat', side_effect=unusable):
        with pytest.raises(ValueError):
            runtime.resolve_requirement_clarification(identity, source_payload(review))
    operation = runtime.get_requirement_clarification(identity)['repair_operations'][-1]
    assert operation['status'] == 'failed'
    assert operation['diagnostic']['schema_version'] == \
        'sylph-tr.layer1-source-repair-diagnostic/1.0'
    assert operation['diagnostic']['code'] == expected_code
    assert operation['diagnostic']['stage'] == 'provider_response'
    saved = runtime._contract_store.load_clarification(
        identity, f"repair-op-{operation['operation_id']}-failed")
    assert operation['diagnostic']['raw_response_sha256'] == \
        canonical_sha256(saved['raw_patch_response'])
    assert saved['patch'] is None


def test_manual_child_cannot_reset_two_failed_automatic_repairs(workflow):
    runtime, model, draft, review, candidate = workflow
    model.fail_patch = True
    for _ in range(2):
        with pytest.raises(ValueError):
            runtime.resolve_requirement_clarification(draft['clarification_id'], source_payload(review))
    child = runtime.resolve_requirement_clarification(draft['clarification_id'], manual_payload(draft, review, candidate))
    assert child['extraction']['automatic_repair_count'] == 2
    child_review = confirm(runtime, child)
    before = len(model.calls)
    with pytest.raises(ValueError, match='limit|budget'):
        runtime.resolve_requirement_clarification(child['clarification_id'], source_payload(child_review))
    assert len(model.calls) == before


def test_successful_source_repair_is_queryable_and_idempotent(workflow):
    runtime, model, draft, review, _ = workflow
    identity = draft['clarification_id']; payload = source_payload(review)
    child = runtime.resolve_requirement_clarification(identity, payload)
    count = len(model.calls)
    parent = runtime.get_requirement_clarification(identity)
    assert parent['source_repair_child_id'] == child['clarification_id']
    again = runtime.resolve_requirement_clarification(identity, payload)
    assert again == child and len(model.calls) == count


def test_parent_get_recovers_child_link_from_legacy_source_repair_record(workflow):
    runtime, model, draft, review, _ = workflow
    identity = draft['clarification_id']
    child = runtime.resolve_requirement_clarification(identity, source_payload(review))
    assert runtime._contract_store.load_clarification(identity, 'source-repair-1')['child_clarification_id'] == child['clarification_id']
    with patch('sylph_tr.runtime.api.layer1_workflow.operation_summaries', return_value=[]):
        parent = runtime.get_requirement_clarification(identity)
    assert parent['source_repair_child_id'] == child['clarification_id']


def test_failed_initial_source_screen_resumes_without_regenerating_candidate(tmp_path):
    request, candidate = valid_case(); request['source_agreement_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    model = Model(candidate); model.fail_screen = True
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='layer1.agreement.failed'):
                runtime.prepare_requirement_clarification(request)
            identity = next((runtime._contract_store.root / 'clarifications').iterdir()).name
            failed = runtime.get_requirement_clarification(identity)
            assert failed['failure_stage'] == 'extraction'
            count = len(model.calls)
            model.fail_screen = False
            payload = {'action': 'retry_screen',
                'parent_candidate_sha256': failed['revision_editor']['candidate_sha256'],
                'confirm_model_calls': True}
            child = runtime.resolve_requirement_clarification(identity, payload)
            assert len(model.calls) == count + 1
            assert 'source_agreement_request' in model.calls[-1]
            assert child['extraction']['automatic_repair_count'] == 0
            assert not child['semantic_fidelity_passed']
            assert runtime.get_requirement_clarification(identity)['screen_recovery_child_id'] == child['clarification_id']
            child_id = child['clarification_id']
            changed = deepcopy(child)
            changed['sections']['participants']['text'] = 'changed screen recovery child'
            load = runtime._contract_store.load_clarification

            def changed_child_draft(who, stage):
                return deepcopy(changed) if who == child_id and stage == 'draft' else load(who, stage)

            with patch.object(runtime._contract_store, 'load_clarification',
                              side_effect=changed_child_draft):
                with pytest.raises(ValueError, match='clarification.binding'):
                    runtime.get_requirement_clarification(child_id)
            assert runtime.resolve_requirement_clarification(identity, payload) == child
            assert len(model.calls) == count + 1
    finally:
        runtime.close()


def test_retry_screen_reservation_race_does_not_repeat_model_call(tmp_path):
    request, candidate = valid_case(); request['source_agreement_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    model = Model(candidate); model.fail_screen = True
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='layer1.agreement.failed'):
                runtime.prepare_requirement_clarification(request)
            identity = next((runtime._contract_store.root / 'clarifications').iterdir()).name
            failed = runtime.get_requirement_clarification(identity)
            payload = {'action': 'retry_screen',
                'parent_candidate_sha256': failed['revision_editor']['candidate_sha256'],
                'confirm_model_calls': True}
            count = len(model.calls)
            model.fail_screen = False
            save = runtime._contract_store.save_clarification

            def competing_reservation(who, stage, record):
                if who == identity and stage.endswith('-screen-1-request'):
                    save(who, stage, record)
                    raise FileExistsError('another worker reserved screening')
                return save(who, stage, record)

            with patch.object(runtime._contract_store, 'save_clarification',
                              side_effect=competing_reservation):
                with pytest.raises(ValueError, match='uncertain'):
                    runtime.resolve_requirement_clarification(identity, payload)
            assert len(model.calls) == count
    finally:
        runtime.close()


def test_retry_screen_respects_cross_process_candidate_guard(tmp_path):
    request, candidate = valid_case(); request['source_agreement_gate'] = True
    owner = _runtime(tmp_path); owner.deepseek_api_key = 'test-only'
    peer = _runtime(tmp_path); peer.deepseek_api_key = 'test-only'
    model = Model(candidate); model.fail_screen = True
    try:
        with patch.object(owner, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='layer1.agreement.failed') as failed_call:
                owner.prepare_requirement_clarification(request)
        identity = failed_call.value.clarification_id
        working = owner.get_requirement_clarification(identity)
        payload = {'action': 'retry_screen',
            'parent_candidate_sha256': working['revision_editor']['candidate_sha256'],
            'confirm_model_calls': True}
        calls = []
        with _working_candidate_guard(owner, identity):
            with patch.object(peer, '_call_generation_chat',
                              side_effect=lambda **kwargs: calls.append(kwargs)):
                with pytest.raises(ValueError, match='uncertain'):
                    peer.resolve_requirement_clarification(identity, payload)
        assert calls == []
        assert peer._contract_store.load_clarification(identity, 'draft') is None
    finally:
        peer.close()
        owner.close()


def test_screen_recovery_result_survives_interruption_before_ready(tmp_path):
    request, candidate = valid_case(); request['source_agreement_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    model = Model(candidate); model.fail_screen = True
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='layer1.agreement.failed'):
                runtime.prepare_requirement_clarification(request)
            identity = next((runtime._contract_store.root / 'clarifications').iterdir()).name
            failed = runtime.get_requirement_clarification(identity)
            payload = {'action': 'retry_screen',
                'parent_candidate_sha256': failed['revision_editor']['candidate_sha256'],
                'confirm_model_calls': True}
            model.fail_screen = False
            save = runtime._contract_store.save_clarification
            def interrupted(who, stage, record):
                if who == identity and stage.endswith('-ready'):
                    raise OSError('test-only ready checkpoint interrupted')
                return save(who, stage, record)
            with patch.object(runtime._contract_store, 'save_clarification', side_effect=interrupted):
                with pytest.raises(OSError, match='interrupted'):
                    runtime.resolve_requirement_clarification(identity, payload)
            count = len(model.calls)
            child = runtime.resolve_requirement_clarification(identity, payload)
            assert child['source_review']['handoff_ready'] is False
            assert len(model.calls) == count
    finally:
        runtime.close()


@pytest.mark.parametrize('manual', [False, True])
def test_interrupted_child_commit_recovers_without_duplicate_model_calls(workflow, manual):
    runtime, model, draft, review, candidate = workflow
    identity = draft['clarification_id']
    payload = manual_payload(draft, review, candidate) if manual else source_payload(review)
    save = runtime._contract_store.save_clarification
    def fail_child(who, stage, record):
        if who != identity and stage == 'draft':
            raise OSError('test-only interrupted child commit')
        return save(who, stage, record)
    with patch.object(runtime._contract_store, 'save_clarification', side_effect=fail_child):
        with pytest.raises((ValueError, OSError), match='interrupted'):
            runtime.resolve_requirement_clarification(identity, payload)
    children = {p.name for p in (runtime._contract_store.root / 'clarifications').iterdir() if p.name != identity}
    count = len(model.calls)
    child = runtime.resolve_requirement_clarification(identity, payload)
    assert child['clarification_id'] in children
    assert len(model.calls) == count
    assert runtime.get_requirement_clarification(child['clarification_id'])['consistency']['consistent']


@pytest.mark.parametrize('manual', [False, True])
def test_successful_screen_result_survives_ready_checkpoint_interruption(workflow, manual, tmp_path):
    runtime, model, draft, review, candidate = workflow
    identity = draft['clarification_id']
    payload = manual_payload(draft, review, candidate) if manual else source_payload(review)
    save = runtime._contract_store.save_clarification

    def interrupted(who, stage, record):
        if who == identity and stage.startswith('repair-op-') and stage.endswith('-ready'):
            raise OSError('test-only ready checkpoint interrupted')
        return save(who, stage, record)

    with patch.object(runtime._contract_store, 'save_clarification', side_effect=interrupted):
        with pytest.raises(OSError, match='ready checkpoint interrupted'):
            runtime.resolve_requirement_clarification(identity, payload)
    operation = runtime.get_requirement_clarification(identity)['repair_operations'][-1]
    stage = 'repair-op-' + operation['operation_id'] + '-screen-1-result'
    screen = runtime._contract_store.load_clarification(identity, stage)
    assert screen is not None and screen['error'] is None
    assert screen['candidate_sha256'] == operation['candidate_sha256']
    before = len(model.calls)
    restarted = _runtime(tmp_path)
    restarted.deepseek_api_key = 'test-only'
    try:
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('saved screen result was called again')):
            child = restarted.resolve_requirement_clarification(identity, payload)
            assert restarted.resolve_requirement_clarification(identity, payload) == child
        assert child['extraction']['authority'] == ('manual_revision' if manual else 'automatic_source_repair')
        assert child['source_review']['handoff_ready'] is False
        assert len(model.calls) == before
    finally:
        restarted.close()


@pytest.mark.parametrize('manual', [False, True])
@pytest.mark.parametrize('failure_point', ['child_attempt', 'child_draft', 'parent_link', 'commit_marker'])
def test_each_child_commit_write_can_resume_without_repeating_model_calls(workflow, manual, failure_point):
    runtime, model, draft, review, candidate = workflow
    identity = draft['clarification_id']
    payload = manual_payload(draft, review, candidate) if manual else source_payload(review)
    save_attempt = runtime._contract_store.save_extraction_attempt
    save_record = runtime._contract_store.save_clarification
    link_stage = 'manual-revision-1' if manual else 'source-repair-1'

    def interrupted_attempt(who, round_index, record):
        if failure_point == 'child_attempt' and who != identity and round_index == 0:
            raise OSError('test-only commit write interrupted')
        return save_attempt(who, round_index, record)

    def interrupted_record(who, stage, record):
        matches = ((failure_point == 'child_draft' and who != identity and stage == 'draft')
                   or (failure_point == 'parent_link' and who == identity and stage == link_stage)
                   or (failure_point == 'commit_marker' and who == identity and stage.endswith('-committed')))
        if matches:
            raise OSError('test-only commit write interrupted')
        return save_record(who, stage, record)

    with patch.object(runtime._contract_store, 'save_extraction_attempt', side_effect=interrupted_attempt), \
            patch.object(runtime._contract_store, 'save_clarification', side_effect=interrupted_record):
        with pytest.raises(OSError, match='commit write interrupted'):
            runtime.resolve_requirement_clarification(identity, payload)
    pending = runtime.get_requirement_clarification(identity)['repair_operations'][-1]
    assert pending['status'] == 'prepared_commit'
    if failure_point in {'parent_link', 'commit_marker'}:
        child_id = pending['child_clarification_id']
        child_pending = runtime.get_requirement_clarification(child_id)
        assert child_pending['status'] == 'working_candidate'
        assert child_pending['ready_to_resolve'] is False
        assert child_pending['commit_pending'] is True
        with pytest.raises(ValueError, match='pending_commit'):
            confirm(runtime, child_pending)
        assert runtime._contract_store.load_clarification(child_id, 'source-review-1') is None
    calls = len(model.calls)
    child = runtime.resolve_requirement_clarification(identity, payload)
    assert len(model.calls) == calls
    assert child['consistency']['consistent']
    assert runtime.get_requirement_clarification(identity)['repair_operations'][-1]['status'] == 'committed'
    committed_child = runtime.get_requirement_clarification(child['clarification_id'])
    assert committed_child['status'] == 'needs_outline_confirmation'
    assert committed_child.get('commit_pending') is None
    assert runtime.resolve_requirement_clarification(identity, payload) == child
    assert len(model.calls) == calls


def test_concurrent_duplicate_source_repair_uses_one_model_patch_call(workflow, tmp_path):
    runtime, model, draft, review, _ = workflow
    identity = draft['clarification_id']; payload = source_payload(review)
    entered = Event(); release = Event()
    second_runtime = _runtime(tmp_path); second_runtime.deepseek_api_key = 'test-only'

    def delayed(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'repair_context' in body:
            entered.set()
            if not release.wait(10):
                raise TimeoutError('test repair call was not released')
        return model(**kwargs)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=delayed), \
                patch.object(second_runtime, '_call_generation_chat', side_effect=delayed):
            with ThreadPoolExecutor(max_workers=2) as pool:
                first = pool.submit(runtime.resolve_requirement_clarification, identity, payload)
                assert entered.wait(10)
                second = pool.submit(second_runtime.resolve_requirement_clarification, identity, payload)
                try:
                    with pytest.raises(ValueError, match='uncertain'):
                        second.result(timeout=10)
                finally:
                    release.set()
                child = first.result(timeout=20)
        assert sum('repair_context' in body for body in model.calls) == 1
        assert runtime.resolve_requirement_clarification(identity, payload) == child
    finally:
        second_runtime.close()


@pytest.mark.parametrize('manual', [False, True])
@pytest.mark.parametrize('failure', ['transport', 'invalid_json'])
def test_screen_failure_keeps_candidate_and_resumes_only_screening(workflow, manual, failure):
    runtime, model, draft, review, candidate = workflow
    identity = draft['clarification_id']
    payload = manual_payload(draft, review, candidate) if manual else source_payload(review)
    model.fail_screen = failure
    with pytest.raises(ValueError, match='screen|agreement'):
        runtime.resolve_requirement_clarification(identity, payload)
    parent = runtime.get_requirement_clarification(identity)
    operation = parent['repair_operations'][-1]
    assert operation['status'] == 'awaiting_screen'
    assert operation['candidate_sha256'] != canonical_sha256(candidate)
    assert operation['error']
    screen = runtime._contract_store.load_clarification(
        identity, 'repair-op-' + operation['operation_id'] + '-screen-1-result')
    if failure == 'invalid_json':
        assert operation['screen_call_diagnostics'] == []
        diagnostic = screen['screen_response_diagnostic']
        assert diagnostic['code'] == 'layer1.source_screen.response_json'
        assert diagnostic['raw_response_sha256'] == canonical_sha256(screen['raw_response'])
        assert operation['screen_response_diagnostics'][0]['diagnostic'] == diagnostic
        store = runtime._contract_store
        loaded = store.load_clarification
        screen_stage = 'repair-op-' + operation['operation_id'] + '-screen-1-result'

        def legacy_result(who, stage):
            record = loaded(who, stage)
            if who == identity and stage == screen_stage:
                record = deepcopy(record)
                record.pop('raw_response_sha256')
                record.pop('screen_response_diagnostic')
            return record

        with patch.object(store, 'load_clarification', side_effect=legacy_result):
            historical = next(row for row in operation_summaries(runtime, identity)
                              if row['operation_id'] == operation['operation_id'])
        assert historical['screen_response_diagnostics'][0]['diagnostic'] == diagnostic

        def altered_result(who, stage):
            record = loaded(who, stage)
            if who == identity and stage == screen_stage:
                record = deepcopy(record)
                record['raw_response_sha256'] = '0' * 64
            return record

        with patch.object(store, 'load_clarification', side_effect=altered_result):
            with pytest.raises(ValueError, match='saved response changed'):
                operation_summaries(runtime, identity)
    else:
        assert operation['screen_response_diagnostics'] == []
        diagnostic = operation['screen_call_diagnostics'][0]
        assert diagnostic['round_index'] == 1
        assert diagnostic['diagnostic']['code'] == 'layer1.source_screen.no_response'
        assert diagnostic['diagnostic']['raw_response_sha256'] is None
        assert diagnostic['diagnostic']['error'] == screen['error']
        assert diagnostic['diagnostic']['request_sha256'] == screen['request_sha256']
        assert diagnostic['diagnostic']['candidate_sha256'] == screen['candidate_sha256']
        assert screen['screen_call_diagnostic'] == diagnostic['diagnostic']
        store = runtime._contract_store
        loaded = store.load_clarification
        screen_stage = 'repair-op-' + operation['operation_id'] + '-screen-1-result'

        def legacy_result(who, stage):
            record = loaded(who, stage)
            if who == identity and stage == screen_stage:
                record = deepcopy(record)
                record.pop('screen_call_diagnostic')
                record.pop('request_sha256')
                record.pop('candidate_sha256')
            return record

        with patch.object(store, 'load_clarification', side_effect=legacy_result):
            historical = operation_summaries(runtime, identity)[-1]
        assert historical['screen_call_diagnostics'][0]['diagnostic']['code'] == (
            'layer1.source_screen.no_response')

        def altered_result(who, stage):
            record = loaded(who, stage)
            if who == identity and stage == screen_stage:
                record = deepcopy(record)
                record['screen_call_diagnostic']['code'] = 'incorrect'
            return record

        with patch.object(store, 'load_clarification', side_effect=altered_result):
            with pytest.raises(ValueError, match='saved call diagnostic changed'):
                operation_summaries(runtime, identity)
    before = len(model.calls); model.fail_screen = False
    child = runtime.resolve_requirement_clarification(identity, payload)
    assert len(model.calls) == before + 1
    assert 'source_agreement_request' in model.calls[-1]
    assert child['extraction']['automatic_repair_count'] == (0 if manual else 1)


def test_confirmed_insufficient_field_without_actions_does_not_call_model(tmp_path):
    request, candidate = valid_case(); request['source_agreement_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    model = Model(candidate); model.finding['verdict'] = 'insufficient'
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request); review = confirm(runtime, draft)
            count = len(model.calls)
            with pytest.raises(ValueError, match='information_needed'):
                runtime.resolve_requirement_clarification(draft['clarification_id'], source_payload(review))
            assert len(model.calls) == count
    finally:
        runtime.close()


def test_patch_response_survives_interruption_before_prepared_candidate(workflow):
    runtime, model, draft, review, _ = workflow
    identity = draft['clarification_id']; payload = source_payload(review)
    save = runtime._contract_store.save_clarification
    def fail_prepared(who, stage, record):
        if stage.endswith('-prepared'):
            raise OSError('test-only prepared checkpoint interrupted')
        return save(who, stage, record)
    with patch.object(runtime._contract_store, 'save_clarification', side_effect=fail_prepared):
        with pytest.raises((ValueError, OSError), match='interrupted'):
            runtime.resolve_requirement_clarification(identity, payload)
    patch_calls = sum('repair_context' in c for c in model.calls)
    child = runtime.resolve_requirement_clarification(identity, payload)
    assert child['consistency']['consistent']
    assert sum('repair_context' in c for c in model.calls) == patch_calls


def test_incomplete_persistence_never_publishes_a_partial_authenticated_record(tmp_path):
    from sylph_tr.acceptance import host_contracts
    runtime = _runtime(tmp_path)
    try:
        identity = 'f' * 24
        with patch.object(host_contracts.os, 'fsync', side_effect=OSError('test-only fsync failure')):
            with pytest.raises(OSError):
                runtime._contract_store.save_clarification(identity, 'draft', {'test': True})
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        runtime._contract_store.save_clarification(identity, 'draft', {'test': True})
        assert runtime._contract_store.load_clarification(identity, 'draft') == {'test': True}
    finally:
        runtime.close()


def test_interrupted_child_commit_recovers_after_runtime_restart(tmp_path):
    request, candidate = valid_case(); request['source_agreement_gate'] = True
    model = Model(candidate)
    first = _runtime(tmp_path); first.deepseek_api_key = 'test-only'
    try:
        with patch.object(first, '_call_generation_chat', side_effect=model):
            draft = first.prepare_requirement_clarification(request)
            review = confirm(first, draft)
            payload = source_payload(review)
            save = first._contract_store.save_clarification
            def interrupted(who, stage, record):
                if who != draft['clarification_id'] and stage == 'draft':
                    raise OSError('test-only child write interrupted')
                return save(who, stage, record)
            with patch.object(first._contract_store, 'save_clarification', side_effect=interrupted):
                with pytest.raises((ValueError, OSError), match='interrupted'):
                    first.resolve_requirement_clarification(draft['clarification_id'], payload)
        calls_before_restart = len(model.calls)
    finally:
        first.close()
    second = _runtime(tmp_path); second.deepseek_api_key = 'test-only'
    try:
        with patch.object(second, '_call_generation_chat', side_effect=model):
            child = second.resolve_requirement_clarification(draft['clarification_id'], payload)
        assert child['consistency']['consistent']
        assert second.get_requirement_clarification(draft['clarification_id'])['source_repair_child_id'] == child['clarification_id']
        assert len(model.calls) == calls_before_restart
        assert second.get_requirement_clarification(child['clarification_id'])['consistency']['consistent']
    finally:
        second.close()


def test_unknown_patch_call_result_is_not_repeated_after_runtime_restart(tmp_path):
    request, candidate = valid_case(); request['source_agreement_gate'] = True
    model = Model(candidate)
    first = _runtime(tmp_path); first.deepseek_api_key = 'test-only'
    try:
        with patch.object(first, '_call_generation_chat', side_effect=model):
            draft = first.prepare_requirement_clarification(request)
            review = confirm(first, draft)
            payload = source_payload(review)
            save = first._contract_store.save_clarification
            def interrupted(who, stage, record):
                if 'repair-op-' in stage and stage.endswith('-generation-result'):
                    raise OSError('test-only generation result write interrupted')
                return save(who, stage, record)
            with patch.object(first._contract_store, 'save_clarification', side_effect=interrupted):
                with pytest.raises((ValueError, OSError), match='interrupted'):
                    first.resolve_requirement_clarification(draft['clarification_id'], payload)
        calls_before_restart = len(model.calls)
    finally:
        first.close()
    second = _runtime(tmp_path); second.deepseek_api_key = 'test-only'
    try:
        with patch.object(second, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='uncertain'):
                second.resolve_requirement_clarification(draft['clarification_id'], payload)
        assert len(model.calls) == calls_before_restart
        parent = second.get_requirement_clarification(draft['clarification_id'])
        assert parent['repair_operations'][-1]['status'] == 'pending'
        assert parent['repair_operations'][-1]['diagnostic'] is None
    finally:
        second.close()


def test_concurrent_repair_reservations_share_exactly_two_slots(workflow):
    from sylph_tr.runtime.api.layer1_workflow import reserve_repair, budget_count

    runtime, _, draft, _, _ = workflow
    identity = draft['clarification_id']
    operations = [f'test-concurrent-repair-{index}' for index in range(3)]
    def reserve(operation_id):
        try:
            return ('reserved', operation_id, reserve_repair(runtime, identity, operation_id))
        except ValueError as exc:
            return ('rejected', operation_id, str(exc))
    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(reserve, operations))
    accepted = [row for row in results if row[0] == 'reserved']
    rejected = [row for row in results if row[0] == 'rejected']
    assert len(accepted) == 2 and {row[2] for row in accepted} == {1, 2}
    assert len(rejected) == 1 and 'used both' in rejected[0][2]
    assert budget_count(runtime, identity) == 2
