"""A malformed object registry receives bounded, source-cited correction."""
from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
import json
from threading import Event
from unittest.mock import patch

import pytest

from integration.test_layer1_registry_runtime import valid_case
from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.runtime.api.runtime_clarification import (
    Layer1CandidateError, _working_candidate_guard,
)
from sylph_tr.requirements.object_registry import (
    RegistryPatchError, apply_registry_patch, build_registry_repair_context,
    inspect_registry_proposal,
)


def _run(tmp_path, *, bad_patch=False):
    request, candidate = valid_case(); request['object_registry_gate'] = True
    proposed = deepcopy(candidate['structure']['objects'])
    proposed[0]['scope']['value'] = 'totp'
    calls = []
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'object_registry_repair_context' in body:
            context = body['object_registry_repair_context']; obj = body['object_proposal']['objects'][0]
            return _completion({'schema_version': 'sylph-tr.object-registry-patch/1.0',
                'context_sha256': context['context_sha256'], 'decision': 'patch', 'reason': 'Restore source scope',
                'edits': [{'op': 'replace_scope', 'path': '/objects/0/scope',
                    'value': {'status': 'specified', 'value': 'totp' if bad_patch else 'protocol', 'question': ''},
                    'source_segment_ids': obj['source']['citation_ids'],
                    'reason': ('Attempt ' + str(len(calls)) if bad_patch else
                               'Source describes protocol scope')}]})
        if 'object_registry' not in body:
            return _completion({'objects': proposed})
        registry = body['object_registry']; mapping = registry['handle_to_id']
        def remap(value):
            if isinstance(value, dict): return {k: remap(v) for k, v in value.items()}
            if isinstance(value, list): return [remap(v) for v in value]
            return mapping.get(value, value) if isinstance(value, str) else value
        result = remap(candidate); result['structure']['objects'] = registry['objects']
        return _completion(result)
    return runtime, request, proposed, calls, model


def test_registry_repair_provider_failure_does_not_spend_second_round(tmp_path):
    runtime, request, proposed, calls, normal_model = _run(tmp_path)
    repair_calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'object_registry_repair_context' in body:
            repair_calls.append(kwargs)
            raise RuntimeError('fixture registry provider outage')
        return normal_model(**kwargs)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(Layer1CandidateError, match='repair_provider_failed') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        first = runtime._contract_store.load_clarification(identity, 'object-registry-repair-1')
        assert len(repair_calls) == 1
        assert len(calls) == 1
        assert first['candidate']['objects'] == proposed
        assert first['repair_diagnostic']['code'] == 'provider.failed'
        assert first['repair_diagnostic']['next_action'] == (
            'retry_registry_repair_or_manual_registry_revision')
        assert runtime._contract_store.load_clarification(identity, 'object-registry-repair-2') is None
        current = runtime.get_requirement_clarification(identity)
        assert current['status'] == 'working_candidate'
        assert current['registry_repair_history']['attempts'][0][
            'repair_diagnostic']['code'] == 'provider.failed'
        corrected = deepcopy(proposed)
        corrected[0]['scope']['value'] = 'protocol'
        revision = {'action': 'submit_registry_revision',
            'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
            'candidate': {'objects': corrected}, 'confirm_model_calls': True,
            'change_evidence': [{'kind': 'object', 'id': corrected[0]['id'],
                'source_segment_ids': corrected[0]['source']['citation_ids'],
                'reason': 'Reviewer restored the cited scope'}]}
        with patch.object(runtime, '_call_generation_chat', side_effect=normal_model):
            draft = runtime.resolve_requirement_clarification(identity, revision)
        assert draft['consistency']['consistent'] is True
        assert len(repair_calls) == 1
        assert len(calls) == 2
    finally:
        runtime.close()


def test_initial_object_proposal_provider_failure_has_machine_diagnostic(tmp_path):
    runtime, request, _, calls, _ = _run(tmp_path)
    try:
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=RuntimeError('fixture proposal provider outage')):
            with pytest.raises(Layer1CandidateError, match='proposal provider outage') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        attempt = runtime._contract_store.load_clarification(identity, 'object-registry')
        diagnostic = attempt['proposal_response_diagnostic']
        assert diagnostic['schema_version'] == (
            'sylph-tr.object-registry-provider-diagnostic/1.0')
        assert diagnostic['code'] == 'provider.failed'
        assert diagnostic['raw_response_sha256'] is None
        assert runtime.get_requirement_clarification(identity)[
            'proposal_response_diagnostic'] == diagnostic
        loaded = runtime._contract_store.load_clarification

        def altered_diagnostic(who, stage):
            record = loaded(who, stage)
            if who == identity and stage == 'object-registry':
                record = deepcopy(record)
                record['proposal_response_diagnostic']['code'] = 'response_json'
            return record

        with patch.object(runtime._contract_store, 'load_clarification',
                          side_effect=altered_diagnostic):
            with pytest.raises(ValueError, match='proposal.binding'):
                runtime.get_requirement_clarification(identity)
        assert calls == []
    finally:
        runtime.close()


def test_object_proposal_provider_failure_is_queryable_before_attempt_write(tmp_path):
    runtime, request, _, _, _ = _run(tmp_path)
    store = runtime._contract_store
    original_save = store.save_clarification

    def interrupt_attempt(who, stage, record):
        if stage == 'object-registry':
            raise OSError('injected proposal attempt write failure')
        return original_save(who, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=RuntimeError('fixture proposal provider outage')), \
             patch.object(store, 'save_clarification', side_effect=interrupt_attempt):
            with pytest.raises(Layer1CandidateError, match='attempt write failure') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        assert store.load_clarification(identity, 'object-registry') is None
        working = runtime.get_requirement_clarification(identity)
        assert working['proposal_response_diagnostic']['code'] == 'provider.failed'
        assert working['registry_proposal_recovery']['status'] == 'result_failed'
        assert working['registry_proposal_recovery']['model_result_uncertain'] is False
    finally:
        runtime.close()


def test_registry_provider_failure_can_explicitly_retry_remaining_round(tmp_path):
    runtime, request, proposed, calls, normal_model = _run(tmp_path)
    outage = {'active': True}
    repair_calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'object_registry_repair_context' in body:
            repair_calls.append(kwargs)
            if outage['active']:
                raise RuntimeError('fixture registry provider outage')
        return normal_model(**kwargs)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(Layer1CandidateError, match='repair_provider_failed') as caught:
                runtime.prepare_requirement_clarification(request)
            identity = caught.value.clarification_id
            retry = {'action': 'retry_registry_repair',
                'request_sha256': canonical_sha256(request),
                'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
                'confirm_model_calls': True}
            stale = {**retry, 'parent_candidate_sha256': '0' * 64}
            with pytest.raises(ValueError, match='binding'):
                runtime.resolve_requirement_clarification(identity, stale)
            assert len(repair_calls) == 1

            outage['active'] = False
            draft = runtime.resolve_requirement_clarification(identity, retry)
            assert draft['consistency']['consistent'] is True
            assert len(repair_calls) == 2
            assert runtime._contract_store.load_clarification(
                identity, 'object-registry-repair-1')['repair_diagnostic']['code'] == 'provider.failed'
            assert runtime._contract_store.load_clarification(
                identity, 'object-registry-repair-2')['registry'] is not None
            model_calls = len(calls)
            assert runtime.resolve_requirement_clarification(identity, retry) == draft
            assert len(repair_calls) == 2
            assert len(calls) == model_calls
    finally:
        runtime.close()


def test_registry_repair_retry_recovers_after_extraction_write_failure(tmp_path):
    runtime, request, proposed, calls, normal_model = _run(tmp_path)
    repair_calls = []
    outage = {'active': True}
    store = runtime._contract_store
    original_save = store.save_clarification

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'object_registry_repair_context' in body:
            repair_calls.append(kwargs)
            if outage['active']:
                raise RuntimeError('fixture registry provider outage')
        return normal_model(**kwargs)

    def interrupt_raw(identity, stage, record):
        if stage == 'extraction-raw':
            raise OSError('injected raw write failure after registry retry')
        return original_save(identity, stage, record)

    restarted = None
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(Layer1CandidateError, match='repair_provider_failed') as caught:
                runtime.prepare_requirement_clarification(request)
            identity = caught.value.clarification_id
            retry = {'action': 'retry_registry_repair',
                'request_sha256': canonical_sha256(request),
                'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
                'confirm_model_calls': True}
            outage['active'] = False
            with patch.object(store, 'save_clarification', side_effect=interrupt_raw):
                with pytest.raises(OSError, match='injected raw write failure'):
                    runtime.resolve_requirement_clarification(identity, retry)
        assert len(repair_calls) == 2
        assert len(calls) == 3
        assert store.load_clarification(identity, 'object-registry-repair-2')['registry']
        assert store.load_clarification(identity, 'extraction-result') is not None

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            draft = restarted.resolve_requirement_clarification(identity, retry)
        assert draft['consistency']['consistent']
        assert len(repair_calls) == 2
        assert len(calls) == 3
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


def test_saved_registry_patch_recovers_when_attempt_write_is_interrupted(tmp_path):
    runtime, request, proposed, calls, model = _run(tmp_path)
    store = runtime._contract_store
    original_save = store.save_clarification
    restarted = None

    def interrupt_attempt(identity, stage, record):
        if stage == 'object-registry-repair-1':
            raise OSError('injected registry repair attempt write failure')
        return original_save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_attempt):
            with pytest.raises(Layer1CandidateError, match='attempt write failure') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        op = canonical_sha256([identity, 'object_registry_repair', 1])[:24]
        assert store.load_clarification(identity, 'object-registry-repair-1') is None
        assert store.load_clarification(
            identity, f'repair-op-{op}-generation-result')['raw_response'] is not None
        assert len(calls) == 2
        recovery = runtime.get_requirement_clarification(identity)[
            'registry_repair_recovery']
        assert recovery['schema_version'] == 'sylph-tr.object-registry-repair-recovery/1.0'
        assert recovery['status'] == 'attempt_write_pending'
        assert recovery['round_index'] == 1
        assert recovery['next_action'] == 'retry_registry_repair'

        retry = {'action': 'retry_registry_repair',
            'request_sha256': canonical_sha256(request),
            'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
            'confirm_model_calls': True}
        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'

        def extraction_only(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'object_registry_repair_context' in body or 'object_registry' not in body:
                raise AssertionError('saved registry result must be reused')
            return model(**kwargs)

        with patch.object(restarted, '_call_generation_chat', side_effect=extraction_only):
            draft = restarted.resolve_requirement_clarification(identity, retry)
        assert draft['consistency']['consistent']
        assert len(calls) == 3
        assert store.load_clarification(identity, 'object-registry-repair-1')['registry']
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


@pytest.mark.parametrize('interruption', [
    'budget_after_write', 'intent_before_write', 'intent_after_write'])
def test_reserved_registry_repair_without_model_request_can_resume(tmp_path, interruption):
    runtime, request, proposed, calls, model = _run(tmp_path)
    store = runtime._contract_store
    original_save = store.save_clarification

    def interrupt_intent(identity, stage, record):
        if interruption == 'budget_after_write' and stage == 'repair-budget-1':
            original_save(identity, stage, record)
            raise OSError('test-only registry pre-call interrupted')
        if stage.endswith('-intent') and interruption == 'intent_before_write':
            raise OSError('test-only registry pre-call interrupted')
        if stage.endswith('-intent') and interruption == 'intent_after_write':
            original_save(identity, stage, record)
            raise OSError('test-only registry pre-call interrupted')
        return original_save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_intent):
            with pytest.raises(Layer1CandidateError, match='pre-call interrupted') as failure:
                runtime.prepare_requirement_clarification(request)
        identity = failure.value.clarification_id
        op = canonical_sha256([identity, 'object_registry_repair', 1])[:24]
        assert len(calls) == 1
        assert store.load_clarification(identity, 'repair-budget-1') is not None
        assert store.load_clarification(identity, f'repair-op-{op}-generation-request') is None
        assert store.load_clarification(identity, 'object-registry-repair-1') is None
        recovery = runtime.get_requirement_clarification(identity)[
            'registry_repair_recovery']
        assert recovery['status'] == 'request_not_started'
        assert recovery['budget_slot'] == 1
        assert recovery['next_action'] == 'retry_registry_repair'
        load = store.load_clarification

        def tampered(identity, stage):
            row = load(identity, stage)
            if stage == 'repair-budget-1' and isinstance(row, dict):
                return {**row, 'candidate_id': 'forged-parent'}
            return row

        with patch.object(store, 'load_clarification', side_effect=tampered):
            with pytest.raises(ValueError, match='layer1.budget.binding'):
                runtime.get_requirement_clarification(identity)
        retry = {'action': 'retry_registry_repair',
            'request_sha256': canonical_sha256(request),
            'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
            'confirm_model_calls': True}
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.resolve_requirement_clarification(identity, retry)
        assert draft['consistency']['consistent']
        assert len(calls) == 3
        assert store.load_clarification(identity, 'repair-budget-2') is None
    finally:
        runtime.close()


def test_registry_repair_budget_write_before_persistence_can_resume(tmp_path):
    runtime, request, proposed, calls, model = _run(tmp_path)
    store = runtime._contract_store
    original_save = store.save_clarification

    def interrupt_budget(identity, stage, record):
        if stage == 'repair-budget-1':
            raise OSError('test-only registry budget not written')
        return original_save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_budget):
            with pytest.raises(Layer1CandidateError, match='budget not written') as failure:
                runtime.prepare_requirement_clarification(request)
        identity = failure.value.clarification_id
        assert len(calls) == 1
        assert store.load_clarification(identity, 'repair-budget-1') is None
        assert store.load_clarification(identity, 'object-registry-repair-1') is None
        recovery = runtime.get_requirement_clarification(identity)[
            'registry_repair_recovery']
        assert recovery['status'] == 'reservation_not_started'
        assert recovery['budget_slot'] is None
        assert recovery['model_result_uncertain'] is False
        retry = {'action': 'retry_registry_repair',
            'request_sha256': canonical_sha256(request),
            'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
            'confirm_model_calls': True}
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.resolve_requirement_clarification(identity, retry)
        assert draft['consistency']['consistent']
        assert len(calls) == 3
        assert store.load_clarification(identity, 'repair-budget-1') is not None
        assert store.load_clarification(identity, 'repair-budget-2') is None
    finally:
        runtime.close()


def test_manual_registry_revision_supersedes_pre_call_repair_offer(tmp_path):
    runtime, request, proposed, calls, model = _run(tmp_path)
    store = runtime._contract_store
    save = store.save_clarification

    def interrupt_intent(identity, stage, record):
        if stage.endswith('-intent'):
            raise OSError('test-only registry intent interrupted')
        return save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_intent):
            with pytest.raises(Layer1CandidateError, match='intent interrupted') as failure:
                runtime.prepare_requirement_clarification(request)
        identity = failure.value.clarification_id
        assert runtime.get_requirement_clarification(identity)[
            'registry_repair_recovery']['next_action'] == 'retry_registry_repair'
        corrected = deepcopy(proposed)
        corrected[0]['scope']['value'] = 'protocol'
        revision = {'action': 'submit_registry_revision',
            'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
            'candidate': {'objects': corrected}, 'confirm_model_calls': True,
            'change_evidence': [{'kind': 'object', 'id': corrected[0]['id'],
                'source_segment_ids': corrected[0]['source']['citation_ids'],
                'reason': 'Reviewer restored the cited scope'}]}
        def interrupt_manual_intent(who, stage, record):
            result = save(who, stage, record)
            if stage.endswith('-intent') and record.get('action') == 'submit_registry_revision':
                raise OSError('test-only manual registry intent interrupted')
            return result

        with patch.object(store, 'save_clarification', side_effect=interrupt_manual_intent):
            with pytest.raises(OSError, match='manual registry intent interrupted'):
                runtime.resolve_requirement_clarification(identity, revision)
        assert store.load_clarification(identity, 'registry-manual-revision-1') is None
        assert 'registry_repair_recovery' not in runtime.get_requirement_clarification(identity)
        pending_operation = next(row for row in runtime.get_requirement_clarification(
            identity)['repair_operations'] if row['action'] == 'submit_registry_revision')
        assert pending_operation['status'] == 'pending'
        pending_child_id = pending_operation['child_clarification_id']
        assert pending_child_id
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('pending manual registry called model')):
            with pytest.raises(ValueError, match='manual registry revision must finish'):
                runtime.resolve_requirement_clarification(identity, {
                    'action': 'retry_registry_repair',
                    'request_sha256': canonical_sha256(request),
                    'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
                    'confirm_model_calls': True})
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            child = runtime.resolve_requirement_clarification(identity, revision)
        assert child['consistency']['consistent']
        assert child['clarification_id'] == pending_child_id
        current = runtime.get_requirement_clarification(identity)
        assert 'registry_repair_recovery' not in current
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('manual child must not reopen automatic repair')):
            with pytest.raises(ValueError, match='repair_retry.binding'):
                runtime.resolve_requirement_clarification(identity, {
                    'action': 'retry_registry_repair',
                    'request_sha256': canonical_sha256(request),
                    'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
                    'confirm_model_calls': True})
    finally:
        runtime.close()


def test_second_registry_repair_resumes_reserved_slot_before_model_request(tmp_path):
    runtime, request, proposed, calls, normal_model = _run(tmp_path)
    store = runtime._contract_store
    repair_calls = []
    outage = {'active': True}

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'object_registry_repair_context' in body:
            repair_calls.append(body['object_registry_repair_context']['round_index'])
            if outage['active']:
                raise RuntimeError('test-only first registry repair outage')
        return normal_model(**kwargs)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(Layer1CandidateError, match='repair_provider_failed') as failure:
                runtime.prepare_requirement_clarification(request)
        identity = failure.value.clarification_id
        retry = {'action': 'retry_registry_repair',
            'request_sha256': canonical_sha256(request),
            'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
            'confirm_model_calls': True}
        outage['active'] = False
        second_op = canonical_sha256([identity, 'object_registry_repair', 2])[:24]
        save = store.save_clarification

        def interrupt_second_intent(who, stage, record):
            if stage == f'repair-op-{second_op}-intent':
                raise OSError('test-only second registry intent interrupted')
            return save(who, stage, record)

        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_second_intent):
            with pytest.raises(OSError, match='second registry intent interrupted'):
                runtime.resolve_requirement_clarification(identity, retry)
        assert repair_calls == [1]
        assert store.load_clarification(identity, 'repair-budget-2') is not None
        assert store.load_clarification(identity,
            f'repair-op-{second_op}-generation-request') is None
        recovery = runtime.get_requirement_clarification(identity)[
            'registry_repair_recovery']
        assert recovery['status'] == 'request_not_started'
        assert recovery['round_index'] == 2
        assert recovery['budget_slot'] == 2
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.resolve_requirement_clarification(identity, retry)
        assert draft['consistency']['consistent']
        assert repair_calls == [1, 2]
        assert store.load_clarification(identity, 'repair-budget-2') is not None
    finally:
        runtime.close()


def test_second_registry_repair_record_recovers_from_saved_patch(tmp_path):
    runtime, request, proposed, calls, normal_model = _run(tmp_path)
    store = runtime._contract_store
    original_save = store.save_clarification
    outage = {'active': True}
    repair_calls = []
    restarted = None

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'object_registry_repair_context' in body:
            repair_calls.append(kwargs)
            if outage['active']:
                raise RuntimeError('fixture registry provider outage')
        return normal_model(**kwargs)

    def interrupt_second(identity, stage, record):
        if stage == 'object-registry-repair-2':
            raise OSError('injected second registry repair write failure')
        return original_save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(Layer1CandidateError, match='repair_provider_failed') as caught:
                runtime.prepare_requirement_clarification(request)
            identity = caught.value.clarification_id
            retry = {'action': 'retry_registry_repair',
                'request_sha256': canonical_sha256(request),
                'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
                'confirm_model_calls': True}
            outage['active'] = False
            with patch.object(store, 'save_clarification', side_effect=interrupt_second):
                with pytest.raises(OSError, match='second registry repair write failure'):
                    runtime.resolve_requirement_clarification(identity, retry)
        assert len(repair_calls) == 2
        assert store.load_clarification(identity, 'object-registry-repair-2') is None
        second_op = canonical_sha256([identity, 'object_registry_repair', 2])[:24]
        assert store.load_clarification(
            identity, f'repair-op-{second_op}-generation-result')['raw_response']
        recovery = runtime.get_requirement_clarification(identity)[
            'registry_repair_recovery']
        assert recovery['status'] == 'attempt_write_pending'
        assert recovery['round_index'] == 2
        assert recovery['next_action'] == 'retry_registry_repair'

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'

        def extraction_only(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'object_registry_repair_context' in body or 'object_registry' not in body:
                raise AssertionError('saved second patch must be reused')
            return normal_model(**kwargs)

        with patch.object(restarted, '_call_generation_chat', side_effect=extraction_only):
            draft = restarted.resolve_requirement_clarification(identity, retry)
        assert draft['consistency']['consistent']
        assert len(repair_calls) == 2
        assert len(calls) == 3
        assert store.load_clarification(identity, 'object-registry-repair-2')['registry']
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


def test_second_registry_result_unknown_stays_uncertain_without_recall(tmp_path):
    runtime, request, proposed, _, normal_model = _run(tmp_path)
    store = runtime._contract_store
    original_save = store.save_clarification
    outage = {'active': True}
    repair_calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'object_registry_repair_context' in body:
            repair_calls.append(kwargs)
            if outage['active']:
                raise RuntimeError('fixture registry provider outage')
        return normal_model(**kwargs)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(Layer1CandidateError, match='repair_provider_failed') as caught:
                runtime.prepare_requirement_clarification(request)
            identity = caught.value.clarification_id
            retry = {'action': 'retry_registry_repair',
                'request_sha256': canonical_sha256(request),
                'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
                'confirm_model_calls': True}
            second_op = canonical_sha256([identity, 'object_registry_repair', 2])[:24]

            def interrupt_result(who, stage, record):
                if stage == f'repair-op-{second_op}-generation-result':
                    raise OSError('injected second result write failure')
                return original_save(who, stage, record)

            outage['active'] = False
            with patch.object(store, 'save_clarification', side_effect=interrupt_result):
                with pytest.raises(ValueError, match='object_registry.repair.uncertain'):
                    runtime.resolve_requirement_clarification(identity, retry)
            assert len(repair_calls) == 2
            assert store.load_clarification(
                identity, 'object-registry-repair-2')['model_result_uncertain'] is True
            recovery = runtime.get_requirement_clarification(identity)[
                'registry_repair_recovery']
            assert recovery['status'] == 'result_unknown'
            assert recovery['next_action'] is None
            with pytest.raises(ValueError, match='repair_retry.uncertain'):
                runtime.resolve_requirement_clarification(identity, retry)
            assert len(repair_calls) == 2
    finally:
        runtime.close()


def test_registry_repair_retry_cannot_create_third_round(tmp_path):
    runtime, request, proposed, _, normal_model = _run(tmp_path)
    repair_calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'object_registry_repair_context' in body:
            repair_calls.append(kwargs)
            raise RuntimeError('fixture registry provider outage')
        return normal_model(**kwargs)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(Layer1CandidateError, match='repair_provider_failed') as caught:
                runtime.prepare_requirement_clarification(request)
            identity = caught.value.clarification_id
            retry = {'action': 'retry_registry_repair',
                'request_sha256': canonical_sha256(request),
                'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
                'confirm_model_calls': True}
            with pytest.raises(ValueError, match='repair_provider_failed'):
                runtime.resolve_requirement_clarification(identity, retry)
            assert len(repair_calls) == 2
            with pytest.raises(ValueError, match='repair_exhausted'):
                runtime.resolve_requirement_clarification(identity, retry)
            assert len(repair_calls) == 2
            assert runtime._contract_store.load_clarification(
                identity, 'object-registry-repair-2')['repair_diagnostic'][
                    'next_action'] == 'manual_registry_revision'
    finally:
        runtime.close()


def test_manual_registry_revision_cannot_race_explicit_retry(tmp_path):
    runtime, request, proposed, _, normal_model = _run(tmp_path)
    restarted = None

    def failing_model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'object_registry_repair_context' in body:
            raise RuntimeError('fixture registry provider outage')
        return normal_model(**kwargs)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=failing_model):
            with pytest.raises(Layer1CandidateError, match='repair_provider_failed') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        corrected = deepcopy(proposed)
        corrected[0]['scope']['value'] = 'protocol'
        manual = {'action': 'submit_registry_revision',
            'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
            'candidate': {'objects': corrected}, 'confirm_model_calls': True,
            'change_evidence': [{'kind': 'object', 'id': corrected[0]['id'],
                'source_segment_ids': corrected[0]['source']['citation_ids'],
                'reason': 'Reviewer restored the cited scope'}]}
        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with _working_candidate_guard(runtime, identity), \
             patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('must not call model during edit')):
            with pytest.raises(ValueError, match='working_review.concurrent'):
                restarted.resolve_requirement_clarification(identity, manual)
        assert restarted._contract_store.load_clarification(
            identity, 'registry-manual-revision-1') is None
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


def test_duplicate_manual_registry_revision_calls_one_child_extraction(tmp_path):
    runtime, request, proposed, calls, normal_model = _run(tmp_path)
    second = None

    def failing_model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'object_registry_repair_context' in body:
            raise RuntimeError('fixture registry provider outage')
        return normal_model(**kwargs)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=failing_model):
            with pytest.raises(Layer1CandidateError, match='repair_provider_failed') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        corrected = deepcopy(proposed)
        corrected[0]['scope']['value'] = 'protocol'
        manual = {'action': 'submit_registry_revision',
            'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
            'candidate': {'objects': corrected}, 'confirm_model_calls': True,
            'change_evidence': [{'kind': 'object', 'id': corrected[0]['id'],
                'source_segment_ids': corrected[0]['source']['citation_ids'],
                'reason': 'Reviewer restored the cited scope'}]}
        second = _runtime(tmp_path); second.deepseek_api_key = 'test-only'
        entered, release = Event(), Event()
        before = len(calls)

        def delayed(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'object_registry' in body:
                entered.set()
                if not release.wait(10):
                    raise TimeoutError('fixture child extraction not released')
            return normal_model(**kwargs)

        with patch.object(runtime, '_call_generation_chat', side_effect=delayed), \
             patch.object(second, '_call_generation_chat', side_effect=delayed):
            with ThreadPoolExecutor(max_workers=2) as pool:
                first = pool.submit(runtime.resolve_requirement_clarification,
                                    identity, manual)
                assert entered.wait(10)
                try:
                    with pytest.raises(ValueError, match='working_review.concurrent'):
                        second.resolve_requirement_clarification(identity, manual)
                finally:
                    release.set()
                draft = first.result(timeout=20)
            assert second.resolve_requirement_clarification(identity, manual) == draft
        assert len(calls) == before + 1
        assert runtime.get_requirement_clarification(identity)[
            'registry_revision_child_id'] == draft['clarification_id']
    finally:
        if second is not None:
            second.close()
        runtime.close()


def test_invalid_scope_registry_is_repaired_before_extraction_with_original_preserved(tmp_path):
    runtime, request, proposed, calls, model = _run(tmp_path)
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        original = runtime._contract_store.load_clarification(identity, 'object-registry')
        repair = runtime._contract_store.load_clarification(identity, 'object-registry-repair-1')
        assert original['candidate']['objects'] == proposed
        assert original['raw_response'] and original['error'].startswith('object_registry.scope')
        assert repair['context']['parent_candidate_sha256'] == original['candidate_sha256']
        assert repair['receipt']['new_candidate_sha256'] == repair['candidate_sha256']
        assert repair['registry']['registry_sha256'] == draft['extraction']['initial_object_registry']['registry_sha256']
        assert len(calls) == 3
        assert draft['consistency']['consistent'] and not draft['semantic_fidelity_passed']
        assert runtime._contract_store.load_clarification(identity, 'repair-budget-1')
    finally:
        runtime.close()


def test_first_extraction_recovery_reuses_accepted_registry(tmp_path):
    runtime, request, _, calls, model = _run(tmp_path)
    store = runtime._contract_store
    save = store.save_clarification

    def interrupt_raw(identity, stage, record):
        if stage == 'extraction-raw':
            raise OSError('injected first extraction raw interruption')
        return save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_raw):
            with pytest.raises(Layer1CandidateError, match='first extraction raw') as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        assert len(calls) == 3
        assert store.load_clarification(identity, 'extraction-result') is not None
        assert store.load_clarification(identity, 'object-registry-repair-1') is not None

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            draft = restarted.resolve_requirement_clarification(identity, {
                'action': 'retry_initial_extraction',
                'request_sha256': canonical_sha256(request),
                'confirm_model_calls': True})
        assert draft['consistency']['consistent']
        assert len(calls) == 3
    finally:
        if 'restarted' in locals():
            restarted.close()
        runtime.close()


def test_accepted_registry_can_start_extraction_after_preflight_interruption(tmp_path):
    runtime, request, _, calls, model = _run(tmp_path)
    restarted = None
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch('sylph_tr.runtime.api.runtime_clarification._call_first_extraction',
                   side_effect=OSError('injected before extraction request')):
            with pytest.raises(Layer1CandidateError, match='before extraction request') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        store = runtime._contract_store
        assert store.load_clarification(identity, 'object-registry-repair-1')['registry']
        assert store.load_clarification(identity, 'extraction-request') is None
        assert len(calls) == 2
        current = runtime.get_requirement_clarification(identity)
        assert current['initial_extraction_recovery']['status'] == 'not_started'
        assert current['initial_extraction_recovery']['next_action'] == 'retry_initial_extraction'

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        retry = {'action': 'retry_initial_extraction',
            'request_sha256': canonical_sha256(request),
            'confirm_model_calls': True}
        loaded = restarted._contract_store.load_clarification

        def altered_registry(who, stage):
            record = loaded(who, stage)
            if stage == 'object-registry-repair-1':
                record = deepcopy(record)
                record['candidate_sha256'] = '0' * 64
            return record

        with patch.object(restarted._contract_store, 'load_clarification',
                          side_effect=altered_registry), \
             patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('tampered registry must not call model')):
            with pytest.raises(ValueError, match='accepted registry changed'):
                restarted.resolve_requirement_clarification(identity, retry)

        def extraction_only(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'object_registry_repair_context' in body or 'object_registry' not in body:
                raise AssertionError('accepted object table must be reused')
            return model(**kwargs)

        with patch.object(restarted, '_call_generation_chat', side_effect=extraction_only):
            draft = restarted.resolve_requirement_clarification(identity, retry)
        assert draft['consistency']['consistent']
        assert len(calls) == 3
        assert store.load_clarification(identity, 'extraction-request') is not None
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


def test_unrepaired_registry_can_start_extraction_after_preflight_interruption(tmp_path):
    request, candidate = valid_case()
    request['object_registry_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []
    restarted = None

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        calls.append(body)
        if 'object_registry' not in body:
            return _completion({'objects': candidate['structure']['objects']})
        registry = body['object_registry']
        mapping = registry['handle_to_id']

        def remap(value):
            if isinstance(value, dict):
                return {key: remap(item) for key, item in value.items()}
            if isinstance(value, list):
                return [remap(item) for item in value]
            return mapping.get(value, value) if isinstance(value, str) else value

        result = remap(candidate)
        result['structure']['objects'] = registry['objects']
        return _completion(result)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch('sylph_tr.runtime.api.runtime_clarification._call_first_extraction',
                   side_effect=OSError('injected before extraction request')):
            with pytest.raises(Layer1CandidateError, match='before extraction request') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        assert len(calls) == 1
        assert runtime.get_requirement_clarification(identity)[
            'initial_extraction_recovery']['status'] == 'not_started'
        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat', side_effect=model):
            draft = restarted.resolve_requirement_clarification(identity, {
                'action': 'retry_initial_extraction',
                'request_sha256': canonical_sha256(request),
                'confirm_model_calls': True})
        assert draft['consistency']['consistent']
        assert len(calls) == 2
        assert 'object_registry' in calls[-1]
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


def test_source_child_replays_saved_registry_proposal_after_attempt_write_failure(tmp_path):
    runtime, request, _, calls, model = _run(tmp_path)
    store = runtime._contract_store
    save = store.save_clarification
    restarted = None

    def interrupt_parent_raw(identity, stage, record):
        if stage == 'extraction-raw':
            raise OSError('injected parent raw write failure')
        return save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_parent_raw):
            with pytest.raises(Layer1CandidateError) as parent_failure:
                runtime.prepare_requirement_clarification(request)
        parent_id = parent_failure.value.clarification_id
        parent = runtime.get_requirement_clarification(parent_id)
        assert parent['status'] == 'working_candidate'
        assert len(calls) == 3
        payload = {'action': 'submit_source_revision',
            'source_kind': 'original_replacement',
            'parent_source_sha256': text_sha256(request['natural_language']),
            'parent_candidate_sha256': canonical_sha256(
                parent['revision_editor']['candidate']),
            'replacement_original_text': request['natural_language'] +
                '\n\nThe original source has a newly supplied appendix.',
            'reason': 'Complete corrected original', 'confirm_model_calls': True}

        def interrupt_child_registry(identity, stage, record):
            if stage == 'object-registry':
                raise OSError('injected child registry write failure')
            return save(identity, stage, record)

        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_child_registry):
            with pytest.raises(Layer1CandidateError, match='child registry write') as failure:
                runtime.resolve_requirement_clarification(parent_id, payload)
        child_id = failure.value.clarification_id
        assert len(calls) == 4
        assert store.load_clarification(child_id, 'registry-proposal-result') is not None
        assert store.load_clarification(child_id, 'object-registry') is None

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat', side_effect=model):
            child = restarted.resolve_requirement_clarification(parent_id, payload)
        assert child['clarification_id'] == child_id
        assert child['consistency']['consistent']
        assert len(calls) == 6
        assert store.load_clarification(child_id, 'draft') is not None
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


def test_initial_registry_result_survives_attempt_write_interruption(tmp_path):
    runtime, request, proposed, calls, model = _run(tmp_path)
    store = runtime._contract_store
    save = store.save_clarification

    def interrupt_registry(identity, stage, record):
        if stage == 'object-registry':
            raise OSError('injected initial registry attempt interruption')
        return save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_registry):
            with pytest.raises(Layer1CandidateError, match='initial registry attempt') as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        assert len(calls) == 1
        assert store.load_clarification(identity, 'object-registry') is None
        assert store.load_clarification(identity, 'registry-proposal-request') is not None
        result = store.load_clarification(identity, 'registry-proposal-result')
        assert result['raw_response'] is not None
        working = runtime.get_requirement_clarification(identity)
        assert working['status'] == 'working_candidate'
        assert working['registry_candidate']['objects'] == proposed
        assert working['registry_proposal_recovery']['status'] == 'result_saved'

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        from sylph_tr.runtime.api import runtime_clarification as api

        schema = api.object_proposal_schema

        def changed_schema(*args, **kwargs):
            return {**schema(*args, **kwargs), 'x-test-schema-change': True}

        with patch.object(api, 'object_proposal_schema', side_effect=changed_schema), \
             patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            with pytest.raises(ValueError, match='proposal.binding'):
                restarted.resolve_requirement_clarification(identity, {
                    'action': 'retry_registry_proposal',
                    'request_sha256': canonical_sha256(request),
                    'confirm_model_calls': True})
        assert store.load_clarification(identity, 'object-registry') is None
        with patch.object(restarted, '_call_generation_chat', side_effect=model):
            draft = restarted.resolve_requirement_clarification(identity, {
                'action': 'retry_registry_proposal',
                'request_sha256': canonical_sha256(request),
                'confirm_model_calls': True})
        assert draft['consistency']['consistent']
        assert sum('object_registry' not in body and
                   'object_registry_repair_context' not in body for body in calls) == 1
        assert len(calls) == 3
        assert store.load_clarification(identity, 'object-registry')['raw_response'] == (
            result['raw_response'])
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            again = restarted.resolve_requirement_clarification(identity, {
                'action': 'retry_registry_proposal',
                'request_sha256': canonical_sha256(request),
                'confirm_model_calls': True})
            assert again['clarification_id'] == identity
            with pytest.raises(ValueError, match='recovery_binding'):
                restarted.resolve_requirement_clarification(identity, {
                    'action': 'retry_registry_proposal',
                    'request_sha256': '0' * 64,
                    'confirm_model_calls': True})
        assert len(calls) == 3
    finally:
        if 'restarted' in locals():
            restarted.close()
        runtime.close()


def test_initial_registry_unknown_result_never_repeats_proposal(tmp_path):
    runtime, request, _, calls, model = _run(tmp_path)
    store = runtime._contract_store
    save = store.save_clarification

    def interrupt_result(identity, stage, record):
        if stage == 'registry-proposal-result':
            raise OSError('injected registry result interruption')
        return save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_result):
            with pytest.raises(Layer1CandidateError, match='registry result interruption') as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        assert len(calls) == 1
        assert store.load_clarification(identity, 'registry-proposal-request') is not None
        assert store.load_clarification(identity, 'registry-proposal-result') is None
        assert store.load_clarification(identity, 'object-registry') is None
        working = runtime.get_requirement_clarification(identity)
        assert working['registry_proposal_recovery']['status'] == 'result_unknown'
        assert working['registry_proposal_recovery']['next_action'] is None
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            with pytest.raises(ValueError, match='uncertain'):
                runtime.resolve_requirement_clarification(identity, {
                    'action': 'retry_registry_proposal',
                    'request_sha256': canonical_sha256(request),
                    'confirm_model_calls': True})
        assert len(calls) == 1
    finally:
        runtime.close()


def test_registry_proposal_recovery_respects_cross_process_candidate_guard(tmp_path):
    owner, request, _, _, model = _run(tmp_path)
    store = owner._contract_store
    save = store.save_clarification

    def interrupted(identity, stage, record):
        if stage == 'object-registry':
            raise OSError('test-only registry attempt interruption')
        return save(identity, stage, record)

    peer = _runtime(tmp_path); peer.deepseek_api_key = 'test-only'
    try:
        with patch.object(owner, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupted):
            with pytest.raises(Layer1CandidateError, match='registry attempt interruption') as failure:
                owner.prepare_requirement_clarification(request)
        identity = failure.value.clarification_id
        payload = {'action': 'retry_registry_proposal',
            'request_sha256': canonical_sha256(request), 'confirm_model_calls': True}
        with _working_candidate_guard(owner, identity):
            with patch.object(peer, '_call_generation_chat',
                              side_effect=AssertionError('duplicate provider call')):
                with pytest.raises(ValueError, match='uncertain'):
                    peer.resolve_requirement_clarification(identity, payload)
        assert store.load_clarification(identity, 'object-registry') is None
        assert store.load_extraction_attempt(identity, 0) is None
    finally:
        peer.close()
        owner.close()


def test_initial_registry_request_reservation_race_does_not_call_model(tmp_path):
    runtime, request, _, calls, model = _run(tmp_path)
    store = runtime._contract_store
    save = store.save_clarification

    def competing_reservation(identity, stage, record):
        if stage == 'registry-proposal-request':
            save(identity, stage, record)
            raise FileExistsError('another worker reserved proposal')
        return save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=competing_reservation):
            with pytest.raises(Layer1CandidateError, match='uncertain') as error:
                runtime.prepare_requirement_clarification(request)
        assert calls == []
        identity = error.value.clarification_id
        assert store.load_clarification(identity, 'registry-proposal-request') is not None
        assert store.load_clarification(identity, 'registry-proposal-result') is None
        assert runtime.get_requirement_clarification(identity)[
            'registry_proposal_recovery']['model_result_uncertain'] is True
    finally:
        runtime.close()


def test_registry_patch_cannot_escape_scope_or_invent_session(tmp_path):
    runtime, request, proposed, calls, model = _run(tmp_path, bad_patch=True)
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='registry|budget|scope') as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        current = runtime.get_requirement_clarification(identity)
        assert current['status'] == 'working_candidate'
        assert current['registry_candidate']['objects'] == proposed
        assert current['registry_diagnostics']
        history = current['registry_repair_history']
        assert history['schema_version'] == 'sylph-tr.object-registry-repair-history/1.0'
        assert [row['round_index'] for row in history['attempts']] == [1, 2]
        assert history['attempts'][0]['repair_diagnostic']['edit_index'] == 0
        assert history['attempts'][0]['repair_diagnostic']['path'] == '/objects/0/scope'
        assert history['attempts'][1]['repair_diagnostic']['code'] == 'object_registry.no_progress'
        assert history['attempts'][1]['record_stage'] == 'object-registry-repair-2'
        assert runtime._contract_store.load_clarification(identity, 'object-registry-repair-2')
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        assert len(calls) == 3  # original object proposal plus exactly two bounded repair calls
    finally:
        runtime.close()


@pytest.mark.parametrize('failure,expected_code', [
    ('incomplete', 'object_registry.repair.response_incomplete'),
    ('invalid_json', 'object_registry.repair.response_json'),
    ('downgrade', 'object_registry.repair.response_mode'),
    ('malformed_mode', 'object_registry.repair.response_mode'),
    ('malformed_envelope', 'object_registry.repair.response_incomplete'),
])
def test_registry_repair_records_unusable_response_and_retries_with_diagnostic(
        tmp_path, failure, expected_code):
    runtime, request, proposed, calls, model = _run(tmp_path)
    repair_calls = 0

    def first_bad(**kwargs):
        nonlocal repair_calls
        response = model(**kwargs)
        body = json.loads(kwargs['messages'][1]['content'])
        if 'object_registry_repair_context' in body:
            repair_calls += 1
            if repair_calls == 1:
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
            else:
                assert body['previous_repair']['diagnostic']['code'] == expected_code
        return response

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=first_bad):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        saved = runtime._contract_store.load_clarification(
            identity, 'object-registry-repair-1')
        diagnostic = saved['repair_diagnostic']
        assert diagnostic['code'] == expected_code
        assert diagnostic['stage'] == 'provider_response'
        assert diagnostic['raw_response_sha256'] == \
            canonical_sha256(saved['raw_patch_response'])
        assert saved['patch'] is None
        assert runtime._contract_store.load_clarification(
            identity, 'object-registry-repair-2')['previous_repair']['diagnostic'] == diagnostic
        history = runtime.get_requirement_clarification(identity)['registry_repair_history']
        assert history['attempts'][0]['repair_diagnostic'] == diagnostic
        assert history['attempts'][1]['error'] is None
        assert len(calls) == 4
    finally:
        runtime.close()


def test_content_repair_recovery_uses_corrected_object_registry(tmp_path):
    runtime, request, proposed, calls, registry_model = _run(tmp_path)
    store = runtime._contract_store
    original_attempt = store.save_extraction_attempt

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'repair_context' in body and 'object_registry_repair_context' not in body:
            context = body['repair_context']
            candidate = body['candidate']
            return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
                'context_sha256': context['context_sha256'], 'decision': 'patch',
                'reason': 'Restore missing section questions',
                'edits': [{'op': 'replace_section_question',
                           'path': f'/sections/{name}/question', 'value': '',
                           'source_segment_ids': row['citation_ids'],
                           'reason': 'No additional question is proposed'}
                          for name, row in candidate['sections'].items()]})
        response = registry_model(**kwargs)
        if 'object_registry' in body and 'object_registry_repair_context' not in body:
            candidate = json.loads(response['choices'][0]['message']['content'])
            for section in candidate['sections'].values():
                del section['question']
            return _completion(candidate)
        return response

    def interrupt_content_attempt(identity, round_index, record):
        if round_index == 1:
            raise OSError('injected content attempt interruption')
        return original_attempt(identity, round_index, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_extraction_attempt', side_effect=interrupt_content_attempt):
            with pytest.raises(Layer1CandidateError, match='content attempt interruption') as error:
                runtime.prepare_requirement_clarification(request)
        identity = error.value.clarification_id
        assert store.load_clarification(identity, 'object-registry')['registry'] is None
        assert store.load_clarification(identity, 'object-registry-repair-1')['registry'] is not None
        first = store.load_extraction_attempt(identity, 0)
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('duplicate model call')):
            draft = runtime.resolve_requirement_clarification(identity, {
                'action': 'retry_content_repair',
                'parent_candidate_sha256': first['candidate_sha256'],
                'confirm_model_calls': True})
        assert draft['consistency']['consistent']
        assert draft['extraction']['repair_rounds'] == 1
    finally:
        runtime.close()


def test_registry_patch_v13_cites_and_checks_all_eleven_independent_scope_edits():
    request, candidate = valid_case()
    original = {'objects': deepcopy(candidate['structure']['objects'])}
    for obj in original['objects']:
        obj['scope']['value'] = 'totp'
    context = build_registry_repair_context(original, request['natural_language'], round_index=1)
    assert len(context['inspection']['allowed_paths']) == 11
    patch = {'schema_version': 'sylph-tr.object-registry-patch/1.3',
             'context_sha256': context['context_sha256'], 'decision': 'patch',
             'reason': 'Restore each object to the source-supported protocol scope',
             'edits': [{'op': 'replace_scope', 'path': f'/objects/{index}/scope',
                        'value': {'status': 'specified', 'value': 'protocol',
                                  'question': obj['scope']['question']},
                        'source_segment_ids': obj['source']['citation_ids'],
                        'reason': 'The cited object belongs to the protocol'}
                       for index, obj in enumerate(original['objects'])]}
    repaired, registry, receipt = apply_registry_patch(
        original, patch, context, request['natural_language'])
    assert registry['registry_sha256'] == receipt['registry_sha256']
    assert all(obj['scope']['value'] == 'protocol' for obj in repaired['objects'])
    assert original['objects'][0]['scope']['value'] == 'totp'
    legacy = {**patch, 'schema_version': 'sylph-tr.object-registry-patch/1.2'}
    with pytest.raises(ValueError, match='malformed patch'):
        apply_registry_patch(original, legacy, context, request['natural_language'])
    uncited = deepcopy(patch)
    uncited['edits'][0]['source_segment_ids'] = ['source_missing']
    with pytest.raises(ValueError, match='exact object source citation'):
        apply_registry_patch(original, uncited, context, request['natural_language'])


def test_invalid_kind_registry_accepts_cited_manual_revision_then_resumes_extraction(tmp_path):
    request, candidate = valid_case(); request['object_registry_gate'] = True
    objects = deepcopy(candidate['structure']['objects'])
    wrong = deepcopy(objects); wrong[0]['kind'] = 'invented_kind'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'object_registry_repair_context' in body:
            return _completion({'schema_version': 'sylph-tr.object-registry-patch/1.1',
                'context_sha256': body['object_registry_repair_context']['context_sha256'],
                'decision': 'information_needed', 'reason': 'Source kind needs human interpretation',
                'edits': []})
        if 'object_registry' not in body:
            return _completion({'objects': wrong})
        registry = body['object_registry']; mapping = registry['handle_to_id']
        def remap(value):
            if isinstance(value, dict): return {key: remap(item) for key, item in value.items()}
            if isinstance(value, list): return [remap(item) for item in value]
            return mapping.get(value, value) if isinstance(value, str) else value
        result = remap(candidate); result['structure']['objects'] = registry['objects']
        return _completion(result)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError, match='object_registry') as failure:
                runtime.prepare_requirement_clarification(request)
            identity = failure.value.clarification_id
            parent = runtime.get_requirement_clarification(identity)
            assert parent['failure_stage'] == 'object_registry'
            assert len(calls) == 2
            corrected = {'objects': objects}
            payload = {'action': 'submit_registry_revision',
                'parent_candidate_sha256': canonical_sha256({'objects': wrong}),
                'candidate': corrected, 'confirm_model_calls': True,
                'change_evidence': [{'kind': 'object', 'id': objects[0]['id'],
                    'source_segment_ids': objects[0]['source']['citation_ids'],
                    'reason': 'Reviewer corrected the cited object kind'}]}
            no_evidence = deepcopy(payload)
            no_evidence['change_evidence'] = []
            with pytest.raises(ValueError, match='evidence'):
                runtime.resolve_requirement_clarification(identity, no_evidence)
            assert len(calls) == 2
            draft = runtime.resolve_requirement_clarification(identity, payload)
            assert draft['consistency']['consistent']
            assert draft['extraction']['parent_clarification_id'] == identity
            assert len(calls) == 3
            assert runtime.get_requirement_clarification(identity)['registry_revision_child_id'] == draft['clarification_id']
            assert runtime.resolve_requirement_clarification(identity, payload) == draft
            assert len(calls) == 3
    finally:
        runtime.close()


def test_invalid_kind_registry_is_repaired_with_cited_bounded_patch(tmp_path):
    request, candidate = valid_case(); request['object_registry_gate'] = True
    proposed = deepcopy(candidate['structure']['objects'])
    proposed[0]['kind'] = 'invented_kind'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'object_registry_repair_context' in body:
            context = body['object_registry_repair_context']
            assert context['inspection']['allowed_paths'] == ['/objects/0/kind']
            return _completion({'schema_version': 'sylph-tr.object-registry-patch/1.1',
                'context_sha256': context['context_sha256'], 'decision': 'patch',
                'reason': 'Correct the invalid object kind from the cited source',
                'edits': [{'op': 'replace_kind', 'path': '/objects/0/kind',
                    'value': candidate['structure']['objects'][0]['kind'],
                    'source_segment_ids': proposed[0]['source']['citation_ids'],
                    'reason': 'The cited source identifies this object'}]})
        if 'object_registry' not in body:
            return _completion({'objects': proposed})
        registry = body['object_registry']; mapping = registry['handle_to_id']
        def remap(value):
            if isinstance(value, dict): return {key: remap(item) for key, item in value.items()}
            if isinstance(value, list): return [remap(item) for item in value]
            return mapping.get(value, value) if isinstance(value, str) else value
        result = remap(candidate); result['structure']['objects'] = registry['objects']
        return _completion(result)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        assert draft['consistency']['consistent']
        assert not draft['semantic_fidelity_passed']
        original = runtime._contract_store.load_clarification(draft['clarification_id'], 'object-registry')
        repaired = runtime._contract_store.load_clarification(draft['clarification_id'], 'object-registry-repair-1')
        assert original['candidate']['objects'][0]['kind'] == 'invented_kind'
        assert repaired['candidate']['objects'][0]['kind'] == candidate['structure']['objects'][0]['kind']
        assert len(calls) == 3
    finally:
        runtime.close()


def test_kind_patch_requires_diagnostic_source_and_valid_kind():
    request, candidate = valid_case()
    source = request['natural_language']
    proposal = {'objects': deepcopy(candidate['structure']['objects'])}
    proposal['objects'][0]['kind'] = 'invented_kind'
    inspection = inspect_registry_proposal(proposal, source)
    assert inspection['allowed_paths'] == ['/objects/0/kind']
    context = build_registry_repair_context(proposal, source, round_index=1)
    edit = {'op': 'replace_kind', 'path': '/objects/0/kind', 'value': 'role',
            'source_segment_ids': proposal['objects'][0]['source']['citation_ids'],
            'reason': 'Cited source identifies the object'}
    base = {'schema_version': 'sylph-tr.object-registry-patch/1.1',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Correct invalid kind', 'edits': [edit]}
    for mutation in (
            {'path': '/objects/1/kind'},
            {'value': 'invented_kind'},
            {'source_segment_ids': ['not-a-source-segment']},
            {'op': 'replace_scope'}):
        invalid = deepcopy(base); invalid['edits'][0].update(mutation)
        with pytest.raises(ValueError, match='object_registry'):
            apply_registry_patch(proposal, invalid, context, source)


@pytest.mark.parametrize('broken_path', [None, [], 7])
def test_malformed_registry_patch_path_has_field_diagnostic(broken_path):
    request, candidate = valid_case()
    source = request['natural_language']
    proposal = {'objects': deepcopy(candidate['structure']['objects'])}
    proposal['objects'][0]['scope']['value'] = 'not_a_session'
    context = build_registry_repair_context(proposal, source, round_index=1)
    patch_body = {'schema_version': 'sylph-tr.object-registry-patch/1.3',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Attempt to repair scope',
        'edits': [{'op': 'replace_scope', 'path': broken_path,
            'value': {'status': 'specified', 'value': 'protocol', 'question': ''},
            'source_segment_ids': proposal['objects'][0]['source']['citation_ids'],
            'reason': 'Cited source identifies the scope'}]}
    with pytest.raises(RegistryPatchError) as failure:
        apply_registry_patch(proposal, patch_body, context, source)
    diagnostic = failure.value.diagnostic
    assert diagnostic['schema_version'] == 'sylph-tr.object-registry-patch-diagnostic/1.0'
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == '/edits/0/path'
    assert diagnostic['attempted_value'] == broken_path
    assert diagnostic['expected_type'] == 'string'


def test_malformed_registry_decision_has_machine_diagnostic():
    request, candidate = valid_case()
    source = request['natural_language']
    proposal = {'objects': deepcopy(candidate['structure']['objects'])}
    proposal['objects'][0]['scope']['value'] = 'not_a_session'
    context = build_registry_repair_context(proposal, source, round_index=1)
    malformed = {'schema_version': 'sylph-tr.object-registry-patch/1.3',
        'context_sha256': context['context_sha256'], 'decision': [],
        'reason': 'Malformed model response', 'edits': []}
    with pytest.raises(ValueError) as failure:
        apply_registry_patch(proposal, malformed, context, source)
    diagnostic = failure.value.diagnostic
    assert diagnostic['schema_version'] == 'sylph-tr.object-registry-patch-diagnostic/1.0'
    assert diagnostic['edit_index'] is None
    assert diagnostic['path'] == '/decision'
    assert diagnostic['attempted_value'] == []
    assert diagnostic['expected_type'] == ['patch', 'information_needed', 'unsupported']


def test_registry_model_can_report_information_needed_after_malformed_patch(tmp_path):
    runtime, request, proposed, calls, normal_model = _run(tmp_path)
    repairs = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'object_registry_repair_context' not in body:
            return normal_model(**kwargs)
        repairs.append(body)
        context = body['object_registry_repair_context']
        if len(repairs) == 2:
            assert body['previous_repair']['diagnostic']['path'] == '/decision'
            assert body['previous_repair']['diagnostic']['attempted_value'] == []
        return _completion({'schema_version': 'sylph-tr.object-registry-patch/1.3',
            'context_sha256': context['context_sha256'],
            'decision': [] if len(repairs) == 1 else 'information_needed',
            'reason': 'The cited source does not resolve the scope', 'edits': []})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(Layer1CandidateError, match='information_needed') as failure:
                runtime.prepare_requirement_clarification(request)
        history = runtime.get_requirement_clarification(
            failure.value.clarification_id)['registry_repair_history']['attempts']
        assert len(repairs) == 2
        assert history[0]['repair_diagnostic']['path'] == '/decision'
        assert 'information_needed' in history[1]['error']
        assert history[1]['repair_diagnostic'] is None
    finally:
        runtime.close()


def test_repeated_malformed_registry_path_retains_no_progress_diagnostic(tmp_path):
    runtime, request, proposed, calls, normal_model = _run(tmp_path)
    attempts = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'object_registry_repair_context' not in body:
            return normal_model(**kwargs)
        context = body['object_registry_repair_context']
        attempts.append(context['round_index'])
        return _completion({'schema_version': 'sylph-tr.object-registry-patch/1.3',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': f'Attempt {len(attempts)}',
            'edits': [{'op': 'replace_scope', 'path': None,
                'value': {'status': 'specified', 'value': 'protocol', 'question': ''},
                'source_segment_ids': proposed[0]['source']['citation_ids'],
                'reason': f'Attempt {len(attempts)}'}]})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(Layer1CandidateError, match='no_progress') as failure:
                runtime.prepare_requirement_clarification(request)
        history = runtime.get_requirement_clarification(
            failure.value.clarification_id)['registry_repair_history']['attempts']
        assert attempts == [1, 2]
        assert history[0]['repair_diagnostic']['path'] == '/edits/0/path'
        assert history[1]['repair_diagnostic']['code'] == 'object_registry.no_progress'
        assert history[1]['repair_diagnostic']['path'] == '/edits/0/path'
    finally:
        runtime.close()


def test_missing_kind_field_can_be_restored_without_changing_other_objects():
    request, candidate = valid_case()
    source = request['natural_language']
    proposal = {'objects': deepcopy(candidate['structure']['objects'])}
    expected_kind = proposal['objects'][0].pop('kind')
    context = build_registry_repair_context(proposal, source, round_index=1)
    assert context['inspection']['allowed_paths'] == ['/objects/0/kind']
    patch = {'schema_version': 'sylph-tr.object-registry-patch/1.1',
             'context_sha256': context['context_sha256'], 'decision': 'patch',
             'reason': 'Restore the cited kind',
             'edits': [{'op': 'replace_kind', 'path': '/objects/0/kind',
                        'value': expected_kind,
                        'source_segment_ids': proposal['objects'][0]['source']['citation_ids'],
                        'reason': 'The cited source identifies this object'}]}
    revised, registry, receipt = apply_registry_patch(proposal, patch, context, source)
    assert revised == {'objects': candidate['structure']['objects']}
    assert registry['source_sha256'] == receipt['source_sha256']
    assert not receipt['semantic_fidelity_passed']


def test_kind_and_scope_errors_are_diagnosed_and_patched_atomically():
    request, candidate = valid_case()
    source = request['natural_language']
    proposal = {'objects': deepcopy(candidate['structure']['objects'])}
    expected_kind = proposal['objects'][0]['kind']
    proposal['objects'][0]['kind'] = 'invented_kind'
    proposal['objects'][0]['scope']['value'] = 'not_a_session'
    context = build_registry_repair_context(proposal, source, round_index=1)
    assert set(context['inspection']['allowed_paths']) == {
        '/objects/0/kind', '/objects/0/scope'}
    cited = proposal['objects'][0]['source']['citation_ids']
    patch = {'schema_version': 'sylph-tr.object-registry-patch/1.1',
             'context_sha256': context['context_sha256'], 'decision': 'patch',
             'reason': 'Correct both independently diagnosed object fields',
             'edits': [
                 {'op': 'replace_kind', 'path': '/objects/0/kind',
                  'value': expected_kind, 'source_segment_ids': cited,
                 'reason': 'Source identifies the kind'},
                 {'op': 'replace_scope', 'path': '/objects/0/scope',
                  'value': candidate['structure']['objects'][0]['scope'],
                  'source_segment_ids': cited, 'reason': 'Source identifies protocol scope'}]}
    revised, _, receipt = apply_registry_patch(proposal, patch, context, source)
    assert revised == {'objects': candidate['structure']['objects']}
    assert not receipt['semantic_fidelity_passed']


def test_unknown_kind_does_not_authorize_changing_scope_that_could_reference_session():
    request, candidate = valid_case()
    proposal = {'objects': deepcopy(candidate['structure']['objects'])}
    target = proposal['objects'][4]
    target['kind'] = 'invented_kind'
    proposal['objects'][0]['scope']['value'] = target['id']
    inspection = inspect_registry_proposal(proposal, request['natural_language'])
    assert inspection['allowed_paths'] == ['/objects/4/kind']


@pytest.mark.parametrize('broken_aliases', ['token', ['token', 7], None])
def test_malformed_aliases_repair_preserves_supported_aliases(broken_aliases):
    request, candidate = valid_case()
    source = request['natural_language']
    proposal = {'objects': deepcopy(candidate['structure']['objects'])}
    if broken_aliases is None:
        proposal['objects'][0].pop('aliases')
    else:
        proposal['objects'][0]['aliases'] = deepcopy(broken_aliases)
    context = build_registry_repair_context(proposal, source, round_index=1)
    assert context['inspection']['allowed_paths'] == ['/objects/0/aliases']
    patch = {'schema_version': 'sylph-tr.object-registry-patch/1.2',
             'context_sha256': context['context_sha256'], 'decision': 'patch',
             'reason': 'Restore source-supported aliases without losing valid entries',
             'edits': [{'op': 'replace_aliases', 'path': '/objects/0/aliases',
                        'value': ['token', 'soft token'],
                        'source_segment_ids': proposal['objects'][0]['source']['citation_ids'],
                        'reason': 'The cited source names both aliases'}]}
    revised, _, receipt = apply_registry_patch(proposal, patch, context, source)
    assert revised == {'objects': candidate['structure']['objects']}
    assert not receipt['semantic_fidelity_passed']


def test_alias_patch_rejects_content_loss_and_uncited_invention():
    request, candidate = valid_case()
    source = request['natural_language']
    proposal = {'objects': deepcopy(candidate['structure']['objects'])}
    proposal['objects'][0]['aliases'] = ['token', 7]
    context = build_registry_repair_context(proposal, source, round_index=1)
    base = {'schema_version': 'sylph-tr.object-registry-patch/1.2',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Correct aliases',
            'edits': [{'op': 'replace_aliases', 'path': '/objects/0/aliases',
                       'value': ['token', 'soft token'],
                       'source_segment_ids': proposal['objects'][0]['source']['citation_ids'],
                       'reason': 'Cited alias names'}]}
    for aliases in (['soft token'], ['token', 'invented alias'], ['token', 'tok']):
        invalid = deepcopy(base); invalid['edits'][0]['value'] = aliases
        with pytest.raises(ValueError, match='object_registry'):
            apply_registry_patch(proposal, invalid, context, source)
    overfull = {'objects': deepcopy(candidate['structure']['objects'])}
    overfull['objects'][0]['aliases'] = ['a' + str(index) for index in range(25)]
    assert inspect_registry_proposal(overfull, source)['allowed_paths'] == []


def test_malformed_alias_registry_resumes_extraction_after_bounded_patch(tmp_path):
    request, candidate = valid_case(); request['object_registry_gate'] = True
    proposed = deepcopy(candidate['structure']['objects'])
    proposed[0]['aliases'] = ['token', 7]
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'object_registry_repair_context' in body:
            context = body['object_registry_repair_context']
            assert context['inspection']['allowed_paths'] == ['/objects/0/aliases']
            return _completion({'schema_version': 'sylph-tr.object-registry-patch/1.2',
                'context_sha256': context['context_sha256'], 'decision': 'patch',
                'reason': 'Restore source-supported alias list',
                'edits': [{'op': 'replace_aliases', 'path': '/objects/0/aliases',
                    'value': ['token', 'soft token'],
                    'source_segment_ids': proposed[0]['source']['citation_ids'],
                    'reason': 'Both aliases occur in the cited source'}]})
        if 'object_registry' not in body:
            return _completion({'objects': proposed})
        registry = body['object_registry']; mapping = registry['handle_to_id']
        def remap(value):
            if isinstance(value, dict): return {key: remap(item) for key, item in value.items()}
            if isinstance(value, list): return [remap(item) for item in value]
            return mapping.get(value, value) if isinstance(value, str) else value
        result = remap(candidate); result['structure']['objects'] = registry['objects']
        return _completion(result)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        original = runtime._contract_store.load_clarification(draft['clarification_id'], 'object-registry')
        repaired = runtime._contract_store.load_clarification(draft['clarification_id'], 'object-registry-repair-1')
        assert original['candidate']['objects'][0]['aliases'] == ['token', 7]
        assert repaired['candidate']['objects'][0]['aliases'] == ['token', 'soft token']
        assert draft['consistency']['consistent'] and not draft['semantic_fidelity_passed']
        assert len(calls) == 3
    finally:
        runtime.close()


def test_registry_patch_failure_identifies_edit_and_legal_scope_values():
    request, candidate = valid_case()
    source = request['natural_language']
    proposal = {'objects': deepcopy(candidate['structure']['objects'])}
    proposal['objects'][0]['scope']['value'] = 'first_missing_session'
    context = build_registry_repair_context(proposal, source, round_index=1)
    patch = {'schema_version': 'sylph-tr.object-registry-patch/1.2',
             'context_sha256': context['context_sha256'], 'decision': 'patch',
             'reason': 'Try another scope',
             'edits': [{'op': 'replace_scope', 'path': '/objects/0/scope',
                        'value': {'status': 'specified', 'value': 'second_missing_session', 'question': ''},
                        'source_segment_ids': proposal['objects'][0]['source']['citation_ids'],
                        'reason': 'Attempted scope correction'}]}
    with pytest.raises(ValueError, match='object_registry.scope') as failure:
        apply_registry_patch(proposal, patch, context, source)
    diagnostic = failure.value.diagnostic
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == '/objects/0/scope'
    assert diagnostic['current_value']['value'] == 'first_missing_session'
    assert diagnostic['attempted_value']['value'] == 'second_missing_session'
    assert diagnostic['expected_type'] == 'scope'
    assert 'protocol' in diagnostic['allowed_values']
    assert any(row['code'] == 'object_registry.scope' for row in diagnostic['constraints'])


def test_registry_patch_schema_error_identifies_the_bad_edit():
    request, candidate = valid_case()
    source = request['natural_language']
    proposal = {'objects': deepcopy(candidate['structure']['objects'])}
    proposal['objects'][0]['scope']['value'] = 'missing_session'
    context = build_registry_repair_context(proposal, source, round_index=1)
    patch = {'schema_version': 'sylph-tr.object-registry-patch/1.2',
             'context_sha256': context['context_sha256'], 'decision': 'patch',
             'reason': 'Wrong operation',
             'edits': [{'op': 'replace_kind', 'path': '/objects/0/scope',
                        'value': {'status': 'specified', 'value': 'protocol', 'question': ''},
                        'source_segment_ids': proposal['objects'][0]['source']['citation_ids'],
                        'reason': 'Wrong operation for this field'}]}
    with pytest.raises(ValueError, match='object_registry') as failure:
        apply_registry_patch(proposal, patch, context, source)
    diagnostic = failure.value.diagnostic
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == '/objects/0/scope'
    assert diagnostic['expected_type'] == 'scope'
    assert any(row['code'] == 'schema.any_of' for row in diagnostic['constraints'])


def test_registry_second_round_receives_structured_first_failure(tmp_path):
    request, candidate = valid_case(); request['object_registry_gate'] = True
    proposed = deepcopy(candidate['structure']['objects'])
    proposed[0]['scope']['value'] = 'first_missing_session'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'object_registry_repair_context' in body:
            context = body['object_registry_repair_context']
            previous = body['previous_repair']
            value = 'second_missing_session' if previous is None else 'protocol'
            if previous is not None:
                assert previous['error'].startswith('object_registry.scope')
                assert previous['diagnostic']['edit_index'] == 0
                assert previous['diagnostic']['path'] == '/objects/0/scope'
                assert previous['patch']['edits'][0]['value']['value'] == 'second_missing_session'
            return _completion({'schema_version': 'sylph-tr.object-registry-patch/1.2',
                'context_sha256': context['context_sha256'], 'decision': 'patch',
                'reason': 'Correct the scope',
                'edits': [{'op': 'replace_scope', 'path': '/objects/0/scope',
                    'value': {'status': 'specified', 'value': value, 'question': ''},
                    'source_segment_ids': proposed[0]['source']['citation_ids'],
                    'reason': 'Source scope'}]})
        if 'object_registry' not in body:
            return _completion({'objects': proposed})
        registry = body['object_registry']; mapping = registry['handle_to_id']
        def remap(value):
            if isinstance(value, dict): return {key: remap(item) for key, item in value.items()}
            if isinstance(value, list): return [remap(item) for item in value]
            return mapping.get(value, value) if isinstance(value, str) else value
        result = remap(candidate); result['structure']['objects'] = registry['objects']
        return _completion(result)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(request)
        first = runtime._contract_store.load_clarification(draft['clarification_id'], 'object-registry-repair-1')
        assert first['repair_diagnostic']['edit_index'] == 0
        assert first['error'].startswith('object_registry.scope')
        assert draft['consistency']['consistent']
        assert len(calls) == 4
    finally:
        runtime.close()


def test_unparseable_registry_response_can_be_rebuilt_with_cited_manual_objects(tmp_path):
    request, candidate = valid_case(); request['object_registry_gate'] = True
    objects = deepcopy(candidate['structure']['objects'])
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'object_registry' not in body:
            response = _completion({})
            response['choices'][0]['message']['content'] = '{invalid-json'
            return response
        registry = body['object_registry']; mapping = registry['handle_to_id']
        def remap(value):
            if isinstance(value, dict): return {key: remap(item) for key, item in value.items()}
            if isinstance(value, list): return [remap(item) for item in value]
            return mapping.get(value, value) if isinstance(value, str) else value
        result = remap(candidate); result['structure']['objects'] = registry['objects']
        return _completion(result)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError) as failure:
                runtime.prepare_requirement_clarification(request)
            identity = failure.value.clarification_id
            original = runtime._contract_store.load_clarification(identity, 'object-registry')
            assert original['candidate'] is None
            assert original['raw_response']['choices'][0]['message']['content'] == '{invalid-json'
            working = runtime.get_requirement_clarification(identity)
            assert working['status'] == 'working_candidate'
            assert working['failure_stage'] == 'object_registry'
            payload = {'action': 'submit_registry_revision',
                'parent_candidate_sha256': canonical_sha256(None),
                'candidate': {'objects': objects}, 'confirm_model_calls': True,
                'change_evidence': [{'kind': 'object', 'id': obj['id'],
                    'source_segment_ids': obj['source']['citation_ids'],
                    'reason': 'Reconstruct the object from its cited source'} for obj in objects]}
            draft = runtime.resolve_requirement_clarification(identity, payload)
            assert draft['consistency']['consistent']
            assert draft['extraction']['parent_clarification_id'] == identity
            assert runtime.get_requirement_clarification(identity)['registry_revision_child_id'] == draft['clarification_id']
            assert runtime.resolve_requirement_clarification(identity, payload) == draft
            assert len(calls) == 2
    finally:
        runtime.close()


@pytest.mark.parametrize('failure,expected_code', [
    ('incomplete', 'object_registry.proposal.response_incomplete'),
    ('invalid_json', 'object_registry.proposal.response_json'),
    ('downgrade', 'object_registry.proposal.response_mode'),
    ('malformed_mode', 'object_registry.proposal.response_mode'),
    ('malformed_envelope', 'object_registry.proposal.response_incomplete'),
])
def test_initial_registry_proposal_keeps_machine_response_diagnostic(
        tmp_path, failure, expected_code):
    request, _ = valid_case(); request['object_registry_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'

    def model(**_kwargs):
        response = _completion({'objects': []})
        if failure == 'incomplete':
            response['choices'][0]['finish_reason'] = 'length'
        elif failure == 'invalid_json':
            response['choices'][0]['message']['content'] = '{invalid-json'
        elif failure == 'downgrade':
            response['_sylph_structured_output']['downgrade_reason'] = \
                'provider_rejected_json_schema'
        elif failure == 'malformed_mode':
            response['_sylph_structured_output'] = 'json_object'
        else:
            response['choices'] = [None]
        return response

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError) as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        saved = runtime._contract_store.load_clarification(identity, 'object-registry')
        diagnostic = saved['proposal_response_diagnostic']
        assert diagnostic['schema_version'] == \
            'sylph-tr.object-registry-proposal-response-diagnostic/1.0'
        assert diagnostic['code'] == expected_code
        assert diagnostic['stage'] == 'provider_response'
        assert diagnostic['expected_type'] == 'complete JSON object proposal'
        assert diagnostic['raw_response_sha256'] == saved['raw_response_sha256']
        current = runtime.get_requirement_clarification(identity)
        assert current['proposal_response_diagnostic'] == diagnostic
        assert current['status'] == 'working_candidate'
        assert not current['semantic_fidelity_passed']
    finally:
        runtime.close()


def test_saved_invalid_registry_proposal_diagnostic_survives_attempt_interruption(tmp_path):
    request, _ = valid_case(); request['object_registry_gate'] = True
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    save = runtime._contract_store.save_clarification

    def invalid_model(**_kwargs):
        output = _completion({})
        output['choices'][0]['message']['content'] = '{invalid-json'
        return output

    def interrupt_attempt(identity, stage, record):
        if stage == 'object-registry':
            raise OSError('injected registry attempt interruption')
        return save(identity, stage, record)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=invalid_model), \
             patch.object(runtime._contract_store, 'save_clarification',
                          side_effect=interrupt_attempt):
            with pytest.raises(Layer1CandidateError, match='attempt interruption') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        result = runtime._contract_store.load_clarification(identity,
            'registry-proposal-result')
        assert runtime._contract_store.load_clarification(identity, 'object-registry') is None
        working = runtime.get_requirement_clarification(identity)
        diagnostic = working['proposal_response_diagnostic']
        assert diagnostic['code'] == 'object_registry.proposal.response_json'
        assert diagnostic['raw_response_sha256'] == result['raw_response_sha256']
        assert working['registry_proposal_recovery']['status'] == 'result_saved'

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate object proposal')):
            with pytest.raises(ValueError, match='response_json'):
                restarted.resolve_requirement_clarification(identity, {
                    'action': 'retry_registry_proposal',
                    'request_sha256': canonical_sha256(request),
                    'confirm_model_calls': True})
        saved = restarted._contract_store.load_clarification(identity, 'object-registry')
        assert saved['proposal_response_diagnostic'] == diagnostic
    finally:
        if 'restarted' in locals():
            restarted.close()
        runtime.close()


@pytest.mark.parametrize('failed_stage', ['draft-prepared', 'draft'])
def test_registry_manual_child_draft_write_resumes_from_saved_extraction(tmp_path, failed_stage):
    request, candidate = valid_case(); request['object_registry_gate'] = True
    objects = deepcopy(candidate['structure']['objects'])
    wrong = deepcopy(objects); wrong[0]['kind'] = 'invented_kind'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'object_registry' not in body:
            return _completion({'objects': wrong})
        registry = body['object_registry']; mapping = registry['handle_to_id']
        def remap(value):
            if isinstance(value, dict): return {key: remap(item) for key, item in value.items()}
            if isinstance(value, list): return [remap(item) for item in value]
            return mapping.get(value, value) if isinstance(value, str) else value
        result = remap(candidate); result['structure']['objects'] = registry['objects']
        return _completion(result)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(ValueError) as failure:
                runtime.prepare_requirement_clarification(request)
            identity = failure.value.clarification_id
            payload = {'action': 'submit_registry_revision',
                'parent_candidate_sha256': canonical_sha256({'objects': wrong}),
                'candidate': {'objects': objects}, 'confirm_model_calls': True,
                'change_evidence': [{'kind': 'object', 'id': objects[0]['id'],
                    'source_segment_ids': objects[0]['source']['citation_ids'],
                    'reason': 'Reviewer corrected the cited object kind'}]}
            save = runtime._contract_store.save_clarification
            def interrupted(who, stage, record):
                if who != identity and stage == failed_stage:
                    raise OSError('test-only registry child draft interruption')
                return save(who, stage, record)
            with patch.object(runtime._contract_store, 'save_clarification', side_effect=interrupted):
                with pytest.raises(ValueError, match='registry child draft interruption'):
                    runtime.resolve_requirement_clarification(identity, payload)
            before = len(calls)
            child = runtime.resolve_requirement_clarification(identity, payload)
        assert len(calls) == before
        assert child['consistency']['consistent']
        assert child['extraction']['parent_clarification_id'] == identity
        tampered = deepcopy(child)
        tampered['sections']['participants']['text'] = 'forged persisted section'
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
                runtime.resolve_requirement_clarification(identity, payload)
    finally:
        runtime.close()


@pytest.mark.parametrize('failed_stage', ['extraction-raw', 'extraction-0'])
def test_registry_manual_child_replays_saved_first_result_after_write_failure(
        tmp_path, failed_stage):
    request, candidate = valid_case(); request['object_registry_gate'] = True
    objects = deepcopy(candidate['structure']['objects'])
    wrong = deepcopy(objects); wrong[0]['kind'] = 'invented_kind'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    restarted = None
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'object_registry' not in body:
            return _completion({'objects': wrong})
        registry = body['object_registry']; mapping = registry['handle_to_id']
        def remap(value):
            if isinstance(value, dict):
                return {key: remap(item) for key, item in value.items()}
            if isinstance(value, list):
                return [remap(item) for item in value]
            return mapping.get(value, value) if isinstance(value, str) else value
        result = remap(candidate); result['structure']['objects'] = registry['objects']
        return _completion(result)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(Layer1CandidateError) as parent_failure:
                runtime.prepare_requirement_clarification(request)
        parent_id = parent_failure.value.clarification_id
        payload = {'action': 'submit_registry_revision',
            'parent_candidate_sha256': canonical_sha256({'objects': wrong}),
            'candidate': {'objects': objects}, 'confirm_model_calls': True,
            'change_evidence': [{'kind': 'object', 'id': objects[0]['id'],
                'source_segment_ids': objects[0]['source']['citation_ids'],
                'reason': 'Reviewer corrected the cited object kind'}]}
        store = runtime._contract_store
        save = store.save_clarification
        save_attempt = store.save_extraction_attempt

        def interrupt_raw(identity, stage, record):
            if identity != parent_id and stage == failed_stage:
                raise OSError('injected registry child first write failure')
            return save(identity, stage, record)

        def interrupt_attempt(identity, round_index, record):
            if identity != parent_id and round_index == 0 and failed_stage == 'extraction-0':
                raise OSError('injected registry child first write failure')
            return save_attempt(identity, round_index, record)

        before = len(calls)
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_clarification', side_effect=interrupt_raw), \
             patch.object(store, 'save_extraction_attempt', side_effect=interrupt_attempt):
            with pytest.raises(Layer1CandidateError,
                               match='registry child first write failure') as failure:
                runtime.resolve_requirement_clarification(parent_id, payload)
        child_id = failure.value.clarification_id
        assert len(calls) == before + 1
        assert store.load_clarification(child_id, 'extraction-result') is not None
        assert store.load_extraction_attempt(child_id, 0) is None

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate registry child extraction')):
            child = restarted.resolve_requirement_clarification(parent_id, payload)
        assert child['clarification_id'] == child_id
        assert child['consistency']['consistent']
        assert len(calls) == before + 1
        assert store.load_clarification(child_id, 'draft') is not None
        assert restarted.resolve_requirement_clarification(parent_id, payload) == child
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


@pytest.mark.parametrize('failure_point', ['attempt', 'result'])
def test_registry_manual_child_resumes_saved_content_repair_without_model_recall(
        tmp_path, failure_point):
    request, candidate = valid_case(); request['object_registry_gate'] = True
    objects = deepcopy(candidate['structure']['objects'])
    wrong = deepcopy(objects); wrong[0]['kind'] = 'invented_kind'
    runtime = _runtime(tmp_path); runtime.deepseek_api_key = 'test-only'
    restarted = None
    calls = []

    def model(**kwargs):
        body = json.loads(kwargs['messages'][1]['content']); calls.append(body)
        if 'repair_context' in body:
            context = body['repair_context']
            return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
                'context_sha256': context['context_sha256'], 'decision': 'patch',
                'reason': 'Restore missing question fields', 'edits': [{
                    'op': 'replace_section_question', 'path': f'/sections/{name}/question',
                    'value': '', 'source_segment_ids': row['citation_ids'],
                    'reason': 'Restore cited section shape'}
                    for name, row in candidate['sections'].items()]})
        if 'object_registry_repair_context' in body:
            return _completion({'schema_version': 'sylph-tr.object-registry-patch/1.1',
                'context_sha256': body['object_registry_repair_context']['context_sha256'],
                'decision': 'information_needed', 'reason': 'Kind requires human review',
                'edits': []})
        if 'object_registry' not in body:
            return _completion({'objects': wrong})
        registry = body['object_registry']; mapping = registry['handle_to_id']

        def remap(value):
            if isinstance(value, dict):
                return {key: remap(item) for key, item in value.items()}
            if isinstance(value, list):
                return [remap(item) for item in value]
            return mapping.get(value, value) if isinstance(value, str) else value

        result = remap(candidate); result['structure']['objects'] = registry['objects']
        for section in result['sections'].values():
            del section['question']
        return _completion(result)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            with pytest.raises(Layer1CandidateError) as parent_failure:
                runtime.prepare_requirement_clarification(request)
        parent_id = parent_failure.value.clarification_id
        payload = {'action': 'submit_registry_revision',
            'parent_candidate_sha256': canonical_sha256({'objects': wrong}),
            'candidate': {'objects': objects}, 'confirm_model_calls': True,
            'change_evidence': [{'kind': 'object', 'id': objects[0]['id'],
                'source_segment_ids': objects[0]['source']['citation_ids'],
                'reason': 'Reviewer corrected the cited object kind'}]}
        store = runtime._contract_store
        saved_attempt = store.save_extraction_attempt
        saved_record = store.save_clarification

        def interrupt_attempt(who, round_index, record):
            if failure_point == 'attempt' and who != parent_id and round_index == 1:
                raise OSError('injected registry child repair attempt interruption')
            return saved_attempt(who, round_index, record)

        def interrupt_result(who, stage, record):
            if (failure_point == 'result' and who != parent_id
                    and stage.endswith('-generation-result')):
                raise OSError('injected registry child repair result interruption')
            return saved_record(who, stage, record)

        before = len(calls)
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
             patch.object(store, 'save_extraction_attempt', side_effect=interrupt_attempt), \
             patch.object(store, 'save_clarification', side_effect=interrupt_result):
            with pytest.raises(Layer1CandidateError) as interrupted:
                runtime.resolve_requirement_clarification(parent_id, payload)
        child_id = interrupted.value.clarification_id
        assert len(calls) == before + 2
        assert store.load_extraction_attempt(child_id, 0) is not None
        assert store.load_extraction_attempt(child_id, 1) is None
        repair_op = canonical_sha256([child_id, 'initial_content_repair', 1])[:24]
        assert (store.load_clarification(child_id,
            f'repair-op-{repair_op}-generation-result') is None) == (
                failure_point == 'result')

        if failure_point == 'result':
            restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
            with patch.object(restarted, '_call_generation_chat',
                              side_effect=AssertionError('unknown result must not repeat call')):
                pending = restarted.resolve_requirement_clarification(parent_id, payload)
            assert pending['status'] == 'working_candidate'
            assert pending['content_repair_recovery']['model_result_uncertain'] is True
            assert restarted._contract_store.load_clarification(child_id, 'draft') is None
            assert len(calls) == before + 2
            return

        restarted = _runtime(tmp_path); restarted.deepseek_api_key = 'test-only'
        child_retry = {'action': 'retry_content_repair',
            'parent_candidate_sha256': canonical_sha256(
                store.load_extraction_attempt(child_id, 0)['candidate']),
            'confirm_model_calls': True}
        loaded = restarted._contract_store.load_clarification

        def altered_parent_link(who, stage):
            record = loaded(who, stage)
            if who == parent_id and stage == 'registry-manual-revision-1':
                record = deepcopy(record)
                record['registry_sha256'] = '0' * 64
            return record

        with patch.object(restarted, '_call_generation_chat',
                          side_effect=AssertionError('duplicate registry child model call')):
            with patch.object(restarted._contract_store, 'load_clarification',
                              side_effect=altered_parent_link):
                with pytest.raises(ValueError, match='registry child version changed'):
                    restarted.resolve_requirement_clarification(child_id, child_retry)
            child = restarted.resolve_requirement_clarification(parent_id, payload)
            assert restarted.resolve_requirement_clarification(parent_id, payload) == child
        assert child['clarification_id'] == child_id
        assert child['consistency']['consistent']
        assert child['extraction']['repair_rounds'] == 1
        assert child['extraction']['automatic_repair_count'] == 2
        assert len(calls) == before + 2
        assert restarted.get_requirement_clarification(parent_id)[
            'registry_revision_child_id'] == child_id
    finally:
        if restarted is not None:
            restarted.close()
        runtime.close()


def test_registry_patch_result_write_failure_does_not_start_second_model_repair(tmp_path):
    runtime, request, proposed, calls, model = _run(tmp_path)
    save = runtime._contract_store.save_clarification
    def interrupted(who, stage, record):
        if stage.startswith('repair-op-') and stage.endswith('-generation-result'):
            raise OSError('test-only registry result write interrupted')
        return save(who, stage, record)
    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=model), \
                patch.object(runtime._contract_store, 'save_clarification', side_effect=interrupted):
            with pytest.raises(ValueError, match='interrupted|uncertain') as failure:
                runtime.prepare_requirement_clarification(request)
        identity = failure.value.clarification_id
        assert len(calls) == 2  # one object proposal, one patch; never a second patch
        assert runtime._contract_store.load_clarification(identity, 'object-registry-repair-2') is None
        parent = runtime.get_requirement_clarification(identity)
        assert parent['status'] == 'working_candidate'
        assert parent['registry_candidate']
        uncertain = parent['registry_repair_history']['attempts'][0]
        assert uncertain['model_result_uncertain']
        assert uncertain['repair_diagnostic']['code'] == 'object_registry.repair.uncertain'
        assert uncertain['record_stage'] == 'object-registry-repair-1'
        recovery = parent['registry_repair_recovery']
        assert recovery['status'] == 'result_unknown'
        assert recovery['round_index'] == 1
        assert recovery['next_action'] is None
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('unknown patch result must not repeat call')):
            with pytest.raises(ValueError, match='repair_retry.uncertain'):
                runtime.resolve_requirement_clarification(identity, {
                    'action': 'retry_registry_repair',
                    'request_sha256': canonical_sha256(request),
                    'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
                    'confirm_model_calls': True})
        assert len(calls) == 2
        corrected = deepcopy(proposed)
        corrected[0]['scope']['value'] = 'protocol'
        revision = {'action': 'submit_registry_revision',
            'parent_candidate_sha256': canonical_sha256({'objects': proposed}),
            'candidate': {'objects': corrected}, 'confirm_model_calls': True,
            'change_evidence': [{'kind': 'object', 'id': corrected[0]['id'],
                'source_segment_ids': corrected[0]['source']['citation_ids'],
                'reason': 'Reviewer restored the cited scope'}]}
        with patch.object(runtime, '_call_generation_chat', side_effect=model):
            child = runtime.resolve_requirement_clarification(identity, revision)
        assert child['consistency']['consistent']
        after_manual = runtime.get_requirement_clarification(identity)
        assert after_manual['registry_repair_recovery']['status'] == 'result_unknown'
        assert after_manual['registry_repair_recovery']['next_action'] is None
    finally:
        runtime.close()
