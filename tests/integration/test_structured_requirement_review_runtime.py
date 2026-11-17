"""Real host store/admission; external provider is a deterministic test double."""
from copy import deepcopy
import json
import threading
from unittest.mock import patch

import pytest

from integration.test_requirement_clarification_runtime import isolate_host_configuration
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_structured_requirement_review import semantic_proposal, review_request, SOURCE
from integration.test_review_provenance_transport import inline_proposal


def extract(runtime, proposal=None, **extra):
    if proposal and 'patches' in proposal:
        proposal = deepcopy(proposal)
        for row in proposal['patches']:
            row.setdefault('source_quotes', [] if extra.get('supplement') else [SOURCE])
            row.setdefault('supplement_quotes', [extra['supplement']] if extra.get('supplement') else [])
    if extra.get('correction_of'):
        extra.setdefault('correction_draft_sha256', runtime.get_requirement_clarification(extra['correction_of'])['draft_sha256'])
    with patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(
            runtime, '_call_generation_chat', return_value={'choices': [{'message': {
                'content': json.dumps(proposal if proposal and 'patches' in proposal else inline_proposal(proposal))}, 'finish_reason': 'stop'}]}):
        return runtime.prepare_requirement_clarification({**review_request(), **extra})


def resolve(runtime, draft):
    return runtime.resolve_requirement_clarification(draft['clarification_id'], {
        'draft_sha256': draft['draft_sha256'], 'confirmed': True, 'patches': []})


def queue(runtime, result, **extra):
    with patch.object(runtime, '_require_capability'), patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(runtime._task_executor, 'submit'):
        return runtime.start_semantic_action_workflow({**(result['generation_input'] or {}),
            'clarification_id': result['clarification_id'], 'provider': 'codex_app_cli', 'text_rag_enabled': False, **extra})


def test_actual_provider_request_is_structured_and_confirmation_is_bound(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        seen = []
        def model(**kwargs):
            seen.append(kwargs)
            return {'choices': [{'message': {'content': json.dumps(inline_proposal())}, 'finish_reason': 'stop'}]}
        with patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(runtime, '_call_generation_chat', side_effect=model):
            draft = runtime.prepare_requirement_clarification(review_request())
        assert 'semantic_plan' in seen[0]['response_schema']['properties']
        result = resolve(runtime, draft)
        job = queue(runtime, result)
        assert job.signature_goal_mode is False
        assert job.natural_language == SOURCE
        assert job.requirement_environment == result['generation_input']['requirement_environment']
        with pytest.raises(ValueError, match='binding'):
            queue(runtime, result, signature_goal_mode=True)
        with pytest.raises(ValueError, match='binding'):
            queue(runtime, result, requirement_environment={})
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('No second extraction')), patch(
                'sylph_tr.benchmark.server.run_semantic_action_pipeline', return_value={'status': 'semantic_fidelity_required', 'accepted': False}):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        assert 'No second extraction' not in str(job.error)
        assert job.result.get('semantic_action_plan'), job.error or job.result.get('terminal_reason')
        assert not job.public_dict()['accepted']
    finally:
        runtime.close()


def test_hole_draft_survives_restart_and_blocks_before_model_or_task(tmp_path):
    runtime = _runtime(tmp_path)
    proposal = semantic_proposal()
    proposal['semantic_plan']['authentications'][0]['verification_trust_source'] = None
    try:
        result = resolve(runtime, extract(runtime, proposal))
        assert result['status'] == 'needs_clarification'
        with pytest.raises(ValueError, match='needs_clarification'):
            queue(runtime, result)
        assert runtime.history_payload()['items'] == []
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    try:
        assert restored.get_requirement_clarification(result['clarification_id']) == result
    finally:
        restored.close()


def test_legacy_text_record_stays_readable_but_cannot_execute(tmp_path):
    from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline, SECTIONS
    runtime = _runtime(tmp_path)
    identity = 'abc123' * 4
    try:
        draft = build_outline({**review_request(), 'outline_format': 'legacy_v1'}, {'sections': {key: {'text': SOURCE, 'quotes': [SOURCE], 'question': ''} for key in SECTIONS}})
        draft['clarification_id'] = identity
        result = resolve_outline(draft, {'draft_sha256': draft['draft_sha256'], 'confirmed': True,
            'sections': {key: {'text': SOURCE, 'retain_unknown': False} for key in SECTIONS}})
        result['clarification_id'] = identity
        runtime._contract_store.save_clarification(identity, 'draft', draft)
        runtime._contract_store.save_clarification(identity, 'resolution', result)
        assert runtime.get_requirement_clarification(identity) == result
        with pytest.raises(ValueError, match='needs_revalidation'):
            queue(runtime, result)
    finally:
        runtime.close()


def test_local_extraction_correction_preserves_untouched_relations(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        proposal = semantic_proposal()
        proposal['semantic_plan']['base_values'][2]['source_role'] = 'Mallory'
        draft = extract(runtime, proposal)
        assert draft['status'] == 'extraction_invalid'
        target = 'base_values/challenge/source_role'
        seen = []
        def correct(**kwargs):
            seen.append(kwargs)
            return {'choices': [{'message': {'content': json.dumps({'patches': [{'target': target, 'value': 'Bob',
                'source_quotes': [SOURCE], 'supplement_quotes': []}]})}, 'finish_reason': 'stop'}]}
        with patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(runtime, '_call_generation_chat', side_effect=correct):
            fixed = runtime.prepare_requirement_clarification({**review_request(), 'correction_of': draft['clarification_id'],
                'correction_draft_sha256': draft['draft_sha256'], 'correction_targets': [target]})
        assert fixed['status'] == 'needs_outline_confirmation'
        assert fixed['semantic_plan']['messages'] == proposal['semantic_plan']['messages']
        assert fixed['parent_clarification_id'] == draft['clarification_id']
        wire = json.loads(seen[0]['messages'][-1]['content'])
        assert wire['allowed_targets'] == [target]
        # The correction interface now sends bounded related objects, not the
        # entire plan mislabeled as immutable. Unchanged messages above remain
        # the behavioral preservation assertion.
        assert wire['dependency_context']['related_objects']['messages/ChallengeMessage'] == proposal['semantic_plan']['messages'][0]
        assert wire['dependency_context']['parent_draft_sha256'] == draft['draft_sha256']
        assert runtime.get_requirement_clarification(draft['clarification_id']) == draft
        (tmp_path / 'correction-request-fixture-only.json').write_text(json.dumps({
            'real_llm_calls': 0, 'request_boundary': '_call_generation_chat',
            'request': seen[0], 'original_draft': draft, 'proposed_correction': fixed,
        }, ensure_ascii=False, indent=2), encoding='utf-8')
    finally:
        runtime.close()


def test_provider_failure_is_distinct_from_missing_requirements(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(runtime, '_call_generation_chat', side_effect=RuntimeError('provider unavailable')):
            result = runtime.prepare_requirement_clarification(review_request())
        assert result['status'] == 'provider_error'
        assert result['ready_to_resolve'] is False
    finally:
        runtime.close()


def test_incomplete_confirmation_can_be_revised_without_model_or_overwrite(tmp_path):
    from sylph_tr.hashing import canonical_sha256
    runtime = _runtime(tmp_path)
    try:
        proposal = semantic_proposal()
        target = 'authentications/response_auth/verification_trust_source'
        target = f"authentications/{proposal['semantic_plan']['authentications'][0]['authentication_id']}/verification_trust_source"
        proposal['semantic_plan']['authentications'][0]['verification_trust_source'] = None
        proposal['issues'] = [{'target': target, 'kind': 'needs_clarification', 'question': 'Which trust source?', 'quotes': []}]
        result = resolve(runtime, extract(runtime, proposal))
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('revision must not call model')):
            revised = runtime.prepare_requirement_clarification({'intent': 'revise_structured_review', 'clarification_id': result['clarification_id']})
        completed = runtime.resolve_requirement_clarification(revised['clarification_id'], {
            'draft_sha256': revised['draft_sha256'], 'confirmed': True,
            'patches': [{'target': target, 'before_sha256': canonical_sha256(None), 'value': 'registered'}]})
        assert completed['status'] == 'resolved_requires_fidelity_review', completed['issues']
        assert completed['semantic_plan']['messages'] == result['semantic_plan']['messages']
        assert runtime.get_requirement_clarification(result['clarification_id']) == result
        assert revised['parent_clarification_id'] == result['clarification_id']
    finally:
        runtime.close()


def test_free_text_supplement_proposes_local_diff_then_requires_confirmation(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        proposal = semantic_proposal()
        row = proposal['semantic_plan']['authentications'][0]
        target = f"authentications/{row['authentication_id']}/verification_trust_source"
        row['verification_trust_source'] = None
        draft = extract(runtime, proposal)
        proposed = extract(runtime, {'patches': [{'target': target, 'value': 'registered'}]},
            correction_of=draft['clarification_id'], correction_targets=[target],
            supplement='Bob uses an authenticated registration of Alice\'s key.')
        assert proposed['status'] == 'needs_outline_confirmation'
        assert not proposed['accepted']
        assert proposed['input']['natural_language'] == SOURCE
        assert proposed['correction_audit'][0]['before_value'] is None
        assert proposed['semantic_plan']['messages'] == draft['semantic_plan']['messages']
        assert resolve(runtime, proposed)['status'] == 'resolved_requires_fidelity_review'
    finally:
        runtime.close()


def test_review_retry_uses_authenticated_base_not_augmented_candidate(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        result = resolve(runtime, extract(runtime))
        original = queue(runtime, result)
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('no extraction')), patch(
                'sylph_tr.benchmark.server.run_semantic_action_pipeline', return_value={'status': 'semantic_fidelity_required', 'accepted': False}):
            runtime._execute_semantic_action_workflow(original.workflow_id, threading.Event())
        with patch.object(runtime, '_require_capability'), patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(runtime._task_executor, 'submit'):
            retried = runtime.retry_generation_workflow(original.workflow_id)
        assert retried.requirement_environment == result['generation_input']['requirement_environment']
        assert retried.clarification_id == original.clarification_id
        assert retried.retry_of == original.workflow_id
        assert not retried.signature_goal_mode
    finally:
        runtime.close()


def test_local_correction_requires_authority_and_cannot_escape_scope(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        proposal = semantic_proposal()
        proposal['semantic_plan']['base_values'][2]['source_role'] = 'Mallory'
        draft = extract(runtime, proposal)
        target = 'base_values/challenge/source_role'
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('unauthorized model call')):
            with pytest.raises(ValueError):
                runtime.prepare_requirement_clarification({**review_request(), 'confirm_model_calls': False,
                    'correction_of': draft['clarification_id'], 'correction_draft_sha256': draft['draft_sha256'], 'correction_targets': [target]})
        invalid = extract(runtime, {'patches': [{'target': 'messages', 'value': []}]},
            correction_of=draft['clarification_id'], correction_targets=[target])
        assert invalid['status'] == 'extraction_invalid'
        assert runtime.get_requirement_clarification(draft['clarification_id']) == draft
    finally:
        runtime.close()


def test_host_failure_is_not_mislabelled_as_user_missing_information(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        with patch('sylph_tr.runtime.api.runtime_structured_review.build_review', side_effect=RuntimeError('broken host')):
            draft = extract(runtime)
        assert draft['status'] == 'internal_error'
        assert not draft['ready_to_resolve']
    finally:
        runtime.close()


def test_restored_workflow_rejects_changed_confirmed_environment(tmp_path):
    from sylph_tr.runtime.api.runtime_clarification import validate_workflow_clarification
    runtime = _runtime(tmp_path)
    try:
        result = resolve(runtime, extract(runtime))
        job = queue(runtime, result)
        changed = deepcopy(job.requirement_environment)
        changed['messages'][0]['fields'].append('alice_id')
        runtime._update_workflow_job(job.workflow_id, requirement_environment=changed)
        with pytest.raises(ValueError, match='confirmed_relation'):
            validate_workflow_clarification(runtime, job)
    finally:
        runtime.close()
