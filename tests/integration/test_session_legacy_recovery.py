"""Real store recovery of historical 2.5 first-pass records, without baseline files."""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from integration.test_layer1_source_agreement_runtime import _completion
from integration.test_requirement_clarification_runtime import isolate_host_configuration
from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.hashing import canonical_sha256
from sylph_tr.runtime.api import runtime_clarification as api
from unit._session_source_fixture import session_wire_inputs, specified


def _session(candidate):
    return next(fact for fact in candidate['structure']['modules']['participants']['facts']
                if fact['id'] == 'session_definition')


def _seed_legacy_first(runtime, *, valid=False, malformed_profile=None):
    """Persist the historical direct-accept shape at the real attempt boundary.

    Only this boundary is adapted to historical bytes. The extraction request,
    raw response, hashes and immutable store are produced by the native runtime.
    """
    request, candidate = session_wire_inputs()
    request['provider'] = 'deepseek'
    if malformed_profile == 'source_agreement_gate_false':
        # Current requests permit this field; the historical 2.5 producer did
        # not. Keep every native request/raw/checkpoint bound to this same input.
        request['source_agreement_gate'] = False
    elif malformed_profile == 'object_registry_gate_false':
        request['object_registry_gate'] = False
    if not valid:
        # Synthetic type error with a declared, source-cited session available.
        _session(candidate)['fields']['session'] = specified('requester')
    saved = api._save_attempt

    def historical_first(host, identity, round_index, record):
        if round_index != 0 or record.get('role') != 'first_pass':
            return saved(host, identity, round_index, record)
        legacy = {key: deepcopy(record[key]) for key in (
            'schema_version', 'role', 'request', 'source_sha256',
            'original_response_sha256', 'original_response', 'candidate_sha256',
            'candidate', 'inspection', 'structured_output_mode', 'draft_created',
            'semantic_fidelity_passed')}
        legacy['failure'] = (None if valid else
            'layer1.session.invalid: source structure requires review; ' +
            str(legacy['inspection']['diagnostics'][:3]))
        if malformed_profile == 'missing_failure':
            del legacy['failure']
        elif malformed_profile == 'partial_legacy':
            legacy['object_registry_error'] = None
        elif malformed_profile == 'invalid_failure':
            # A plausible prefix cannot substitute for the actual persisted
            # nonempty type-error diagnostics produced for this candidate.
            legacy['failure'] = 'layer1.session.invalid: source structure requires review; []'
        saved(host, identity, round_index, legacy)
        raise OSError('synthetic stop after historical first-pass commit')

    with patch.object(runtime, '_call_generation_chat', return_value=_completion(candidate)), \
         patch.object(api, '_save_attempt', side_effect=historical_first):
        with pytest.raises(api.Layer1CandidateError) as failure:
            runtime.prepare_requirement_clarification(request)
    identity = failure.value.clarification_id
    first = runtime._contract_store.load_extraction_attempt(identity, 0)
    assert first['candidate'] == candidate
    assert first['attempt_sha256'] == canonical_sha256({
        key: value for key, value in first.items() if key != 'attempt_sha256'})
    assert runtime._contract_store.load_clarification(identity, 'extraction-raw') is not None
    assert runtime._contract_store.load_clarification(identity, 'extraction-request') is not None
    assert runtime._contract_store.load_clarification(identity, 'draft') is None
    assert runtime._contract_store.load_extraction_attempt(identity, 1) is None
    return identity, candidate, first


def _repair_response(**kwargs):
    body = json.loads(kwargs['messages'][1]['content'])
    context = body['repair_context']
    candidate = body['candidate']
    index = next(index for index, fact in enumerate(
        candidate['structure']['modules']['participants']['facts'])
        if fact['id'] == 'session_definition')
    return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Synthetic cited type correction; no source fidelity certification',
        'edits': [{'op': 'replace_cell',
            'path': f'/structure/modules/participants/facts/{index}/fields/session',
            'value': specified('session'),
            'source_segment_ids': _session(candidate)['source']['citation_ids'],
            'reason': 'Use the declared session object instead of a role'}]})


def test_legacy_failed_session_first_pass_can_resume_cited_repair_after_restart(tmp_path):
    owner = _runtime(tmp_path)
    try:
        identity, candidate, first = _seed_legacy_first(owner)
    finally:
        owner.close()
    restored = _runtime(tmp_path)
    try:
        current = restored.get_requirement_clarification(identity)
        assert current['content_repair_recovery']['next_action'] == 'retry_content_repair'
        with patch.object(restored, '_call_generation_chat', side_effect=_repair_response):
            draft = restored.resolve_requirement_clarification(identity, {
                'action': 'retry_content_repair',
                'parent_candidate_sha256': canonical_sha256(candidate), 'confirm_model_calls': True})
        assert _session(draft)['fields']['session']['value'] == 'session'
        assert draft['structure']['schema_version'] == 'sylph-tr.layer1-structure/1.4'
        assert draft['extraction']['repair_rounds'] == 1
        assert draft['semantic_fidelity_passed'] is False
        assert restored._contract_store.load_extraction_attempt(identity, 0) == first
        repaired = restored._contract_store.load_extraction_attempt(identity, 1)
        assert repaired['parent_attempt_sha256'] == first['attempt_sha256']
        assert repaired['candidate']['schema_version'] == 'sylph-tr.layer1-extraction/2.5'
    finally:
        restored.close()


def test_legacy_successful_session_first_pass_finalizes_without_repeating_provider(tmp_path):
    owner = _runtime(tmp_path)
    try:
        identity, candidate, first = _seed_legacy_first(owner, valid=True)
        assert first['failure'] is None
        assert first['draft_created'] is True
    finally:
        owner.close()
    restored = _runtime(tmp_path)
    try:
        with patch.object(restored, '_call_generation_chat',
                          side_effect=AssertionError('a saved successful response must not be regenerated')):
            draft = restored.resolve_requirement_clarification(identity, {
                'action': 'retry_finalize', 'parent_candidate_sha256': canonical_sha256(candidate)})
        assert _session(draft)['fields']['identity_values']['value'] == ['nonce']
        assert draft['extraction']['repair_rounds'] == 0
        assert draft['accepted'] is False
        assert draft['semantic_fidelity_passed'] is False
        assert restored._contract_store.load_extraction_attempt(identity, 0) == first
    finally:
        restored.close()


@pytest.mark.parametrize('malformed_profile', [
    'missing_failure', 'partial_legacy', 'invalid_failure',
    'source_agreement_gate_false', 'object_registry_gate_false',
])
def test_legacy_compatibility_does_not_accept_arbitrary_incomplete_first_records(tmp_path, malformed_profile):
    runtime = _runtime(tmp_path)
    try:
        identity, candidate, first = _seed_legacy_first(runtime, malformed_profile=malformed_profile)
        with patch.object(runtime, '_call_generation_chat',
                          side_effect=AssertionError('invalid historical record must fail before a model call')):
            with pytest.raises(ValueError, match='binding'):
                runtime.resolve_requirement_clarification(identity, {
                    'action': 'retry_content_repair',
                    'parent_candidate_sha256': canonical_sha256(candidate), 'confirm_model_calls': True})
        assert runtime._contract_store.load_extraction_attempt(identity, 0) == first
        assert runtime._contract_store.load_extraction_attempt(identity, 1) is None
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
    finally:
        runtime.close()
