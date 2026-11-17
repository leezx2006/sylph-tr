"""Opt-in language sidecars may observe but cannot rewrite Layer 1 attempts."""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.runtime.api.runtime_clarification import (
    _attach_language_relation_preview, _prepare_multidocument_revision,
    _prepare_requirement_clarification, _save_attempt,
)
from sylph_tr.runtime.api.layer1_language_runtime import (
    language_relation_mode, source_relation_context, validate_saved_language_alignment,
)
from sylph_tr.requirements.layer1_source_versions import (
    append_source_document, create_source_version,
)


SOURCE = 'If the signature is valid, the server MUST accept B.'


def _candidate():
    return {'structure': {'schema_version': 'sylph-tr.layer1-structure/1.2',
        'objects': [], 'modules': {
            'participants': {'facts': []}, 'cryptography': {'facts': []},
            'initial_trust': {'facts': []}, 'interaction': {'facts': []},
            'state_and_threat': {'state_facts': [], 'threat_facts': []},
            'goals': {'functional_facts': [], 'security_facts': []},
        }, 'relations': [], 'logic_groups': [], 'statements': []}}


def _attempt():
    return {'schema_version': 'sylph-tr.layer1-extraction-attempt/1.0',
        'role': 'first_pass', 'request': {'outline_format': 'structured_v2_3',
                                        'natural_language': SOURCE},
        'source_sha256': text_sha256(SOURCE),
        'candidate': _candidate(), 'candidate_sha256': canonical_sha256(_candidate()),
        'draft_created': False}


def test_shadow_saves_authenticated_sidecars_without_changing_attempt(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    try:
        monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'off')
        off_hash = _save_attempt(runtime, 'language_off', 0, _attempt())
        assert runtime._contract_store.load_clarification('language_off', 'language-relations-source') is None
        monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'shadow')
        shadow_hash = _save_attempt(runtime, 'language_shadow', 0, _attempt())
        assert shadow_hash == off_hash
        saved = runtime._contract_store.load_clarification('language_shadow', 'language-alignment-0')
        assert saved['mode'] == 'shadow'
        assert saved['report']['handoff_authorized'] is False
        assert saved['report']['repair_authorized_paths'] == []
        validate_saved_language_alignment(runtime._contract_store, 'language_shadow', 0,
                                          _candidate(), SOURCE)
        changed = deepcopy(_candidate())
        changed['structure']['statements'].append({'id': 'another'})
        with pytest.raises(ValueError, match='binding'):
            validate_saved_language_alignment(runtime._contract_store, 'language_shadow', 0,
                                              changed, SOURCE)
    finally:
        runtime.close()


def test_missing_attempt_candidate_hash_cannot_validate_sidecar(tmp_path, monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'shadow')
    runtime = _runtime(tmp_path)
    try:
        incomplete = _attempt()
        del incomplete['candidate_sha256']
        _save_attempt(runtime, 'language_missing_hash', 0, incomplete)
        with pytest.raises(ValueError, match='binding'):
            validate_saved_language_alignment(runtime._contract_store,
                'language_missing_hash', 0, _candidate(), SOURCE)
    finally:
        runtime.close()


def test_assist_context_marks_proposals_unverified_and_adds_no_calls(monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'assist')
    assert language_relation_mode() == 'assist'
    context = source_relation_context(SOURCE)
    assert context['authority'] == 'unverified_source_lexical_proposals'
    assert context['model_calls'] == 0
    assert context['relation_proposals'][0]['type'] == 'conditional_trigger'
    assert context['relation_proposals'][0]['review_state'] == 'pending_review'


def test_assist_context_carries_condition_operands_and_pending_scope_bindings():
    source = 'If (A or B) and C, each server MUST reject D.'
    context = source_relation_context(source)
    relation = context['relation_proposals'][0]
    assert relation['condition']['operator'] == 'AND'
    events = {e['event_id']: e for e in context['event_proposals']}
    assert events[relation['left_event_id']]['source_span']['text'] == '(A or B) and C'
    assert events[relation['right_event_id']]['source_span']['text'] == 'each server MUST reject D'
    binding = next(b for b in context['context_bindings'] if b['kind'] == 'quantifier')
    assert binding['fields']['domain_span']['text'] == 'server'
    assert binding['review_state'] == 'pending_review'
    assert context['model_calls'] == 0


def test_assist_scope_and_event_truncation_is_explicit():
    source = '\n\n'.join(f'If A{i}, each server MUST reject D{i}.' for i in range(90))
    context = source_relation_context(source)
    assert len(context['context_bindings']) <= 32
    assert len(context['event_proposals']) <= 128
    assert context['omitted_from_prompt']['context_bindings'] == 58


def test_assist_prompt_is_bounded_and_reports_truncation():
    source = '\n\n'.join(f'If condition {i}, the server MUST reject B.' for i in range(90))
    context = source_relation_context(source)
    assert len(context['relation_proposals']) <= 32
    assert len(context['modal_proposals']) <= 32
    assert context['omitted_from_prompt']['relations'] > 0
    assert context['omitted_from_prompt']['requirements'] > 0


def test_invalid_mode_never_silently_downgrades(monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'enabled')
    with pytest.raises(ValueError, match='mode'):
        language_relation_mode()


def test_assist_supplies_unverified_source_context_to_first_extraction(tmp_path, monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'assist')
    runtime = _runtime(tmp_path)
    captured = []
    payload = {'intent': 'extract_protocol_requirements', 'natural_language': SOURCE,
        'protocol_id': 'Example', 'task_mode': 'model_existing',
        'provider': 'deepseek', 'outline_format': 'structured_v2_3',
        'confirm_model_calls': True}

    def stop_before_provider(_runtime, _identity, _payload, **kwargs):
        captured.append(kwargs['messages'])
        raise RuntimeError('stop before provider')

    try:
        with patch('sylph_tr.runtime.api.runtime_clarification._call_first_extraction',
                   side_effect=stop_before_provider):
            with pytest.raises(RuntimeError, match='stop before provider'):
                _prepare_requirement_clarification(runtime, payload, 'language_assist')
        context = json.loads(captured[0][1]['content'])['source_relation_context']
        assert context['authority'] == 'unverified_source_lexical_proposals'
        assert context['relation_proposals'][0]['type'] == 'conditional_trigger'
        saved = runtime._contract_store.load_clarification('language_assist',
                                                            'language-relations-source')
        assert saved['record_sha256'] == context['relation_record_sha256']
    finally:
        runtime.close()


def test_shadow_get_preview_is_read_only_and_keeps_unknowns(monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'shadow')
    current = {'input': {'natural_language': SOURCE},
        'revision_editor': {'candidate': _candidate()}}
    before = deepcopy(current)
    previewed = _attach_language_relation_preview(current)
    assert previewed['revision_editor'] == before['revision_editor']
    assert previewed['language_relation_preview']['mode'] == 'shadow'
    assert previewed['language_relation_preview']['alignment']['handoff_authorized'] is False
    assert previewed['language_relation_preview']['alignment']['diagnostics'][0]['review_state'] == 'pending_review'
    assert 'language_relation_preview' not in before


def test_shadow_sidecar_keeps_multidocument_source_kinds(tmp_path, monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'shadow')
    runtime = _runtime(tmp_path)
    try:
        version = append_source_document(create_source_version(SOURCE),
            document_id='supplement', source_kind='user_requirement',
            text='The client MAY retry.', parent_candidate_sha256='b' * 64)
        runtime._contract_store.save_clarification('language_multi', 'source-manifest-2', version)
        _save_attempt(runtime, 'language_multi', 0, _attempt())
        saved = runtime._contract_store.load_clarification('language_multi',
                                                            'language-relations-source')
        assert saved['record']['source_version_sha256'] == version['source_version_sha256']
        assert {row['source_kind'] for row in saved['record']['statements']} == {
            'original', 'user_requirement'}
        validate_saved_language_alignment(runtime._contract_store, 'language_multi', 0,
                                          _candidate(), version)
    finally:
        runtime.close()


def test_multidocument_assist_does_not_drop_source_kinds_from_prompt(tmp_path, monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'assist')
    runtime = _runtime(tmp_path)
    version = append_source_document(create_source_version(SOURCE),
        document_id='supplement', source_kind='user_requirement',
        text='The client MAY retry.', parent_candidate_sha256='b' * 64)
    payload = {'intent': 'extract_protocol_requirements', 'natural_language': SOURCE,
        'protocol_id': 'Example', 'task_mode': 'model_existing',
        'provider': 'deepseek', 'outline_format': 'structured_v2_3',
        'confirm_model_calls': True}
    captured = []

    def stop(_runtime, _identity, _payload, **kwargs):
        captured.append(kwargs['messages'])
        raise RuntimeError('stop before provider')

    try:
        runtime._contract_store.save_clarification('language_multi_assist',
                                                   'source-manifest-2', version)
        with patch('sylph_tr.runtime.api.runtime_clarification._call_first_extraction',
                   side_effect=stop):
            with pytest.raises(RuntimeError, match='stop before provider'):
                _prepare_multidocument_revision(runtime, payload,
                    'language_multi_assist', version, 'parent')
        user = json.loads(captured[0][1]['content'])
        assert user['source_relation_context']['relation_record_sha256']
        saved = runtime._contract_store.load_clarification('language_multi_assist',
                                                            'language-relations-source')
        assert saved['record']['source_version_sha256'] == version['source_version_sha256']
        assert saved['record']['statements'][-1]['source_kind'] == 'user_requirement'
    finally:
        runtime.close()
