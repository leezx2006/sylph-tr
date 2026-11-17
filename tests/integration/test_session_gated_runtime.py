"""Session contracts use the native gated workflow and durable recovery chain.

Only the external provider is replaced. Source assessments and confirmations
are synthetic test inputs, never independent reviews or semantic certificates.
"""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from integration.test_requirement_clarification_runtime import isolate_host_configuration
from integration.test_semantic_action_server_adapter import _runtime
from integration.test_layer1_source_agreement_runtime import _completion
from unit._session_source_fixture import session_wire_inputs
from unit.test_layer1_source_agreement import _response
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_queries import build_layer1_queries
from sylph_tr.requirements.layer1_schema import ARRAY_FIELDS, FIELDS, REFERENCE_KINDS, iter_facts
from sylph_tr.requirements.layer1_source_versions import (
    append_source_document, create_source_version,
)
from sylph_tr.requirements.layer2_input import build_layer2_input, validate_layer2_input
from sylph_tr.runtime.api.runtime_clarification import Layer1CandidateError


SUPPLEMENT = 'Each session is identified by a fresh requester nonce.'


def _session_fact(candidate):
    return next(row for row in candidate['structure']['modules']['participants']['facts']
                if row['id'] == 'session_definition')


def _confirmation(draft):
    return {'draft_sha256': draft['draft_sha256'], 'confirmed': True,
            'sections': {name: {'text': row['text'], 'retain_unknown': bool(row['question'])}
                         for name, row in draft['sections'].items()},
            'structure_review': {'decisions': [], 'supplements': []}}


def _remap_objects(candidate, registry):
    mapping = registry['handle_to_id']
    result = deepcopy(candidate)
    result['structure']['objects'] = deepcopy(registry['objects'])
    for _, _, fact in iter_facts(result['structure']):
        for field, cell in fact['fields'].items():
            descriptor = FIELDS[fact['kind']][field]
            if descriptor in REFERENCE_KINDS and descriptor != 'facts' and cell['status'] == 'specified':
                cell['value'] = ([mapping.get(value, value) for value in cell['value']]
                    if descriptor in ARRAY_FIELDS else mapping.get(cell['value'], cell['value']))
    for relation in result['structure']['relations']:
        for field in ('from_id', 'to_id'):
            relation[field] = mapping.get(relation[field], relation[field])
    return result


def _failed_parent(runtime, *, source_kind='user_requirement'):
    request, candidate = session_wire_inputs()
    request['provider'] = 'deepseek'
    # A missing candidate has no safe content repair; preserve it for an
    # explicit source revision instead of spending a synthetic repair budget.
    with patch.object(runtime, '_call_generation_chat', return_value=_completion(None)):
        with pytest.raises(Layer1CandidateError) as caught:
            runtime.prepare_requirement_clarification(request)
    identity = caught.value.clarification_id
    parent = runtime.get_requirement_clarification(identity)
    assert parent['status'] == 'working_candidate'
    parent_candidate = parent['revision_editor']['candidate']
    initial = create_source_version(request['natural_language'])
    version = append_source_document(initial, document_id='session_req',
        source_kind=source_kind, text=SUPPLEMENT,
        parent_candidate_sha256=canonical_sha256(parent_candidate))
    payload = {'action': 'submit_source_revision', 'source_kind': source_kind,
        'parent_source_sha256': text_sha256(request['natural_language']),
        'parent_source_version_sha256': initial['source_version_sha256'],
        'parent_candidate_sha256': canonical_sha256(parent_candidate),
        'document_id': 'session_req', 'text': SUPPLEMENT,
        'reason': 'Synthetic source supplement for session identity',
        'confirm_model_calls': True}
    candidate['schema_version'] = 'sylph-tr.layer1-extraction/2.6'
    candidate['source_version_sha256'] = version['source_version_sha256']
    structure = candidate['structure']
    rows = [*structure['objects'], *(fact for _, _, fact in iter_facts(structure)),
            *structure['relations'], *structure['statements'], *structure['logic_groups']]
    for row in rows:
        row['source']['document_id'] = 'original'
        row['source']['citation_ids'] = ['original__' + item for item in row['source']['citation_ids']]
    for section in candidate['sections'].values():
        section['citation_ids'] = ['original__' + item for item in section['citation_ids']]
    supplement_source = {'document_id': 'session_req',
                         'kind': {'user_requirement': 'user_supplement',
                                  'modeling_choice': 'modeling_choice'}[source_kind],
                         'citation_ids': ['session_req__source_0001']}
    _session_fact(candidate)['source'] = deepcopy(supplement_source)
    next(row for row in structure['statements'] if row['id'] ==
         'session_definition_statement')['source'] = deepcopy(supplement_source)
    return request, identity, version, payload, candidate


def _legacy_candidate(candidate, *, multidocument=False):
    """A coherent old contract, so accepting it would really be a downgrade."""
    result = deepcopy(candidate)
    result['schema_version'] = ('sylph-tr.layer1-extraction/2.4' if multidocument
                                else 'sylph-tr.layer1-extraction/2.3')
    structure = result['structure']
    structure['schema_version'] = ('sylph-tr.layer1-structure/1.3' if multidocument
                                    else 'sylph-tr.layer1-structure/1.2')
    for module in structure['modules'].values():
        for bucket, rows in module.items():
            module[bucket] = [row for row in rows if row['id'] not in {
                'session_definition', 'create_session_nonce'}]
    structure['statements'] = [row for row in structure['statements']
                                if row['id'] != 'session_definition_statement']
    return result


def test_session_both_gates_bind_registry_screen_and_complete_layer2_handoff(tmp_path):
    """Rejecting 2.5 gates or bypassing them loses registered session evidence."""
    request, candidate = session_wire_inputs()
    request.update(provider='deepseek', object_registry_gate=True, source_agreement_gate=True)
    runtime = _runtime(tmp_path)
    sent = []
    extracted = {}

    def provider(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        sent.append(body)
        if kwargs['schema_name'] == 'layer1_object_registry':
            return _completion({'objects': deepcopy(candidate['structure']['objects'])})
        if 'source_agreement_request' in body:
            query = body['source_agreement_request']
            assert 'session_definition' in {row['fact_id'] for row in query['probes']}
            return _completion(_response(query, findings=[]))
        assert kwargs['response_schema']['properties']['schema_version']['const'] == 'sylph-tr.layer1-extraction/2.5'
        extracted.update(_remap_objects(candidate, body['object_registry']))
        return _completion(extracted)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=provider):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        registry = draft['extraction']['object_registry']
        fact = _session_fact(draft)
        assert fact['fields']['session']['value'] == registry['handle_to_id']['session']
        assert fact['fields']['identity_values']['value'] == [registry['handle_to_id']['nonce']]
        assert fact['fields']['creation_facts']['value'] == ['create_session_nonce']
        nonce = next(row for row in draft['structure']['objects'] if row['id'] ==
                     registry['handle_to_id']['nonce'])
        assert nonce['source']['kind'] == 'original_explicit'
        assert next(row for row in registry['objects'] if row['id'] ==
                    nonce['id'])['source']['kind'] == 'original_explicit'
        assert draft['source_review']['handoff_ready'] is False
        assert draft['extraction']['source_agreement']['authority'] == 'model_screen_not_semantic_approval'
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        raw = runtime._contract_store.load_clarification(identity, 'extraction-result')
        assert first['candidate'] == extracted
        assert raw['raw_response'] == _completion(extracted)
        assert runtime._contract_store.load_clarification(identity, 'source-screen-result')['raw_response'] is not None
        with pytest.raises(ValueError, match='source_review'):
            runtime.resolve_requirement_clarification(identity, _confirmation(draft))
        # This deliberately exercises the UI review transition with synthetic
        # input; it is not an independent source review of our RAG content.
        runtime.resolve_requirement_clarification(identity, {
            'action': 'review_source', 'review_sha256': draft['source_review']['review_sha256'],
            'source_assessment': 'reviewed', 'decisions': []})
        resolved = runtime.resolve_requirement_clarification(identity, _confirmation(draft))
        bundle = resolved['generation_input']['layer1_output']
        packet = build_layer2_input(bundle, operation_contract={}, retrieval_context={})
        assert validate_layer2_input(packet) == bundle
        assert set(packet['layer1_output']['structure']['modules']) == {
            'participants', 'cryptography', 'initial_trust', 'interaction', 'state_and_threat', 'goals'}
        assert packet['layer1_output']['structure'] == bundle['structure']
        assert packet['source_context']['documents'][0]['text'] == request['natural_language']
        assert resolved['semantic_fidelity_passed'] is False
        assert len(sent) == 3
        saved = runtime.get_requirement_clarification(identity)
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    try:
        with patch.object(restored, '_call_generation_chat', side_effect=AssertionError('reopening must not call provider')):
            assert restored.get_requirement_clarification(identity) == saved
        assert restored._contract_store.load_clarification(identity, 'extraction-result') == raw
    finally:
        restored.close()


def test_session_gated_registry_resumes_before_extraction_checkpoint_after_restart(tmp_path):
    """A saved session object table must resume with the requested 2.5 schema."""
    request, candidate = session_wire_inputs()
    request.update(provider='deepseek', object_registry_gate=True, source_agreement_gate=True)
    runtime = _runtime(tmp_path)
    try:
        save = runtime._contract_store.save_clarification

        def interrupted(identity, stage, record):
            if stage == 'extraction-request':
                raise OSError('synthetic interruption before session extraction request')
            return save(identity, stage, record)

        with patch.object(runtime, '_call_generation_chat',
                          return_value=_completion({'objects': candidate['structure']['objects']})), \
             patch.object(runtime._contract_store, 'save_clarification', side_effect=interrupted):
            with pytest.raises(Layer1CandidateError, match='before session extraction request') as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        registry_record = runtime._contract_store.load_clarification(identity, 'object-registry')
        registry = registry_record['registry']
        assert registry is not None
        assert runtime._contract_store.load_clarification(identity, 'extraction-request') is None
        assert runtime._contract_store.load_clarification(identity, 'extraction-result') is None
        current = runtime.get_requirement_clarification(identity)
        assert current['initial_extraction_recovery']['status'] == 'not_started'
        assert current['initial_extraction_recovery']['next_action'] == 'retry_initial_extraction'
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    try:
        extracted = _remap_objects(candidate, registry)

        def resume_provider(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            assert kwargs['schema_name'] != 'layer1_object_registry', 'saved registry must be reused'
            if 'source_agreement_request' in body:
                return _completion(_response(body['source_agreement_request'], findings=[]))
            assert body['object_registry'] == registry
            assert kwargs['response_schema']['properties']['schema_version']['const'] == 'sylph-tr.layer1-extraction/2.5'
            return _completion(extracted)

        with patch.object(restored, '_call_generation_chat', side_effect=resume_provider):
            draft = restored.resolve_requirement_clarification(identity, {
                'action': 'retry_initial_extraction',
                'request_sha256': canonical_sha256(request), 'confirm_model_calls': True})
        assert draft['clarification_id'] == identity
        assert draft['consistency']['consistent']
        assert draft['extraction']['object_registry']['registry_sha256'] == registry['registry_sha256']
        nonce_id = registry['handle_to_id']['nonce']
        assert next(row for row in draft['structure']['objects'] if row['id'] ==
                    nonce_id)['source']['kind'] == 'original_explicit'
        assert _session_fact(draft)['fields']['identity_values']['value'] == [nonce_id]
        assert draft['source_review']['handoff_ready'] is False
        assert restored._contract_store.load_clarification(identity, 'object-registry') == registry_record
        assert restored._contract_store.load_clarification(identity, 'extraction-result')[
            'raw_response'] == _completion(extracted)
        assert restored._contract_store.load_clarification(identity, 'source-screen-result')[
            'raw_response'] is not None
        assert draft['semantic_fidelity_passed'] is False
    finally:
        restored.close()


def test_session_registry_cannot_promote_original_text_to_modeling_choice(tmp_path):
    """Permitted wire syntax never grants a new authority to an original document."""
    request, candidate = session_wire_inputs()
    request.update(provider='deepseek', object_registry_gate=True, source_agreement_gate=True)
    next(row for row in candidate['structure']['objects'] if row['id'] ==
         'nonce')['source']['kind'] = 'modeling_choice'
    runtime = _runtime(tmp_path)
    extracted = {}

    def provider(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if kwargs['schema_name'] == 'layer1_object_registry':
            return _completion({'objects': deepcopy(candidate['structure']['objects'])})
        if 'source_agreement_request' in body:
            return _completion(_response(body['source_agreement_request'], findings=[]))
        assert 'repair_context' not in body, 'a source authority conflict must not be silently repaired'
        extracted.update(_remap_objects(candidate, body['object_registry']))
        return _completion(extracted)

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=provider):
            with pytest.raises(Layer1CandidateError) as caught:
                runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        result = runtime._contract_store.load_clarification(identity, 'extraction-result')
        assert result['raw_response'] == _completion(extracted)
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        assert first['candidate'] == extracted
        assert any(row['code'] == 'layer1.source.authority'
                   for row in first['inspection']['diagnostics'])
        assert first['draft_created'] is False
        current = runtime.get_requirement_clarification(identity)
        assert current['status'] == 'working_candidate'
        assert current['ready_to_resolve'] is False
        assert current['semantic_fidelity_passed'] is False
    finally:
        runtime.close()


def test_session_reference_gets_bounded_repair_without_replacing_original_candidate(tmp_path):
    """The 2.5 direct-accept branch previously bypassed the native repair path."""
    request, valid = session_wire_inputs()
    request['provider'] = 'deepseek'
    candidate = deepcopy(valid)
    _session_fact(candidate)['fields']['session']['value'] = 'nonce'
    runtime = _runtime(tmp_path)

    def provider(**kwargs):
        body = json.loads(kwargs['messages'][1]['content'])
        if 'repair_context' not in body:
            return _completion(candidate)
        context = body['repair_context']
        path = '/structure/modules/participants/facts/2/fields/session'
        assert path in context['allowed']['cell_paths']
        return _completion({'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Use the declared session object from the cited source',
            'edits': [{'op': 'replace_cell', 'path': path,
                'value': deepcopy(_session_fact(valid)['fields']['session']),
                'source_segment_ids': _session_fact(valid)['source']['citation_ids'],
                'reason': 'The session reference must point to the session object'}]})

    try:
        with patch.object(runtime, '_call_generation_chat', side_effect=provider):
            draft = runtime.prepare_requirement_clarification(request)
        identity = draft['clarification_id']
        assert _session_fact(draft)['fields']['session']['value'] == 'session'
        assert _session_fact(draft)['fields']['identity_values']['value'] == ['nonce']
        assert draft['extraction']['repair_rounds'] == 1
        first = runtime._contract_store.load_extraction_attempt(identity, 0)
        repaired = runtime._contract_store.load_extraction_attempt(identity, 1)
        assert first['candidate'] == candidate
        assert first['original_response'] == _completion(candidate)
        assert repaired['candidate'] == valid
        assert repaired['role'] == 'automatic_repair'
        assert runtime._contract_store.load_extraction_attempt(identity, 2) is None
        assert not draft['semantic_fidelity_passed']
    finally:
        runtime.close()


@pytest.mark.parametrize('interrupted_stage', [None, 'draft-prepared'])
@pytest.mark.parametrize('source_kind', ['user_requirement', 'modeling_choice'])
def test_session_source_revision_keeps_two_documents_through_restart(tmp_path, interrupted_stage, source_kind):
    """The source child must use 2.6 and recover its own saved schema and screen."""
    runtime = _runtime(tmp_path)
    try:
        request, parent_id, version, payload, candidate = _failed_parent(runtime, source_kind=source_kind)

        def provider(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'source_agreement_request' in body:
                query = body['source_agreement_request']
                assert query['source_version_sha256'] == version['source_version_sha256']
                return _completion(_response(query, findings=[]))
            assert kwargs['response_schema']['properties']['schema_version']['const'] == 'sylph-tr.layer1-extraction/2.6'
            assert body['source_version'] == version
            return _completion(candidate)

        save = runtime._contract_store.save_clarification

        def interrupted(identity, stage, record):
            if identity != parent_id and stage == interrupted_stage:
                raise OSError('synthetic session child persistence interruption')
            return save(identity, stage, record)

        with patch.object(runtime, '_call_generation_chat', side_effect=provider):
            if interrupted_stage:
                with patch.object(runtime._contract_store, 'save_clarification', side_effect=interrupted):
                    with pytest.raises(ValueError, match='persistence interruption') as caught:
                        runtime.resolve_requirement_clarification(parent_id, payload)
                child_id = caught.value.clarification_id
            else:
                draft = runtime.resolve_requirement_clarification(parent_id, payload)
                child_id = draft['clarification_id']
        raw = runtime._contract_store.load_clarification(child_id, 'extraction-result')
        assert raw['raw_response'] == _completion(candidate)
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    try:
        with patch.object(restored, '_call_generation_chat', side_effect=AssertionError('durable child must not be regenerated')):
            draft = restored.resolve_requirement_clarification(parent_id, payload)
        assert draft['clarification_id'] == child_id
        assert draft['source_manifest'] == version
        assert _session_fact(draft)['source']['document_id'] == 'session_req'
        assert _session_fact(draft)['source']['kind'] == {
            'user_requirement': 'user_supplement', 'modeling_choice': 'modeling_choice'}[source_kind]
        assert next(row for row in version['documents'] if row['id'] ==
                    'session_req')['source_kind'] == source_kind
        assert _session_fact(draft)['fields']['identity_values']['value'] == ['nonce']
        assert draft['structure']['schema_version'] == 'sylph-tr.layer1-structure/1.4'
        assert draft['source_review']['handoff_ready'] is False
        assert restored._contract_store.load_clarification(child_id, 'extraction-result') == raw
        restored.resolve_requirement_clarification(child_id, {
            'action': 'review_source', 'review_sha256': draft['source_review']['review_sha256'],
            'source_assessment': 'reviewed', 'decisions': []})
        resolved = restored.resolve_requirement_clarification(child_id, _confirmation(draft))
        bundle = resolved['generation_input']['layer1_output']
        packet = build_layer2_input(bundle, operation_contract={}, retrieval_context={})
        assert validate_layer2_input(packet) == bundle
        documents = {row['id']: row['text'] for row in packet['source_context']['documents']}
        assert documents == {'original': request['natural_language'], 'session_req': SUPPLEMENT}
        delivered = {row['id']: row for _, _, row in iter_facts(packet['layer1_output']['structure'])}
        session = delivered['session_definition']
        assert session['source'] == {
            'document_id': 'session_req',
            'kind': {'user_requirement': 'user_supplement', 'modeling_choice': 'modeling_choice'}[source_kind],
            'spans': [{'start': 0, 'end': len(SUPPLEMENT), 'quote': SUPPLEMENT}]}
        creation_quote = ('Participants, roles and duties\n'
                          'A requester and responder may have multiple concurrent sessions. '
                          'Each session is identified by a fresh requester nonce.')
        creation_start = request['natural_language'].index(creation_quote)
        assert delivered['create_session_nonce']['source'] == {
            'document_id': 'original', 'kind': 'model_interpretation',
            'spans': [{'start': creation_start, 'end': creation_start + len(creation_quote),
                       'quote': creation_quote}]}
        for strategy in ('A', 'B', 'C'):
            plan = build_layer1_queries(bundle, strategy=strategy)
            assert plan['layer1_output_sha256'] == bundle['content_sha256']
            query_facts = {fact['id']: fact for query in plan['queries']
                           for fact in json.loads(query['text'])['facts']}
            assert {'session_definition', 'create_session_nonce'} <= set(query_facts)
            assert not {'session_definition', 'create_session_nonce'} & set(plan['omitted_fact_ids'])
            fields = query_facts['session_definition']['fields']
            assert fields['session'] == {'status': 'specified', 'value': 'session'}
            assert fields['identity_values'] == {'status': 'specified', 'value': ['nonce']}
            assert fields['creation_facts'] == {'status': 'specified', 'value': ['create_session_nonce']}
            creation_fields = query_facts['create_session_nonce']['fields']
            assert creation_fields['primitive'] == {'status': 'specified', 'value': 'fresh'}
            assert creation_fields['outputs'] == {'status': 'specified', 'value': ['nonce']}
            assert creation_fields['scope'] == {'status': 'specified', 'value': 'session'}
        assert resolved['semantic_fidelity_passed'] is False
    finally:
        restored.close()


@pytest.mark.parametrize('multidocument', [False, True])
def test_session_request_rejects_legacy_wire_contract_and_preserves_response(tmp_path, multidocument):
    """Candidate-selected validation must never silently downgrade the request."""
    runtime = _runtime(tmp_path)
    try:
        if multidocument:
            _, parent_id, _, payload, candidate = _failed_parent(runtime)
        else:
            request, candidate = session_wire_inputs()
            request['provider'] = 'deepseek'
        downgraded = _legacy_candidate(candidate, multidocument=multidocument)

        def provider(**kwargs):
            body = json.loads(kwargs['messages'][1]['content'])
            if 'repair_context' in body or 'source_agreement_request' in body:
                raise AssertionError('wrong extraction version must not be repaired or screened')
            return _completion(downgraded)

        with patch.object(runtime, '_call_generation_chat', side_effect=provider):
            with pytest.raises(Layer1CandidateError) as caught:
                if multidocument:
                    runtime.resolve_requirement_clarification(parent_id, payload)
                else:
                    runtime.prepare_requirement_clarification(request)
        identity = caught.value.clarification_id
        raw = runtime._contract_store.load_clarification(identity, 'extraction-result')
        assert raw['raw_response'] == _completion(downgraded)
        assert runtime._contract_store.load_clarification(identity, 'draft') is None
        current = runtime.get_requirement_clarification(identity)
        assert current['status'] == 'working_candidate'
        assert current['ready_to_resolve'] is False
    finally:
        runtime.close()


def test_session_source_revision_rejects_stale_source_version_before_provider(tmp_path):
    """Adding session support must not weaken the parent source-version binding."""
    runtime = _runtime(tmp_path)
    try:
        _, identity, _, payload, _ = _failed_parent(runtime)
        payload['parent_source_version_sha256'] = 'f' * 64
        with patch.object(runtime, '_call_generation_chat', side_effect=AssertionError('stale source revision must not call provider')):
            with pytest.raises(ValueError, match='source_revision.binding'):
                runtime.resolve_requirement_clarification(identity, payload)
        assert runtime._contract_store.load_clarification(identity, 'source-revision-1') is None
    finally:
        runtime.close()
