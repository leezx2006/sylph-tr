"""Session extraction must keep document authority through native repair.

Sources, model findings and reviewer decisions here are synthetic development
fixtures. None establishes an independent source review or protocol proof.
"""
from copy import deepcopy

import pytest

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements import layer1_multi_source_extraction as extraction
from sylph_tr.requirements.layer1_schema import iter_facts
from sylph_tr.requirements.layer1_source_versions import append_source_document, create_source_version
from sylph_tr.requirements.layer1_multidocument_repair import (
    inspect_multidocument_candidate, build_multidocument_repair_context,
    apply_multidocument_repair_patch,
)
from sylph_tr.requirements.layer1_multidocument_shape_repair import (
    build_multidocument_shape_repair_context, apply_multidocument_shape_repair_patch,
)
from sylph_tr.requirements.layer1_multidocument_source_repair import (
    build_multidocument_source_repair_context, apply_multidocument_source_repair_patch,
)
from sylph_tr.requirements.source_agreement import build_source_agreement_request, validate_source_agreement_response
from sylph_tr.requirements.source_review import create_review, transition_review
from unit._session_source_fixture import session_wire_inputs, specified
from unit.test_layer1_multi_source_agreement import _case, _response


SUPPLEMENT = 'Each session uses a fresh requester nonce and involves requester and responder.'


def session_multidocument_case(source_kind='user_requirement'):
    request, candidate = session_wire_inputs()
    version = append_source_document(create_source_version(request['natural_language']),
        document_id='session_note', source_kind=source_kind, text=SUPPLEMENT,
        parent_candidate_sha256='a' * 64)
    candidate['schema_version'] = 'sylph-tr.layer1-extraction/2.6'
    candidate['source_version_sha256'] = version['source_version_sha256']
    structure = candidate['structure']
    for row in [*structure['objects'], *(fact for _, _, fact in iter_facts(structure)),
                *structure['relations'], *structure['statements'], *structure['logic_groups']]:
        row['source']['document_id'] = 'original'
        row['source']['citation_ids'] = ['original__' + key for key in row['source']['citation_ids']]
    for section in candidate['sections'].values():
        section['citation_ids'] = ['original__' + key for key in section['citation_ids']]
    source = {'document_id': 'session_note', 'kind': {
        'original_addendum': 'original_explicit', 'user_requirement': 'user_supplement',
        'modeling_choice': 'modeling_choice'}[source_kind],
        'citation_ids': ['session_note__source_0001']}
    session = next(fact for _, _, fact in iter_facts(structure) if fact['id'] == 'session_definition')
    session['source'] = deepcopy(source)
    statement = next(row for row in structure['statements'] if row['id'] == 'session_definition_statement')
    statement['source'] = deepcopy(source)
    candidate['sections']['participants']['citation_ids'].append('session_note__source_0001')
    return candidate, version


def session_fact(candidate):
    return next(fact for _, _, fact in iter_facts(candidate['structure']) if fact['id'] == 'session_definition')


@pytest.mark.parametrize('source_kind,authority', [
    ('original_addendum', 'original_explicit'), ('user_requirement', 'user_supplement'),
    ('modeling_choice', 'modeling_choice'),
])
def test_session_fact_keeps_its_document_authority_and_cross_document_references(source_kind, authority):
    candidate, version = session_multidocument_case(source_kind)
    original = deepcopy(candidate)
    canonical, receipt = extraction.compile_multidocument_extraction(candidate, source_version=version)
    fact = session_fact(canonical)
    assert fact['source'] == {'document_id': 'session_note', 'kind': authority,
        'spans': [{'start': 0, 'end': len(SUPPLEMENT), 'quote': SUPPLEMENT}]}
    assert fact['fields']['identity_values']['value'] == ['nonce']
    assert fact['fields']['creation_facts']['value'] == ['create_session_nonce']
    assert canonical['structure']['schema_version'] == 'sylph-tr.layer1-structure/1.4'
    assert set(canonical['structure']['modules']) == {
        'participants', 'cryptography', 'initial_trust', 'interaction', 'state_and_threat', 'goals'}
    assert receipt['schema_version'] == 'sylph-tr.layer1-extraction/2.6'
    assert receipt['source_version_sha256'] == version['source_version_sha256']
    assert receipt['semantic_fidelity_passed'] is False
    assert candidate == original


def test_old_multidocument_contract_stays_closed_and_rejects_session_fact_smuggling():
    old, version = _case()
    schema = extraction.multidocument_extraction_schema(version)
    assert canonical_sha256(schema) == '372e9722fc9c546566a39cb14b379383526a29cca87ba97bf88288ca30baab9d'
    assert validate_json_schema(old, schema)['passed']
    candidate, version = session_multidocument_case()
    assert validate_json_schema(candidate, extraction.multidocument_extraction_schema(version, revision='2.6'))['passed']
    assert not validate_json_schema(candidate, extraction.multidocument_extraction_schema(version))['passed']
    candidate['schema_version'] = 'sylph-tr.layer1-extraction/2.4'
    with pytest.raises(ValueError, match='schema'):
        extraction.compile_multidocument_extraction(candidate, source_version=version)


@pytest.mark.parametrize('mutation,expected', [('document', 'document'), ('authority', 'source'), ('version', 'schema')])
def test_new_session_transport_cannot_rebind_document_authority_or_source_version(mutation, expected):
    candidate, version = session_multidocument_case()
    if mutation == 'document':
        session_fact(candidate)['source']['document_id'] = 'original'
    elif mutation == 'authority':
        session_fact(candidate)['source']['kind'] = 'original_explicit'
    else:
        candidate['source_version_sha256'] = 'f' * 64
    with pytest.raises(ValueError, match=expected):
        extraction.compile_multidocument_extraction(candidate, source_version=version)


def test_unknown_multidocument_wire_version_is_not_accepted_as_session_transport():
    candidate, version = session_multidocument_case()
    candidate['schema_version'] = 'sylph-tr.layer1-extraction/9.9'
    with pytest.raises(ValueError, match='schema'):
        extraction.compile_multidocument_extraction(candidate, source_version=version)


def test_native_reference_repair_changes_only_the_diagnosed_session_identity():
    candidate, version = session_multidocument_case()
    session_fact(candidate)['fields']['identity_values'] = specified(['missing_nonce'])
    before = deepcopy(candidate)
    raw = {'development_response': 'immutable first pass'}
    inspection = inspect_multidocument_candidate(candidate, version)
    path = '/structure/modules/participants/facts/2/fields/identity_values'
    assert inspection['schema_passed']
    assert inspection['allowed']['reference_paths'] == [path]
    context = build_multidocument_repair_context(candidate, version, raw, inspection,
        round_index=1, parent_attempt_sha256='a' * 64)
    patch = {'schema_version': 'sylph-tr.layer1-multidocument-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Restore the cited session identity', 'edits': [{
            'op': 'replace_reference', 'path': path, 'value': ['nonce'],
            'document_id': 'session_note', 'source_segment_ids': ['session_note__source_0001'],
            'reason': 'The declared requester nonce identifies the session'}]}
    revised, receipt = apply_multidocument_repair_patch(candidate, patch, context, version, raw)
    expected = deepcopy(before)
    session_fact(expected)['fields']['identity_values'] = specified(['nonce'])
    assert revised == expected and candidate == before
    assert receipt['candidate_status'] == 'structurally_valid'
    assert receipt['semantic_fidelity_passed'] is False
    assert receipt['schema_sha256'] == canonical_sha256(extraction.multidocument_extraction_schema(version, revision='2.6'))
    wrong = deepcopy(patch)
    wrong['edits'][0]['document_id'] = 'original'
    with pytest.raises(ValueError, match='source'):
        apply_multidocument_repair_patch(candidate, wrong, context, version, raw)
    with pytest.raises(ValueError, match='budget'):
        build_multidocument_repair_context(candidate, version, raw, inspection,
            round_index=3, parent_attempt_sha256='a' * 64)


def test_native_shape_repair_preserves_session_contract_and_unaffected_facts():
    good, version = session_multidocument_case()
    parent = deepcopy(good)
    parent['sections']['participants']['question'] = None
    raw = {'development_response': 'immutable first pass'}
    inspection = inspect_multidocument_candidate(parent, version)
    context = build_multidocument_shape_repair_context(parent, version, raw, inspection,
        round_index=1, parent_attempt_sha256='a' * 64)
    assert context['allowed_shape_paths'] == ['/sections/participants/question']
    assert context['schema_sha256'] == canonical_sha256(extraction.multidocument_extraction_schema(version, revision='2.6'))
    patch = {'schema_version': 'sylph-tr.layer1-multidocument-shape-repair-patch/1.1',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Restore a source-cited question', 'edits': [{
            'op': 'replace_malformed_question', 'path': '/sections/participants/question',
            'value': 'Which additional session participants remain unspecified?',
            'change_evidence': [{'kind': 'section', 'id': 'participants',
                'source_segment_ids': ['session_note__source_0001'], 'reason': 'Retain unresolved participant detail'}]}]}
    revised, receipt = apply_multidocument_shape_repair_patch(parent, patch, context, version, raw)
    assert revised['schema_version'] == 'sylph-tr.layer1-extraction/2.6'
    assert revised['structure'] == good['structure']
    assert parent['sections']['participants']['question'] is None
    assert receipt['candidate_status'] == 'structurally_valid'
    assert not receipt['semantic_fidelity_passed']


def test_reviewed_source_repair_uses_new_session_schema_without_certifying_fidelity():
    candidate, version = session_multidocument_case()
    session_fact(candidate)['fields']['participants'] = specified(['requester'])
    query = build_source_agreement_request(candidate, version, revision='6.0')
    probe = next(row for row in query['probes'] if row['fact_id'] == 'session_definition')
    path = probe['path_prefix'] + '/participants'
    response = _response(query)
    response['findings'] = [{'fact_id': 'session_definition', 'path': path,
        'document_id': 'session_note', 'verdict': 'contradicted',
        'source_segment_ids': ['session_note__source_0001'],
        'candidate_interpretation': 'Only the requester participates',
        'source_interpretation': 'Requester and responder participate',
        'reason': 'Synthetic fixture finding, not independent review'}]
    agreement = validate_source_agreement_response(query, response)
    pending = create_review(candidate, version, agreement)
    review = transition_review(pending, {'review_sha256': pending['review_sha256'],
        'source_assessment': 'not_reviewed', 'decisions': [{
            'id': pending['findings'][0]['id'], 'state': 'confirmed_error',
            'reason': 'Synthetic fixture decision only',
            'source_segment_ids': ['session_note__source_0001']}]}, candidate, version, agreement=agreement)
    raw = {'development_response': 'immutable first pass'}
    context = build_multidocument_source_repair_context(candidate, version, raw,
        review, agreement, round_index=1, parent_attempt_sha256='a' * 64)
    assert context['allowed']['cell_paths'] == [path]
    assert context['schema_sha256'] == canonical_sha256(extraction.multidocument_extraction_schema(version, revision='2.6'))
    patch = {'schema_version': 'sylph-tr.layer1-multidocument-source-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Apply only the fixture-confirmed cell correction', 'edits': [{
            'op': 'replace_cell', 'path': path, 'value': specified(['requester', 'responder']),
            'document_id': 'session_note', 'source_segment_ids': ['session_note__source_0001'],
            'affected_reference_ids': ['session_definition'], 'reason': 'Restore the source-listed participants'}]}
    incomplete = deepcopy(patch)
    incomplete['edits'][0]['affected_reference_ids'] = []
    with pytest.raises(ValueError, match='dependencies'):
        apply_multidocument_source_repair_patch(candidate, incomplete, context, version, raw, review, agreement)
    revised, receipt = apply_multidocument_source_repair_patch(candidate, patch, context, version, raw, review, agreement)
    assert session_fact(revised)['fields']['participants']['value'] == ['requester', 'responder']
    assert session_fact(candidate)['fields']['participants']['value'] == ['requester']
    assert revised['schema_version'] == 'sylph-tr.layer1-extraction/2.6'
    assert not receipt['semantic_fidelity_passed']
