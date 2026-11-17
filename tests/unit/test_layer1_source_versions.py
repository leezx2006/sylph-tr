"""Additional requirements and design choices remain distinct from original text."""

import pytest

from sylph_tr.hashing import text_sha256
from sylph_tr.requirements.layer1_source_versions import (
    append_source_document, create_source_version, source_version_catalog,
    validate_source_version, replace_original_source,
)


def test_source_version_keeps_original_requirement_and_choice_as_distinct_documents():
    root = create_source_version('The server verifies a signed request.')
    requirement = append_source_document(root, document_id='user_req_1',
        source_kind='user_requirement', text='The new design shall reject replay.',
        parent_candidate_sha256='a' * 64)
    choice = append_source_document(requirement, document_id='model_choice_1',
        source_kind='modeling_choice', text='Represent replay tracking as linear state.',
        parent_candidate_sha256='b' * 64)
    addendum = append_source_document(choice, document_id='original_addendum_1',
        source_kind='original_addendum', text='The original protocol also describes nonce checks.',
        parent_candidate_sha256='c' * 64)
    assert [row['source_kind'] for row in addendum['documents']] == [
        'original', 'user_requirement', 'modeling_choice', 'original_addendum']
    assert addendum['original_source_sha256'] == root['original_source_sha256']
    assert addendum['documents'][0]['text'] == 'The server verifies a signed request.'
    assert addendum['parent_source_version_sha256'] == choice['source_version_sha256']
    assert addendum['parent_candidate_sha256'] == 'c' * 64
    assert addendum['automatic_content_repair_budget_policy'] == 'inherit_original_extraction'
    catalog = source_version_catalog(addendum)
    assert len({row['id'] for row in catalog['segments']}) == len(catalog['segments'])
    assert {row['source_kind'] for row in catalog['segments']} == {
        'original', 'user_requirement', 'modeling_choice', 'original_addendum'}
    assert all(row['document_id'] in {doc['id'] for doc in addendum['documents']}
               for row in catalog['segments'])


def test_source_version_rejects_stale_or_repeated_supplements():
    root = create_source_version('The server verifies a signed request.')
    first = append_source_document(root, document_id='req_1',
        source_kind='user_requirement', text='Reject replay.', parent_candidate_sha256='a' * 64)
    with pytest.raises(ValueError, match='duplicate'):
        append_source_document(first, document_id='req_2',
            source_kind='user_requirement', text='Reject replay.', parent_candidate_sha256='b' * 64)
    with pytest.raises(ValueError, match='duplicate'):
        append_source_document(first, document_id='req_1',
            source_kind='modeling_choice', text='Use a counter.', parent_candidate_sha256='b' * 64)
    stale = dict(first); stale['original_source_sha256'] = text_sha256('Different original')
    with pytest.raises(ValueError, match='binding'):
        append_source_document(stale, document_id='req_2',
            source_kind='user_requirement', text='A new requirement.', parent_candidate_sha256='b' * 64)


def test_complete_original_replacement_keeps_parent_version_and_budget_lineage():
    root = create_source_version('The server verifies a signed request.')
    replacement = replace_original_source(root, 'The server verifies a signed request and a nonce.',
        parent_candidate_sha256='a' * 64)
    assert len(replacement['documents']) == 1
    assert replacement['documents'][0]['source_kind'] == 'original'
    assert replacement['original_source_sha256'] == text_sha256(
        'The server verifies a signed request and a nonce.')
    assert replacement['parent_source_version_sha256'] == root['source_version_sha256']
    assert replacement['parent_candidate_sha256'] == 'a' * 64
    assert replacement['automatic_content_repair_budget_policy'] == 'inherit_original_extraction'
    with pytest.raises(ValueError, match='no_change'):
        replace_original_source(root, root['documents'][0]['text'], parent_candidate_sha256='a' * 64)


@pytest.mark.parametrize('source_kind', ['original', 'invented', None])
def test_append_requires_a_declared_non_original_category(source_kind):
    root = create_source_version('The server verifies a signed request.')
    with pytest.raises(ValueError, match='kind'):
        append_source_document(root, document_id='new_doc', source_kind=source_kind,
            text='Additional text.', parent_candidate_sha256='a' * 64)


@pytest.mark.parametrize('field,value', [
    ('id', []), ('source_kind', []), ('text', None), ('text_sha256', []),
])
def test_malformed_source_manifest_returns_a_binding_error(field, value):
    from copy import deepcopy
    from sylph_tr.hashing import canonical_sha256

    damaged = deepcopy(create_source_version('The server verifies a signed request.'))
    damaged['documents'][0][field] = value
    damaged['source_version_sha256'] = canonical_sha256({
        key: item for key, item in damaged.items() if key != 'source_version_sha256'})
    with pytest.raises(ValueError, match='binding'):
        validate_source_version(damaged)
