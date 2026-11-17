"""Source-cited shape revisions change only the malformed container."""

from copy import deepcopy

import pytest

from integration.test_layer1_registry_runtime import valid_case
from sylph_tr.requirements.layer1_manual_revision import (
    _entities, validate_manual_revision,
)


@pytest.mark.parametrize('container,expected_kind', [
    ('sections', 'section'),
    ('sections_missing', 'section'),
    ('objects', 'object'),
    ('facts', 'fact'),
])
def test_manual_revision_rebuilds_only_a_malformed_container(container, expected_kind):
    request, candidate = valid_case()
    parent = deepcopy(candidate)
    if container in {'sections', 'sections_missing'}:
        if container == 'sections_missing':
            parent.pop('sections')
        else:
            parent['sections'] = None
        rows = [
            (name, row['citation_ids']) for name, row in candidate['sections'].items()
        ]
        path = '/sections'
    elif container == 'objects':
        parent['structure']['objects'] = None
        rows = [
            (row['id'], row['source']['citation_ids'])
            for row in candidate['structure']['objects']
        ]
        path = '/structure/objects'
    else:
        parent['structure']['modules']['cryptography']['facts'] = None
        rows = [
            (row['id'], row['source']['citation_ids'])
            for row in candidate['structure']['modules']['cryptography']['facts']
        ]
        path = '/structure/modules/cryptography/facts'
    evidence = [
        {'kind': expected_kind, 'id': identity,
         'source_segment_ids': source_ids,
         'reason': 'Restore this source-cited entity in the malformed container'}
        for identity, source_ids in rows
    ]

    result = validate_manual_revision(parent, candidate, evidence,
                                      request['natural_language'])

    assert result['full_reconstruction'] is False
    assert result['shape_scope_paths'] == [path]
    assert {(row['kind'], row['id']) for row in result['changed_entities']} == {
        (expected_kind, identity) for identity, _ in rows
    }
    assert parent != candidate

    unrelated = deepcopy(candidate)
    unrelated['structure']['statements'][0]['fact_ids'] = []
    with pytest.raises(ValueError, match='layer1.manual.shape_scope'):
        validate_manual_revision(parent, unrelated, evidence,
                                 request['natural_language'])


def test_existing_all_cited_full_reconstruction_remains_available():
    request, candidate = valid_case()
    parent = deepcopy(candidate)
    parent['sections'] = None
    revised = deepcopy(candidate)
    revised['structure']['statements'][0]['fact_ids'] = []
    evidence = []
    for (kind, identity), entity in _entities(revised).items():
        source_ids = (entity['citation_ids'] if kind == 'section'
                      else [identity] if kind == 'citation'
                      else entity['fact']['source']['citation_ids'] if kind == 'fact'
                      else entity['source']['citation_ids'])
        evidence.append({'kind': kind, 'id': identity,
            'source_segment_ids': source_ids,
            'reason': 'Cite this entity in the complete reconstruction'})

    result = validate_manual_revision(parent, revised, evidence,
                                      request['natural_language'])

    assert result['full_reconstruction'] is True
    assert len(result['changed_entities']) == len(evidence)


def test_malformed_revised_candidate_is_a_schema_error_not_a_python_exception():
    request, parent = valid_case()
    candidate = deepcopy(parent)
    candidate['sections'] = None

    with pytest.raises(ValueError, match='layer1.manual.schema'):
        validate_manual_revision(parent, candidate, [],
                                 request['natural_language'])


def test_null_structure_rebuilds_structure_without_reciting_intact_sections():
    request, candidate = valid_case()
    parent = deepcopy(candidate)
    parent['structure'] = None
    evidence = []
    for (kind, identity), entity in _entities(candidate).items():
        if kind in {'section', 'citation'}:
            continue
        row = entity['fact'] if kind == 'fact' else entity
        evidence.append({'kind': kind, 'id': identity,
            'source_segment_ids': row['source']['citation_ids'],
            'reason': 'Restore this source-cited structure entity'})

    result = validate_manual_revision(parent, candidate, evidence,
                                      request['natural_language'])

    assert result['shape_scope_paths'] == ['/structure']
    assert result['full_reconstruction'] is False
    assert len(result['changed_entities']) == len(evidence)
    assert all(row['kind'] not in {'section', 'citation'}
               for row in result['changed_entities'])


@pytest.mark.parametrize('damage,path', [
    ('missing_module', '/structure/modules/cryptography'),
    ('missing_bucket', '/structure/modules/cryptography/facts'),
    ('missing_fields', '/structure/modules/cryptography/facts/0/fields'),
    ('null_fields', '/structure/modules/cryptography/facts/0/fields'),
])
def test_manual_shape_scope_covers_missing_nested_containers_and_fact_fields(damage, path):
    request, candidate = valid_case()
    parent = deepcopy(candidate)
    facts = candidate['structure']['modules']['cryptography']['facts']
    if damage == 'missing_module':
        parent['structure']['modules'].pop('cryptography')
        cited = facts
    elif damage == 'missing_bucket':
        parent['structure']['modules']['cryptography'].pop('facts')
        cited = facts
    else:
        parent_fact = parent['structure']['modules']['cryptography']['facts'][0]
        if damage == 'missing_fields':
            parent_fact.pop('fields')
        else:
            parent_fact['fields'] = None
        cited = facts[:1]
    evidence = [{'kind': 'fact', 'id': row['id'],
        'source_segment_ids': row['source']['citation_ids'],
        'reason': 'Restore this fact from the cited source'} for row in cited]

    result = validate_manual_revision(parent, candidate, evidence,
                                      request['natural_language'])

    assert result['shape_scope_paths'] == [path]
    assert result['full_reconstruction'] is False
    unrelated = deepcopy(candidate)
    unrelated['structure']['statements'][0]['fact_ids'] = []
    with pytest.raises(ValueError, match='layer1.manual.shape_scope'):
        validate_manual_revision(parent, unrelated, evidence,
                                 request['natural_language'])


@pytest.mark.parametrize('bad_row', [None, [], 'invalid', 7])
def test_manual_shape_scope_restores_one_malformed_fact_row(bad_row):
    request, candidate = valid_case()
    parent = deepcopy(candidate)
    fact = candidate['structure']['modules']['cryptography']['facts'][0]
    parent['structure']['modules']['cryptography']['facts'][0] = bad_row
    evidence = [{'kind': 'fact', 'id': fact['id'],
        'source_segment_ids': fact['source']['citation_ids'],
        'reason': 'Restore this source-cited fact row'}]

    result = validate_manual_revision(parent, candidate, evidence,
                                      request['natural_language'])

    assert result['shape_scope_paths'] == [
        '/structure/modules/cryptography/facts/0']
    assert result['changed_entities'] == [{'kind': 'fact', 'id': fact['id']}]
    unrelated = deepcopy(candidate)
    unrelated['structure']['statements'][0]['fact_ids'] = []
    with pytest.raises(ValueError, match='layer1.manual.shape_scope'):
        validate_manual_revision(parent, unrelated, evidence,
                                 request['natural_language'])


@pytest.mark.parametrize('bucket,kind', [
    ('objects', 'object'), ('relations', 'relation'),
    ('statements', 'statement'), ('logic_groups', 'logic_group'),
])
def test_manual_shape_scope_restores_one_malformed_structure_entity_row(bucket, kind):
    request, candidate = valid_case()
    parent = deepcopy(candidate)
    entity = candidate['structure'][bucket][0]
    parent['structure'][bucket][0] = None
    evidence = [{'kind': kind, 'id': entity['id'],
        'source_segment_ids': entity['source']['citation_ids'],
        'reason': 'Restore this source-cited entity row'}]

    result = validate_manual_revision(parent, candidate, evidence,
                                      request['natural_language'])

    assert result['shape_scope_paths'] == [f'/structure/{bucket}/0']
    assert result['changed_entities'] == [{'kind': kind, 'id': entity['id']}]
    unrelated = deepcopy(candidate)
    unrelated['sections']['participants']['text'] = 'Changed outside the row'
    with pytest.raises(ValueError, match='layer1.manual.shape_scope'):
        validate_manual_revision(parent, unrelated, evidence,
                                 request['natural_language'])
