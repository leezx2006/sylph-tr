"""Relation checks stay typed without inventing source-level semantics."""

from copy import deepcopy

import pytest

from integration.test_layer1_registry_runtime import valid_case
from sylph_tr.requirements.layer1_checks import check_structure
from sylph_tr.requirements.layer1_source_repair import inspect_candidate


def _candidate_with_relation(kind, left, right):
    _, candidate = valid_case()
    relation = candidate['structure']['relations'][0]
    relation.update(kind=kind, from_id=left, to_id=right)
    return candidate['structure'], relation


@pytest.mark.parametrize('kind', ['before', 'verifies', 'depends_on', 'same_as', 'conflicts_with'])
@pytest.mark.parametrize('endpoint', ['from_id', 'to_id'])
def test_missing_relation_endpoint_is_diagnosed_at_exact_relation_field(kind, endpoint):
    _, candidate = valid_case()
    relation = candidate['structure']['relations'][0]
    relation['kind'] = kind
    relation[endpoint] = 'missing_endpoint'
    report = check_structure(candidate['structure'])
    assert any(d['code'] == 'reference.missing'
               and d['path'] == f'/relations/0/{endpoint}'
               and relation['id'] in d['fact_ids']
               for d in report['diagnostics'])
    assert report['consistent'] is False


@pytest.mark.parametrize('kind', ['depends_on', 'same_as'])
def test_uninterpreted_relations_preserve_legacy_mixed_endpoints_without_entailment(kind):
    _, candidate = valid_case()
    role = next(o['id'] for o in candidate['structure']['objects'] if o['kind'] == 'role')
    key = next(o['id'] for o in candidate['structure']['objects'] if o['kind'] == 'key')
    structure, relation = _candidate_with_relation(kind, role, key)
    report = check_structure(structure)
    assert report['relation_contract_version'] == 'sylph-tr.layer1-relations/1.0'
    assert not any(d['status'] == 'conflict' and relation['id'] in d['fact_ids']
                   for d in report['diagnostics'])
    assert any(d['code'] == 'relation.requires_review' and d['path'] == '/relations/0'
               and relation['id'] in d['fact_ids'] for d in report['diagnostics'])
    assert report['semantic_fidelity_passed'] is False


def test_declared_conflict_is_attributed_to_relation_not_claimed_as_source_proof():
    _, candidate = valid_case()
    relation = candidate['structure']['relations'][0]
    relation['kind'] = 'conflicts_with'
    report = check_structure(candidate['structure'])
    diagnostic = next(d for d in report['diagnostics'] if d['code'] == 'relation.declared_conflict')
    assert diagnostic['path'] == '/relations/0'
    assert diagnostic['relation_id'] == relation['id']
    assert diagnostic['status'] == 'conflict'
    assert report['semantic_fidelity_passed'] is False


def test_unsupported_relation_kind_is_explicit_even_without_prior_schema_check():
    _, candidate = valid_case()
    candidate['structure']['relations'][0]['kind'] = 'implies_identity'
    report = check_structure(candidate['structure'])
    assert any(d['code'] == 'relation.contract_unsupported' and d['path'] == '/relations/0'
               for d in report['diagnostics'])
    assert report['consistent'] is False


@pytest.mark.parametrize('endpoint_field', ['from_id', 'to_id'])
def test_wrong_relation_endpoint_reports_exact_field_and_bound_source(endpoint_field):
    request, candidate = valid_case()
    relation = candidate['structure']['relations'][0]
    role = next(o for o in candidate['structure']['objects'] if o['kind'] == 'role')
    relation[endpoint_field] = role['id']

    report = check_structure(candidate['structure'])
    endpoint = next(d for d in report['diagnostics']
                    if d['code'] == 'relation.endpoint_kind')
    assert endpoint['path'] == f'/relations/0/{endpoint_field}'
    assert endpoint['actual'] == role['id']
    assert endpoint['actual_kind'] == 'role'
    assert endpoint['expected_kinds'] == ['fact']

    inspection = inspect_candidate(candidate, source_text=request['natural_language'])
    diagnostic = next(d for d in inspection['diagnostics']
                      if d['code'] == 'relation.endpoint_kind')
    assert diagnostic['path'] == f'/structure/relations/0/{endpoint_field}'
    assert diagnostic['actual'] == role['id']
    assert diagnostic['expected_kinds'] == ['fact']
    assert diagnostic['source_segment_ids'] == relation['source']['citation_ids']
    assert diagnostic['source_positions']
    assert diagnostic['repairable'] is True
    assert diagnostic['path'] in inspection['allowed']['entity_paths']
    assert diagnostic['path'] not in inspection['allowed']['cell_paths']


def test_two_wrong_relation_endpoints_keep_separate_diagnostics():
    _, candidate = valid_case()
    relation = candidate['structure']['relations'][0]
    role = next(o for o in candidate['structure']['objects'] if o['kind'] == 'role')
    relation['from_id'] = relation['to_id'] = role['id']
    report = check_structure(candidate['structure'])
    assert {d['path'] for d in report['diagnostics']
            if d['code'] == 'relation.endpoint_kind'} == {
                '/relations/0/from_id', '/relations/0/to_id'}


def test_missing_and_wrong_kind_endpoints_are_diagnosed_together():
    request, candidate = valid_case()
    relation = candidate['structure']['relations'][0]
    role = next(o for o in candidate['structure']['objects'] if o['kind'] == 'role')
    relation['from_id'] = role['id']
    relation['to_id'] = 'missing_fact'
    report = check_structure(candidate['structure'])
    assert {(d['code'], d['path']) for d in report['diagnostics']
            if d.get('relation_id') == relation['id']} == {
                ('relation.endpoint_kind', '/relations/0/from_id'),
                ('reference.missing', '/relations/0/to_id')}
    inspection = inspect_candidate(candidate, source_text=request['natural_language'])
    assert {(d['code'], d['path']) for d in inspection['diagnostics']
            if d.get('relation_id') == relation['id']} == {
                ('relation.endpoint_kind', '/structure/relations/0/from_id'),
                ('reference.missing', '/structure/relations/0/to_id')}
    assert all(d['repairable'] and d['path'] in inspection['allowed']['entity_paths']
               for d in inspection['diagnostics'] if d.get('relation_id') == relation['id'])


def test_consistency_checker_rejects_duplicate_relation_identity():
    request, candidate = valid_case()
    structure = candidate['structure']
    duplicate_index = len(structure['relations'])
    structure['relations'].append(deepcopy(structure['relations'][0]))
    report = check_structure(structure)
    assert report['consistent'] is False
    diagnostic = next(d for d in report['diagnostics']
                      if d['code'] == 'identity.duplicate')
    assert diagnostic['path'] == f'/relations/{duplicate_index}/id'
    assert diagnostic['first_path'] == '/relations/0/id'
    assert diagnostic['actual'] == structure['relations'][duplicate_index]['id']
    inspection = inspect_candidate(candidate, source_text=request['natural_language'])
    assert inspection['consistency_status'] == 'conflict'
    assert not inspection['allowed']['cell_paths']


def test_consistency_checker_rejects_cross_module_identity_collision():
    _, candidate = valid_case()
    structure = candidate['structure']
    object_id = structure['objects'][0]['id']
    fact = structure['modules']['cryptography']['facts'][0]
    fact['id'] = object_id
    report = check_structure(structure)
    assert report['consistent'] is False
    assert any(d['code'] == 'identity.duplicate'
               and d['path'] == '/modules/cryptography/facts/0/id'
               and d['first_path'] == '/objects/0/id'
               for d in report['diagnostics'])
