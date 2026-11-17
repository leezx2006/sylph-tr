"""A confirmed 2.4 source error grants only a document-bound local edit."""
from copy import deepcopy

import pytest

from unit.test_layer1_multi_source_agreement import _case, _response
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.source_agreement import (
    build_source_agreement_request, validate_source_agreement_response,
)
from sylph_tr.requirements.source_review import create_review, transition_review
from sylph_tr.requirements.layer1_multidocument_source_repair import (
    build_multidocument_source_repair_context,
    apply_multidocument_source_repair_patch,
    _postcheck_error,
)


def _reviewed_case():
    candidate, version = _case()
    query = build_source_agreement_request(candidate, version, revision='4.0')
    probe = next(row for row in query['entity_probes']
                 if row['id'] == candidate['structure']['objects'][0]['id'])
    finding = {'entity_id': probe['id'], 'entity_kind': 'object',
        'path': probe['path_prefix'] + '/name', 'document_id': 'user_req_1',
        'verdict': 'contradicted',
        'source_segment_ids': ['user_req_1__source_0001'],
        'candidate_interpretation': 'The role is named prover',
        'source_interpretation': 'The cited document names guard',
        'reason': 'Reviewed name mismatch'}
    agreement = validate_source_agreement_response(query, _response(query, finding=finding))
    pending = create_review(candidate, version, agreement)
    confirmed = transition_review(pending, {'review_sha256': pending['review_sha256'],
        'source_assessment': 'not_reviewed', 'decisions': [{
            'id': pending['findings'][0]['id'], 'state': 'confirmed_error',
            'reason': 'Reviewed source text',
            'source_segment_ids': ['user_req_1__source_0001']}]},
        candidate, version, agreement=agreement)
    return candidate, version, agreement, pending, confirmed


def _confirmed_entity_patch(kind, field, value):
    candidate, version = _case()
    query = build_source_agreement_request(candidate, version, revision='4.0')
    probe = next(row for row in query['entity_probes'] if row['kind'] == kind)
    finding = {'entity_id': probe['id'], 'entity_kind': kind,
        'path': probe['path_prefix'] + '/' + field,
        'document_id': probe['document_id'], 'verdict': 'contradicted',
        'source_segment_ids': probe['source_segment_ids'],
        'candidate_interpretation': 'Fixture candidate field',
        'source_interpretation': 'Fixture reviewer proposes a changed field',
        'reason': 'Fixture-only confirmed contradiction'}
    agreement = validate_source_agreement_response(query, _response(query, finding=finding))
    pending = create_review(candidate, version, agreement)
    review = transition_review(pending, {'review_sha256': pending['review_sha256'],
        'source_assessment': 'not_reviewed', 'decisions': [{
            'id': pending['findings'][0]['id'], 'state': 'confirmed_error',
            'reason': 'Fixture-only confirmed source decision',
            'source_segment_ids': finding['source_segment_ids']}]},
        candidate, version, agreement=agreement)
    original = {'first_response': 'immutable fixture'}
    context = build_multidocument_source_repair_context(candidate, version, original,
        review, agreement, round_index=1, parent_attempt_sha256='a' * 64)
    affected = sorted({edge['owner'] for edge in context['dependency_graph']['edges']
                       if edge['target'] == probe['id']})
    patch = {'schema_version': 'sylph-tr.layer1-multidocument-source-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Fixture-only source correction', 'edits': [{
            'op': 'replace_entity_field', 'path': finding['path'], 'value': value,
            'document_id': probe['document_id'],
            'source_segment_ids': probe['source_segment_ids'],
            'affected_reference_ids': affected,
            'reason': 'Fixture-only field edit'}]}
    return candidate, version, original, agreement, review, context, patch


def test_post_patch_schema_failure_reports_edited_field():
    candidate, version, original, agreement, review, context, patch = \
        _confirmed_entity_patch('object', 'name', 'x' * 3001)
    with pytest.raises(ValueError, match='schema') as caught:
        apply_multidocument_source_repair_patch(candidate, patch, context,
            version, original, review, agreement)
    diagnostic = caught.value.diagnostic
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == '/structure/objects/0/name'
    assert diagnostic['schema_version'] == \
        'sylph-tr.layer1-source-repair-diagnostic/1.0'
    assert diagnostic['current_value'] == 'prover'
    assert diagnostic['constraints'][0]['code'] == 'schema.max_length'


def test_post_patch_relation_conflict_reports_checker_diagnostic():
    candidate, version = _case()
    role = next(row['id'] for row in candidate['structure']['objects']
                if row['kind'] == 'role')
    candidate, version, original, agreement, review, context, patch = \
        _confirmed_entity_patch('relation', 'from_id', role)
    with pytest.raises(ValueError, match='transaction') as caught:
        apply_multidocument_source_repair_patch(candidate, patch, context,
            version, original, review, agreement)
    diagnostic = caught.value.diagnostic
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == '/structure/relations/0/from_id'
    assert any(row['code'].startswith('relation.') for row in diagnostic['constraints'])


def test_post_patch_source_compile_failure_reports_nested_alternative():
    candidate, _ = _case()
    alternatives = deepcopy(candidate['structure']['logic_groups'][0]['alternatives'])
    alternatives[1]['text'] = 'invented wording absent from the cited source'
    candidate, version, original, agreement, review, context, patch = \
        _confirmed_entity_patch('logic_group', 'alternatives', alternatives)
    with pytest.raises(ValueError, match='compile') as caught:
        apply_multidocument_source_repair_patch(candidate, patch, context,
            version, original, review, agreement)
    diagnostic = caught.value.diagnostic
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == '/structure/logic_groups/0/alternatives/1/text'
    assert diagnostic['constraints'][0]['code'] == 'source.logic_alternative_not_cited'
    assert diagnostic['source_segment_ids'] == ['original__source_0001']


def test_post_patch_source_compile_failure_reports_duplicate_object_reference():
    candidate, _ = _case()
    alternatives = deepcopy(candidate['structure']['logic_groups'][0]['alternatives'])
    objects = alternatives[0]['object_ids']
    objects.append(objects[0])
    candidate, version, original, agreement, review, context, patch = \
        _confirmed_entity_patch('logic_group', 'alternatives', alternatives)
    with pytest.raises(ValueError, match='compile') as caught:
        apply_multidocument_source_repair_patch(candidate, patch, context,
            version, original, review, agreement)
    diagnostic = caught.value.diagnostic
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == '/structure/logic_groups/0/alternatives/0/object_ids/1'
    assert diagnostic['constraints'][0]['code'] == 'layer1.logic.duplicate_object_reference'


def test_post_patch_missing_logic_object_lists_declared_choices():
    candidate, _ = _case()
    alternatives = deepcopy(candidate['structure']['logic_groups'][0]['alternatives'])
    alternatives[0]['object_ids'][0] = 'object_absent'
    candidate, version, original, agreement, review, context, patch = \
        _confirmed_entity_patch('logic_group', 'alternatives', alternatives)
    with pytest.raises(ValueError, match='compile') as caught:
        apply_multidocument_source_repair_patch(candidate, patch, context,
            version, original, review, agreement)
    diagnostic = caught.value.diagnostic
    assert diagnostic['path'] == '/structure/logic_groups/0/alternatives/0/object_ids/0'
    assert diagnostic['expected_type'] == 'object_id'
    assert {row['id'] for row in diagnostic['valid_object_choices']} == {
        row['id'] for row in candidate['structure']['objects']}


def test_postcheck_does_not_blame_one_edit_when_parent_diagnostic_matches_two():
    candidate, _ = _case()
    edits = [{'op': 'replace_entity_field', 'path': '/structure/relations/0/' + field,
              'value': 'role_prover'} for field in ('from_id', 'to_id')]
    error = _postcheck_error('layer1.multidocument_source_repair.transaction: conflict',
        candidate, {'edits': edits}, [
            {'code': 'relation.endpoint_kind', 'path': '/relations/0',
             'status': 'conflict'}], stage='cross_module_consistency')
    assert error.diagnostic['edit_index'] is None
    assert error.diagnostic['changed_paths'] == [edit['path'] for edit in edits]


def test_multidocument_source_patch_requires_confirmed_review_and_exact_document():
    candidate, version, agreement, pending, confirmed = _reviewed_case()
    original = {'first_response': 'immutable fixture'}
    with pytest.raises(ValueError, match='confirmed'):
        build_multidocument_source_repair_context(candidate, version, original,
            pending, agreement, round_index=1, parent_attempt_sha256='a' * 64)
    context = build_multidocument_source_repair_context(candidate, version, original,
        confirmed, agreement, round_index=1, parent_attempt_sha256='a' * 64)
    assert context['allowed']['entity_paths'] == ['/structure/objects/0/name']
    assert context['source_version_sha256'] == version['source_version_sha256']
    assert context['review_sha256'] == confirmed['review_sha256']
    target = candidate['structure']['objects'][0]['id']
    affected = sorted({edge['owner'] for edge in context['dependency_graph']['edges']
                       if edge['target'] == target})
    patch = {'schema_version': 'sylph-tr.layer1-multidocument-source-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Use the reviewed name', 'edits': [{
            'op': 'replace_entity_field', 'path': '/structure/objects/0/name',
            'value': 'guard', 'document_id': 'user_req_1',
            'source_segment_ids': ['user_req_1__source_0001'],
            'affected_reference_ids': affected, 'reason': 'Confirmed source correction'}]}
    revised, receipt = apply_multidocument_source_repair_patch(
        candidate, patch, context, version, original, confirmed, agreement)
    assert candidate['structure']['objects'][0]['name'] == 'prover'
    assert revised['structure']['objects'][0]['name'] == 'guard'
    assert receipt['candidate_sha256'] == canonical_sha256(revised)
    assert receipt['review_sha256'] == confirmed['review_sha256']
    assert receipt['semantic_fidelity_passed'] is False

    wrong_document = deepcopy(patch)
    wrong_document['edits'][0]['document_id'] = 'original'
    with pytest.raises(ValueError, match='document|source') as caught:
        apply_multidocument_source_repair_patch(candidate, wrong_document,
            context, version, original, confirmed, agreement)
    diagnostic = caught.value.diagnostic
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == '/structure/objects/0/name'
    assert diagnostic['current_value'] == 'prover'
    assert diagnostic['attempted_value'] == 'guard'
    assert diagnostic['expected_type'] == 'string'
    assert diagnostic['constraints'][0]['code'] == 'layer1.multidocument_source_repair.document'
    outside_scope = deepcopy(patch)
    outside_scope['edits'][0]['path'] = '/structure/objects/1/name'
    with pytest.raises(ValueError, match='scope'):
        apply_multidocument_source_repair_patch(candidate, outside_scope,
            context, version, original, confirmed, agreement)
    wrong_endpoint = deepcopy(patch)
    wrong_endpoint['edits'][0]['path'] = '/structure/relations/0/from_id'
    with pytest.raises(ValueError, match='scope') as caught:
        apply_multidocument_source_repair_patch(candidate, wrong_endpoint,
            context, version, original, confirmed, agreement)
    diagnostic = caught.value.diagnostic
    assert diagnostic['expected_type'] == 'reference<fact>'
    assert diagnostic['valid_object_choices']
    assert all(choice['kind'] == 'fact' for choice in diagnostic['valid_object_choices'])
    wrong_field_type = deepcopy(patch)
    wrong_field_type['edits'][0]['value'] = 42
    with pytest.raises(ValueError, match='type') as caught:
        apply_multidocument_source_repair_patch(candidate, wrong_field_type,
            context, version, original, confirmed, agreement)
    assert caught.value.diagnostic['edit_index'] == 0
    assert caught.value.diagnostic['expected_type'] == 'string'
    assert caught.value.diagnostic['attempted_value'] == 42
    malformed_patch = deepcopy(patch)
    del malformed_patch['edits'][0]['reason']
    with pytest.raises(ValueError, match='schema') as caught:
        apply_multidocument_source_repair_patch(candidate, malformed_patch,
            context, version, original, confirmed, agreement)
    assert caught.value.diagnostic['stage'] == 'patch_schema'
    assert caught.value.diagnostic['edit_index'] == 0
    assert caught.value.diagnostic['path'] == '/structure/objects/0/name'
    assert caught.value.diagnostic['constraints'][0]['code'] == 'schema.required'
    with pytest.raises(ValueError, match='binding'):
        apply_multidocument_source_repair_patch(candidate, patch, context,
            version, {'first_response': 'changed'}, confirmed, agreement)
