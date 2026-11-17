"""Document-scoped object identities for the 2.4 extraction contract."""

from copy import deepcopy

import pytest

from unit.test_layer1_multi_source_agreement import _case
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_source_versions import append_source_document
from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.requirements.object_registry import (
    apply_registry_patch, build_registry, build_registry_repair_context,
    constrained_extraction_schema, inspect_registry_proposal,
    object_proposal_schema, validate_registry,
    validate_registry_manual_revision,
)


@pytest.mark.parametrize('source_kind,provenance_kind', [
    ('original_addendum', 'original_explicit'),
    ('user_requirement', 'user_supplement'),
    ('modeling_choice', 'modeling_choice'),
])
def test_multidocument_registry_keeps_object_citation_and_source_authority(
        source_kind, provenance_kind):
    candidate, version = _case(source_kind)
    proposal = {'objects': deepcopy(candidate['structure']['objects'])}
    assert validate_json_schema(proposal, object_proposal_schema(version))['passed']
    registry = build_registry(proposal, version)
    assert registry['schema_version'] == 'sylph-tr.object-registry/2.0'
    assert registry['source_version_sha256'] == version['source_version_sha256']
    sourced = next(row for row in registry['objects']
                   if row['id'] == registry['handle_to_id'][proposal['objects'][0]['id']])
    assert sourced['source']['document_id'] == 'user_req_1'
    assert sourced['source']['kind'] == provenance_kind
    validate_registry(registry, version)
    forged = deepcopy(registry)
    forged['schema_version'] = 'sylph-tr.object-registry/1.0'
    forged['registry_sha256'] = canonical_sha256({
        key: value for key, value in forged.items() if key != 'registry_sha256'})
    with pytest.raises(ValueError, match='binding'):
        validate_registry(forged, version)
    malformed = deepcopy(registry)
    first_handle = next(iter(malformed['handle_to_id']))
    malformed['handle_to_id'][first_handle] = []
    malformed['registry_sha256'] = canonical_sha256({
        key: value for key, value in malformed.items() if key != 'registry_sha256'})
    with pytest.raises(ValueError, match='binding'):
        validate_registry(malformed, version)
    constrained = constrained_extraction_schema(version, registry)
    assert constrained['properties']['structure']['properties']['objects'] == {
        'const': registry['objects']}

    wrong = deepcopy(proposal)
    wrong['objects'][0]['source']['citation_ids'] = ['original__source_0001']
    with pytest.raises(ValueError, match='document'):
        build_registry(wrong, version)
    wrong = deepcopy(proposal)
    wrong['objects'][0]['source']['kind'] = (
        'user_supplement' if provenance_kind == 'original_explicit' else 'original_explicit')
    with pytest.raises(ValueError, match='authority'):
        build_registry(wrong, version)


def test_multidocument_registry_repair_is_bound_to_object_document():
    candidate, version = _case()
    proposal = {'objects': deepcopy(candidate['structure']['objects'])}
    proposal['objects'][0]['kind'] = 'unknown_kind'
    inspected = inspect_registry_proposal(proposal, version)
    assert '/objects/0/kind' in inspected['allowed_paths']
    context = build_registry_repair_context(proposal, version, round_index=1)
    assert context['source_version_sha256'] == version['source_version_sha256']
    patch = {'schema_version': 'sylph-tr.object-registry-patch/1.2',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Restore the cited object kind', 'edits': [{
            'op': 'replace_kind', 'path': '/objects/0/kind', 'value': 'role',
            'source_segment_ids': ['user_req_1__source_0001'],
            'reason': 'Use this object source'}]}
    revised, registry, receipt = apply_registry_patch(proposal, patch, context, version)
    assert revised['objects'][0]['kind'] == 'role'
    assert registry['source_version_sha256'] == version['source_version_sha256']
    assert receipt['new_candidate_sha256']

    cross = deepcopy(patch)
    cross['edits'][0]['source_segment_ids'] = ['original__source_0001']
    with pytest.raises(ValueError, match='source'):
        apply_registry_patch(proposal, cross, context, version)
    changed_source = append_source_document(version, document_id='choice_2',
        source_kind='modeling_choice', text='Store replay identifiers in linear state.',
        parent_candidate_sha256='b' * 64)
    with pytest.raises(ValueError, match='binding'):
        apply_registry_patch(proposal, patch, context, changed_source)


def test_multidocument_registry_manual_revision_requires_document_local_evidence():
    candidate, version = _case()
    corrected = {'objects': deepcopy(candidate['structure']['objects'])}
    wrong = deepcopy(corrected)
    wrong['objects'][0]['kind'] = 'unknown_kind'
    evidence = [{'kind': 'object', 'id': corrected['objects'][0]['id'],
        'source_segment_ids': ['user_req_1__source_0001'],
        'reason': 'Restore the cited object type'}]
    registry, receipt = validate_registry_manual_revision(wrong, corrected, evidence, version)
    assert registry['source_version_sha256'] == version['source_version_sha256']
    assert receipt['changed_object_handles'] == [corrected['objects'][0]['id']]
    cross = deepcopy(evidence)
    cross[0]['source_segment_ids'] = ['original__source_0001']
    with pytest.raises(ValueError, match='source'):
        validate_registry_manual_revision(wrong, corrected, cross, version)


def test_multidocument_registry_inspection_handles_malformed_source_container():
    candidate, version = _case()
    proposal = {'objects': deepcopy(candidate['structure']['objects'])}
    proposal['objects'][0]['source']['citation_ids'] = None
    inspected = inspect_registry_proposal(proposal, version)
    assert inspected['schema_passed'] is False
    assert inspected['allowed_paths'] == []
    assert inspected['diagnostics']
