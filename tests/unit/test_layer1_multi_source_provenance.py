"""Canonical provenance keeps addenda, requirements and design choices distinct."""

from copy import deepcopy

import pytest

from integration.test_layer1_registry_runtime import valid_case
from sylph_tr.requirements.layer1_bundle import validate_structure
from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
from sylph_tr.requirements.layer1_schema import STRUCTURE_VERSION_13
from sylph_tr.requirements.layer1_source_versions import (
    append_source_document, create_source_version,
)
from sylph_tr.requirements.layer1_multi_source_extraction import (
    MULTIDOCUMENT_EXTRACTION_VERSION, compile_multidocument_extraction,
    multidocument_extraction_schema,
)
from sylph_tr.generation.json_schema import validate_json_schema


@pytest.mark.parametrize('document_kind,provenance_kind', [
    ('original_addendum', 'original_explicit'),
    ('user_requirement', 'user_supplement'),
    ('modeling_choice', 'modeling_choice'),
])
def test_canonical_source_provenance_preserves_document_authority(document_kind, provenance_kind):
    request, proposal = valid_case()
    canonical, _ = compile_anchored_extraction(proposal, source_text=request['natural_language'])
    structure = deepcopy(canonical['structure'])
    structure['schema_version'] = STRUCTURE_VERSION_13
    structure.pop('source_versions', None)
    text = 'A distinct supplemental sentence.'
    document_id = 'supplement_1'
    structure['objects'][0]['source'] = {'document_id': document_id,
        'kind': provenance_kind, 'spans': [{'start': 0, 'end': len(text), 'quote': text}]}
    documents = [{'id': 'original', 'kind': 'original', 'text': request['natural_language']},
                 {'id': document_id, 'kind': document_kind, 'text': text}]
    validated = validate_structure(structure, documents)
    assert validated['objects'][0]['source']['document_id'] == document_id
    assert validated['source_versions'][document_id]
    wrong = deepcopy(structure)
    wrong['objects'][0]['source']['kind'] = 'original_explicit' if provenance_kind != 'original_explicit' else 'user_supplement'
    with pytest.raises(ValueError, match='source'):
        validate_structure(wrong, documents)


def test_modeling_choice_requires_new_structure_contract():
    request, proposal = valid_case()
    canonical, _ = compile_anchored_extraction(proposal, source_text=request['natural_language'])
    structure = deepcopy(canonical['structure'])
    structure.pop('source_versions', None)
    text = 'Represent replay tracking as linear state.'
    documents = [{'id': 'original', 'kind': 'original', 'text': request['natural_language']},
                 {'id': 'choice_1', 'kind': 'modeling_choice', 'text': text}]
    structure['objects'][0]['source'] = {'document_id': 'choice_1', 'kind': 'modeling_choice',
        'spans': [{'start': 0, 'end': len(text), 'quote': text}]}
    with pytest.raises(ValueError, match='schema'):
        validate_structure(structure, documents)
    structure['schema_version'] = STRUCTURE_VERSION_13
    assert validate_structure(structure, documents)['objects'][0]['source']['kind'] == 'modeling_choice'


def test_multidocument_static_structure_contract_matches_runtime():
    import json
    from pathlib import Path
    from sylph_tr.requirements.layer1_schema import structure_schema

    path = Path(__file__).resolve().parents[2] / 'docs/contracts/layer1-structure-1.3.schema.json'
    assert json.loads(path.read_text(encoding='utf8')) == structure_schema(version=STRUCTURE_VERSION_13)


def test_multidocument_extraction_keeps_local_citation_and_source_version():
    request, proposal = valid_case()
    version = append_source_document(create_source_version(request['natural_language']),
        document_id='user_req_1', source_kind='user_requirement',
        text='The new design shall reject replay.', parent_candidate_sha256='a' * 64)
    candidate = deepcopy(proposal)
    candidate['schema_version'] = MULTIDOCUMENT_EXTRACTION_VERSION
    candidate['structure']['schema_version'] = STRUCTURE_VERSION_13
    candidate['source_version_sha256'] = version['source_version_sha256']
    for row in [*candidate['structure']['objects'], *candidate['structure']['relations'],
                *candidate['structure']['statements'], *candidate['structure']['logic_groups']]:
        row['source']['document_id'] = 'original'
        row['source']['citation_ids'] = ['original__' + identity for identity in row['source']['citation_ids']]
    for module in candidate['structure']['modules'].values():
        for bucket in module.values():
            for row in bucket:
                row['source']['document_id'] = 'original'
                row['source']['citation_ids'] = ['original__' + identity for identity in row['source']['citation_ids']]
    for section in candidate['sections'].values():
        section['citation_ids'] = ['original__' + identity for identity in section['citation_ids']]
    assert validate_json_schema(candidate, multidocument_extraction_schema(version))['passed']
    candidate['structure']['objects'][0]['source'] = {
        'document_id': 'user_req_1', 'kind': 'user_supplement',
        'citation_ids': ['user_req_1__source_0001']}
    compiled, receipt = compile_multidocument_extraction(candidate, source_version=version)
    source = compiled['structure']['objects'][0]['source']
    assert source['document_id'] == 'user_req_1'
    assert source['spans'][0]['quote'] == 'The new design shall reject replay.'
    assert receipt['source_version_sha256'] == version['source_version_sha256']
    assert receipt['semantic_fidelity_passed'] is False

    wrong = deepcopy(candidate)
    wrong['structure']['objects'][0]['source']['document_id'] = 'original'
    with pytest.raises(ValueError, match='document'):
        compile_multidocument_extraction(wrong, source_version=version)
    wrong = deepcopy(candidate)
    wrong['structure']['objects'][0]['source']['kind'] = 'original_explicit'
    with pytest.raises(ValueError, match='source'):
        compile_multidocument_extraction(wrong, source_version=version)
    wrong = deepcopy(candidate)
    wrong['source_version_sha256'] = 'f' * 64
    with pytest.raises(ValueError, match='schema'):
        compile_multidocument_extraction(wrong, source_version=version)
