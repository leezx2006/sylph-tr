"""The source compiler identifies deterministic logic failures by field path."""

from copy import deepcopy

import pytest

from unit.test_layer1_multi_source_agreement import _case
from sylph_tr.requirements.layer1_multidocument_repair import inspect_multidocument_candidate
from sylph_tr.requirements.layer1_multi_source_extraction import (
    compile_multidocument_extraction,
)


@pytest.mark.parametrize('mutation,path,code', [
    ('duplicate_statement', '/logic_groups/0/statement_ids/1',
     'layer1.logic.duplicate_statement_reference'),
    ('duplicate_alternative', '/logic_groups/0/alternatives/1/id',
     'layer1.logic.duplicate_alternative_identity'),
    ('duplicate_object', '/logic_groups/0/alternatives/0/object_ids/1',
     'layer1.logic.duplicate_object_reference'),
    ('missing_object', '/logic_groups/0/alternatives/0/object_ids/0',
     'layer1.logic.missing_object'),
])
def test_multidocument_compiler_reports_precise_logic_path(mutation, path, code):
    candidate, version = _case()
    candidate = deepcopy(candidate)
    group = candidate['structure']['logic_groups'][0]
    if mutation == 'duplicate_statement':
        group['statement_ids'].append(group['statement_ids'][0])
    elif mutation == 'duplicate_alternative':
        group['alternatives'][1]['id'] = group['alternatives'][0]['id']
    elif mutation == 'duplicate_object':
        objects = group['alternatives'][0]['object_ids']
        objects.append(objects[0])
    else:
        group['alternatives'][0]['object_ids'][0] = 'object_absent'
    with pytest.raises(ValueError, match='layer1.logic') as caught:
        compile_multidocument_extraction(candidate, source_version=version)
    assert caught.value.diagnostic['path'] == path
    assert caught.value.diagnostic['code'] == code
    assert caught.value.diagnostic['schema_version'] == \
        'sylph-tr.layer1-structure-diagnostic/1.0'
    assert caught.value.diagnostic['repairable'] is False
    assert caught.value.diagnostic['document_id'] == 'original'
    assert caught.value.diagnostic['source_positions']


def test_multidocument_compiler_reports_source_authority_field():
    candidate, version = _case()
    candidate = deepcopy(candidate)
    candidate['structure']['objects'][0]['source']['kind'] = 'original_explicit'

    with pytest.raises(ValueError, match='layer1.source') as caught:
        compile_multidocument_extraction(candidate, source_version=version)
    assert caught.value.diagnostic['path'] == '/objects/0/source/kind'
    assert caught.value.diagnostic['code'] == 'layer1.source.authority'


@pytest.mark.parametrize('mutation,compiler_path', [
    ('duplicate_statement', '/logic_groups/0/statement_ids/1'),
    ('source_authority', '/objects/0/source/kind'),
])
def test_multidocument_inspection_uses_full_candidate_path_for_structure_compiler_error(
        mutation, compiler_path):
    candidate, version = _case()
    candidate = deepcopy(candidate)
    if mutation == 'duplicate_statement':
        group = candidate['structure']['logic_groups'][0]
        group['statement_ids'].append(group['statement_ids'][0])
    else:
        candidate['structure']['objects'][0]['source']['kind'] = 'original_explicit'
    inspection = inspect_multidocument_candidate(candidate, version)
    diagnostic = inspection['diagnostics'][0]
    assert diagnostic['path'] == '/structure' + compiler_path
    assert diagnostic['compiler_path'] == compiler_path
    assert inspection['nonlocal_error_paths'] == ['/structure' + compiler_path]
    assert diagnostic['repairable'] is False
