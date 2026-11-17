"""Direct 2.3/2.4 compilers retain source-aware schema failures."""

from copy import deepcopy

import pytest

from unit.test_layer1_sigfox_repair_boundary import sigfox_signing_case
from unit.test_layer1_multi_source_agreement import _case
from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
from sylph_tr.requirements.layer1_multi_source_extraction import (
    compile_multidocument_extraction,
)


def test_single_document_compiler_schema_error_has_field_and_source_location():
    request, candidate = sigfox_signing_case()
    candidate = deepcopy(candidate)
    candidate['structure']['objects'][0]['scope'] = None
    with pytest.raises(ValueError, match='extraction.schema') as caught:
        compile_anchored_extraction(candidate, source_text=request['natural_language'])
    diagnostic = caught.value.diagnostic
    assert diagnostic['schema_version'] == 'sylph-tr.layer1-extraction-schema-diagnostic/1.0'
    assert diagnostic['code'] == 'schema.type'
    assert diagnostic['path'] == '/structure/objects/0/scope'
    assert diagnostic['source_segment_ids']
    assert diagnostic['source_positions']
    assert diagnostic['repairable'] is False


def test_multidocument_compiler_schema_error_has_document_location():
    candidate, version = _case()
    candidate = deepcopy(candidate)
    candidate['structure']['objects'][0]['scope'] = None
    with pytest.raises(ValueError, match='extraction.schema') as caught:
        compile_multidocument_extraction(candidate, source_version=version)
    diagnostic = caught.value.diagnostic
    assert diagnostic['code'] == 'schema.type'
    assert diagnostic['path'] == '/structure/objects/0/scope'
    assert diagnostic['source_segment_ids']
    assert diagnostic['source_positions']
    assert diagnostic['source_positions'][0]['document_id'] == (
        candidate['structure']['objects'][0]['source']['document_id'])
