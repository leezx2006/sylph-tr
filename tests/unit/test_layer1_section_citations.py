"""Section citations retain every valid source location during local repair."""
from copy import deepcopy

import pytest

from integration.test_layer1_registry_runtime import valid_case
from unit.test_layer1_source_repair import original
from sylph_tr.requirements.layer1_extraction import (
    anchored_extraction_schema, source_catalog, compile_anchored_extraction,
)
from sylph_tr.requirements.layer1_source_repair import (
    inspect_candidate, build_repair_context, apply_repair_patch,
)
from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.requirements.requirement_outline import build_outline


def test_v23_compatible_citation_contract_can_hold_22_distinct_source_segments():
    request, candidate = valid_case()
    source = request['natural_language']
    ids = [row['id'] for row in source_catalog(source, granularity='sentence')['segments'][:22]]
    candidate['sections']['interaction']['citation_ids'] = ids
    inspected = inspect_candidate(candidate, source_text=source)
    assert inspected['schema_passed']
    assert not inspected['nonlocal_error_paths']
    compiled, receipt = compile_anchored_extraction(candidate, source_text=source)
    draft = build_outline(request, compiled, section_source_spans=receipt['section_source_spans'])
    assert len(draft['sections']['interaction']['source_spans']) == 22
    schema = anchored_extraction_schema(source, revision='2.3')
    assert schema['$defs']['section']['properties']['citation_ids']['maxItems'] >= 22


def test_bad_section_citation_can_be_removed_without_losing_any_valid_reference():
    request, candidate = valid_case(); source = request['natural_language']
    row = candidate['sections']['participants']; old = list(row['citation_ids'])
    row['citation_ids'].append('source_nonexistent')
    raw = {'fixture': True}; inspection = inspect_candidate(candidate, source_text=source)
    path = '/sections/participants/citation_ids'
    assert inspection['allowed']['section_citation_paths'] == [path]
    assert any(d['code'] == 'section.citation_unknown' for d in inspection['diagnostics'])
    context = build_repair_context(request, raw, candidate, inspection, round_index=1)
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Discard a nonexistent ID', 'edits': [{
            'op': 'replace_section_citations', 'path': path, 'value': old,
            'source_segment_ids': old, 'reason': 'Preserve every valid citation'}]}
    revised, receipt = apply_repair_patch(candidate, patch, context,
        source_text=source, original_response=raw)
    assert revised['sections']['participants']['citation_ids'] == old
    assert receipt['schema_passed']
    destructive = deepcopy(patch); destructive['edits'][0]['value'] = old[:-1]
    destructive['edits'][0]['source_segment_ids'] = old[:-1]
    with pytest.raises(ValueError, match='preservation'):
        apply_repair_patch(candidate, destructive, context,
            source_text=source, original_response=raw)


def test_65_distinct_valid_citations_are_reported_as_representation_limit():
    request, _, candidate = original('dpop'); source = request['natural_language']
    ids = [row['id'] for row in source_catalog(source, granularity='sentence')['segments'][:65]]
    candidate['sections']['interaction']['citation_ids'] = ids
    inspection = inspect_candidate(candidate, source_text=source)
    assert not inspection['schema_passed']
    assert any(d['code'] == 'section.citation_capacity' for d in inspection['diagnostics'])
    assert inspection['allowed']['section_citation_paths'] == []
    assert inspection['representation_status'] == 'unsupported'
