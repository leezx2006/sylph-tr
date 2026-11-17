"""Compiler-only source failures are visible before spending repair calls."""

from copy import deepcopy

from unit.test_layer1_source_repair import original, patch_for, reviewed_context
from sylph_tr.requirements.layer1_source_repair import apply_repair_patch, inspect_candidate


def test_logic_alternative_not_in_cited_source_has_precise_preflight_diagnostic():
    request, response, proposal = original('totp')
    context = reviewed_context('totp', request, response, proposal)
    valid, _ = apply_repair_patch(proposal, patch_for('totp', context, proposal), context,
        source_text=request['natural_language'], original_response=response)
    candidate = deepcopy(valid)
    candidate['structure']['logic_groups'][0]['alternatives'][1]['text'] = (
        'share the knowledge of a secret transformation to generate a shared secret')

    report = inspect_candidate(candidate, source_text=request['natural_language'])

    path = '/structure/logic_groups/0/alternatives/1/text'
    issue = next(row for row in report['diagnostics'] if row['path'] == path)
    assert issue['code'] == 'source.logic_alternative_not_cited'
    assert issue['source_segment_ids'] == ['source_0001']
    assert issue['source_positions'][0]['id'] == 'source_0001'
    assert issue['repairable'] is False
    assert path in report['nonlocal_error_paths']
    assert path not in report['allowed']['entity_paths']


def test_duplicate_logic_object_reference_has_precise_compiler_diagnostic():
    request, response, proposal = original('totp')
    context = reviewed_context('totp', request, response, proposal)
    valid, _ = apply_repair_patch(proposal, patch_for('totp', context, proposal), context,
        source_text=request['natural_language'], original_response=response)
    candidate = deepcopy(valid)
    objects = candidate['structure']['logic_groups'][0]['alternatives'][0]['object_ids']
    objects.append(objects[0])

    report = inspect_candidate(candidate, source_text=request['natural_language'])

    path = '/structure/logic_groups/0/alternatives/0/object_ids/1'
    issue = next(row for row in report['diagnostics'] if row['path'] == path)
    assert issue['code'] == 'layer1.logic.duplicate_object_reference'
    assert issue['repairable'] is False
    assert path in report['nonlocal_error_paths']


def test_duplicate_object_identity_compiler_diagnostic_retains_object_source():
    request, response, proposal = original('totp')
    context = reviewed_context('totp', request, response, proposal)
    valid, _ = apply_repair_patch(proposal, patch_for('totp', context, proposal), context,
        source_text=request['natural_language'], original_response=response)
    candidate = deepcopy(valid)
    objects = candidate['structure']['objects']
    objects[1]['id'] = objects[0]['id']

    report = inspect_candidate(candidate, source_text=request['natural_language'])

    path = '/structure/objects/1/id'
    issue = next(row for row in report['diagnostics'] if row['path'] == path)
    assert issue['code'] == 'layer1.id.duplicate'
    assert issue['actual'] == objects[0]['id']
    assert issue['source_segment_ids'] == objects[1]['source']['citation_ids']
    assert [row['id'] for row in issue['source_positions']] == issue['source_segment_ids']
    assert issue['repairable'] is False
    assert path in report['nonlocal_error_paths']
