"""A broken object scope permits a typed repair or a traceable unknown.

These tests exercise mechanical permissions, never certify source meaning.
"""
from copy import deepcopy

import pytest

from integration.test_layer1_registry_runtime import valid_case
from sylph_tr.requirements.layer1_source_repair import (
    apply_repair_patch, build_repair_context, inspect_candidate,
)


PATH = '/structure/objects/0/scope'


def case(*, session=False):
    request, parent = valid_case()
    owner = parent['structure']['objects'][0]
    owner['scope'] = {'status': 'specified', 'value': 'unregistered_exchange', 'question': ''}
    if session:
        item = deepcopy(owner)
        item.update(id='session_declared_exchange', kind='session', name='Declared exchange', aliases=[])
        item['scope'] = {'status': 'specified', 'value': 'protocol', 'question': ''}
        parent['structure']['objects'].append(item)
    return request, parent


def execute(request, parent, value):
    raw = {'fixture': 'invalid-scope'}
    inspection = inspect_candidate(parent, source_text=request['natural_language'])
    ctx = build_repair_context(request, raw, parent, inspection, round_index=1)
    owner = parent['structure']['objects'][0]
    inbound = sorted({e['owner'] for e in ctx['dependency_graph']['edges'] if e['target'] == owner['id']})
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
        'context_sha256': ctx['context_sha256'], 'decision': 'patch',
        'reason': 'Resolve the invalid scope reference without inventing a session.',
        'edits': [{'op': 'replace_entity_field', 'path': PATH, 'value': value,
            'affected_reference_ids': inbound, 'source_segment_ids': owner['source']['citation_ids'],
            'reason': 'The original scope label is not a declared session ID.'}]}
    return apply_repair_patch(parent, patch, ctx, source_text=request['natural_language'], original_response=raw)


def test_invalid_scope_can_be_retained_as_ambiguous_without_erasing_facts():
    request, parent = case()
    before = deepcopy(parent)
    result, receipt = execute(request, parent, {
        'status': 'ambiguous', 'value': None,
        'question': 'Which source-supported scope does unregistered_exchange denote?'})
    assert parent == before
    assert result['structure']['modules'] == before['structure']['modules']
    assert result['structure']['objects'][0]['scope']['status'] == 'ambiguous'
    inspection = inspect_candidate(result, source_text=request['natural_language'])
    assert inspection['schema_passed']
    assert not inspection['deterministic_diagnostics']
    assert inspection['semantic_fidelity_passed'] is False
    assert not receipt['semantic_fidelity_passed']


def test_invalid_scope_permits_only_an_existing_session_with_source_support():
    request, parent = case(session=True)
    result, _ = execute(request, parent, {
        'status': 'specified', 'value': 'session_declared_exchange', 'question': ''})
    assert result['structure']['objects'][0]['scope']['value'] == 'session_declared_exchange'


@pytest.mark.parametrize('value', [
    {'status': 'specified', 'value': 'protocol', 'question': ''},
    {'status': 'specified', 'value': 'role_prover', 'question': ''},
    {'status': 'not_stated', 'value': None, 'question': 'No scope.'},
    {'status': 'ambiguous', 'value': None, 'question': 'Unknown.'},
])
def test_invalid_scope_cannot_be_replaced_with_global_scope_wrong_type_or_silent_erasure(value):
    request, parent = case()
    before = deepcopy(parent)
    with pytest.raises(ValueError, match='scope|preservation|type'):
        execute(request, parent, value)
    assert parent == before


def test_scope_diagnostic_grants_no_identity_kind_or_fact_deletion_permission():
    request, parent = case()
    inspection = inspect_candidate(parent, source_text=request['natural_language'])
    assert inspection['nonlocal_error_paths'] == []
    assert inspection['allowed']['entity_paths'] == [PATH]
    assert inspection['allowed']['remove_fact_ids'] == []
    diagnostic = next(d for d in inspection['diagnostics'] if d['path'] == PATH)
    assert diagnostic['actual'] == 'unregistered_exchange'
    assert diagnostic['expected_kind'] == 'scope'
    assert diagnostic['resolution'] == 'typed_reference_or_reviewable_unknown'


def test_scope_session_with_unrelated_source_is_not_a_legal_choice():
    request, parent = case(session=True)
    parent['structure']['objects'][-1]['source']['citation_ids'] = ['source_0008']
    assert 'source_0008' not in parent['structure']['objects'][0]['source']['citation_ids']
    with pytest.raises(ValueError, match='scope|source'):
        execute(request, parent, {'status': 'specified', 'value': 'session_declared_exchange', 'question': ''})


def batch_case():
    request, parent = case()
    for index in range(17):
        clone = deepcopy(parent['structure']['objects'][0])
        clone['id'] = f'role_scope_fixture_{index}'
        parent['structure']['objects'].append(clone)
    raw = {'fixture': 'eighteen-scope-errors'}
    inspection = inspect_candidate(parent, source_text=request['natural_language'])
    ctx = build_repair_context(request, raw, parent, inspection, round_index=1)
    edits = []
    for path in ctx['allowed']['entity_paths']:
        owner = parent['structure']['objects'][int(path.split('/')[3])]
        edits.append({'op': 'replace_entity_field', 'path': path,
            'value': {'status': 'ambiguous', 'value': None, 'question': 'Resolve scope unregistered_exchange against the source.'},
            'affected_reference_ids': sorted({e['owner'] for e in ctx['dependency_graph']['edges'] if e['target'] == owner['id']}),
            'source_segment_ids': owner['source']['citation_ids'], 'reason': 'Retain an unresolved original scope label.'})
    value = {'schema_version': 'sylph-tr.layer1-repair-patch/1.2', 'context_sha256': ctx['context_sha256'],
        'decision': 'patch', 'reason': 'Apply one bounded scope batch.', 'edits': edits}
    return request, parent, raw, ctx, value


def test_eighteen_scope_errors_can_be_repaired_atomically_without_extra_rounds():
    request, parent, raw, ctx, value = batch_case()
    assert len(value['edits']) == 18
    child, receipt = apply_repair_patch(parent, value, ctx,
        source_text=request['natural_language'], original_response=raw)
    assert child['structure']['modules'] == parent['structure']['modules']
    assert not inspect_candidate(child, source_text=request['natural_language'])['deterministic_diagnostics']
    assert receipt['semantic_fidelity_passed'] is False


def test_historical_patch_version_keeps_its_eight_edit_limit():
    request, parent, raw, ctx, value = batch_case()
    value['schema_version'] = 'sylph-tr.layer1-repair-patch/1.1'
    with pytest.raises(ValueError) as failure:
        apply_repair_patch(parent, value, ctx, source_text=request['natural_language'], original_response=raw)
    assert failure.value.diagnostic['path'] == '/edits'
    assert failure.value.diagnostic['constraints'][0]['code'] == 'schema.maxItems'
