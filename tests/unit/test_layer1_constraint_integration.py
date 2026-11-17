from copy import deepcopy

from sylph_tr.requirements.layer1_source_repair import inspect_candidate, build_repair_context
from tests.layer1_constraint_cases import wire_case
from tests.layer1_cases import known
import pytest


def test_inspection_runs_field_binding_even_without_language_environment(monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE', 'off')
    request, candidate = wire_case()
    before = deepcopy(candidate)
    result = inspect_candidate(candidate, source_text=request['natural_language'])
    assert result['schema_passed']
    assert result['language_alignment']['field_bindings']
    assert result['language_alignment']['handoff_authorized'] is False
    assert result['semantic_suspicions']
    assert not result['diagnostics']
    assert not result['allowed']['cell_paths']
    assert candidate == before


def test_distinct_reference_identity_is_visible_without_automatic_merge():
    request, candidate = wire_case()
    candidate['structure']['relations'].append({'id': 'uncertain_identity', 'kind': 'same_as',
        'from_id': 'alice', 'to_id': 'bob',
        'source': {'kind': 'model_interpretation', 'citation_ids': ['source_0001']}})
    before = deepcopy(candidate)
    result = inspect_candidate(candidate, source_text=request['natural_language'])
    observation = next(d for d in result['constraint_observations'] if d['code'] == 'identity.distinct_references_unverified')
    assert observation['status'] == 'unknown'
    assert not result['allowed']['entity_paths']
    assert candidate == before


def test_crypto_diagnostic_authorizes_only_key_cell_and_carries_contract_evidence():
    request, candidate = wire_case()
    candidate['structure']['modules']['initial_trust']['facts'][0]['fields']['key_kind'] = known('signing_public')
    result = inspect_candidate(candidate, source_text=request['natural_language'])
    row = next(d for d in result['diagnostics'] if d['code'] == 'crypto.key_kind')
    assert row['expected_value'] == 'private'
    assert row['source_positions']
    assert result['allowed']['cell_paths'] == ['/structure/modules/cryptography/facts/0/fields/key']
    assert not result['allowed']['remove_fact_ids']
    context = build_repair_context(request, {'fixture': True}, candidate, result, round_index=1)
    assert context['operation_contracts']['operations']['sign']


def test_crypto_repair_cannot_hide_error_by_erasing_key():
    from sylph_tr.requirements.layer1_source_repair import apply_repair_patch
    from tests.layer1_cases import unknown
    request, candidate = wire_case()
    candidate['structure']['modules']['initial_trust']['facts'][0]['fields']['key_kind'] = known('signing_public')
    raw = {'fixture': True}
    result = inspect_candidate(candidate, source_text=request['natural_language'])
    ctx = build_repair_context(request, raw, candidate, result, round_index=1)
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
        'context_sha256': ctx['context_sha256'], 'decision': 'patch', 'reason': 'Erase invalid key',
        'edits': [{'op': 'replace_cell', 'path': '/structure/modules/cryptography/facts/0/fields/key',
                   'value': unknown(), 'source_segment_ids': ['source_0001'], 'reason': 'Skip key check'}]}
    with pytest.raises(ValueError, match='preservation'):
        apply_repair_patch(candidate, patch, ctx, source_text=request['natural_language'], original_response=raw)


def test_formula_diagnostic_can_replace_wrong_but_well_typed_input_output_atomically():
    from sylph_tr.requirements.layer1_source_repair import apply_repair_patch
    from tests.layer1_cases import unknown
    request, candidate = wire_case(); raw = {'fixture': True}
    op = candidate['structure']['modules']['cryptography']['facts'][0]['fields']
    op.update(primitive=known('hash'), key=unknown(status='not_applicable'),
              composition=known('sig := H(m)'), inputs=known(['sig']), outputs=known(['m']))
    before = deepcopy(candidate)
    result = inspect_candidate(candidate, source_text=request['natural_language'])
    ctx = build_repair_context(request, raw, candidate, result, round_index=1)
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
        'context_sha256': ctx['context_sha256'], 'decision': 'patch', 'reason': 'Match the declared formula',
        'edits': [{'op': 'replace_cell', 'path': '/structure/modules/cryptography/facts/0/fields/' + field,
                   'value': known(value), 'source_segment_ids': ['source_0001'],
                   'reason': 'Resolved formula parameter role'} for field, value in [('inputs', ['m']), ('outputs', ['sig'])]]}
    child, receipt = apply_repair_patch(candidate, patch, ctx, source_text=request['natural_language'], original_response=raw)
    assert candidate == before
    assert child['structure']['modules']['cryptography']['facts'][0]['fields']['inputs'] == known(['m'])
    assert receipt['semantic_fidelity_passed'] is False


def test_multidocument_inspection_also_preserves_field_binding_review_channel():
    from sylph_tr.requirements.layer1_source_versions import create_source_version
    from sylph_tr.requirements.layer1_multidocument_repair import inspect_multidocument_candidate
    request, candidate = wire_case()
    version = create_source_version(request['natural_language'])
    candidate['schema_version'] = 'sylph-tr.layer1-extraction/2.4'
    candidate['source_version_sha256'] = version['source_version_sha256']
    candidate['structure']['schema_version'] = 'sylph-tr.layer1-structure/1.3'
    rows = [*candidate['structure']['objects'], *candidate['structure']['statements']]
    rows += [f for m in candidate['structure']['modules'].values() for b in m.values() for f in b]
    for row in rows:
        row['source']['document_id'] = 'original'
        row['source']['citation_ids'] = ['original__source_0001']
    for row in candidate['sections'].values():
        row['citation_ids'] = ['original__source_0001']
    result = inspect_multidocument_candidate(candidate, version)
    assert result['schema_passed']
    assert result['language_alignment']['field_bindings']
    assert result['semantic_suspicions']
    assert not result['diagnostics']
    assert result['semantic_fidelity_passed'] is False
