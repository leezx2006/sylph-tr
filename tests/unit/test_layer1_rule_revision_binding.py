"""Stored patch authority cannot outlive the structural rules it depends on.

All reviews here are existing synthetic test fixtures, not new human judgments.
"""
from copy import deepcopy
import hashlib
import importlib
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256


CHANNELS = ('source', 'language', 'shape', 'multi_reference', 'multi_source', 'multi_shape')


def _case(channel):
    prefix = 'sylph_tr.requirements.'
    if channel == 'source':
        from unit.test_layer1_source_repair import original, reviewed_context, patch_for
        module = importlib.import_module(prefix + 'layer1_source_repair')
        request, raw, parent = original('totp')
        context = reviewed_context('totp', request, raw, parent)
        patch = patch_for('totp', context, parent)
        def apply(value, ctx):
            return module.apply_repair_patch(parent, value, ctx,
                source_text=request['natural_language'], original_response=raw)
    elif channel == 'language':
        from unit.test_layer1_language_repair import prepared, context as build, proposal, apply as run
        module = importlib.import_module(prefix + 'layer1_language_repair')
        data = prepared()
        parent = data[1]
        context = build(data)
        patch = proposal(data, context)
        def apply(value, ctx):
            return run(data, value, ctx)
    elif channel == 'shape':
        from unit.test_layer1_shape_repair import _case as prepared
        module = importlib.import_module(prefix + 'layer1_shape_repair')
        request, _, parent, raw, _, context, patch = prepared()
        def apply(value, ctx):
            return module.apply_shape_repair_patch(parent, value, ctx,
                source_text=request['natural_language'], original_response=raw)
    elif channel == 'multi_reference':
        from unit.test_layer1_multidocument_content_repair import _broken, _patch
        module = importlib.import_module(prefix + 'layer1_multidocument_repair')
        parent, version, raw, _, context, fact, key = _broken()
        patch = _patch(context, fact, key)
        def apply(value, ctx):
            return module.apply_multidocument_repair_patch(parent, value, ctx, version, raw)
    elif channel == 'multi_source':
        from unit.test_layer1_multidocument_source_repair import _reviewed_case
        module = importlib.import_module(prefix + 'layer1_multidocument_source_repair')
        parent, version, agreement, _, review = _reviewed_case()
        raw = {'first_response': 'immutable fixture'}
        context = module.build_multidocument_source_repair_context(parent, version,
            raw, review, agreement, round_index=1, parent_attempt_sha256='a' * 64)
        patch = {'schema_version': module.PATCH_VERSION,
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Fixture-only source correction', 'edits': [{
                'op': 'replace_entity_field', 'path': '/structure/objects/0/name',
                'value': 'guard', 'document_id': 'user_req_1',
                'source_segment_ids': ['user_req_1__source_0001'],
                'affected_reference_ids': sorted({e['owner'] for e in context['dependency_graph']['edges']
                    if e['target'] == parent['structure']['objects'][0]['id']}),
                'reason': 'Fixture-only confirmed role name'}]}
        def apply(value, ctx):
            return module.apply_multidocument_source_repair_patch(parent, value, ctx,
                version, raw, review, agreement)
    else:
        from unit.test_layer1_multi_source_agreement import _case as prepared
        from sylph_tr.requirements.layer1_multidocument_repair import inspect_multidocument_candidate
        module = importlib.import_module(prefix + 'layer1_multidocument_shape_repair')
        good, version = prepared()
        parent = deepcopy(good)
        parent['sections'] = None
        raw = {'first_response': 'immutable fixture'}
        context = module.build_multidocument_shape_repair_context(parent, version,
            raw, inspect_multidocument_candidate(parent, version), round_index=1,
            parent_attempt_sha256='a' * 64)
        patch = {'schema_version': module.PATCH_VERSION,
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Restore only malformed sections', 'edits': [{
                'op': 'replace_malformed_container', 'path': '/sections',
                'value': good['sections'], 'change_evidence': [{
                    'kind': 'section', 'id': name, 'source_segment_ids': row['citation_ids'],
                    'reason': 'Restore this cited section'} for name, row in good['sections'].items()]}]}
        def apply(value, ctx):
            return module.apply_multidocument_shape_repair_patch(parent, value, ctx, version, raw)
    return module, parent, context, patch, apply


@pytest.mark.parametrize('channel', CHANNELS)
def test_checker_change_rejects_old_authority_but_fresh_authority_still_works(channel, monkeypatch):
    module, parent, context, patch, apply = _case(channel)
    before = deepcopy(parent)
    revised, receipt = apply(patch, context)
    assert revised != parent
    assert receipt['semantic_fidelity_passed'] is False
    # Simulate a new checker identity with unchanged output on this example.
    monkeypatch.setattr(module, 'structure_checker_sha256', lambda: '0' * 64, raising=False)
    with pytest.raises(ValueError, match='binding'):
        apply(patch, context)
    assert parent == before
    _, fresh_parent, fresh_context, fresh_patch, fresh_apply = _case(channel)
    fresh_revised, fresh_receipt = fresh_apply(fresh_patch, fresh_context)
    assert fresh_revised != fresh_parent
    assert fresh_receipt['semantic_fidelity_passed'] is False


@pytest.mark.parametrize('channel', CHANNELS)
@pytest.mark.parametrize('change', ['missing', 'forged'])
def test_rehashing_a_legacy_or_forged_context_cannot_create_current_authority(channel, change):
    _, parent, context, patch, apply = _case(channel)
    saved = json.dumps(context, sort_keys=True)
    stale = json.loads(saved)  # Historical data remains readable and unchanged.
    if change == 'missing':
        stale.pop('structure_checker_sha256', None)
    else:
        stale['structure_checker_sha256'] = 'f' * 64
    stale['context_sha256'] = canonical_sha256({k: v for k, v in stale.items() if k != 'context_sha256'})
    patch = {**patch, 'context_sha256': stale['context_sha256']}
    before = deepcopy(parent)
    with pytest.raises(ValueError, match='binding'):
        apply(patch, stale)
    assert parent == before
    assert json.dumps(context, sort_keys=True) == saved


def test_checker_identity_covers_actual_rule_dependencies(monkeypatch):
    from sylph_tr.requirements import layer1_checks
    manifest = layer1_checks.structure_checker_manifest()
    assert {'layer1_checks.py', 'layer1_operation_contracts.py',
            'layer1_source_repair.py', 'layer1_language_alignment.py',
            'layer1_language_revision.py', 'layer1_patch_preservation.py'} <= set(manifest['files'])
    for name, digest in manifest['files'].items():
        assert digest == hashlib.sha256(Path(layer1_checks.__file__).with_name(name).read_bytes()).hexdigest()
    before = layer1_checks.structure_checker_sha256()
    assert before == canonical_sha256(manifest)
    read = Path.read_bytes
    def changed_dependency(path):
        content = read(path)
        return content + b'\n# test-only rule change' if path.name == 'layer1_operation_contracts.py' else content
    monkeypatch.setattr(Path, 'read_bytes', changed_dependency)
    assert layer1_checks.structure_checker_sha256() != before
