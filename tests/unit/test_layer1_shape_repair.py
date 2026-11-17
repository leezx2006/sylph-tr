"""Malformed extraction containers have a separate, source-cited patch contract."""

from copy import deepcopy

import pytest

from integration.test_layer1_registry_runtime import valid_case
from sylph_tr.requirements.layer1_manual_revision import _entities
from sylph_tr.requirements.layer1_shape_repair import (
    apply_shape_repair_patch, build_shape_repair_context, shape_repairable,
)
from sylph_tr.requirements.layer1_source_repair import inspect_candidate

MISSING = object()


def _case(*, fields=False):
    request, good = valid_case()
    parent = deepcopy(good)
    if fields:
        fact = good['structure']['modules']['cryptography']['facts'][0]
        parent['structure']['modules']['cryptography']['facts'][0]['fields'] = None
        path = '/structure/modules/cryptography/facts/0/fields'
        value = fact['fields']
        evidence = [{'kind': 'fact', 'id': fact['id'],
            'source_segment_ids': fact['source']['citation_ids'],
            'reason': 'Restore the source-cited fact fields'}]
    else:
        parent['sections'] = None
        path = '/sections'
        value = good['sections']
        evidence = [{'kind': 'section', 'id': name,
            'source_segment_ids': section['citation_ids'],
            'reason': 'Restore the source-cited section'}
            for name, section in good['sections'].items()]
    raw = {'choices': []}
    inspection = inspect_candidate(parent, source_text=request['natural_language'])
    context = build_shape_repair_context(request, raw, parent, inspection, round_index=1)
    assert context['schema_version'] == 'sylph-tr.layer1-shape-repair-context/1.0'
    patch = {'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'edits': [{'op': 'replace_malformed_container', 'path': path,
            'value': value, 'change_evidence': evidence}],
        'reason': 'Restore only the malformed container'}
    return request, good, parent, raw, inspection, context, patch


@pytest.mark.parametrize('fields', [False, True])
def test_shape_patch_repairs_only_diagnosed_container_with_entity_evidence(fields):
    request, good, parent, raw, inspection, context, patch = _case(fields=fields)

    revised, receipt = apply_shape_repair_patch(parent, patch, context,
        source_text=request['natural_language'], original_response=raw)

    assert revised == good
    assert parent != good
    assert receipt['candidate_status'] == 'structurally_valid'
    assert receipt['semantic_fidelity_passed'] is False
    assert receipt['allowed_shape_paths'] == [patch['edits'][0]['path']]
    assert context['diagnostics_sha256']
    assert context['allowed_scope_sha256']


@pytest.mark.parametrize('bad', [None, [], 'damaged', 7])
def test_shape_patch_restores_one_malformed_section_row_without_editing_peers(bad):
    request, good = valid_case()
    parent = deepcopy(good)
    name = next(iter(good['sections']))
    parent['sections'][name] = bad
    raw = {'choices': []}
    inspection = inspect_candidate(parent, source_text=request['natural_language'])
    assert shape_repairable(parent, inspection)
    context = build_shape_repair_context(request, raw, parent, inspection,
                                         round_index=1)
    path = f'/sections/{name}'
    assert context['allowed_shape_paths'] == [path]
    section = good['sections'][name]
    patch = {'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'edits': [{'op': 'replace_malformed_container', 'path': path,
            'value': section, 'change_evidence': [{'kind': 'section', 'id': name,
                'source_segment_ids': section['citation_ids'],
                'reason': 'Restore only this cited section'}]}],
        'reason': 'Restore the malformed section'}
    revised, receipt = apply_shape_repair_patch(parent, patch, context,
        source_text=request['natural_language'], original_response=raw)
    assert revised == good
    assert receipt['candidate_status'] == 'structurally_valid'
    assert parent['sections'][name] == bad


def test_shape_patch_restores_one_missing_section_with_source_evidence():
    request, good = valid_case()
    parent = deepcopy(good)
    name = next(iter(good['sections']))
    del parent['sections'][name]
    raw = {'choices': []}
    inspection = inspect_candidate(parent, source_text=request['natural_language'])
    assert shape_repairable(parent, inspection)
    context = build_shape_repair_context(request, raw, parent, inspection,
                                         round_index=1)
    path = f'/sections/{name}'
    assert context['allowed_shape_paths'] == [path]
    section = good['sections'][name]
    patch = {'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'edits': [{'op': 'replace_malformed_container', 'path': path,
            'value': section, 'change_evidence': [{'kind': 'section', 'id': name,
                'source_segment_ids': section['citation_ids'],
                'reason': 'Restore this missing source-cited section'}]}],
        'reason': 'Restore the missing section'}
    revised, receipt = apply_shape_repair_patch(parent, patch, context,
        source_text=request['natural_language'], original_response=raw)
    assert revised == good
    assert receipt['candidate_status'] == 'structurally_valid'
    assert name not in parent['sections']
    healthy = next(peer for peer in good['sections'] if peer != name)
    outside = deepcopy(patch)
    outside['edits'][0]['path'] = f'/sections/{healthy}'
    with pytest.raises(ValueError, match='shape_repair.scope'):
        apply_shape_repair_patch(parent, outside, context,
            source_text=request['natural_language'], original_response=raw)


@pytest.mark.parametrize('bucket,kind', [
    ('objects', 'object'), ('relations', 'relation'),
    ('statements', 'statement'), ('logic_groups', 'logic_group'),
    ('fact', 'fact'),
])
@pytest.mark.parametrize('bad', [None, [], 'damaged', 7, MISSING])
def test_shape_patch_restores_only_one_entity_source(bucket, kind, bad):
    request, good = valid_case()
    parent = deepcopy(good)
    if bucket == 'fact':
        row = good['structure']['modules']['cryptography']['facts'][0]
        damaged = parent['structure']['modules']['cryptography']['facts'][0]
        path = '/structure/modules/cryptography/facts/0/source'
    else:
        row = good['structure'][bucket][0]
        damaged = parent['structure'][bucket][0]
        path = f'/structure/{bucket}/0/source'
    if bad is MISSING:
        del damaged['source']
    else:
        damaged['source'] = bad
    raw = {'choices': []}
    inspection = inspect_candidate(parent, source_text=request['natural_language'])
    assert shape_repairable(parent, inspection)
    context = build_shape_repair_context(request, raw, parent, inspection,
                                         round_index=1)
    assert context['allowed_shape_paths'] == [path]
    patch = {'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'edits': [{'op': 'replace_malformed_container', 'path': path,
            'value': row['source'], 'change_evidence': [{'kind': kind,
                'id': row['id'],
                'source_segment_ids': row['source']['citation_ids'],
                'reason': 'Restore only this entity source'}]}],
        'reason': 'Restore malformed source metadata'}
    revised, receipt = apply_shape_repair_patch(parent, patch, context,
        source_text=request['natural_language'], original_response=raw)
    assert revised == good
    assert receipt['candidate_status'] == 'structurally_valid'


def test_shape_patch_keeps_progress_when_independent_schema_error_remains():
    request, good = valid_case()
    parent = deepcopy(good)
    entity = good['structure']['objects'][0]
    parent['structure']['objects'][0]['source'] = None
    section_name = next(iter(good['sections']))
    parent['sections'][section_name]['text'] = 'x' * 3001
    raw = {'choices': []}
    inspection = inspect_candidate(parent, source_text=request['natural_language'])
    context = build_shape_repair_context(request, raw, parent, inspection,
                                         round_index=1)
    path = '/structure/objects/0/source'
    assert context['allowed_shape_paths'] == [path]
    patch = {'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'edits': [{'op': 'replace_malformed_container', 'path': path,
            'value': entity['source'], 'change_evidence': [{'kind': 'object',
                'id': entity['id'],
                'source_segment_ids': entity['source']['citation_ids'],
                'reason': 'Restore only the cited object source'}]}],
        'reason': 'Repair one independently damaged source'}
    revised, receipt = apply_shape_repair_patch(parent, patch, context,
        source_text=request['natural_language'], original_response=raw)
    after = inspect_candidate(revised, source_text=request['natural_language'])
    assert revised['structure']['objects'][0]['source'] == entity['source']
    assert revised['sections'][section_name] == parent['sections'][section_name]
    assert after['schema_passed'] is False
    assert any(row['code'] == 'schema.max_length' for row in after['schema_violations'])
    assert receipt['candidate_status'] == 'working_candidate'


def test_shape_patch_rejects_unrelated_edit_and_missing_evidence():
    request, _, parent, raw, _, context, patch = _case()
    outside = deepcopy(patch)
    outside['edits'][0]['path'] = '/structure'
    with pytest.raises(ValueError, match='shape_repair.scope') as failed:
        apply_shape_repair_patch(parent, outside, context,
            source_text=request['natural_language'], original_response=raw)
    assert failed.value.diagnostic['schema_version'] == (
        'sylph-tr.layer1-shape-repair-diagnostic/1.0')
    assert failed.value.diagnostic['edit_index'] == 0
    assert failed.value.diagnostic['path'] == '/structure'
    assert failed.value.diagnostic['expected_kind'] == 'diagnosed malformed container'
    assert failed.value.diagnostic['allowed_shape_paths'] == ['/sections']
    assert failed.value.diagnostic['current_value'] == parent['structure']

    uncited = deepcopy(patch)
    uncited['edits'][0]['change_evidence'] = []
    with pytest.raises(ValueError, match='layer1.manual.scope') as missing_source:
        apply_shape_repair_patch(parent, uncited, context,
            source_text=request['natural_language'], original_response=raw)
    assert missing_source.value.diagnostic['edit_index'] == 0
    assert missing_source.value.diagnostic['path'] == '/sections'
    assert missing_source.value.diagnostic['constraints']


def test_shape_patch_rejects_stale_source_and_parent():
    request, _, parent, raw, _, context, patch = _case()
    with pytest.raises(ValueError, match='shape_repair.binding'):
        apply_shape_repair_patch(parent, patch, context,
            source_text=request['natural_language'] + ' Changed.', original_response=raw)
    changed = deepcopy(parent)
    changed['schema_version'] = 'changed'
    with pytest.raises(ValueError, match='shape_repair.binding'):
        apply_shape_repair_patch(changed, patch, context,
            source_text=request['natural_language'], original_response=raw)


def test_shape_patch_schema_failure_identifies_bad_edit_and_contract_field():
    request, _, parent, raw, _, context, patch = _case()
    malformed = deepcopy(patch)
    del malformed['edits'][0]['change_evidence']
    with pytest.raises(ValueError, match='shape_repair.binding') as rejected:
        apply_shape_repair_patch(parent, malformed, context,
            source_text=request['natural_language'], original_response=raw)
    diagnostic = rejected.value.diagnostic
    assert diagnostic['schema_version'] == 'sylph-tr.layer1-shape-repair-diagnostic/1.0'
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == '/sections'
    assert diagnostic['patch_field_path'] == '$.edits[0].change_evidence'
    assert diagnostic['expected_kind'] == 'valid shape repair patch'
    assert any(row['code'] == 'schema.required' for row in diagnostic['constraints'])
    assert diagnostic['allowed_shape_paths'] == ['/sections']


def test_shape_patch_rejects_stale_context_with_machine_feedback():
    request, _, parent, raw, _, context, patch = _case()
    stale = deepcopy(patch)
    stale['context_sha256'] = '0' * 64
    with pytest.raises(ValueError, match='shape_repair.binding') as rejected:
        apply_shape_repair_patch(parent, stale, context,
            source_text=request['natural_language'], original_response=raw)
    diagnostic = rejected.value.diagnostic
    assert diagnostic['code'] == 'layer1.shape_repair.binding'
    assert diagnostic['edit_index'] is None
    assert diagnostic['path'] is None
    assert diagnostic['expected_kind'] == 'current shape repair context hash'
    assert diagnostic['constraints'][0]['code'] == 'binding.context_sha256'
    assert diagnostic['allowed_shape_paths'] == ['/sections']


@pytest.mark.parametrize('malformed', [None, [], 'invalid', 7])
def test_shape_patch_rejects_nonobject_response_with_machine_feedback(malformed):
    request, _, parent, raw, _, context, _ = _case()
    with pytest.raises(ValueError, match='shape_repair.binding') as rejected:
        apply_shape_repair_patch(parent, malformed, context,
            source_text=request['natural_language'], original_response=raw)
    diagnostic = rejected.value.diagnostic
    assert diagnostic['patch_field_path'] == '$'
    assert diagnostic['edit_index'] is None
    assert diagnostic['path'] is None
    assert diagnostic['expected_kind'] == 'valid shape repair patch'
    assert diagnostic['constraints'][0]['code'] == 'schema.type'


def test_shape_patch_rejects_decision_edits_mismatch_with_machine_feedback():
    request, _, parent, raw, _, context, patch = _case()
    mismatch = deepcopy(patch)
    mismatch['decision'] = 'information_needed'
    with pytest.raises(ValueError, match='shape_repair.binding') as rejected:
        apply_shape_repair_patch(parent, mismatch, context,
            source_text=request['natural_language'], original_response=raw)
    diagnostic = rejected.value.diagnostic
    assert diagnostic['patch_field_path'] == '$.edits'
    assert diagnostic['expected_kind'] == 'edits matching the patch decision'
    assert diagnostic['constraints'][0]['code'] == 'binding.decision_edits'


def test_misplaced_content_is_not_treated_as_an_empty_container():
    request, candidate = valid_case()
    misplaced = deepcopy(candidate)
    misplaced['logic_groups'] = misplaced['structure'].pop('logic_groups')
    inspection = inspect_candidate(misplaced,
                                   source_text=request['natural_language'])

    assert shape_repairable(misplaced, inspection) is False


def test_shape_stage_batches_independent_fact_fields_across_two_rounds():
    request, good = valid_case()
    rows = good['structure']['modules']['cryptography']['facts']
    template = deepcopy(rows[0])
    rows.clear()
    for index in range(17):
        row = deepcopy(template)
        row['id'] = f'fact_shape_{index}'
        rows.append(row)
    parent = deepcopy(good)
    for row in parent['structure']['modules']['cryptography']['facts']:
        row['fields'] = None
    raw = {'choices': []}
    inspection = inspect_candidate(parent,
                                   source_text=request['natural_language'])
    context = build_shape_repair_context(request, raw, parent, inspection,
                                         round_index=1)
    assert len(context['allowed_shape_paths']) == 17

    def shape_patch(scope, first, last):
        edits = []
        for index in range(first, last):
            fact = good['structure']['modules']['cryptography']['facts'][index]
            edits.append({'op': 'replace_malformed_container',
                'path': f'/structure/modules/cryptography/facts/{index}/fields',
                'value': fact['fields'],
                'change_evidence': [{'kind': 'fact', 'id': fact['id'],
                    'source_segment_ids': fact['source']['citation_ids'],
                    'reason': 'Restore source-cited fields'}]})
        return {'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
            'context_sha256': scope['context_sha256'], 'decision': 'patch',
            'edits': edits, 'reason': 'Restore independently damaged fact fields'}

    staged, receipt = apply_shape_repair_patch(parent, shape_patch(context, 0, 16),
        context, source_text=request['natural_language'], original_response=raw)
    assert receipt['candidate_status'] == 'working_candidate'
    remaining = inspect_candidate(staged,
                                  source_text=request['natural_language'])
    next_context = build_shape_repair_context(request, raw, staged, remaining,
                                              round_index=2)
    assert next_context['allowed_shape_paths'] == [
        '/structure/modules/cryptography/facts/16/fields']
    restored, _ = apply_shape_repair_patch(staged, shape_patch(next_context, 16, 17),
        next_context, source_text=request['natural_language'], original_response=raw)
    assert restored == good


def test_partial_shape_batch_rejects_new_schema_error_inside_restored_fields():
    request, good = valid_case()
    facts = good['structure']['modules']['cryptography']['facts']
    extra = deepcopy(facts[0])
    extra['id'] = 'fact_shape_extra'
    facts.append(extra)
    parent = deepcopy(good)
    for fact in parent['structure']['modules']['cryptography']['facts'][:2]:
        fact['fields'] = None
    raw = {'choices': []}
    inspection = inspect_candidate(parent,
                                   source_text=request['natural_language'])
    context = build_shape_repair_context(request, raw, parent, inspection,
                                         round_index=1)
    invalid = deepcopy(facts[0]['fields'])
    invalid['key'] = None
    patch = {'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'edits': [{'op': 'replace_malformed_container',
            'path': '/structure/modules/cryptography/facts/0/fields',
            'value': invalid,
            'change_evidence': [{'kind': 'fact', 'id': facts[0]['id'],
                'source_segment_ids': facts[0]['source']['citation_ids'],
                'reason': 'Attempt to restore cited fields'}]}],
        'reason': 'Attempt a partial shape fix'}

    with pytest.raises(ValueError, match='shape_repair.transaction') as rejected:
        apply_shape_repair_patch(parent, patch, context,
            source_text=request['natural_language'], original_response=raw)
    diagnostic = rejected.value.diagnostic
    assert diagnostic['schema_version'] == 'sylph-tr.layer1-shape-repair-diagnostic/1.0'
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == '/structure/modules/cryptography/facts/0/fields'
    assert diagnostic['attempted_value'] == invalid
    assert diagnostic['constraints']


def test_multiple_unidentified_fact_rows_must_be_restored_atomically():
    request, good = valid_case()
    facts = good['structure']['modules']['cryptography']['facts']
    extra = deepcopy(facts[0])
    extra['id'] = 'fact_shape_second'
    facts.append(extra)
    parent = deepcopy(good)
    rows = parent['structure']['modules']['cryptography']['facts']
    rows[0] = rows[1] = None
    raw = {'choices': []}
    inspection = inspect_candidate(parent,
                                   source_text=request['natural_language'])
    context = build_shape_repair_context(request, raw, parent, inspection,
                                         round_index=1)
    paths = [f'/structure/modules/cryptography/facts/{index}'
             for index in range(2)]
    assert context['required_atomic_shape_paths'] == paths
    assert context['schema_version'] == 'sylph-tr.layer1-shape-repair-context/1.1'

    def edit(index):
        fact = facts[index]
        return {'op': 'replace_malformed_container', 'path': paths[index],
            'value': fact, 'change_evidence': [{'kind': 'fact', 'id': fact['id'],
                'source_segment_ids': fact['source']['citation_ids'],
                'reason': 'Restore this cited fact row'}]}

    patch = {'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'edits': [edit(0)], 'reason': 'Try one fact row'}
    with pytest.raises(ValueError, match='shape_repair.scope'):
        apply_shape_repair_patch(parent, patch, context,
            source_text=request['natural_language'], original_response=raw)
    patch['edits'].append(edit(1))
    revised, _ = apply_shape_repair_patch(parent, patch, context,
        source_text=request['natural_language'], original_response=raw)
    assert revised == good


def test_more_than_one_patch_of_unidentified_fact_rows_is_rejected_preflight():
    request, good = valid_case()
    rows = good['structure']['modules']['cryptography']['facts']
    template = deepcopy(rows[0])
    for index in range(16):
        row = deepcopy(template)
        row['id'] = f'fact_shape_extra_{index}'
        rows.append(row)
    parent = deepcopy(good)
    for index in range(17):
        parent['structure']['modules']['cryptography']['facts'][index] = None
    inspection = inspect_candidate(parent,
                                   source_text=request['natural_language'])

    with pytest.raises(ValueError, match='shape_repair.unsupported'):
        build_shape_repair_context(request, {'choices': []}, parent, inspection,
                                   round_index=1)


@pytest.mark.parametrize('path,bad_value', [
    (('sections',), None), (('sections',), []),
    (('sections',), 'invalid'), (('sections',), 7),
    (('structure',), None), (('structure',), []),
    (('structure',), 'invalid'), (('structure',), 7),
    (('structure', 'objects'), None), (('structure', 'objects'), {}),
    (('structure', 'modules'), None), (('structure', 'modules'), []),
    (('structure', 'modules', 'cryptography', 'facts'), None),
    (('structure', 'modules', 'cryptography', 'facts'), {}),
    (('structure', 'modules', 'cryptography', 'facts', 0), None),
    (('structure', 'modules', 'cryptography', 'facts', 0), []),
    (('structure', 'modules', 'cryptography', 'facts', 0), 'invalid'),
    (('structure', 'modules', 'cryptography', 'facts', 0), 7),
    (('structure', 'modules', 'cryptography', 'facts', 0, 'fields'), None),
    (('structure', 'modules', 'cryptography', 'facts', 0, 'fields'), []),
    (('sections',), MISSING), (('structure',), MISSING),
    (('structure', 'objects'), MISSING),
    (('structure', 'modules'), MISSING),
    (('structure', 'modules', 'cryptography'), MISSING),
    (('structure', 'modules', 'cryptography', 'facts'), MISSING),
    (('structure', 'modules', 'cryptography', 'facts', 0, 'fields'), MISSING),
])
def test_shape_patch_restores_typed_container_matrix(path, bad_value):
    request, good = valid_case()
    parent = deepcopy(good)
    old = parent
    value = good
    for part in path[:-1]:
        old = old[part]
        value = value[part]
    if bad_value is MISSING:
        old.pop(path[-1])
    else:
        old[path[-1]] = bad_value
    value = value[path[-1]]
    raw = {'choices': []}
    inspection = inspect_candidate(parent,
                                   source_text=request['natural_language'])
    context = build_shape_repair_context(request, raw, parent, inspection,
                                         round_index=1)
    changed = []
    for (kind, identity), entity in _entities(good).items():
        if path[0] == 'sections' and kind != 'section':
            continue
        if path[0] == 'structure' and kind in {'section', 'citation'}:
            continue
        if len(path) >= 2 and path[1] == 'objects' and kind != 'object':
            continue
        if len(path) >= 2 and path[1] == 'modules' and kind != 'fact':
            continue
        if len(path) > 2 and path[:2] == ('structure', 'modules') and kind == 'fact':
            if entity['module'] != path[2]:
                continue
        if len(path) > 3 and path[:2] == ('structure', 'modules') and kind == 'fact':
            if entity['bucket'] != path[3]:
                continue
        if len(path) > 4 and isinstance(path[4], int) and kind == 'fact':
            target = good['structure']['modules'][path[2]][path[3]][path[4]]
            if identity != target['id']:
                continue
        cited = (entity['citation_ids'] if kind == 'section'
                 else entity['fact']['source']['citation_ids'] if kind == 'fact'
                 else entity['source']['citation_ids'])
        changed.append({'kind': kind, 'id': identity,
            'source_segment_ids': cited, 'reason': 'Restore the cited entity'})
    pointer = '/' + '/'.join(map(str, path))
    patch = {'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'edits': [{'op': 'replace_malformed_container', 'path': pointer,
            'value': value, 'change_evidence': changed}],
        'reason': 'Restore the malformed container'}

    revised, receipt = apply_shape_repair_patch(parent, patch, context,
        source_text=request['natural_language'], original_response=raw)

    assert revised == good
    assert receipt['candidate_status'] == 'structurally_valid'


@pytest.mark.parametrize('bucket,kind', [
    ('objects', 'object'), ('relations', 'relation'),
    ('statements', 'statement'), ('logic_groups', 'logic_group'),
])
def test_shape_patch_restores_malformed_structure_entity_row(bucket, kind):
    request, good = valid_case()
    parent = deepcopy(good)
    entity = good['structure'][bucket][0]
    parent['structure'][bucket][0] = None
    raw = {'choices': []}
    inspection = inspect_candidate(parent,
                                   source_text=request['natural_language'])
    context = build_shape_repair_context(request, raw, parent, inspection,
                                         round_index=1)
    path = f'/structure/{bucket}/0'
    assert context['schema_version'] == 'sylph-tr.layer1-shape-repair-context/1.1'
    assert context['required_atomic_shape_paths'] == [path]
    patch = {'schema_version': 'sylph-tr.layer1-shape-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'edits': [{'op': 'replace_malformed_container', 'path': path,
            'value': entity, 'change_evidence': [{'kind': kind, 'id': entity['id'],
                'source_segment_ids': entity['source']['citation_ids'],
                'reason': 'Restore source-cited entity row'}]}],
        'reason': 'Restore malformed entity row'}

    revised, receipt = apply_shape_repair_patch(parent, patch, context,
        source_text=request['natural_language'], original_response=raw)

    assert revised == good
    assert receipt['candidate_status'] == 'structurally_valid'
