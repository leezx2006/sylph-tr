"""A source-versioned 2.4 shape patch is separate from reference repair."""

from copy import deepcopy
from itertools import combinations

import pytest

from unit.test_layer1_multi_source_agreement import _case
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_multidocument_repair import inspect_multidocument_candidate
from sylph_tr.requirements.layer1_multidocument_shape_repair import (
    apply_multidocument_shape_repair_patch,
    build_multidocument_shape_repair_context,
    multidocument_shape_repairable,
)
from sylph_tr.requirements.layer1_source_versions import append_source_document


MISSING = object()


@pytest.mark.parametrize('container', ['sections', 'structure'])
def test_multidocument_shape_patch_restores_only_diagnosed_container(container):
    good, version = _case()
    parent = deepcopy(good)
    parent[container] = None
    raw = {'choices': [{'message': {'content': 'frozen'}}]}
    inspection = inspect_multidocument_candidate(parent, version)
    assert multidocument_shape_repairable(parent, inspection)
    context = build_multidocument_shape_repair_context(parent, version, raw, inspection,
        round_index=1, parent_attempt_sha256='a' * 64)
    assert context['allowed_shape_paths'] == ['/' + container]
    assert context['source_version_sha256'] == version['source_version_sha256']
    if container == 'sections':
        evidence = [{'kind': 'section', 'id': name,
            'source_segment_ids': row['citation_ids'],
            'reason': 'Restore the cited section'}
            for name, row in good['sections'].items()]
    else:
        evidence = []
        structure = good['structure']
        for name, kind in (('objects', 'object'), ('relations', 'relation'),
                           ('statements', 'statement'), ('logic_groups', 'logic_group')):
            evidence.extend({'kind': kind, 'id': row['id'],
                'source_segment_ids': row['source']['citation_ids'],
                'reason': 'Restore this source-cited entity'} for row in structure[name])
        for buckets in structure['modules'].values():
            for facts in buckets.values():
                evidence.extend({'kind': 'fact', 'id': row['id'],
                    'source_segment_ids': row['source']['citation_ids'],
                    'reason': 'Restore this source-cited fact'} for row in facts)
    patch = {'schema_version': 'sylph-tr.layer1-multidocument-shape-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Restore the diagnosed container', 'edits': [{
            'op': 'replace_malformed_container', 'path': '/' + container,
            'value': good[container], 'change_evidence': evidence}]}
    revised, receipt = apply_multidocument_shape_repair_patch(
        parent, patch, context, version, raw)
    assert revised == good
    assert parent[container] is None
    assert receipt['candidate_status'] == 'structurally_valid'
    assert receipt['semantic_fidelity_passed'] is False
    assert receipt['source_version_sha256'] == version['source_version_sha256']
    assert receipt['parent_candidate_sha256'] == canonical_sha256(parent)

    outside = deepcopy(patch)
    outside['edits'][0]['path'] = '/citations'
    with pytest.raises(ValueError, match='scope') as forbidden:
        apply_multidocument_shape_repair_patch(parent, outside, context, version, raw)
    assert forbidden.value.diagnostic['path'] == '/citations'
    assert forbidden.value.diagnostic['edit_index'] == 0
    assert forbidden.value.diagnostic['attempted_value'] == good[container]
    uncited = deepcopy(patch)
    uncited['edits'][0]['change_evidence'] = []
    with pytest.raises(ValueError, match='source') as missing_evidence:
        apply_multidocument_shape_repair_patch(parent, uncited, context, version, raw)
    assert missing_evidence.value.diagnostic['path'] == '/' + container
    assert missing_evidence.value.diagnostic['current_value'] is None
    changed = append_source_document(version, document_id='choice_1',
        source_kind='modeling_choice', text='Use a new session name.',
        parent_candidate_sha256=canonical_sha256(parent))
    with pytest.raises(ValueError, match='binding'):
        apply_multidocument_shape_repair_patch(parent, patch, context, changed, raw)


@pytest.mark.parametrize('target', ['section_row', 'object_source', 'fact_fields', 'fact_row'])
def test_multidocument_shape_patch_restores_local_entity_shape(target):
    good, version = _case()
    parent = deepcopy(good)
    if target == 'section_row':
        name = next(iter(good['sections']))
        path = '/sections/' + name
        value = good['sections'][name]
        evidence = {'kind': 'section', 'id': name,
            'source_segment_ids': value['citation_ids'], 'reason': 'Restore cited section'}
    elif target == 'object_source':
        row = good['structure']['objects'][0]
        path = '/structure/objects/0/source'
        value = row['source']
        evidence = {'kind': 'object', 'id': row['id'],
            'source_segment_ids': row['source']['citation_ids'],
            'reason': 'Restore object source'}
    else:
        row = good['structure']['modules']['cryptography']['facts'][0]
        path = '/structure/modules/cryptography/facts/0'
        if target == 'fact_fields':
            path += '/fields'
            value = row['fields']
        else:
            value = row
        evidence = {'kind': 'fact', 'id': row['id'],
            'source_segment_ids': row['source']['citation_ids'],
            'reason': 'Restore cited fact'}
    node = parent
    for part in path.split('/')[1:-1]:
        node = node[int(part)] if isinstance(node, list) else node[part]
    last = path.split('/')[-1]
    node[int(last) if isinstance(node, list) else last] = None
    raw = {'choices': []}
    inspection = inspect_multidocument_candidate(parent, version)
    context = build_multidocument_shape_repair_context(parent, version, raw, inspection,
        round_index=1, parent_attempt_sha256='a' * 64)
    assert context['allowed_shape_paths'] == [path]
    patch = {'schema_version': 'sylph-tr.layer1-multidocument-shape-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Restore local malformed shape', 'edits': [{
            'op': 'replace_malformed_container', 'path': path,
            'value': value, 'change_evidence': [evidence]}]}
    revised, receipt = apply_multidocument_shape_repair_patch(
        parent, patch, context, version, raw)
    assert revised == good
    assert receipt['candidate_status'] == 'structurally_valid'


def test_multidocument_shape_requires_all_uninspectable_core_containers_in_one_patch():
    good, version = _case()
    parent = deepcopy(good)
    parent['sections'] = None
    parent['structure'] = None
    raw = {'choices': []}
    inspection = inspect_multidocument_candidate(parent, version)
    context = build_multidocument_shape_repair_context(parent, version, raw, inspection,
        round_index=1, parent_attempt_sha256='a' * 64)
    assert context['required_atomic_shape_paths'] == ['/sections', '/structure']
    partial = {'schema_version': 'sylph-tr.layer1-multidocument-shape-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Restore one container', 'edits': [{
            'op': 'replace_malformed_container', 'path': '/sections',
            'value': good['sections'], 'change_evidence': [{
                'kind': 'section', 'id': name,
                'source_segment_ids': row['citation_ids'],
                'reason': 'Restore cited section'}
                for name, row in good['sections'].items()]}]}
    with pytest.raises(ValueError, match='atomically') as caught:
        apply_multidocument_shape_repair_patch(parent, partial, context, version, raw)
    assert caught.value.diagnostic['code'] == 'layer1.multidocument_shape_repair.scope'
    all_evidence = []
    for name, kind in (('objects', 'object'), ('relations', 'relation'),
                       ('statements', 'statement'), ('logic_groups', 'logic_group')):
        all_evidence.extend({'kind': kind, 'id': row['id'],
            'source_segment_ids': row['source']['citation_ids'],
            'reason': 'Restore this cited entity'} for row in good['structure'][name])
    for buckets in good['structure']['modules'].values():
        for facts in buckets.values():
            all_evidence.extend({'kind': 'fact', 'id': row['id'],
                'source_segment_ids': row['source']['citation_ids'],
                'reason': 'Restore this cited fact'} for row in facts)
    complete = deepcopy(partial)
    complete['edits'].append({'op': 'replace_malformed_container', 'path': '/structure',
        'value': good['structure'], 'change_evidence': all_evidence})
    revised, receipt = apply_multidocument_shape_repair_patch(
        parent, complete, context, version, raw)
    assert revised == good
    assert receipt['candidate_status'] == 'structurally_valid'


@pytest.mark.parametrize('bad_question', [None, [], {}, 7, MISSING])
def test_multidocument_malformed_question_has_source_cited_leaf_repair(bad_question):
    good, version = _case()
    parent = deepcopy(good)
    section = parent['sections']['participants']
    if bad_question is MISSING:
        del section['question']
    else:
        section['question'] = bad_question
    raw = {'choices': []}
    inspection = inspect_multidocument_candidate(parent, version)
    assert multidocument_shape_repairable(parent, inspection)
    context = build_multidocument_shape_repair_context(parent, version, raw, inspection,
        round_index=1, parent_attempt_sha256='a' * 64)
    path = '/sections/participants/question'
    assert context['schema_version'] == 'sylph-tr.layer1-multidocument-shape-repair-context/1.1'
    assert context['allowed_shape_paths'] == [path]
    patch = {'schema_version': 'sylph-tr.layer1-multidocument-shape-repair-patch/1.1',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Restore source-cited section question', 'edits': [{
            'op': 'replace_malformed_question', 'path': path,
            'value': good['sections']['participants']['question'],
            'change_evidence': [{'kind': 'section', 'id': 'participants',
                'source_segment_ids': good['sections']['participants']['citation_ids'],
                'reason': 'Restore the question from this cited section'}]}]}
    revised, receipt = apply_multidocument_shape_repair_patch(
        parent, patch, context, version, raw)
    assert revised == good
    assert receipt['candidate_status'] == 'structurally_valid'
    assert receipt['semantic_fidelity_passed'] is False
    cleared = deepcopy(patch)
    cleared['edits'][0]['value'] = ''
    with pytest.raises(ValueError, match='preservation|transaction'):
        apply_multidocument_shape_repair_patch(parent, cleared, context, version, raw)


def test_multidocument_question_and_object_source_are_repaired_in_one_bound_patch():
    good, version = _case()
    parent = deepcopy(good)
    parent['sections']['participants']['question'] = None
    parent['structure']['objects'][0]['source'] = None
    raw = {'choices': []}
    inspection = inspect_multidocument_candidate(parent, version)
    context = build_multidocument_shape_repair_context(parent, version, raw, inspection,
        round_index=1, parent_attempt_sha256='a' * 64)
    assert set(context['allowed_shape_paths']) == {
        '/sections/participants/question', '/structure/objects/0/source'}
    section = good['sections']['participants']
    obj = good['structure']['objects'][0]
    patch = {
        'schema_version': 'sylph-tr.layer1-multidocument-shape-repair-patch/1.1',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Restore two independently cited malformed fields', 'edits': [
            {'op': 'replace_malformed_question',
             'path': '/sections/participants/question', 'value': section['question'],
             'change_evidence': [{'kind': 'section', 'id': 'participants',
                 'source_segment_ids': section['citation_ids'],
                 'reason': 'Restore the cited section question'}]},
            {'op': 'replace_malformed_container',
             'path': '/structure/objects/0/source', 'value': obj['source'],
             'change_evidence': [{'kind': 'object', 'id': obj['id'],
                 'source_segment_ids': obj['source']['citation_ids'],
                 'reason': 'Restore the cited object source'}]}]}
    revised, receipt = apply_multidocument_shape_repair_patch(
        parent, patch, context, version, raw)
    assert revised == good
    assert receipt['candidate_status'] == 'structurally_valid'
    assert receipt['semantic_fidelity_passed'] is False
    assert parent['sections']['participants']['question'] is None
    assert parent['structure']['objects'][0]['source'] is None


def test_multidocument_two_malformed_fields_keep_diagnostics_and_bounded_context():
    good, version = _case()
    paths = [
        ('sections',), ('sections', 'participants', 'question'),
        ('sections', 'cryptography', 'question'), ('citations',), ('structure',),
        ('structure', 'objects'), ('structure', 'objects', 0, 'source'),
        ('structure', 'relations'), ('structure', 'statements'),
        ('structure', 'logic_groups'), ('structure', 'modules'),
        ('structure', 'modules', 'cryptography', 'facts'),
        ('structure', 'modules', 'cryptography', 'facts', 0, 'fields'),
        ('structure', 'modules', 'cryptography', 'facts', 0, 'source'),
        ('structure', 'modules', 'state_and_threat', 'state_facts')]
    inspected = 0
    repairable = 0
    for first, second in combinations(paths, 2):
        if first == second[:len(first)] or second == first[:len(second)]:
            continue
        candidate = deepcopy(good)
        for path in (first, second):
            node = candidate
            for part in path[:-1]:
                node = node[part]
            node[path[-1]] = None
        inspection = inspect_multidocument_candidate(candidate, version)
        inspected += 1
        assert inspection['schema_passed'] is False
        assert inspection['diagnostics']
        assert inspection['allowed']['reference_paths'] == []
        if multidocument_shape_repairable(candidate, inspection):
            context = build_multidocument_shape_repair_context(candidate, version,
                {'choices': []}, inspection, round_index=1,
                parent_attempt_sha256='a' * 64)
            assert context['allowed_shape_paths']
            assert context['source_version_sha256'] == version['source_version_sha256']
            repairable += 1
    assert inspected >= 80
    assert repairable >= 70


def test_multidocument_question_repair_requires_its_own_citation_and_stable_source():
    good, version = _case()
    parent = deepcopy(good)
    parent['sections']['participants']['question'] = None
    raw = {'choices': []}
    inspection = inspect_multidocument_candidate(parent, version)
    context = build_multidocument_shape_repair_context(parent, version, raw, inspection,
        round_index=1, parent_attempt_sha256='a' * 64)
    patch = {'schema_version': 'sylph-tr.layer1-multidocument-shape-repair-patch/1.1',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Restore question', 'edits': [{
            'op': 'replace_malformed_question',
            'path': '/sections/participants/question',
            'value': good['sections']['participants']['question'],
            'change_evidence': [{'kind': 'section', 'id': 'participants',
                'source_segment_ids': ['user_req_1__source_0001'],
                'reason': 'Wrong document for this section'}]}]}
    with pytest.raises(ValueError, match='source') as wrong_document:
        apply_multidocument_shape_repair_patch(parent, patch, context, version, raw)
    assert wrong_document.value.diagnostic['path'] == '/sections/participants/question'
    changed = append_source_document(version, document_id='choice_1',
        source_kind='modeling_choice', text='Use a new session name.',
        parent_candidate_sha256=canonical_sha256(parent))
    with pytest.raises(ValueError, match='binding'):
        apply_multidocument_shape_repair_patch(parent, patch, context, changed, raw)


def test_multidocument_overlong_string_question_has_no_shape_authority():
    candidate, version = _case()
    candidate['sections']['participants']['question'] = 'x' * 3001
    inspection = inspect_multidocument_candidate(candidate, version)
    assert inspection['schema_passed'] is False
    assert inspection['allowed']['reference_paths'] == []
    assert 'section_question_paths' not in inspection['allowed']
    assert not multidocument_shape_repairable(candidate, inspection)
