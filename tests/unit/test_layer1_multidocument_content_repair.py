"""A 2.4 content repair may replace a diagnosed reference only within its document."""

from copy import deepcopy

import pytest

from unit.test_layer1_multi_source_agreement import _case
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_source_versions import append_source_document
from sylph_tr.requirements.layer1_multidocument_repair import (
    inspect_multidocument_candidate, build_multidocument_repair_context,
    apply_multidocument_repair_patch,
)


def _broken():
    candidate, version = _case()
    fact = candidate['structure']['modules']['cryptography']['facts'][0]
    key = next(row['id'] for row in candidate['structure']['objects'] if row['kind'] == 'key')
    fact['fields']['key']['value'] = 'missing_key'
    raw = {'choices': [{'message': {'content': 'frozen'}}]}
    inspection = inspect_multidocument_candidate(candidate, version)
    context = build_multidocument_repair_context(
        candidate, version, raw, inspection, round_index=1,
        parent_attempt_sha256='a' * 64)
    return candidate, version, raw, inspection, context, fact, key


def _patch(context, fact, value, source_ids=None):
    return {'schema_version': 'sylph-tr.layer1-multidocument-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Correct the diagnosed key reference', 'edits': [{
            'op': 'replace_reference',
            'path': context['allowed']['reference_paths'][0],
            'value': value, 'document_id': fact['source']['document_id'],
            'source_segment_ids': source_ids or fact['source']['citation_ids'],
            'reason': 'The fact cites this document-local key'}]}


@pytest.mark.parametrize('bad_question', [None, [], {}, 7])
def test_multidocument_malformed_question_has_precise_bounded_shape_diagnostic(
        bad_question):
    candidate, version = _case()
    candidate['sections']['participants']['question'] = bad_question
    report = inspect_multidocument_candidate(candidate, version)
    path = '/sections/participants/question'
    assert report['schema_passed'] is False
    assert report['nonlocal_error_paths'] == []
    assert report['allowed']['reference_paths'] == []
    assert report['allowed']['section_question_paths'] == [path]
    diagnostic = next(row for row in report['diagnostics'] if row['path'] == path)
    assert diagnostic['code'] == 'schema.type'
    assert diagnostic['repairable'] is True
    assert diagnostic['resolution'] == 'bounded_shape_repair'
    assert diagnostic['source_segment_ids']
    assert all(row['document_id'] == 'original'
               for row in diagnostic['source_positions'])


def test_multidocument_question_without_usable_citation_cannot_be_auto_repaired():
    candidate, version = _case()
    candidate['sections']['participants']['question'] = None
    candidate['sections']['participants']['citation_ids'] = []
    report = inspect_multidocument_candidate(candidate, version)
    diagnostic = next(row for row in report['diagnostics']
                      if row['path'] == '/sections/participants/question')
    assert diagnostic['repairable'] is False
    assert report['allowed']['reference_paths'] == []
    assert 'section_question_paths' not in report['allowed']


def test_multidocument_schema_diagnostic_keeps_nested_field_and_source_location():
    candidate, version = _case()
    candidate['structure']['modules']['cryptography']['facts'][0][
        'fields']['key']['value'] = []
    report = inspect_multidocument_candidate(candidate, version)
    diagnostic = next(row for row in report['diagnostics']
        if row['path'] == '/structure/modules/cryptography/facts/0/fields/key/value'
        and row['code'] == 'schema.type')
    assert diagnostic['original_path'].endswith('.fields.key.value')
    assert diagnostic['source_segment_ids']
    assert all(row['document_id'] == 'original'
               for row in diagnostic['source_positions'])
    assert diagnostic['repairable'] is False
    assert report['allowed']['reference_paths'] == []


def test_multidocument_reference_repair_is_bounded_and_preserves_parent():
    candidate, version, raw, inspection, context, fact, key = _broken()
    before = deepcopy(candidate)
    assert inspection['schema_passed']
    assert context['allowed']['reference_paths'] == [
        '/structure/modules/cryptography/facts/0/fields/key']
    assert context['diagnostics'][0]['document_id'] == 'original'
    assert context['diagnostics'][0]['source_positions']
    revised, receipt = apply_multidocument_repair_patch(
        candidate, _patch(context, fact, key), context, version, raw)
    assert candidate == before
    assert revised['structure']['modules']['cryptography']['facts'][0]['fields']['key']['value'] == key
    assert revised['structure']['objects'] == candidate['structure']['objects']
    assert receipt['candidate_status'] == 'structurally_valid'
    assert receipt['parent_candidate_sha256'] == canonical_sha256(candidate)
    assert receipt['source_version_sha256'] == version['source_version_sha256']
    assert receipt['semantic_fidelity_passed'] is False


def test_multidocument_repair_reports_new_cross_fact_conflict_without_commit():
    candidate, version = _case()
    facts = candidate['structure']['modules']['cryptography']['facts'][:2]
    for fact in facts:
        fact['fields']['binds'].update(status='specified', value=['missing_bind'])
    candidate['structure']['relations'][0].update(
        kind='verifies', from_id=facts[0]['id'], to_id=facts[1]['id'])
    raw = {'choices': [{'message': {'content': 'frozen'}}]}
    before = deepcopy(candidate)
    inspection = inspect_multidocument_candidate(candidate, version)
    assert inspection['schema_passed']
    assert inspection['nonlocal_error_paths'] == []
    context = build_multidocument_repair_context(candidate, version, raw, inspection,
        round_index=1, parent_attempt_sha256='a' * 64)
    assert len(context['allowed']['reference_paths']) == 2
    patch = {'schema_version': 'sylph-tr.layer1-multidocument-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Replace the two missing bindings', 'edits': [{
            'op': 'replace_reference', 'path': path, 'value': [value],
            'document_id': fact['source']['document_id'],
            'source_segment_ids': fact['source']['citation_ids'],
            'reason': 'Use a declared data object'}
            for path, value, fact in zip(context['allowed']['reference_paths'],
                ['data_otp', 'data_time_value_t'], facts)]}

    with pytest.raises(ValueError, match='transaction') as rejected:
        apply_multidocument_repair_patch(candidate, patch, context, version, raw)
    diagnostic = rejected.value.diagnostic
    assert diagnostic['schema_version'] == 'sylph-tr.layer1-multidocument-patch-diagnostic/1.0'
    assert diagnostic['code'] == 'layer1.multidocument_repair.transaction'
    assert diagnostic['parent_candidate_sha256'] == canonical_sha256(candidate)
    assert diagnostic['proposed_candidate_sha256'] != diagnostic['parent_candidate_sha256']
    assert diagnostic['diagnostics_before_sha256'] == context['diagnostics_sha256']
    assert diagnostic['changed_paths'] == context['allowed']['reference_paths']
    assert any(row['code'] == 'binding.mismatch' for row in diagnostic['new_conflicts'])
    conflict = diagnostic['new_conflicts'][0]
    assert conflict['path'].startswith('/structure/')
    assert {row['id'] for row in conflict['related_facts']} == {fact['id'] for fact in facts}
    assert all(row['source_positions'] for row in conflict['related_facts'])
    assert candidate == before


def test_multidocument_repair_rejects_cross_document_and_wrong_kind():
    candidate, version, raw, _, context, fact, _ = _broken()
    cross = _patch(context, fact, 'missing_key', ['user_req_1__source_0001'])
    with pytest.raises(ValueError, match='document|source'):
        apply_multidocument_repair_patch(candidate, cross, context, version, raw)
    data = next(row['id'] for row in candidate['structure']['objects'] if row['kind'] == 'data')
    with pytest.raises(ValueError, match='type|kind') as wrong_kind:
        apply_multidocument_repair_patch(candidate, _patch(context, fact, data), context, version, raw)
    assert wrong_kind.value.diagnostic['edit_index'] == 0
    assert wrong_kind.value.diagnostic['path'] == context['allowed']['reference_paths'][0]
    assert wrong_kind.value.diagnostic['current_value'] == 'missing_key'
    assert wrong_kind.value.diagnostic['attempted_value'] == data
    assert wrong_kind.value.diagnostic['expected_kind'] == 'key'
    assert any(row['kind'] == 'key' for row in wrong_kind.value.diagnostic['related_objects'])
    downgrade = _patch(context, fact, None)
    with pytest.raises(ValueError, match='schema') as invalid_value:
        apply_multidocument_repair_patch(candidate, downgrade, context, version, raw)
    assert invalid_value.value.diagnostic['edit_index'] == 0
    assert invalid_value.value.diagnostic['attempted_value'] is None


def test_multidocument_repair_reports_unauthorized_edit_without_expanding_scope():
    candidate, version, raw, _, context, fact, key = _broken()
    unauthorized = _patch(context, fact, key)
    unauthorized['edits'][0]['path'] = (
        '/structure/modules/cryptography/facts/0/fields/inputs')

    with pytest.raises(ValueError, match='scope') as rejected:
        apply_multidocument_repair_patch(candidate, unauthorized, context, version, raw)
    diagnostic = rejected.value.diagnostic
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == unauthorized['edits'][0]['path']
    assert diagnostic['current_value'] == fact['fields']['inputs']['value']
    assert diagnostic['attempted_value'] == key
    assert diagnostic['expected_kind'] == 'values'
    assert diagnostic['allowed_reference_paths'] == context['allowed']['reference_paths']
    assert diagnostic['document_id'] == fact['source']['document_id']
    assert candidate['structure']['modules']['cryptography']['facts'][0] == fact


def test_multidocument_malformed_edit_reports_the_edit_without_applying_it():
    candidate, version, raw, _, context, fact, key = _broken()
    malformed = _patch(context, fact, key)
    malformed['edits'][0]['op'] = 'erase_fact'

    with pytest.raises(ValueError, match='schema') as rejected:
        apply_multidocument_repair_patch(candidate, malformed, context, version, raw)
    diagnostic = rejected.value.diagnostic
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == context['allowed']['reference_paths'][0]
    assert diagnostic['current_value'] == 'missing_key'
    assert diagnostic['attempted_value'] == key
    assert diagnostic['expected_kind'] == 'key'
    assert diagnostic['allowed_reference_paths'] == context['allowed']['reference_paths']
    assert any(row['code'] == 'schema.const'
               and row['path'] == '$.edits[0].op'
               for row in diagnostic['constraints'])
    assert fact['fields']['key']['value'] == 'missing_key'


@pytest.mark.parametrize('bad_edits,expected_constraint', [
    (None, 'schema.type'),
    ([], 'decision_requires_nonempty_edits'),
])
def test_multidocument_top_level_patch_failure_has_machine_diagnostic(
        bad_edits, expected_constraint):
    candidate, version, raw, _, context, fact, key = _broken()
    malformed = _patch(context, fact, key)
    malformed['edits'] = bad_edits
    before = deepcopy(candidate)

    with pytest.raises(ValueError, match='binding') as rejected:
        apply_multidocument_repair_patch(candidate, malformed, context, version, raw)
    diagnostic = rejected.value.diagnostic
    assert diagnostic['schema_version'] == 'sylph-tr.layer1-multidocument-patch-diagnostic/1.0'
    assert diagnostic['code'] == 'layer1.multidocument_repair.binding'
    assert diagnostic['edit_index'] is None
    assert diagnostic['path'] == '/edits'
    assert diagnostic['current_value'] is None
    assert diagnostic['attempted_value'] == bad_edits
    assert diagnostic['allowed_reference_paths'] == context['allowed']['reference_paths']
    assert any((row.get('code') if isinstance(row, dict) else row) ==
               expected_constraint for row in diagnostic['constraints'])
    assert candidate == before


@pytest.mark.parametrize('failure,path', [
    ('not_an_object', '$'),
    ('stale_context', '/context_sha256'),
    ('wrong_version', '/schema_version'),
    ('unexpected_field', '/unexpected'),
    ('missing_reason', '/reason'),
])
def test_multidocument_patch_binding_failure_has_machine_diagnostic(failure, path):
    candidate, version, raw, _, context, fact, key = _broken()
    malformed = _patch(context, fact, key)
    if failure == 'not_an_object':
        malformed = []
    elif failure == 'stale_context':
        malformed['context_sha256'] = 'f' * 64
    elif failure == 'wrong_version':
        malformed['schema_version'] = 'unknown'
    elif failure == 'unexpected_field':
        malformed['unexpected'] = True
    else:
        del malformed['reason']

    with pytest.raises(ValueError, match='binding') as rejected:
        apply_multidocument_repair_patch(candidate, malformed, context, version, raw)
    diagnostic = rejected.value.diagnostic
    assert diagnostic['code'] == 'layer1.multidocument_repair.binding'
    assert diagnostic['edit_index'] is None
    assert diagnostic['path'] == path
    assert diagnostic['constraints']
    assert diagnostic['allowed_reference_paths'] == context['allowed']['reference_paths']


def test_multidocument_malformed_edit_path_is_reported_without_type_error():
    candidate, version, raw, _, context, fact, key = _broken()
    malformed = _patch(context, fact, key)
    malformed['edits'][0]['path'] = None

    with pytest.raises(ValueError, match='schema') as rejected:
        apply_multidocument_repair_patch(candidate, malformed, context, version, raw)
    diagnostic = rejected.value.diagnostic
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == '/edits/0/path'
    assert diagnostic['current_value'] is None
    assert any(row['code'] == 'schema.type'
               and row['path'] == '$.edits[0].path'
               for row in diagnostic['constraints'])


def test_multidocument_non_object_edit_reports_its_index():
    candidate, version, raw, _, context, fact, key = _broken()
    malformed = _patch(context, fact, key)
    malformed['edits'] = [None]

    with pytest.raises(ValueError, match='schema') as rejected:
        apply_multidocument_repair_patch(candidate, malformed, context, version, raw)
    diagnostic = rejected.value.diagnostic
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == '/edits/0'
    assert diagnostic['attempted_value'] is None
    assert diagnostic['current_value'] is None
    assert any(row['code'] == 'schema.type'
               and row['path'] == '$.edits[0]'
               for row in diagnostic['constraints'])


def test_multidocument_repair_rejects_stale_source_parent_and_patch():
    candidate, version, raw, _, context, fact, key = _broken()
    patch = _patch(context, fact, key)
    changed = append_source_document(version, document_id='choice_1',
        source_kind='modeling_choice', text='Use a new session name.',
        parent_candidate_sha256=canonical_sha256(candidate))
    for source, response, parent, submitted in (
            (changed, raw, candidate, patch),
            (version, {'choices': []}, candidate, patch),
            (version, raw, {**candidate, 'sections': {}}, patch),
            (version, raw, candidate, {**patch, 'context_sha256': 'f' * 64})):
        with pytest.raises(ValueError, match='binding'):
            apply_multidocument_repair_patch(parent, submitted, context, source, response)


def test_multidocument_array_repair_cannot_drop_existing_valid_inputs():
    candidate, version = _case()
    fact = candidate['structure']['modules']['cryptography']['facts'][0]
    first_valid = fact['fields']['inputs']['value'][0]
    fact['fields']['inputs']['value'][1] = 'missing_input'
    raw = {'choices': [{'message': {'content': 'frozen'}}]}
    inspection = inspect_multidocument_candidate(candidate, version)
    context = build_multidocument_repair_context(candidate, version, raw, inspection,
        round_index=1, parent_attempt_sha256='a' * 64)
    assert context['allowed']['reference_paths'] == [
        '/structure/modules/cryptography/facts/0/fields/inputs']
    replacement = next(row['id'] for row in candidate['structure']['objects']
                       if row['kind'] == 'data')
    dropping = _patch(context, fact, [replacement, replacement])
    with pytest.raises(ValueError, match='preservation'):
        apply_multidocument_repair_patch(candidate, dropping, context, version, raw)
    valid, _ = apply_multidocument_repair_patch(candidate,
        _patch(context, fact, [first_valid, replacement]), context, version, raw)
    assert valid['structure']['modules']['cryptography']['facts'][0]['fields']['inputs']['value'][0] == first_valid


def test_multidocument_repair_separates_top_level_binding_and_edit_schema_errors():
    candidate, version, raw, _, context, fact, key = _broken()
    malformed = _patch(context, fact, key)
    malformed['decision'] = []
    with pytest.raises(ValueError, match='binding'):
        apply_multidocument_repair_patch(candidate, malformed, context, version, raw)
    malformed = _patch(context, fact, key)
    malformed['edits'][0]['source_segment_ids'] = [None]
    with pytest.raises(ValueError, match='schema') as invalid_citation:
        apply_multidocument_repair_patch(candidate, malformed, context, version, raw)
    assert invalid_citation.value.diagnostic['edit_index'] == 0
    assert any(row['path'] == '$.edits[0].source_segment_ids[0]'
               for row in invalid_citation.value.diagnostic['constraints'])


def test_multidocument_wrong_kind_candidate_can_select_declared_key():
    candidate, version = _case()
    fact = candidate['structure']['modules']['cryptography']['facts'][0]
    data = next(row['id'] for row in candidate['structure']['objects'] if row['kind'] == 'data')
    key = next(row['id'] for row in candidate['structure']['objects'] if row['kind'] == 'key')
    fact['fields']['key']['value'] = data
    raw = {'choices': [{'message': {'content': 'frozen'}}]}
    inspection = inspect_multidocument_candidate(candidate, version)
    assert inspection['diagnostics'][0]['code'] == 'reference.kind'
    context = build_multidocument_repair_context(candidate, version, raw, inspection,
        round_index=1, parent_attempt_sha256='a' * 64)
    revised, receipt = apply_multidocument_repair_patch(candidate,
        _patch(context, fact, key), context, version, raw)
    assert revised['structure']['modules']['cryptography']['facts'][0]['fields']['key']['value'] == key
    assert receipt['candidate_status'] == 'structurally_valid'


@pytest.mark.parametrize('endpoint', ['from_id', 'to_id'])
def test_multidocument_wrong_relation_endpoint_keeps_typed_source_diagnostic(endpoint):
    candidate, version = _case()
    relation = candidate['structure']['relations'][0]
    role = next(row for row in candidate['structure']['objects']
                if row['kind'] == 'role')
    relation[endpoint] = role['id']

    report = inspect_multidocument_candidate(candidate, version)
    diagnostic = next(row for row in report['diagnostics']
                      if row['code'] == 'relation.endpoint_kind')
    assert diagnostic['path'] == f'/structure/relations/0/{endpoint}'
    assert diagnostic['relation_id'] == relation['id']
    assert diagnostic['actual'] == role['id']
    assert diagnostic['actual_kind'] == 'role'
    assert diagnostic['expected_kinds'] == ['fact']
    assert diagnostic['source_segment_ids'] == relation['source']['citation_ids']
    assert diagnostic['source_positions']
    assert diagnostic['repairable'] is False
    assert report['allowed']['reference_paths'] == []


def test_multidocument_wrong_kind_with_no_document_local_key_needs_review():
    candidate, version = _case()
    fact = candidate['structure']['modules']['cryptography']['facts'][0]
    wrong = next(row for row in candidate['structure']['objects']
                 if row['id'] == 'data_otp')
    key = next(row for row in candidate['structure']['objects']
               if row['id'] == 'key_shared_secret')
    assert set(wrong['source']['citation_ids']) & set(fact['source']['citation_ids'])
    key['source']['citation_ids'] = ['original__source_0001']
    fact['fields']['key']['value'] = wrong['id']
    inspection = inspect_multidocument_candidate(candidate, version)
    path = '/structure/modules/cryptography/facts/0/fields/key'
    diagnostic = next(row for row in inspection['diagnostics'] if row['path'] == path)
    assert diagnostic['code'] == 'reference.kind'
    assert diagnostic['repairable'] is False
    assert diagnostic['resolution'] == 'information_needed'
    assert diagnostic['source_support']['wrong_kind_object_id'] == wrong['id']
    assert diagnostic['source_support']['same_citation_eligible_object_ids'] == []
    assert diagnostic['source_support']['document_id'] == 'original'
    assert path not in inspection['allowed']['reference_paths']


def test_multidocument_no_declared_object_of_required_kind_has_no_auto_action():
    candidate, version = _case()
    fact = candidate['structure']['modules']['cryptography']['facts'][0]
    for row in candidate['structure']['objects']:
        if row['kind'] == 'key':
            row['kind'] = 'data'
    fact['fields']['key']['value'] = 'missing_key'
    inspection = inspect_multidocument_candidate(candidate, version)
    path = '/structure/modules/cryptography/facts/0/fields/key'
    diagnostic = next(row for row in inspection['diagnostics'] if row['path'] == path)
    assert diagnostic['repairable'] is False
    assert diagnostic['resolution'] == 'information_needed'
    assert path not in inspection['allowed']['reference_paths']


def test_multidocument_coverage_gap_names_statement_and_document_source():
    candidate, version = _case()
    statement = candidate['structure']['statements'][0]
    statement['fact_ids'] = []
    inspection = inspect_multidocument_candidate(candidate, version)
    gap = next(row for row in inspection['diagnostics']
               if row['code'] == 'coverage.mapped_without_fact')
    assert gap['path'] == '/structure/statements/0/fact_ids'
    assert gap['statement_id'] == statement['id']
    assert gap['actual'] == []
    assert gap['document_id'] == statement['source']['document_id']
    assert gap['source_segment_ids'] == statement['source']['citation_ids']
    assert gap['source_positions'][0]['document_id'] == statement['source']['document_id']
    assert gap['repairable'] is False
    assert gap['resolution'] == 'manual_revision'
    assert inspection['allowed']['reference_paths'] == []


def test_multidocument_object_scope_conflict_keeps_document_evidence():
    candidate, version = _case()
    obj = candidate['structure']['objects'][0]
    obj['scope']['value'] = 'missing_scope'
    inspection = inspect_multidocument_candidate(candidate, version)
    conflict = next(row for row in inspection['diagnostics']
                    if row['code'] == 'reference.missing'
                    and row['path'] == '/structure/objects/0/scope')
    assert conflict['object_id'] == obj['id']
    assert conflict['document_id'] == obj['source']['document_id']
    assert conflict['source_segment_ids'] == obj['source']['citation_ids']
    assert conflict['source_positions'][0]['document_id'] == obj['source']['document_id']
    assert conflict['repairable'] is False


def test_multidocument_relation_endpoint_conflict_keeps_document_evidence():
    candidate, version = _case()
    relation = candidate['structure']['relations'][0]
    relation['from_id'] = 'missing_endpoint'
    inspection = inspect_multidocument_candidate(candidate, version)
    conflict = next(row for row in inspection['diagnostics']
                    if row['path'] == '/structure/relations/0/from_id')
    assert conflict['relation_id'] == relation['id']
    assert conflict['document_id'] == relation['source']['document_id']
    assert conflict['source_segment_ids'] == relation['source']['citation_ids']
    assert conflict['source_positions'][0]['document_id'] == relation['source']['document_id']
    assert conflict['repairable'] is False
