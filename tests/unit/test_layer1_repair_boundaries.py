"""Regression counterexamples from the 2026-09-25 backend audit.

Fixtures carry simulated source review, never a real semantic approval.
"""
from copy import deepcopy

import pytest

from integration.test_layer1_registry_runtime import valid_case
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_source_repair import (
    apply_repair_patch, build_repair_context, inspect_candidate,
)
from sylph_tr.requirements.layer1_checks import check_structure


def repair_case(value):
    request, candidate = valid_case()
    operation = candidate['structure']['modules']['cryptography']['facts'][0]
    correct = deepcopy(operation['fields']['key'])
    operation['fields']['key'] = deepcopy(value)
    return request, candidate, operation, correct


def replace_key(request, candidate, operation, value):
    raw = {'test_fixture': True}
    inspection = inspect_candidate(candidate, source_text=request['natural_language'])
    context = build_repair_context(request, raw, candidate, inspection, round_index=1)
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
             'context_sha256': context['context_sha256'], 'decision': 'patch',
             'reason': 'Correct a key reference', 'edits': [{
                 'op': 'replace_cell',
                 'path': '/structure/modules/cryptography/facts/0/fields/key',
                 'value': value, 'source_segment_ids': operation['source']['citation_ids'],
                 'reason': 'Restore the declared key'}]}
    return apply_repair_patch(candidate, patch, context,
                              source_text=request['natural_language'], original_response=raw)


@pytest.mark.parametrize('status', ['not_stated', 'not_applicable', 'ambiguous', 'unsupported'])
def test_reference_repair_cannot_erase_specified_content(status):
    request, candidate, op, _ = repair_case({'status': 'specified', 'value': 'missing_key', 'question': ''})
    parent = deepcopy(candidate)
    with pytest.raises(ValueError, match='preservation'):
        replace_key(request, candidate, op, {'status': status, 'value': None, 'question': 'Unknown'})
    assert candidate == parent


def test_wrong_kind_reference_patch_reports_exact_edit_and_legal_key_objects():
    from sylph_tr.requirements.layer1_source_repair import RepairPatchError

    request, candidate, op, _ = repair_case({'status': 'specified', 'value': 'missing_key', 'question': ''})
    wrong = next(o['id'] for o in candidate['structure']['objects'] if o['kind'] == 'data')
    with pytest.raises(RepairPatchError) as failure:
        replace_key(request, candidate, op, {'status': 'specified', 'value': wrong, 'question': ''})
    diagnostic = failure.value.diagnostic
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == '/structure/modules/cryptography/facts/0/fields/key'
    assert diagnostic['current_value']['value'] == 'missing_key'
    assert diagnostic['attempted_value']['value'] == wrong
    assert diagnostic['expected_kind'] == 'key'
    assert {row['kind'] for row in diagnostic['related_objects']} == {'key'}
    assert any(row['code'] == 'reference.kind' for row in diagnostic['constraints'])


def test_wrong_kind_reference_inside_list_has_bounded_diagnostic():
    request, candidate = valid_case()
    operation = candidate['structure']['modules']['cryptography']['facts'][0]
    operation['fields']['inputs']['value'].append(operation['id'])
    inspected = inspect_candidate(candidate, source_text=request['natural_language'])
    path = '/structure/modules/cryptography/facts/0/fields/inputs'
    diagnostic = next(row for row in inspected['diagnostics']
                      if row['code'] == 'reference.kind' and row['path'] == path)
    assert diagnostic['actual'] == operation['fields']['inputs']['value']
    assert diagnostic['invalid_reference_id'] == operation['id']
    assert diagnostic['source_positions']
    assert diagnostic['related_objects']


def test_two_invalid_list_members_keep_separate_reference_diagnostics():
    request, candidate = valid_case()
    operation = candidate['structure']['modules']['cryptography']['facts'][0]
    operation['fields']['inputs']['value'].extend(['missing_input_a', 'missing_input_b'])
    inspected = inspect_candidate(candidate, source_text=request['natural_language'])
    assert {row['invalid_reference_id'] for row in inspected['diagnostics']
            if row['code'] == 'reference.missing' and row['path'].endswith('/fields/inputs')} == {
                'missing_input_a', 'missing_input_b'}


def test_two_bad_list_references_require_atomic_cell_repair():
    request, candidate = valid_case()
    operation = candidate['structure']['modules']['cryptography']['facts'][0]
    path = '/structure/modules/cryptography/facts/0/fields/inputs'
    operation['fields']['inputs']['value'].extend(['missing_input_a', 'missing_input_b'])
    raw = {'test_fixture': True}
    first_inspection = inspect_candidate(candidate, source_text=request['natural_language'])
    context = build_repair_context(request, raw, candidate, first_inspection,
        round_index=1, allow_working_candidate=True)

    def patch(context, values):
        return {'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Fix one diagnosed input reference', 'edits': [{
                'op': 'replace_cell', 'path': path,
                'value': {'status': 'specified', 'value': values, 'question': ''},
                'source_segment_ids': operation['source']['citation_ids'],
                'reason': 'Keep the valid inputs and replace one invalid ID'}]}

    preserved = operation['fields']['inputs']['value'][:2]
    parent = deepcopy(candidate)
    with pytest.raises(ValueError, match='reference is absent'):
        apply_repair_patch(candidate,
            patch(context, preserved + ['data_otp', 'missing_input_b']),
            context, source_text=request['natural_language'], original_response=raw)
    assert candidate == parent
    repaired, receipt = apply_repair_patch(candidate,
        patch(context, preserved + ['data_otp', 'data_otp']),
        context, source_text=request['natural_language'], original_response=raw)
    assert receipt['candidate_status'] == 'structurally_valid'
    assert repaired['structure']['modules']['cryptography']['facts'][0][
        'fields']['inputs']['value'][:2] == preserved


def test_list_reference_repair_preserves_other_valid_inputs():
    request, candidate = valid_case()
    operation = candidate['structure']['modules']['cryptography']['facts'][0]
    path = '/structure/modules/cryptography/facts/0/fields/inputs'
    old_values = list(operation['fields']['inputs']['value'])
    operation['fields']['inputs']['value'][1] = 'missing_input'
    raw = {'test_fixture': True}
    inspection = inspect_candidate(candidate, source_text=request['natural_language'])
    context = build_repair_context(request, raw, candidate, inspection, round_index=1)

    def patch(values):
        return {'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
            'context_sha256': context['context_sha256'], 'decision': 'patch',
            'reason': 'Replace the unresolved input reference', 'edits': [{
                'op': 'replace_cell', 'path': path,
                'value': {'status': 'specified', 'value': values, 'question': ''},
                'source_segment_ids': operation['source']['citation_ids'],
                'reason': 'Keep every already valid input'}]}

    with pytest.raises(ValueError, match='preservation'):
        apply_repair_patch(candidate, patch([old_values[1]]), context,
            source_text=request['natural_language'], original_response=raw)
    repaired, _ = apply_repair_patch(candidate, patch(old_values), context,
        source_text=request['natural_language'], original_response=raw)
    assert repaired['structure']['modules']['cryptography']['facts'][0][
        'fields']['inputs']['value'] == old_values


def test_unauthorized_single_section_edit_reports_bound_path_and_values():
    request, candidate = valid_case()
    raw = {'test_fixture': True}
    inspection = inspect_candidate(candidate, source_text=request['natural_language'])
    context = build_repair_context(request, raw, candidate, inspection, round_index=1)
    current = candidate['sections']['participants']['citation_ids']
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.1',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Try a section edit without host authorization',
        'edits': [{'op': 'replace_section_citations',
            'path': '/sections/participants/citation_ids',
            'value': list(current), 'source_segment_ids': list(current),
            'reason': 'Fixture unauthorized edit'}]}

    with pytest.raises(ValueError, match='outside diagnosed path') as caught:
        apply_repair_patch(candidate, patch, context,
            source_text=request['natural_language'], original_response=raw)

    diagnostic = caught.value.diagnostic
    assert diagnostic['schema_version'] == 'sylph-tr.layer1-patch-boundary-diagnostic/1.0'
    assert diagnostic['edit_index'] == 0
    assert diagnostic['path'] == '/sections/participants/citation_ids'
    assert diagnostic['current_value'] == current
    assert diagnostic['attempted_value'] == current
    assert diagnostic['parent_candidate_sha256'] == canonical_sha256(candidate)
    assert diagnostic['patch_sha256'] == canonical_sha256(patch)
    assert diagnostic['constraints'][0]['code'] == 'layer1.repair.scope'


def test_wrong_kind_data_referent_without_source_local_key_needs_review():
    request, candidate = valid_case()
    fact = candidate['structure']['modules']['cryptography']['facts'][0]
    data = next(row for row in candidate['structure']['objects']
                if row['id'] == 'data_time_step_x')
    fact['source'] = deepcopy(data['source'])
    fact['fields']['key']['value'] = data['id']
    inspected = inspect_candidate(candidate, source_text=request['natural_language'])
    path = '/structure/modules/cryptography/facts/0/fields/key'
    diagnostic = next(row for row in inspected['diagnostics'] if row['path'] == path)
    assert diagnostic['code'] == 'reference.kind'
    assert diagnostic['repairable'] is False
    assert diagnostic['resolution'] == 'information_needed'
    assert diagnostic['source_support']['wrong_kind_object_id'] == data['id']
    assert diagnostic['source_support']['same_citation_eligible_object_ids'] == []
    assert path not in inspected['allowed']['cell_paths']


def test_wrong_kind_data_referent_with_source_local_key_stays_repairable():
    request, candidate = valid_case()
    fact = candidate['structure']['modules']['cryptography']['facts'][0]
    data = next(row for row in candidate['structure']['objects']
                if row['id'] == 'data_otp')
    fact['fields']['key']['value'] = data['id']
    inspected = inspect_candidate(candidate, source_text=request['natural_language'])
    path = '/structure/modules/cryptography/facts/0/fields/key'
    diagnostic = next(row for row in inspected['diagnostics'] if row['path'] == path)
    assert diagnostic['repairable'] is True
    assert path in inspected['allowed']['cell_paths']


def test_partial_repair_rejection_reports_remaining_error_without_mutating_parent():
    request, candidate, operation, correct = repair_case(
        {'status': 'specified', 'value': 'missing_key', 'question': ''})
    operation['fields']['inputs'] = {
        'status': 'specified', 'value': ['missing_input'], 'question': ''}
    parent = deepcopy(candidate)
    with pytest.raises(ValueError, match='layer1.repair.transaction') as failure:
        replace_key(request, candidate, operation, correct)
    diagnostic = failure.value.diagnostic
    assert diagnostic['schema_version'] == 'sylph-tr.layer1-repair-outcome-diagnostic/1.0'
    assert diagnostic['code'] == 'layer1.repair.transaction'
    assert diagnostic['stage'] == 'postcheck'
    assert '/structure/modules/cryptography/facts/0/fields/inputs' in diagnostic['remaining_paths']
    assert diagnostic['candidate_changed'] is True
    assert candidate == parent


def test_late_source_validation_failure_has_bound_diagnostic(monkeypatch):
    from sylph_tr.requirements import layer1_extraction, layer1_source_repair

    request, candidate, operation, correct = repair_case(
        {'status': 'specified', 'value': 'missing_key', 'question': ''})
    parent = deepcopy(candidate)
    # Simulate a source compiler rule that the earlier screening path missed.
    monkeypatch.setattr(layer1_source_repair, '_source_compilation_diagnostics',
                        lambda proposal, source_text: [])
    monkeypatch.setattr(layer1_extraction, 'compile_anchored_extraction',
                        lambda proposal, source_text: (_ for _ in ()).throw(
                            ValueError('layer1.logic: cited alternative is not in the source')))
    with pytest.raises(ValueError, match='layer1.repair.transaction') as failure:
        replace_key(request, candidate, operation, correct)
    diagnostic = failure.value.diagnostic
    assert diagnostic['stage'] == 'source_validation'
    assert diagnostic['schema_version'] == 'sylph-tr.layer1-repair-outcome-diagnostic/1.1'
    assert diagnostic['source_segment_ids'] == []
    assert diagnostic['source_positions'] == []
    assert diagnostic['parent_candidate_sha256']
    assert diagnostic['patch_sha256']
    assert diagnostic['proposed_candidate_sha256']
    assert diagnostic['edit_index'] is None
    assert diagnostic['constraints'] == [{
        'code': 'source.compilation_failed', 'path': '$',
        'message': 'layer1.logic: cited alternative is not in the source'}]
    assert candidate == parent


def test_late_source_validation_uses_compiler_path_when_available():
    from sylph_tr.requirements.layer1_source_repair import RepairOutcomeError, inspect_candidate
    from sylph_tr.requirements.layer1_extraction import source_catalog
    from sylph_tr.runtime.api.runtime_clarification import _unscoped_source_validation_failure

    request, candidate, operation, _ = repair_case(
        {'status': 'specified', 'value': 'missing_key', 'question': ''})
    inspection = inspect_candidate(candidate, source_text=request['natural_language'])
    path = '/structure/modules/cryptography/facts/0/fields/key'
    catalog = {row['id']: row for row in source_catalog(
        request['natural_language'], granularity='sentence')['segments']}
    positions = [{'start': catalog[identity]['start'],
                  'end': catalog[identity]['end'],
                  'quote': catalog[identity]['text']}
                 for identity in operation['source']['citation_ids']]
    error = ValueError('compiler found an unsupported key source')
    error.diagnostic = {'code': 'source.key_origin',
                        'path': '/modules/cryptography/facts/0/fields/key',
                        'actual': operation['fields']['key']['value'],
                        'document_id': 'original', 'source_positions': positions}
    failure = RepairOutcomeError('layer1.repair.transaction: source validation failed',
        stage='source_validation', parent=candidate, candidate=candidate,
        patch={'edits': []}, before=inspection, after=inspection,
        compiler_error=error)
    assert failure.diagnostic['path'] == path
    assert failure.diagnostic['schema_version'] == (
        'sylph-tr.layer1-repair-outcome-diagnostic/1.1')
    assert failure.diagnostic['current_value'] == operation['fields']['key']['value']
    assert failure.diagnostic['source_segment_ids'] == operation['source']['citation_ids']
    assert failure.diagnostic['source_positions'] == positions
    assert failure.diagnostic['document_id'] == 'original'
    assert failure.diagnostic['constraints'][0]['path'] == path
    assert not _unscoped_source_validation_failure(inspection, failure.diagnostic)


@pytest.mark.parametrize('bad', [None, [], 'literal', 1, {},
    {'status': [], 'value': 'key_shared_secret', 'question': ''},
    {'status': 'specified', 'value': {}, 'question': ''}])
def test_malformed_cell_can_be_repaired_without_requiring_a_valid_graph(bad):
    request, candidate, op, correct = repair_case(bad)
    parent = deepcopy(candidate)
    revised, receipt = replace_key(request, candidate, op, correct)
    assert revised['structure']['modules']['cryptography']['facts'][0]['fields']['key'] == correct
    assert receipt['schema_passed'] and not receipt['structural_conflicts']
    assert candidate == parent


def test_missing_declared_cell_can_be_restored():
    request, candidate, op, correct = repair_case(None)
    del op['fields']['key']
    revised, receipt = replace_key(request, candidate, op, correct)
    assert revised['structure']['modules']['cryptography']['facts'][0]['fields']['key'] == correct
    assert receipt['schema_passed']


def test_list_element_diagnostic_preserves_precise_path_and_authorizes_only_its_cell():
    request, candidate = valid_case()
    candidate['structure']['modules']['cryptography']['facts'][0]['fields']['inputs'] = {
        'status': 'specified', 'value': ['not an ID'], 'question': ''}
    inspection = inspect_candidate(candidate, source_text=request['natural_language'])
    path = '/structure/modules/cryptography/facts/0/fields/inputs'
    assert not inspection['nonlocal_error_paths']
    assert inspection['allowed']['cell_paths'] == [path]
    assert any(d.get('original_path', '').endswith('.inputs.value[0]')
               for d in inspection['diagnostics'])


def test_text_length_limit_is_enforced_at_candidate_entry():
    request, candidate = valid_case()
    cell = candidate['structure']['modules']['cryptography']['facts'][0]['fields']['composition']
    cell.update(status='specified', value='x' * 3001, question='')
    inspection = inspect_candidate(candidate, source_text=request['natural_language'])
    assert not inspection['schema_passed']
    assert any(d['code'] == 'schema.max_length' for d in inspection['diagnostics'])


@pytest.mark.parametrize('bad_question', [None, [], {}, 7])
def test_malformed_section_question_is_diagnosed_without_checker_exception(bad_question):
    request, candidate = valid_case()
    candidate['sections']['participants']['question'] = bad_question
    inspection = inspect_candidate(candidate, source_text=request['natural_language'])
    path = '/sections/participants/question'
    assert inspection['schema_passed'] is False
    assert path in inspection['allowed']['section_question_paths']
    assert any(row['code'] == 'schema.type' and row['path'] == path
               for row in inspection['diagnostics'])


@pytest.mark.parametrize('kind,invalid_kind', [('before', 'role'), ('verifies', 'key')])
def test_relation_rejects_an_invalid_subject_type(kind, invalid_kind):
    _, candidate = valid_case()
    relation = candidate['structure']['relations'][0]
    relation['kind'] = kind
    relation['from_id'] = next(o['id'] for o in candidate['structure']['objects'] if o['kind'] == invalid_kind)
    result = check_structure(candidate['structure'])
    assert not result['consistent']
    assert any(d['code'] == 'relation.endpoint_kind' and relation['id'] in d['fact_ids']
               for d in result['diagnostics'])


def test_legacy_role_verifies_data_is_a_source_relation_not_an_action_binding():
    _, candidate = valid_case()
    relation = candidate['structure']['relations'][0]
    relation.update(kind='verifies',
        from_id=next(o['id'] for o in candidate['structure']['objects'] if o['kind'] == 'role'),
        to_id=next(o['id'] for o in candidate['structure']['objects'] if o['kind'] == 'data'))
    report = check_structure(candidate['structure'])
    assert not any(d['status'] == 'conflict' for d in report['diagnostics'])
    assert any(d['code'] == 'relation.requires_review' and relation['id'] in d['fact_ids']
               for d in report['diagnostics'])


def test_network_key_can_move_to_interaction_without_delete_authority():
    request, candidate = valid_case()
    fact = next(f for f in candidate['structure']['modules']['initial_trust']['facts'] if f['kind'] == 'key')
    fact['fields']['acquisition']['value'] = 'network'
    source = request['natural_language']; raw = {'test_fixture': True}
    inspected = inspect_candidate(candidate, source_text=source)
    assert any(d['code'] == 'module.network_key' for d in inspected['diagnostics'])
    assert inspected['nonlocal_error_paths'] == []
    assert inspected['allowed']['move_fact_ids'] == [fact['id']]
    assert fact['id'] not in inspected['allowed']['remove_fact_ids']
    context = build_repair_context(request, raw, candidate, inspected, round_index=1)
    graph = context['dependency_graph']
    inbound = sorted({e['owner'] for e in graph['edges'] if e['target'] == fact['id']
                      and e['kind'] in {'reference', 'endpoint', 'maps'}})
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch', 'reason': 'Move network declaration',
        'edits': [{'op': 'move_fact', 'fact_id': fact['id'], 'to_module': 'interaction', 'to_bucket': 'facts',
                   'affected_reference_ids': inbound, 'source_segment_ids': fact['source']['citation_ids'],
                   'reason': 'Keep its declared network acquisition outside initial trust'}]}
    revised, receipt = apply_repair_patch(candidate, patch, context, source_text=source, original_response=raw)
    assert any(f['id'] == fact['id'] for f in revised['structure']['modules']['interaction']['facts'])
    assert not any(f['id'] == fact['id'] for f in revised['structure']['modules']['initial_trust']['facts'])
    assert not receipt['structural_conflicts']


def test_rejected_patch_exposes_the_edit_and_failed_field_constraint():
    request, candidate, op, _ = repair_case({'status': 'specified', 'value': 'missing_key', 'question': ''})
    with pytest.raises(ValueError) as caught:
        replace_key(request, candidate, op, {'status': 'specified', 'value': [], 'question': ''})
    error = getattr(caught.value, 'diagnostic', {})
    assert error.get('edit_index') == 0
    assert error.get('path') == '/structure/modules/cryptography/facts/0/fields/key'
    assert error.get('constraints')
    assert error.get('current_value') == {'status': 'specified', 'value': 'missing_key', 'question': ''}
    assert error.get('attempted_value') == {'status': 'specified', 'value': [], 'question': ''}
    assert any(o['id'] == 'key_shared_secret' for o in error.get('related_objects', []))


def test_compile_failure_is_a_machine_readable_diagnostic():
    from unittest.mock import patch
    from sylph_tr.runtime.api.runtime_clarification import _accept_v23_candidate

    request, candidate = valid_case()
    with patch('sylph_tr.runtime.api.runtime_clarification.compile_anchored_extraction',
               side_effect=ValueError('extraction.citation.reference: source_missing')):
        inspection, _, _, draft = _accept_v23_candidate(request, candidate)
    assert draft is None
    diagnostic = next(row for row in inspection['diagnostics']
                      if row['code'] == 'extraction.citation.reference')
    assert diagnostic['path'] == '$.citations'
    assert diagnostic['source_positions'] == []
    assert not diagnostic['repairable']


def nine_reference_case():
    from sylph_tr.requirements.layer1_schema import FIELDS, REFERENCE_KINDS, ARRAY_FIELDS
    request, candidate = valid_case(); edits = []
    for module, buckets in candidate['structure']['modules'].items():
        for bucket, facts in buckets.items():
            for index, fact in enumerate(facts):
                for name, cell in fact['fields'].items():
                    desc = FIELDS[fact['kind']][name]
                    if desc in REFERENCE_KINDS and desc not in ARRAY_FIELDS and cell['status'] == 'specified' and len(edits) < 9:
                        edits.append({'op': 'replace_cell',
                            'path': f'/structure/modules/{module}/{bucket}/{index}/fields/{name}',
                            'value': deepcopy(cell), 'source_segment_ids': fact['source']['citation_ids'],
                            'reason': 'Restore fixture reference'})
                        cell['value'] = 'missing_' + str(len(edits))
    assert len(edits) == 9
    return request, candidate, edits


def test_nine_reference_errors_can_be_repaired_in_two_bounded_working_steps():
    request, candidate, edits = nine_reference_case()
    source = request['natural_language']; raw = {'test_fixture': True}
    for n, batch in enumerate((edits[:8], edits[8:]), 1):
        before = inspect_candidate(candidate, source_text=source)
        context = build_repair_context(request, raw, candidate, before, round_index=n, allow_working_candidate=True)
        patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
                 'context_sha256': context['context_sha256'], 'decision': 'patch',
                 'reason': 'Repair one dependency batch', 'edits': batch}
        candidate, receipt = apply_repair_patch(candidate, patch, context, source_text=source, original_response=raw)
        if n == 1:
            assert receipt['candidate_status'] == 'working_candidate'
            assert receipt['structural_conflicts']
        else:
            assert receipt['candidate_status'] == 'structurally_valid'
            assert not receipt['structural_conflicts']


def test_staged_repair_cannot_introduce_a_new_error_elsewhere():
    request, candidate, op, _ = repair_case({'status': 'specified', 'value': 'missing_key', 'question': ''})
    source = request['natural_language']; raw = {'test_fixture': True}
    inspected = inspect_candidate(candidate, source_text=source)
    context = build_repair_context(request, raw, candidate, inspected, round_index=1, allow_working_candidate=True)
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.0', 'context_sha256': context['context_sha256'],
        'decision': 'patch', 'reason': 'Attempt another missing reference', 'edits': [{
            'op': 'replace_cell', 'path': '/structure/modules/cryptography/facts/0/fields/key',
            'value': {'status': 'specified', 'value': 'another_missing_key', 'question': ''},
            'source_segment_ids': op['source']['citation_ids'], 'reason': 'Invalid fixture patch'}]}
    with pytest.raises(ValueError, match='type|transaction'):
        apply_repair_patch(candidate, patch, context, source_text=source, original_response=raw)
