"""Object and relation suspicions are reviewed separately from deterministic errors."""
from copy import deepcopy

import pytest

from integration.test_layer1_registry_runtime import valid_case
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.source_agreement import (
    build_source_agreement_request, validate_source_agreement_response,
)
from sylph_tr.requirements.source_review import create_review, transition_review, validate_review
from sylph_tr.requirements.layer1_source_repair import (
    inspect_candidate, build_repair_context, apply_repair_patch,
)


def entity_case(kind='object', field='name'):
    request, candidate = valid_case()
    source = request['natural_language']
    query = build_source_agreement_request(candidate, source, revision='3.0')
    probe = next(p for p in query['entity_probes'] if p['kind'] == kind)
    finding = {'entity_id': probe['id'], 'entity_kind': kind,
        'path': probe['path_prefix'] + '/' + field, 'verdict': 'contradicted',
        'source_segment_ids': probe['source_segment_ids'],
        'candidate_interpretation': 'Fixture wrong field value',
        'source_interpretation': 'Fixture corrected field value',
        'reason': 'Test-only reviewer evidence'}
    response = {'schema_version': 'sylph-tr.layer1-source-agreement/3.0',
        'request_sha256': query['request_sha256'],
        'reviewed_fact_ids': [p['fact_id'] for p in query['probes']], 'findings': [],
        'reviewed_source_segment_ids': [p['id'] for p in query['source_probes']],
        'coverage_findings': [], 'reviewed_entity_ids': [p['id'] for p in query['entity_probes']],
        'entity_findings': [finding]}
    return request, candidate, query, probe, finding, response


def test_v3_source_screen_includes_unresolved_fact_fields():
    request, candidate = valid_case()
    expected = next((fact['id'], name) for module in candidate['structure']['modules'].values()
        for bucket in module.values() for fact in bucket
        for name, cell in fact['fields'].items() if cell['status'] != 'specified')
    query = build_source_agreement_request(candidate, request['natural_language'], revision='3.0')
    assert expected[1] in next(probe['fields'] for probe in query['probes']
                               if probe['fact_id'] == expected[0])


def test_v3_agreement_requires_complete_entity_coverage_and_correct_source():
    request, candidate, query, probe, finding, response = entity_case()
    assert {'object', 'relation', 'statement'} <= {p['kind'] for p in query['entity_probes']}
    agreement = validate_source_agreement_response(query, response)
    assert agreement['entity_findings'] == [finding]
    missing = deepcopy(response); missing['reviewed_entity_ids'].remove(probe['id'])
    with pytest.raises(ValueError, match='coverage'):
        validate_source_agreement_response(query, missing)
    wrong = deepcopy(response); wrong['entity_findings'][0]['source_segment_ids'] = ['source_nonexistent']
    with pytest.raises(ValueError, match='source'):
        validate_source_agreement_response(query, wrong)


def test_entity_suspicion_grants_no_edit_until_reviewed_and_remains_unapproved():
    request, candidate, query, probe, finding, response = entity_case()
    source = request['natural_language']
    agreement = validate_source_agreement_response(query, response)
    pending = create_review(candidate, source, agreement)
    inspected = inspect_candidate(candidate, source_text=source, source_agreement=agreement)
    assert finding['path'] not in inspected['allowed']['entity_paths']
    reviewed = transition_review(pending, {'review_sha256': pending['review_sha256'],
        'source_assessment': 'not_reviewed', 'decisions': [{
            'id': pending['findings'][0]['id'], 'state': 'confirmed_error',
            'reason': 'Test fixture confirms mismatch', 'source_segment_ids': finding['source_segment_ids']}]},
        candidate, source)
    confirmed = inspect_candidate(candidate, source_text=source,
                                   source_agreement=agreement, source_review=reviewed)
    assert finding['path'] in confirmed['allowed']['entity_paths']
    assert confirmed['semantic_fidelity_passed'] is False
    assert reviewed['handoff_ready'] is False


def test_confirmed_object_field_can_be_repaired_with_complete_dependency_scope():
    request, candidate, query, probe, finding, response = entity_case()
    source = request['natural_language']; raw = {'fixture': True}
    agreement = validate_source_agreement_response(query, response)
    review = create_review(candidate, source, agreement)
    review = transition_review(review, {'review_sha256': review['review_sha256'],
        'source_assessment': 'not_reviewed', 'decisions': [{
            'id': review['findings'][0]['id'], 'state': 'confirmed_error', 'reason': 'Fixture review',
            'source_segment_ids': finding['source_segment_ids']}]}, candidate, source)
    inspected = inspect_candidate(candidate, source_text=source,
        source_agreement=agreement, source_review=review)
    context = build_repair_context(request, raw, candidate, inspected, round_index=1,
        source_agreement=agreement, source_review=review)
    graph = context['dependency_graph']
    affected = sorted({e['owner'] for e in graph['edges'] if e['target'] == probe['id']})
    value = candidate['structure']['objects'][0]['name'] + ' (source-reviewed fixture)'
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Test-only confirmed object correction', 'edits': [{
            'op': 'replace_entity_field', 'path': finding['path'], 'value': value,
            'affected_reference_ids': affected, 'source_segment_ids': finding['source_segment_ids'],
            'reason': 'Cited fixture correction'}]}
    revised, receipt = apply_repair_patch(candidate, patch, context,
        source_text=source, original_response=raw)
    assert revised['structure']['objects'][0]['name'] == value
    assert receipt['semantic_fidelity_passed'] is False
    assert candidate['structure']['objects'][0]['name'] != value
    bad = deepcopy(patch); bad['edits'][0]['affected_reference_ids'] = []
    if affected:
        with pytest.raises(ValueError, match='scope|references'):
            apply_repair_patch(candidate, bad, context, source_text=source, original_response=raw)


def test_reviewer_can_add_model_missed_entity_finding_without_auto_confirming_it():
    request, candidate, query, probe, finding, response = entity_case()
    response['entity_findings'] = []
    source = request['natural_language']
    agreement = validate_source_agreement_response(query, response)
    initial = create_review(candidate, source, agreement)
    added = transition_review(initial, {'review_sha256': initial['review_sha256'],
        'source_assessment': 'not_reviewed', 'decisions': [],
        'added_findings': [{'category': 'entity', 'finding': finding}]}, candidate, source,
        agreement=agreement)
    validate_review(added, candidate, source, agreement)
    assert added['findings'][0]['state'] == 'pending_review'
    assert added['findings'][0]['origin'] == 'human'
    pending = inspect_candidate(candidate, source_text=source,
        source_agreement=agreement, source_review=added)
    assert finding['path'] not in pending['allowed']['entity_paths']
    confirmed = transition_review(added, {'review_sha256': added['review_sha256'],
        'source_assessment': 'not_reviewed', 'decisions': [{
            'id': added['findings'][0]['id'], 'state': 'confirmed_error',
            'reason': 'Reviewer checked the cited phrase',
            'source_segment_ids': finding['source_segment_ids']}]}, candidate, source,
        agreement=agreement)
    inspected = inspect_candidate(candidate, source_text=source,
        source_agreement=agreement, source_review=confirmed)
    assert finding['path'] in inspected['allowed']['entity_paths']
    assert not inspected['semantic_fidelity_passed']

    wrong = deepcopy(finding)
    wrong['source_segment_ids'] = ['source_missing']
    with pytest.raises(ValueError, match='source'):
        transition_review(initial, {'review_sha256': initial['review_sha256'],
            'source_assessment': 'not_reviewed', 'decisions': [],
            'added_findings': [{'category': 'entity', 'finding': wrong}]}, candidate, source,
            agreement=agreement)

    proposed_id = 'human_' + canonical_sha256({'category': 'entity', 'finding': finding,
        'reviewer': 'local_console', 'revision': 1})[:24]
    with pytest.raises(ValueError, match='decision'):
        transition_review(initial, {'review_sha256': initial['review_sha256'],
            'source_assessment': 'not_reviewed',
            'added_findings': [{'category': 'entity', 'finding': finding}],
            'decisions': [{'id': proposed_id, 'state': 'confirmed_error',
                'reason': 'Premature confirmation',
                'source_segment_ids': finding['source_segment_ids']}]}, candidate, source,
            agreement=agreement)


@pytest.mark.parametrize('kind,field,value', [
    ('relation', 'to_id', 'fact_operation_hotp'),
    ('logic_group', 'operator', 'exactly_one'),
    ('statement', 'note', 'Fixture reviewer corrected the statement note.'),
])
def test_confirmed_entity_finding_can_repair_non_object_fields_atomically(kind, field, value):
    request, candidate, query, probe, finding, response = entity_case(kind, field)
    source = request['natural_language']; raw = {'fixture': True}
    agreement = validate_source_agreement_response(query, response)
    review = create_review(candidate, source, agreement)
    review = transition_review(review, {'review_sha256': review['review_sha256'],
        'source_assessment': 'not_reviewed', 'decisions': [{
            'id': review['findings'][0]['id'], 'state': 'confirmed_error',
            'reason': 'Fixture-only reviewer checked the cited text',
            'source_segment_ids': finding['source_segment_ids']}]}, candidate, source)
    inspected = inspect_candidate(candidate, source_text=source,
        source_agreement=agreement, source_review=review)
    assert finding['path'] in inspected['allowed']['entity_paths']
    context = build_repair_context(request, raw, candidate, inspected, round_index=1,
        source_agreement=agreement, source_review=review)
    affected = sorted({e['owner'] for e in context['dependency_graph']['edges']
                       if e['target'] == probe['id']})
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Fixture-only confirmed source correction', 'edits': [{
            'op': 'replace_entity_field', 'path': finding['path'], 'value': value,
            'affected_reference_ids': affected,
            'source_segment_ids': finding['source_segment_ids'],
            'reason': 'Reviewer cited the corrected field'}]}
    parent = deepcopy(candidate)
    revised, receipt = apply_repair_patch(candidate, patch, context,
        source_text=source, original_response=raw)
    bucket = {'relation': 'relations', 'logic_group': 'logic_groups',
              'statement': 'statements'}[kind]
    assert revised['structure'][bucket][0][field] == value
    assert receipt['schema_passed'] and not receipt['structural_conflicts']
    assert not receipt['semantic_fidelity_passed']
    assert candidate == parent


def test_confirmed_relation_finding_does_not_override_endpoint_type_contract():
    request, candidate, query, probe, finding, response = entity_case('relation', 'from_id')
    source = request['natural_language']; raw = {'fixture': True}
    agreement = validate_source_agreement_response(query, response)
    review = create_review(candidate, source, agreement)
    review = transition_review(review, {'review_sha256': review['review_sha256'],
        'source_assessment': 'not_reviewed', 'decisions': [{
            'id': review['findings'][0]['id'], 'state': 'confirmed_error',
            'reason': 'Fixture-only reviewer decision',
            'source_segment_ids': finding['source_segment_ids']}]}, candidate, source)
    inspected = inspect_candidate(candidate, source_text=source,
        source_agreement=agreement, source_review=review)
    context = build_repair_context(request, raw, candidate, inspected, round_index=1,
        source_agreement=agreement, source_review=review)
    role = next(o['id'] for o in candidate['structure']['objects'] if o['kind'] == 'role')
    affected = sorted({e['owner'] for e in context['dependency_graph']['edges']
                       if e['target'] == probe['id']})
    patch = {'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch',
        'reason': 'Fixture-only invalid relation proposal', 'edits': [{
            'op': 'replace_entity_field', 'path': finding['path'], 'value': role,
            'affected_reference_ids': affected,
            'source_segment_ids': finding['source_segment_ids'],
            'reason': 'Probe host endpoint validation'}]}
    parent = deepcopy(candidate)
    with pytest.raises(ValueError, match='transaction'):
        apply_repair_patch(candidate, patch, context,
            source_text=source, original_response=raw)
    assert candidate == parent
