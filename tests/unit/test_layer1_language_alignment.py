"""Candidate/source alignment must not grant repair or semantic approval."""
from copy import deepcopy

import pytest

from sylph_tr.requirements.layer1_language_alignment import (
    check_language_alignment, validate_language_alignment,
)
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record


def _candidate(source_id, *, fact_ids=(), status='mapped'):
    return {'structure': {'schema_version': 'sylph-tr.layer1-structure/1.2',
        'objects': [], 'modules': {
            'participants': {'facts': []}, 'cryptography': {'facts': []},
            'initial_trust': {'facts': []}, 'interaction': {'facts': []},
            'state_and_threat': {'state_facts': [], 'threat_facts': []},
            'goals': {'functional_facts': [], 'security_facts': []},
        }, 'relations': [], 'logic_groups': [], 'statements': [
            {'id': 'candidate_s1', 'status': status, 'fact_ids': list(fact_ids),
             'source': {'kind': 'original_explicit', 'citation_ids': [source_id]}, 'note': ''},
        ]}}


def test_missing_conditional_fact_is_a_review_suspicion_not_a_repair_authorization():
    source = 'If the signature is valid, the server MUST accept the message.'
    record = build_language_relation_record(source)
    candidate = _candidate(record['statements'][0]['source_segment_id'])
    report = check_language_alignment(record, candidate, source=source)
    assert report['diagnostics'][0]['code'] == 'language_relation.mapping_empty'
    assert report['diagnostics'][0]['kind'] == 'semantic_suspicion'
    assert report['diagnostics'][0]['source_position']['text'] == source
    assert report['repair_authorized_paths'] == []
    assert report['semantic_fidelity_passed'] is False
    assert report['handoff_authorized'] is False
    assert len(report['checker_code_sha256']) == 64
    assert validate_language_alignment(report, record, candidate, source=source) == report


def test_unmapped_source_statement_is_reported_even_if_candidate_has_no_statement():
    source = 'The server MUST reject reused proof.\n\nNo statement was extracted.'
    record = build_language_relation_record(source)
    candidate = _candidate(record['statements'][0]['source_segment_id'])
    report = check_language_alignment(record, candidate, source=source)
    assert report['coverage']['unmapped_source_statement_ids'] == [record['statements'][1]['statement_id']]
    assert any(row['code'] == 'language_relation.source_unmapped'
               for row in report['diagnostics'])


def test_candidate_change_invalidates_alignment():
    source = 'The server MAY accept the message only if the signature is valid.'
    record = build_language_relation_record(source)
    candidate = _candidate(record['statements'][0]['source_segment_id'])
    report = check_language_alignment(record, candidate, source=source)
    changed = deepcopy(candidate)
    changed['structure']['statements'][0]['status'] = 'unresolved'
    with pytest.raises(ValueError, match='binding'):
        validate_language_alignment(report, record, changed, source=source)


def test_unresolved_source_cue_remains_reviewable_with_mapped_fact():
    source = 'Each prover has a unique secret.'
    record = build_language_relation_record(source)
    candidate = _candidate(record['statements'][0]['source_segment_id'], fact_ids=['fact1'])
    candidate['structure']['modules']['participants']['facts'].append({'id': 'fact1'})
    report = check_language_alignment(record, candidate, source=source)
    assert any(row['code'] == 'language_relation.preservation_unverified'
               for row in report['diagnostics'])
    assert set(report['mappings'][0]['relation_ids']) == {
        row['cue_id'] for row in record['unresolved_cues']} | {
        row['binding_id'] for row in record['context_bindings']}


def test_unresolved_statement_keeps_cited_fact_visible_for_review():
    source = 'If the signature is valid, the server MUST accept the message.'
    record = build_language_relation_record(source)
    candidate = _candidate(record['statements'][0]['source_segment_id'],
                           fact_ids=['fact1'], status='unresolved')
    candidate['structure']['modules']['interaction']['facts'].append({'id': 'fact1'})
    report = check_language_alignment(record, candidate, source=source)
    mapping = report['mappings'][0]
    assert mapping['status'] == 'unmapped'
    assert mapping['candidate_fact_ids'] == ['fact1']
    assert mapping['candidate_fact_paths'] == ['/structure/modules/interaction/facts/0']
    assert report['diagnostics'][0]['code'] == 'language_relation.source_unmapped'
    assert report['diagnostics'][0]['fact_paths'] == mapping['candidate_fact_paths']
    assert report['semantic_fidelity_passed'] is False


def test_unresolved_statement_still_reports_missing_fact_reference():
    source = 'If the signature is valid, the server MUST accept the message.'
    record = build_language_relation_record(source)
    candidate = _candidate(record['statements'][0]['source_segment_id'],
                           fact_ids=['missing_fact'], status='unresolved')
    report = check_language_alignment(record, candidate, source=source)
    assert any(row['code'] == 'language_relation.fact_reference_missing'
               and row['actual'] == ['missing_fact']
               and row['candidate_path'] == '/structure/statements/0/fact_ids'
               for row in report['diagnostics'])


def test_alignment_displays_relation_direction_and_current_fact_for_source_review():
    source = 'The server MAY accept B only if C.'
    record = build_language_relation_record(source)
    candidate = _candidate(record['statements'][0]['source_segment_id'], fact_ids=['fact1'])
    fact = {'id': 'fact1', 'kind': 'local_check', 'fields': {'predicate': {'status': 'specified', 'value': 'C', 'question': ''}}}
    candidate['structure']['modules']['interaction']['facts'].append(fact)
    report = check_language_alignment(record, candidate, source=source)
    diagnostic = report['diagnostics'][0]
    assert diagnostic['source_relations'][0]['direction'] == 'right_required_for_left'
    assert diagnostic['source_requirements'][0]['requirement_kind'] == 'permission'
    assert diagnostic['candidate_facts'] == [{'path': '/structure/modules/interaction/facts/0', 'fact': fact}]
    assert diagnostic['repair_authorized'] is False
