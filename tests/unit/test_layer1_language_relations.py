"""Source-first relation proposals remain evidence, never semantic approval."""
from copy import deepcopy

import pytest

from sylph_tr.requirements.layer1_extraction import source_catalog
from sylph_tr.requirements.layer1_language_relations import (
    build_language_relation_record, validate_language_relation_record,
)
from sylph_tr.requirements.layer1_source_versions import (
    append_source_document, create_source_version,
)


def test_source_ledger_keeps_unmatched_text_and_distinguishes_condition_direction():
    source = ('If the signature is valid, the server MUST accept the message.\n\n'
              'The server MAY accept the message only if the signature is valid.\n\n'
              'The final paragraph has no relation marker.')
    record = build_language_relation_record(source)
    assert [row['text'] for row in record['statements']] == source.split('\n\n')
    assert [row['type'] for row in record['relations']] == [
        'conditional_trigger', 'necessary_condition',
    ]
    assert record['relations'][0]['direction'] == 'left_triggers_right'
    assert record['relations'][1]['direction'] == 'right_required_for_left'
    assert [row['requirement_kind'] for row in record['requirements']] == [
        'obligation', 'permission',
    ]
    assert all(row['review_state'] == 'pending_review' for row in record['relations'])
    assert record['semantic_fidelity_passed'] is False
    assert record['model_calls'] == 0
    assert len(record['extractor_code_sha256']) == 64
    assert validate_language_relation_record(record, source) == record


def test_temporal_precedence_does_not_imply_success_but_only_after_does():
    source = ('The client sends A before the server accepts B.\n\n'
              'Only after successfully verifying A may the server accept B.\n\n'
              'The server MUST reject B unless A is valid.')
    record = build_language_relation_record(source)
    by_statement = {}
    for row in record['relations']:
        by_statement.setdefault(row['statement_id'], []).append(row)
    first, second, third = (by_statement[row['statement_id']] for row in record['statements'])
    assert {row['type'] for row in first} == {'before'}
    assert {row['type'] for row in second} == {'before', 'requires_success'}
    assert {row['type'] for row in third} == {'exception'}
    assert third[0]['condition']['operator'] == 'NOT'
    assert {row['requirement_kind'] for row in record['requirements']} == {
        'permission', 'obligation',
    }


def test_medial_only_after_success_binds_permission_to_later_action():
    source = 'The server MAY accept the message only after successfully verifying the signature.'
    record = build_language_relation_record(source)
    assert {row['type'] for row in record['relations']} == {'before', 'requires_success'}
    success = next(row for row in record['relations'] if row['type'] == 'requires_success')
    events = {row['event_id']: row for row in record['events']}
    assert events[success['left_event_id']]['source_span']['text'] == \
        'successfully verifying the signature'
    assert events[success['right_event_id']]['source_span']['text'] == \
        'The server MAY accept the message'
    requirement = record['requirements'][0]
    assert requirement['requirement_kind'] == 'permission'
    assert requirement['event_id'] == success['right_event_id']
    assert requirement['scope'] == 'conditional'


def test_leading_only_after_success_keeps_modal_scope_conditional():
    source = 'Only after successfully verifying A may the server accept B.'
    record = build_language_relation_record(source)
    success = next(row for row in record['relations'] if row['type'] == 'requires_success')
    requirement = record['requirements'][0]
    assert requirement['requirement_kind'] == 'permission'
    assert requirement['event_id'] == success['right_event_id']
    assert requirement['scope'] == 'conditional'


def test_condition_tree_keeps_boolean_connectives_and_modal_scope():
    source = 'If A and B, the server MUST reject C.'
    record = build_language_relation_record(source)
    relation = record['relations'][0]
    assert relation['condition']['operator'] == 'AND'
    assert [part['text'] for part in relation['condition']['arguments']] == ['A', 'B']
    action = next(row for row in record['events']
                  if row['event_id'] == relation['right_event_id'])
    assert record['requirements'][0]['event_id'] == action['event_id']
    assert record['requirements'][0]['scope'] == 'conditional'


def test_ambiguous_cues_are_retained_instead_of_silently_dropped():
    source = ('When the server receives B, it may retry.\n\n'
              'These checks may be performed in any order.\n\n'
              'Each prover has a unique secret.')
    record = build_language_relation_record(source)
    cues = {row['cue_type'] for row in record['unresolved_cues']}
    assert {'when', 'cross_sentence_reference', 'unordered_checks', 'quantifier_scope'} <= cues
    assert all(row['review_state'] == 'pending_review' for row in record['unresolved_cues'])
    assert all(source[row['start']:row['end']] == row['text']
               for row in record['unresolved_cues'])


def test_negation_exception_passive_actor_and_grouping_are_explicit_review_items():
    source = ('If not (A or B) and C, the server MUST NOT accept D.\n\n'
              'Each message must be verified, except for public status messages.\n\n'
              'Since the checks passed, the client may proceed.')
    record = build_language_relation_record(source)
    cues = {row['cue_type'] for row in record['unresolved_cues']}
    assert {'negation_scope', 'exception_scope', 'condition_grouping',
            'passive_actor', 'temporal_or_causal_scope', 'quantifier_scope'} <= cues
    assert all(source[row['start']:row['end']] == row['text'] for row in record['unresolved_cues'])
    assert all(row['actor'] == 'unknown' for row in record['events'])


def test_ordinary_lowercase_may_is_not_a_normative_rfc_keyword():
    record = build_language_relation_record('The server may accept B.')
    assert record['requirements'][0]['requirement_kind'] == 'permission'
    assert record['requirements'][0]['keyword_case'] == 'lowercase'
    assert record['requirements'][0]['normative_keyword'] is False


@pytest.mark.parametrize('source,want_types', [
    ('B if and only if A.', {'conditional_trigger', 'necessary_condition'}),
    ('B only when A.', {'necessary_condition'}),
    ('After successfully verifying A, the server MAY accept B.',
     {'after', 'requires_success'}),
    ('The server signs B to prevent replay.', {'purpose'}),
])
def test_additional_relation_shapes_do_not_disappear(source, want_types):
    record = build_language_relation_record(source)
    assert {row['type'] for row in record['relations']} == want_types
    assert all(row['review_state'] == 'pending_review' for row in record['relations'])


def test_unless_is_an_exception_not_an_unconditional_obligation():
    source = 'Unless A, the server MUST reject B.'
    record = build_language_relation_record(source)
    assert record['relations'][0]['type'] == 'exception'
    assert record['relations'][0]['condition']['operator'] == 'NOT'
    assert record['requirements'][0]['scope'] == 'conditional'


def test_conditional_safety_claim_and_normative_adjectives_remain_review_items():
    source = ('As long as duplicate requests are rejected, reuse has no extra risk.\n\n'
              'The fourth message is OPTIONAL.\n\n'
              'The public key is REQUIRED.')
    record = build_language_relation_record(source)
    assert 'as_long_as' in {row['cue_type'] for row in record['unresolved_cues']}
    assert [row['requirement_kind'] for row in record['requirements']] == [
        'permission', 'obligation',
    ]
    assert all(row['review_state'] == 'pending_review' for row in record['requirements'])


def test_list_children_and_supplement_keep_parent_and_authority():
    source = 'The server MUST perform these checks:\n\n- Verify the signature.\n\n- Check the nonce.'
    version = create_source_version(source)
    version = append_source_document(version, document_id='extra',
        source_kind='original_addendum', text='The client MAY retry.',
        parent_candidate_sha256='a' * 64)
    record = build_language_relation_record(version)
    parent, first, second, supplement = record['statements']
    assert first['parent_statement_id'] == parent['statement_id']
    assert second['parent_statement_id'] == parent['statement_id']
    assert supplement['source_kind'] == 'original_addendum'
    assert supplement['source_document_id'] == 'extra'
    assert record['source_version_sha256'] == version['source_version_sha256']
    assert record['source_sha256'] == version['original_source_sha256']


def test_list_children_expose_parent_scope_as_reviewable_cue():
    source = 'The server MUST perform these checks:\n\n- Verify the signature.\n\n- Check the nonce.'
    record = build_language_relation_record(source)
    parent, first, second = record['statements']
    cues = [row for row in record['unresolved_cues']
            if row['cue_type'] == 'parent_scope']
    assert [row['statement_id'] for row in cues] == [
        first['statement_id'], second['statement_id']]
    assert all(parent['statement_id'] in row['review_reason'] for row in cues)
    assert all(source[row['start']:row['end']] == row['text'] for row in cues)
    assert all(row['review_state'] == 'pending_review' for row in cues)


@pytest.mark.parametrize('mutation', ['source', 'catalog', 'offset', 'duplicate', 'hash'])
def test_source_record_rejects_stale_or_corrupted_binding(mutation):
    source = 'If A, the server MUST accept B.'
    record = build_language_relation_record(source)
    altered = deepcopy(record)
    if mutation == 'source':
        with pytest.raises(ValueError, match='binding'):
            validate_language_relation_record(record, 'If C, the server MUST accept B.')
        return
    if mutation == 'catalog':
        catalog = source_catalog(source, granularity='sentence')
        catalog['segments'][0]['start'] = 1
        with pytest.raises(ValueError, match='catalog'):
            build_language_relation_record(source, catalog=catalog)
        return
    if mutation == 'offset':
        altered['relations'][0]['connective_span']['start'] = 5
    elif mutation == 'duplicate':
        altered['relations'].append(deepcopy(altered['relations'][0]))
    else:
        altered['record_sha256'] = '0' * 64
    with pytest.raises(ValueError, match='binding'):
        validate_language_relation_record(altered, source)
