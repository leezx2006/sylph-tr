"""Hand-written minimal contrasts for source condition grouping, not gold data."""

import pytest

from sylph_tr.requirements.layer1_language_relations import build_language_relation_record


def _shape(tree, events=None):
    if tree['operator'] == 'EVENT':
        return tree.get('text') or events[tree['event_id']]['source_span']['text']
    if tree['operator'] == 'NOT':
        return ('NOT', _shape(tree['argument'], events))
    return (tree['operator'], *(_shape(child, events) for child in tree['arguments']))


@pytest.mark.parametrize('condition, expected', [
    ('(A or B) and C', ('AND', ('OR', 'A', 'B'), 'C')),
    ('A and (B or C)', ('AND', 'A', ('OR', 'B', 'C'))),
    ('not (A or B) and C', ('AND', ('NOT', ('OR', 'A', 'B')), 'C')),
    ('not (A and B)', ('NOT', ('AND', 'A', 'B'))),
    ('(not A) and B', ('AND', ('NOT', 'A'), 'B')),
])
def test_explicit_grouping_keeps_negation_and_boolean_operands(condition, expected):
    source = f'If {condition}, the server MUST reject D.'
    record = build_language_relation_record(source)
    tree = record['relations'][0]['condition']
    assert _shape(tree) == expected
    for event in record['events']:
        span = event['source_span']
        assert source[span['start']:span['end']] == span['text']
    assert record['relations'][0]['review_state'] == 'pending_review'
    assert record['semantic_fidelity_passed'] is False


@pytest.mark.parametrize('condition', [
    '"A or B"',
    'the client and server share a secret',
    'the username and password are present',
])
def test_literal_and_noun_coordination_do_not_create_boolean_operands(condition):
    record = build_language_relation_record(f'If {condition}, the server MUST accept D.')
    assert _shape(record['relations'][0]['condition']) == condition


@pytest.mark.parametrize('condition', ['A or B and C', 'A and', '(A or B'])
def test_ambiguous_or_malformed_condition_keeps_exact_unknown_scope(condition):
    source = f'If {condition}, the server MUST reject D.'
    record = build_language_relation_record(source)
    tree = record['relations'][0]['condition']
    assert tree['operator'] == 'unknown'
    assert tree['source_span'] == {'start': 3, 'end': 3 + len(condition), 'text': condition}
    assert tree['reason']
    assert any(row['cue_type'] == 'condition_parse_unknown'
               and row['text'] == condition for row in record['unresolved_cues'])


def test_unless_negates_the_complete_explicit_disjunction():
    record = build_language_relation_record('Unless A or B, the server MUST reject D.')
    events = {row['event_id']: row for row in record['events']}
    assert _shape(record['relations'][0]['condition'], events) == ('NOT', ('OR', 'A', 'B'))
    assert record['requirements'][0]['scope'] == 'conditional'


def test_quoted_comma_and_only_if_do_not_change_the_outer_conditional():
    source = 'If the label is "only if, or else", the server MUST reject D.'
    record = build_language_relation_record(source)
    assert [row['type'] for row in record['relations']] == ['conditional_trigger']
    relation = record['relations'][0]
    events = {row['event_id']: row for row in record['events']}
    assert events[relation['left_event_id']]['source_span']['text'] == \
        'the label is "only if, or else"'
    assert events[relation['right_event_id']]['source_span']['text'] == 'the server MUST reject D'


def test_symbolic_comparison_preserves_operator_and_exact_operands():
    source = 'If counter >= limit, the server MUST reject D.'
    record = build_language_relation_record(source)
    tree = record['relations'][0]['condition']
    assert tree['operator'] == 'COMPARE'
    assert tree['comparator'] == '>='
    assert tree['left_span'] == {'start': 3, 'end': 10, 'text': 'counter'}
    assert tree['right_span'] == {'start': 14, 'end': 19, 'text': 'limit'}


def test_deeply_nested_condition_returns_unknown_instead_of_unbounded_recursion():
    condition = '(' * 20 + 'A or B' + ')' * 20
    record = build_language_relation_record(f'If {condition}, the server MUST reject D.')
    assert record['relations'][0]['condition']['operator'] == 'unknown'
    assert record['relations'][0]['condition']['reason'] == 'condition_depth_limit'
