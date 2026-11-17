"""Gold scoring needs a separate complete annotation, never model self-labels."""
from copy import deepcopy
import json

import pytest

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from sylph_tr.requirements.layer1_language_evaluation import score_language_case
from tools.evaluation.score_layer1_language_relations import main as score_main


SOURCE = 'If A, the server MUST reject B.'


def _packet():
    case = {'case_id': 'example_01', 'source_sha256': text_sha256(SOURCE),
            'source_text': SOURCE, 'segments': [
                {'segment_id': 'source_0001', 'start': 0, 'end': len(SOURCE),
                 'text': SOURCE, 'annotation': None}]}
    body = {'schema_version': 'sylph-tr.layer1-language-gold-packet/1.0',
            'source_only': True, 'independent_gold_complete': False,
            'cases': [case]}
    return {**body, 'packet_sha256': canonical_sha256(body)}


def _gold(packet):
    body = {'schema_version': 'sylph-tr.layer1-language-gold/1.0',
            'packet_sha256': packet['packet_sha256'], 'case_id': 'example_01',
            'source_sha256': text_sha256(SOURCE),
            'reviewer_ids': ['human_a', 'human_b'], 'adjudication_status': 'final',
            'annotations': [{'segment_id': 'source_0001', 'source_role': 'normative',
                'importance_for_modeling': 'essential',
                'relations': [{'type': 'conditional_trigger',
                    'direction': 'left_triggers_right', 'condition_operator': 'EVENT',
                    'negation_scope': 'none', 'quantifier_scope': 'unknown'}],
                'requirements': [{'kind': 'obligation', 'marker_text': 'MUST'}],
                'unknown_reasons': []}]}
    return {**body, 'gold_sha256': canonical_sha256(body)}


def test_complete_separate_gold_scores_relation_direction_condition_and_modality():
    packet = _packet()
    gold = _gold(packet)
    record = build_language_relation_record(SOURCE)
    result = score_language_case(packet, gold, record)
    for category in ('relation_type', 'relation_direction', 'condition', 'modality'):
        assert result['metrics'][category]['tp'] == 1
        assert result['metrics'][category]['fp'] == 0
        assert result['metrics'][category]['fn'] == 0
    assert result['metrics']['quantifier_scope']['gold_count'] == 0
    assert result['semantic_fidelity_passed'] is False
    assert result['independent_review_identity_verified'] is False


def test_missing_annotations_never_produce_precision_or_recall():
    packet = _packet()
    gold = _gold(packet)
    gold['annotations'] = []
    gold['gold_sha256'] = canonical_sha256({k: v for k, v in gold.items()
                                           if k != 'gold_sha256'})
    result = score_language_case(packet, gold, build_language_relation_record(SOURCE))
    assert result['status'] == 'incomplete_gold'
    assert result['metrics'] is None
    assert result['missing_segment_ids'] == ['source_0001']


def test_stale_packet_or_source_is_rejected():
    packet = _packet()
    gold = _gold(packet)
    record = build_language_relation_record(SOURCE)
    stale = deepcopy(gold)
    stale['packet_sha256'] = '0' * 64
    stale['gold_sha256'] = canonical_sha256({k: v for k, v in stale.items()
                                            if k != 'gold_sha256'})
    with pytest.raises(ValueError, match='binding'):
        score_language_case(packet, stale, record)
    with pytest.raises(ValueError, match='binding'):
        score_language_case(packet, gold,
                            build_language_relation_record('If C, the server MUST reject B.'))


def test_scoring_cli_saves_bound_report_without_overwriting(tmp_path):
    inputs = {'packet': _packet(), 'gold': _gold(_packet()),
              'record': build_language_relation_record(SOURCE)}
    paths = {}
    for kind, value in inputs.items():
        path = tmp_path / f'{kind}.json'
        path.write_text(json.dumps(value), encoding='utf-8')
        paths[kind] = path
    output = tmp_path / 'score.json'
    args = ['--packet', str(paths['packet']), '--gold', str(paths['gold']),
            '--record', str(paths['record']), '--output', str(output)]
    assert score_main(args) == 0
    saved = json.loads(output.read_text(encoding='utf-8'))
    assert saved['metrics']['relation_direction']['tp'] == 1
    assert score_main(args) == 2


def test_malformed_reviewer_or_nested_label_is_rejected_as_data_error():
    packet = _packet()
    record = build_language_relation_record(SOURCE)
    for mutation in ('reviewer', 'relation'):
        gold = _gold(packet)
        if mutation == 'reviewer':
            gold['reviewer_ids'] = [{'id': 'human_a'}, 'human_b']
        else:
            gold['annotations'][0]['relations'] = ['conditional_trigger']
        gold['gold_sha256'] = canonical_sha256({k: v for k, v in gold.items()
                                               if k != 'gold_sha256'})
        with pytest.raises(ValueError, match='annotation|binding'):
            score_language_case(packet, gold, record)


def test_unknown_source_segment_is_excluded_from_precision_denominators():
    packet = _packet()
    gold = _gold(packet)
    gold['annotations'][0]['relations'] = []
    gold['annotations'][0]['requirements'] = []
    gold['annotations'][0]['unknown_reasons'] = ['missing_context']
    gold['gold_sha256'] = canonical_sha256({k: v for k, v in gold.items()
                                           if k != 'gold_sha256'})
    result = score_language_case(packet, gold, build_language_relation_record(SOURCE))
    assert result['excluded_unknown_segment_ids'] == ['source_0001']
    assert result['unknown_reason_counts'] == {'missing_context': 1}
    assert result['metrics']['relation_type']['predicted_count'] == 0
    assert result['metrics']['modality']['predicted_count'] == 0


def detailed_gold(packet):
    # Synthetic parser control, never an independent protocol annotation.
    gold = _gold(packet)
    gold['schema_version'] = 'sylph-tr.layer1-language-gold/1.1'
    relation = gold['annotations'][0]['relations'][0]
    relation.update(left_span={'start': 3, 'end': 4, 'text': 'A'},
        right_span={'start': 6, 'end': 30, 'text': 'the server MUST reject B'},
        condition_tree={'operator': 'EVENT', 'span': {'start': 3, 'end': 4, 'text': 'A'}})
    gold['annotations'][0]['requirements'][0].update(
        event_span={'start': 6, 'end': 30, 'text': 'the server MUST reject B'}, scope='conditional')
    return seal_gold(gold)


def seal_gold(gold):
    gold['gold_sha256'] = canonical_sha256({k: v for k, v in gold.items() if k != 'gold_sha256'})
    return gold


@pytest.mark.parametrize('reversed_arguments', [False, True])
def test_detailed_gold_scores_arguments_separately_from_matching_labels(reversed_arguments):
    packet = _packet()
    gold = detailed_gold(packet)
    if reversed_arguments:
        relation = gold['annotations'][0]['relations'][0]
        relation['left_span'], relation['right_span'] = relation['right_span'], relation['left_span']
        seal_gold(gold)
    result = score_language_case(packet, gold, build_language_relation_record(SOURCE))
    assert result['metrics']['relation_direction']['tp'] == 1
    assert result['semantic_argument_metrics_available'] is True
    assert result['metrics']['relation_arguments']['tp'] == (0 if reversed_arguments else 1)
    assert result['metrics']['relation_arguments']['fn'] == (1 if reversed_arguments else 0)
    assert result['metrics']['condition_tree']['tp'] == 1
    assert result['metrics']['modality_event_scope']['tp'] == 1


def test_extraction_error_is_retained_in_scoring_denominator():
    packet = _packet()
    gold = _gold(packet)
    gold['annotations'][0]['unknown_reasons'] = ['extraction_error']
    result = score_language_case(packet, seal_gold(gold), build_language_relation_record(SOURCE))
    assert result['excluded_unknown_segment_ids'] == []
    assert result['extraction_error_segment_ids'] == ['source_0001']
    assert result['metrics']['relation_type']['gold_count'] == 1
    assert result['evaluation_coverage'] == {'annotated_segments': 1, 'evaluable_segments': 1,
        'excluded_segments': 0, 'coverage_rate': 1.0}


def test_detailed_gold_rejects_changed_argument_quote_before_scoring():
    packet = _packet()
    gold = detailed_gold(packet)
    gold['annotations'][0]['relations'][0]['left_span']['text'] = 'C'
    with pytest.raises(ValueError, match='span'):
        score_language_case(packet, seal_gold(gold), build_language_relation_record(SOURCE))


def test_known_simple_quantifier_binding_is_scored_with_domain_and_predicate(monkeypatch):
    import sys
    monkeypatch.setattr(sys.modules[__name__], 'SOURCE', 'If A, each server MUST reject B.')
    packet = _packet()
    gold = _gold(packet)
    gold['schema_version'] = 'sylph-tr.layer1-language-gold/1.1'
    relation = gold['annotations'][0]['relations'][0]
    relation.update(left_span={'start': 3, 'end': 4, 'text': 'A'},
        right_span={'start': 6, 'end': 31, 'text': 'each server MUST reject B'},
        condition_tree={'operator': 'EVENT', 'span': {'start': 3, 'end': 4, 'text': 'A'}},
        quantifier_binding={'quantifier_span': {'start': 6, 'end': 10, 'text': 'each'},
            'domain_span': {'start': 11, 'end': 17, 'text': 'server'},
            'predicate_span': {'start': 23, 'end': 31, 'text': 'reject B'}})
    gold['annotations'][0]['requirements'][0].update(
        event_span={'start': 6, 'end': 31, 'text': 'each server MUST reject B'}, scope='conditional')
    result = score_language_case(packet, seal_gold(gold), build_language_relation_record(SOURCE))
    assert result['metrics']['quantifier_binding']['tp'] == 1
    assert result['metrics']['quantifier_binding']['fn'] == 0


@pytest.mark.parametrize('wrong_scope', [False, True])
def test_negation_target_is_scored_by_operand_span(monkeypatch, wrong_scope):
    import sys
    monkeypatch.setattr(sys.modules[__name__], 'SOURCE', 'Unless A, the server MUST reject B.')
    packet = _packet()
    gold = _gold(packet)
    gold['schema_version'] = 'sylph-tr.layer1-language-gold/1.1'
    relation = gold['annotations'][0]['relations'][0]
    left = {'start': 7, 'end': 8, 'text': 'A'}
    right = {'start': 10, 'end': 34, 'text': 'the server MUST reject B'}
    relation.update(type='exception', direction='left_exception_to_right', condition_operator='NOT',
        negation_scope='condition', left_span=left, right_span=right,
        condition_tree={'operator': 'NOT', 'argument': {'operator': 'EVENT', 'span': left}},
        negation_binding={'target_kind': 'condition', 'scope_span': right if wrong_scope else left})
    gold['annotations'][0]['requirements'][0].update(event_span=right, scope='conditional')
    result = score_language_case(packet, seal_gold(gold), build_language_relation_record(SOURCE))
    assert result['metrics']['negation_binding']['tp'] == (0 if wrong_scope else 1)
    assert result['metrics']['negation_binding']['fn'] == (1 if wrong_scope else 0)


def _exact_span(source, fragment):
    start = source.index(fragment)
    return {'start': start, 'end': start + len(fragment), 'text': fragment}


def test_unknown_condition_is_a_missing_tree_instead_of_a_scoring_crash(monkeypatch):
    import sys
    source = 'If A or B and C, the server MUST reject D.'
    monkeypatch.setattr(sys.modules[__name__], 'SOURCE', source)
    packet = _packet()
    gold = _gold(packet)
    gold['schema_version'] = 'sylph-tr.layer1-language-gold/1.1'
    # Artificial scoring control with an externally specified interpretation.
    # This does not label the ambiguous English sentence as self-evident gold.
    gold['annotations'][0]['relations'][0].update(
        left_span=_exact_span(source, 'A or B and C'),
        right_span=_exact_span(source, 'the server MUST reject D'),
        condition_operator='OR', condition_tree={'operator': 'OR', 'arguments': [
            {'operator': 'EVENT', 'span': _exact_span(source, 'A')},
            {'operator': 'AND', 'arguments': [
                {'operator': 'EVENT', 'span': _exact_span(source, 'B')},
                {'operator': 'EVENT', 'span': _exact_span(source, 'C')}]}]})
    gold['annotations'][0]['requirements'][0].update(
        event_span=_exact_span(source, 'the server MUST reject D'), scope='conditional')
    result = score_language_case(packet, seal_gold(gold), build_language_relation_record(source))
    assert result['metrics']['condition_tree']['tp'] == 0
    assert result['metrics']['condition_tree']['fn'] == 1
    assert result['metrics']['condition_tree']['predicted_count'] == 0


def test_symbolic_comparison_is_scored_with_its_actual_operator_and_arguments(monkeypatch):
    import sys
    source = 'If counter >= limit, the server MUST reject D.'
    monkeypatch.setattr(sys.modules[__name__], 'SOURCE', source)
    packet = _packet()
    gold = _gold(packet)
    gold['schema_version'] = 'sylph-tr.layer1-language-gold/1.1'
    gold['annotations'][0]['relations'][0].update(
        left_span=_exact_span(source, 'counter >= limit'),
        right_span=_exact_span(source, 'the server MUST reject D'),
        condition_operator='COMPARE', condition_tree={'operator': 'COMPARE', 'comparator': '>=',
            'left_span': _exact_span(source, 'counter'), 'right_span': _exact_span(source, 'limit')})
    gold['annotations'][0]['requirements'][0].update(
        event_span=_exact_span(source, 'the server MUST reject D'), scope='conditional')
    result = score_language_case(packet, seal_gold(gold), build_language_relation_record(source))
    assert result['metrics']['condition_tree']['tp'] == 1
    assert result['metrics']['condition']['tp'] == 1


def test_composite_negation_operand_is_scored_by_the_complete_group(monkeypatch):
    import sys
    source = 'Unless A or B, the server MUST reject D.'
    monkeypatch.setattr(sys.modules[__name__], 'SOURCE', source)
    packet = _packet()
    gold = _gold(packet)
    gold['schema_version'] = 'sylph-tr.layer1-language-gold/1.1'
    gold['annotations'][0]['relations'][0].update(
        type='exception', direction='left_exception_to_right', condition_operator='NOT',
        negation_scope='condition', left_span=_exact_span(source, 'A or B'),
        right_span=_exact_span(source, 'the server MUST reject D'),
        condition_tree={'operator': 'NOT', 'argument': {'operator': 'OR', 'arguments': [
            {'operator': 'EVENT', 'span': _exact_span(source, 'A')},
            {'operator': 'EVENT', 'span': _exact_span(source, 'B')}]}},
        negation_binding={'target_kind': 'condition', 'scope_span': _exact_span(source, 'A or B')})
    gold['annotations'][0]['requirements'][0].update(
        event_span=_exact_span(source, 'the server MUST reject D'), scope='conditional')
    result = score_language_case(packet, seal_gold(gold), build_language_relation_record(source))
    assert result['metrics']['condition_tree']['tp'] == 1
    assert result['metrics']['negation_binding']['tp'] == 1


@pytest.mark.parametrize('wording, target, scope, kind, marker', [
    ('the server MUST NOT accept B', 'event', 'accept B', 'prohibition', 'MUST NOT'),
    ('the server is not REQUIRED to accept B', 'obligation', 'to accept B', 'unknown', 'REQUIRED'),
])
@pytest.mark.parametrize('wrong_target', [False, True])
def test_scoring_keeps_action_negation_separate_from_negated_obligation(
        monkeypatch, wording, target, scope, kind, marker, wrong_target):
    import sys
    source = f'If A, {wording}.'
    monkeypatch.setattr(sys.modules[__name__], 'SOURCE', source)
    packet = _packet()
    gold = _gold(packet)
    gold['schema_version'] = 'sylph-tr.layer1-language-gold/1.1'
    expected_target = ('obligation' if target == 'event' else 'event') if wrong_target else target
    gold['annotations'][0]['relations'][0].update(
        left_span=_exact_span(source, 'A'), right_span=_exact_span(source, wording),
        condition_tree={'operator': 'EVENT', 'span': _exact_span(source, 'A')},
        negation_scope=expected_target,
        negation_binding={'target_kind': expected_target, 'scope_span': _exact_span(source, scope)})
    gold['annotations'][0]['requirements'][0].update(kind=kind, marker_text=marker,
        event_span=_exact_span(source, wording), scope='conditional')
    result = score_language_case(packet, seal_gold(gold), build_language_relation_record(source))
    assert result['metrics']['negation_binding']['tp'] == (0 if wrong_target else 1)
    assert result['metrics']['negation_binding']['fn'] == (1 if wrong_target else 0)
    assert result['metrics']['negation_scope']['tp'] == (0 if wrong_target else 1)
    assert result['independent_review_identity_verified'] is False
