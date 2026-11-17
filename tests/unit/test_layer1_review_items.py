from copy import deepcopy
import importlib

from tests.layer1_constraint_cases import wire_case


def api():
    return importlib.import_module('sylph_tr.requirements.layer1_review_items')


def diagnostic():
    return {'code': 'language_relation.field_binding_missing', 'kind': 'semantic_suspicion',
        'candidate_path': '/structure/modules/cryptography/facts/0/fields/actor',
        'source_statement_id': 's1', 'source_position': {'document_id': 'original', 'segment_id': 'source_0001',
            'start': 0, 'end': 5, 'text': 'Alice'},
        'actual': {'facet_kind': 'condition', 'condition': {'operator': 'AND'}, 'direction': 'left_requires_right'},
        'expected': 'Review condition scope', 'review_state': 'pending_review', 'repair_authorized': False}


def build(inspection):
    request, candidate = wire_case()
    return api().build_review_items(candidate, source=request['natural_language'], inspection=inspection)


def test_exact_duplicate_observations_merge_but_every_original_record_is_kept():
    d = diagnostic()
    report = build({'semantic_suspicions': [dict(d, state='pending_review', authority='lexical')],
                    'language_alignment': {'diagnostics': [d]}})
    assert len(report['items']) == 1
    assert len(report['raw_diagnostics']) == 2
    assert len(report['items'][0]['diagnostic_ids']) == 2
    assert {r['channel'] for r in report['raw_diagnostics']} == {'semantic_suspicions', 'language_alignment.diagnostics'}
    assert report['items'][0]['human_decision'] is None
    assert report['items'][0]['classification'] == 'unconfirmed_semantic_suspicion'
    assert report['items'][0]['candidate_values'][0]['value']['value'] == 'alice'


def test_distinct_logic_direction_or_instance_is_not_hidden_by_aggregation():
    rows = [diagnostic()]
    for facet, value in [('condition', {'operator': 'OR'}), ('direction', 'right_requires_left')]:
        d = deepcopy(rows[0]); d['actual'][facet] = value; rows.append(d)
    d = deepcopy(rows[0]); d['candidate_path'] = d['candidate_path'].replace('/0/', '/1/'); rows.append(d)
    report = build({'semantic_suspicions': rows})
    assert len(report['items']) == 4
    assert sum(len(item['diagnostic_ids']) for item in report['items']) == 4


def test_model_claimed_confirmation_cannot_promote_a_suspicion():
    d = diagnostic(); d.update(state='confirmed_error', review_state='approved', repair_authorized=True)
    report = build({'semantic_suspicions': [d]})
    assert report['items'][0]['classification'] == 'unconfirmed_semantic_suspicion'
    assert report['items'][0]['repair_authorized'] is False
    assert report['handoff_authorized'] is False


def test_deterministic_and_source_suspicion_channels_do_not_gain_joint_authority():
    d = diagnostic(); deterministic = deepcopy(d); deterministic['kind'] = 'deterministic'
    report = build({'deterministic_diagnostics': [deterministic], 'semantic_suspicions': [d]})
    assert len(report['items']) == 2
    assert {i['classification'] for i in report['items']} == {'deterministic_error', 'unconfirmed_semantic_suspicion'}


def test_invalid_candidate_and_missing_context_still_have_readable_diagnostics():
    report = api().build_review_items({'structure': None}, source='The receiver verifies the signature.',
        inspection={'diagnostics': [{'code': 'schema.type', 'path': '/structure', 'actual': None, 'expected_kind': 'object'}]})
    assert len(report['items']) == 1 and report['items'][0]['human_decision'] is None
    assert report['items'][0]['unknown_reasons']


def test_reordering_diagnostics_preserves_grouping_and_changes_no_candidate():
    request, candidate = wire_case(); before = deepcopy(candidate)
    d = diagnostic(); other = deepcopy(d); other['actual']['condition']['operator'] = 'NOT'
    a = api().build_review_items(candidate, source=request['natural_language'], inspection={'semantic_suspicions': [d, other, d]})
    b = api().build_review_items(candidate, source=request['natural_language'], inspection={'semantic_suspicions': [d, d, other]})
    assert {i['issue_key'] for i in a['items']} == {i['issue_key'] for i in b['items']}
    assert candidate == before
