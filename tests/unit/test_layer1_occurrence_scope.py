"""Repeated event templates are not a proof of contradictory concrete times."""
from layer1_cases import evidence, fact, known, structure, unknown
from sylph_tr.requirements.layer1_checks import check_structure
from unit.test_layer1_bundle import state_example


def test_explicit_retry_templates_need_occurrence_review_instead_of_a_false_order_conflict():
    value = structure()
    value['modules']['interaction']['facts'] = [fact(identity, 'message', {
        'message': known('msg'), 'sender': known('alice'), 'receiver': known('bob'),
        'contents': known(['m']), 'checks': known([]), 'on_success': unknown(),
        'on_failure': unknown(), 'repeat_condition': known('on each retry'),
        'scope': known('s1')}) for identity in ('send_request', 'retry_request')]
    value['relations'] = [
        {'id': 'r1', 'kind': 'before', 'from_id': 'send_request', 'to_id': 'retry_request', 'source': evidence()},
        {'id': 'r2', 'kind': 'before', 'from_id': 'retry_request', 'to_id': 'send_request', 'source': evidence()},
    ]
    report = check_structure(value)
    assert not any(d['code'] == 'order.cycle' for d in report['diagnostics'])
    assert any(d['code'] == 'order.template_cycle_requires_review' and d['status'] == 'unknown'
               for d in report['diagnostics'])
    assert report['semantic_fidelity_passed'] is False


def test_repeated_state_templates_do_not_prove_two_consumes_in_one_execution():
    value = state_example()
    accesses = value['modules']['state_and_threat']['state_facts'][1:]
    for row in accesses:
        row['fields']['repeat_condition'] = known('on each iteration')
    first, second = accesses[:2]
    value['relations'].append({'id': 'loop_back', 'kind': 'before',
        'from_id': second['id'], 'to_id': first['id'], 'source': evidence()})
    report = check_structure(value)
    assert not any(d['code'] == 'state.double_consume' for d in report['diagnostics'])
    assert any(d['code'] == 'state.occurrence_scope_unknown' for d in report['diagnostics'])


def test_single_occurrence_cycle_remains_a_structural_error():
    value = state_example()
    first, second = value['modules']['state_and_threat']['state_facts'][1:3]
    value['relations'].append({'id': 'bad_back', 'kind': 'before',
        'from_id': second['id'], 'to_id': first['id'], 'source': evidence()})
    assert any(d['code'] == 'order.cycle' and d['status'] == 'conflict'
               for d in check_structure(value)['diagnostics'])
