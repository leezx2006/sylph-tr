"""Explicit key contradictions and missing key prerequisites cannot ground operations."""
from copy import deepcopy

import pytest

from layer1_cases import structure, known, unknown, fact
from sylph_tr.requirements.layer1_checks import check_structure


def two_declarations(second_knowers, *, complete=True):
    value = structure()
    value['modules']['initial_trust']['facts'] = value['modules']['initial_trust']['facts'][:1]
    second = deepcopy(value['modules']['initial_trust']['facts'][0])
    second['id'] = 'key_second'
    second['fields']['knowers'] = known(second_knowers)
    second['fields']['knowers_complete'] = known(complete)
    value['modules']['initial_trust']['facts'].append(second)
    return value


def test_complete_initial_knower_declarations_cannot_disagree():
    report = check_structure(two_declarations(['bob']))
    conflicts = [row for row in report['diagnostics'] if row['code'] == 'key.initial_knower_conflict']
    assert conflicts
    assert {'key_a', 'key_second'} <= set(conflicts[0]['fact_ids'])
    assert report['consistent'] is False


@pytest.mark.parametrize('knowers,complete,conflict', [
    (['alice'], True, False), (['alice'], False, False), ([], False, False),
    (['alice', 'bob'], False, True), (['alice', 'bob'], True, True),
])
def test_complete_knowers_are_exhaustive_but_partial_sets_are_not(knowers, complete, conflict):
    report = check_structure(two_declarations(knowers, complete=complete))
    assert any(row['code'] == 'key.initial_knower_conflict' for row in report['diagnostics']) is conflict


def test_conflicting_initial_key_declarations_cannot_supply_a_signing_key():
    value = two_declarations(['bob'])
    value['modules']['initial_trust']['facts'].append(fact('know_message', 'knowledge', {
        'holder': known('alice'), 'values': known(['m']), 'when': known('initial'), 'acquisition': known('initial')}))
    report = check_structure(value)
    assert report['input_availability']['sign_m'] == 'unknown'


def test_signing_key_marked_not_applicable_cannot_ground_downstream_signature():
    value = structure()
    operation = value['modules']['cryptography']['facts'][0]
    operation['fields']['key'] = {'status': 'not_applicable', 'value': None, 'question': ''}
    downstream = deepcopy(operation)
    downstream['id'] = 'hash_sig'
    downstream['fields'].update(primitive=known('hash'), inputs=known(['sig']), outputs=known([]))
    value['modules']['cryptography']['facts'].append(downstream)
    report = check_structure(value)
    assert any(row['code'] == 'key.required' for row in report['diagnostics'])
    assert report['input_availability']['sign_m'] == 'unknown'
    assert report['input_availability']['hash_sig'] == 'unknown'


def test_declared_key_object_without_knowledge_is_unknown_even_if_message_is_available():
    value = structure()
    knowledge = value['modules']['initial_trust']['facts'][1]
    knowledge['fields']['values'] = known(['m'])
    value['modules']['initial_trust']['facts'] = [knowledge]
    report = check_structure(value)
    assert report['input_availability']['sign_m'] == 'unknown'
    assert any(row['code'] == 'key.availability_unknown' for row in report['diagnostics'])
    assert not any(row['code'] == 'key.actor_unavailable' for row in report['diagnostics'])


def test_keyless_hash_still_works():
    value = structure()
    operation = value['modules']['cryptography']['facts'][0]
    operation['fields'].update(primitive=known('hash'),
        key={'status': 'not_applicable', 'value': None, 'question': ''})
    assert check_structure(value)['input_availability']['sign_m'] == 'available'


def test_unknown_primitive_cannot_claim_its_key_requirement_is_known():
    value = structure()
    operation = value['modules']['cryptography']['facts'][0]
    operation['fields'].update(primitive=known('unspecified_crypto_transform'),
        key={'status': 'not_applicable', 'value': None, 'question': ''})
    report = check_structure(value)
    assert report['input_availability']['sign_m'] == 'unknown'
    assert any(row['code'] == 'key.requirement_unknown' for row in report['diagnostics'])


def test_ordered_key_producer_can_supply_key_without_initial_declaration():
    value = structure()
    knowledge = value['modules']['initial_trust']['facts'][1]
    knowledge['fields']['values'] = known(['m'])
    value['modules']['initial_trust']['facts'] = [knowledge]
    producer = deepcopy(value['modules']['cryptography']['facts'][0])
    producer['id'] = 'make_key'
    producer['fields'].update(primitive=known('fresh'), inputs=known([]), outputs=known(['sk']),
        key={'status': 'not_applicable', 'value': None, 'question': ''})
    value['modules']['cryptography']['facts'].append(producer)
    assert check_structure(value)['input_availability']['sign_m'] == 'available'
    value['relations'] = [{'id': 'later_key', 'kind': 'before', 'from_id': 'sign_m',
                          'to_id': 'make_key', 'source': deepcopy(producer['source'])}]
    assert check_structure(value)['input_availability']['sign_m'] == 'unknown'


def test_old_draft_is_readable_but_not_accepted_as_current_checks():
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.requirements.requirement_outline import build_outline, source_bound_draft
    from unit.test_layer1_outline import payload, proposal
    candidate = proposal()
    candidate['structure'] = two_declarations(['bob'])
    old = build_outline(payload(), candidate)
    old['consistency'] = check_structure(old['structure'], _legacy_key_semantics=True)
    old['draft_sha256'] = canonical_sha256({k: v for k, v in old.items() if k != 'draft_sha256'})
    assert source_bound_draft(payload(), candidate, old, allow_legacy_consistency=True) == old
    with pytest.raises(ValueError, match='outline.binding'):
        source_bound_draft(payload(), candidate, old)
    altered = deepcopy(old)
    altered['consistency']['input_availability']['sign_m'] = 'forged'
    altered['draft_sha256'] = canonical_sha256({k: v for k, v in altered.items() if k != 'draft_sha256'})
    with pytest.raises(ValueError, match='outline.binding'):
        source_bound_draft(payload(), candidate, altered, allow_legacy_consistency=True)
