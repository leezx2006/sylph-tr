"""Minimal source contrasts and grounded inputs exercise the declared boundary."""
import pytest

from layer1_cases import evidence, fact, known, structure, unknown
from sylph_tr.requirements.layer1_checks import check_structure
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record


@pytest.mark.parametrize('source,kind,relation', [
    ('If A is valid, the server MUST accept B.', 'obligation', 'conditional_trigger'),
    ('The server MAY accept B only if A is valid.', 'permission', 'necessary_condition'),
    ('The server MUST accept B.', 'obligation', None),
    ('The server MAY accept B.', 'permission', None),
    ('The server MUST NOT accept B.', 'prohibition', None),
    ('The server is not required to accept B.', 'unknown', None),
    ('Unless A is valid, the server MUST reject B.', 'obligation', 'exception'),
])
def test_modality_and_condition_minimal_contrasts_remain_unreviewed(source, kind, relation):
    record = build_language_relation_record(source)
    assert record['requirements'][0]['requirement_kind'] == kind
    assert (record['relations'][0]['type'] if record['relations'] else None) == relation
    assert all(row['review_state'] == 'pending_review' for row in record['requirements'])
    assert record['semantic_fidelity_passed'] is False


def test_ordinary_temporal_order_does_not_create_a_success_prerequisite():
    ordinary = build_language_relation_record('The server checks A before accepting B.')
    success = build_language_relation_record('Only after successfully verifying A may the server accept B.')
    assert {r['type'] for r in ordinary['relations']} == {'before'}
    assert {r['type'] for r in success['relations']} == {'before', 'requires_success'}
    assert success['requirements'][0]['requirement_kind'] == 'permission'


@pytest.mark.parametrize('domain', ['party', 'session'])
def test_quantifier_domain_is_preserved_without_resolving_it_to_an_object(domain):
    record = build_language_relation_record(f'Each {domain} MUST send A.')
    binding = next(b for b in record['context_bindings'] if b['kind'] == 'quantifier')
    assert binding['fields']['domain_span']['text'] == domain
    assert binding['fields']['object_id'] == 'unknown'
    assert binding['review_state'] == 'pending_review'


def test_missing_storage_description_does_not_become_a_prohibition():
    record = build_language_relation_record('The storage mechanism is unspecified.')
    assert record['statements'][0]['text'] == 'The storage mechanism is unspecified.'
    assert record['requirements'] == []
    assert record['semantic_fidelity_passed'] is False


@pytest.mark.parametrize('message_scope,argument,expected', [
    ('s1', 'm', 'unknown'), ('s2', 'm2', 'unknown'), ('s2', 'm', 'available'),
])
def test_same_name_or_other_session_transfer_does_not_supply_the_wrong_input(message_scope, argument, expected):
    value = structure()
    for identity, kind, name in [('s2', 'session', 's2'), ('m2', 'data', 'm')]:
        value['objects'].append({'id': identity, 'kind': kind, 'name': name, 'aliases': [],
            'scope': known('protocol' if kind == 'session' else 's2'), 'source': evidence()})
    value['modules']['interaction']['facts'] = [fact('transfer', 'message', {
        'message': known('msg'), 'sender': known('alice'), 'receiver': known('bob'),
        'contents': known(['m']), 'checks': known([]), 'on_success': unknown(),
        'on_failure': unknown(), 'repeat_condition': unknown(), 'scope': known(message_scope)})]
    value['modules']['cryptography']['facts'].append(fact('consume_input', 'operation', {
        'primitive': known('hash'), 'actor': known('bob'), 'inputs': known([argument]),
        'key': unknown(status='not_applicable'), 'outputs': known(['sig']),
        'binds': known([argument]), 'composition': unknown(), 'scope': known('s2')}))
    assert check_structure(value)['input_availability']['consume_input'] == expected
