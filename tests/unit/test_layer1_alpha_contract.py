"""An opaque identifier must not select which bounded provenance survives."""
from copy import deepcopy

from layer1_cases import evidence, fact, known, structure, unknown
from sylph_tr.requirements import layer1_checks


def _competing_producers():
    value = structure()
    for identity in ('x', 'y', 'z'):
        value['objects'].append({'id': identity, 'kind': 'data', 'name': identity,
            'aliases': [], 'scope': known('s1'), 'source': evidence()})
    rows = []
    for identity, inputs, output in [('a_future', [], 'x'), ('b_early', [], 'x'),
                                     ('middle', ['x'], 'y'), ('finish', ['y'], 'z')]:
        rows.append(fact(identity, 'operation', {
            'primitive': known('hash' if inputs else 'fresh'), 'actor': known('alice'),
            'inputs': known(inputs), 'key': unknown(status='not_applicable'),
            'outputs': known([output]), 'binds': known(inputs),
            'composition': unknown(), 'scope': known('s1')}))
    value['modules']['cryptography']['facts'] = rows
    value['relations'] = [{'id': 'r', 'kind': 'before', 'from_id': 'middle',
                           'to_id': 'a_future', 'source': evidence()}]
    value['statements'][0]['fact_ids'] = ['role_a', 'key_a', 'know_m', *[f['id'] for f in rows]]
    return value


def test_bounded_provenance_verdict_is_invariant_under_opaque_id_renaming(monkeypatch):
    value = _competing_producers()
    # The complete search has the legitimate b_early -> middle -> finish path.
    assert layer1_checks.check_structure(value)['input_availability']['finish'] == 'available'
    renamed = deepcopy(value)
    renamed['modules']['cryptography']['facts'][0]['id'] = 'z_future'
    renamed['relations'][0]['to_id'] = 'z_future'
    renamed['statements'][0]['fact_ids'][-4] = 'z_future'
    # Exercise the existing pruning boundary without constructing 65 producers.
    # The bounded answer may be unknown, but it must not depend on spelling.
    monkeypatch.setattr(layer1_checks, 'MAX_AVAILABILITY_PATHS', 1)
    before = layer1_checks.check_structure(value)
    after = layer1_checks.check_structure(renamed)
    assert before['input_availability']['finish'] == after['input_availability']['finish']
    assert before['consistent'] == after['consistent']
