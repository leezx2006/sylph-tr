"""Hand-authored development fixtures, not model output or independent gold."""
from copy import deepcopy

from sylph_tr.requirements.layer1_checks import check_structure
from tests.layer1_cases import evidence, known, structure, unknown


def reports(value, prefix):
    return [d for d in check_structure(value)['diagnostics'] if d['code'].startswith(prefix)]


def key_copy(value, identity, name, kind, owners=None):
    obj = deepcopy(next(o for o in value['objects'] if o['id'] == 'sk'))
    obj.update(id=identity, name=name)
    value['objects'].append(obj)
    declaration = deepcopy(value['modules']['initial_trust']['facts'][0])
    declaration['id'] = 'decl_' + identity
    declaration['fields']['key'] = known(identity)
    declaration['fields']['key_kind'] = known(kind)
    if owners is not None:
        declaration['fields']['owners'] = known(owners)
    value['modules']['initial_trust']['facts'].append(declaration)
    return declaration


def same_as(value, left, right):
    value['relations'].append({'id': 'identity_claim', 'kind': 'same_as',
                              'from_id': left, 'to_id': right, 'source': evidence()})


def test_sign_rejects_explicit_public_key_without_guessing_from_name():
    value = structure()
    value['modules']['initial_trust']['facts'][0]['fields']['key_kind'] = known('signing_public')
    result = reports(value, 'crypto.key_kind')
    assert len(result) == 1
    assert result[0]['status'] == 'conflict'
    assert result[0]['path'].endswith('/fields/key')


def test_sign_private_is_legal_and_unknown_kind_is_not_rejected():
    value = structure()
    assert not reports(value, 'crypto.key_kind')
    value['objects'][3]['name'] = 'public_key_nonce_proof'
    value['modules']['cryptography']['facts'][0]['fields']['composition'] = unknown()
    value['modules']['initial_trust']['facts'][0]['fields']['key_kind'] = unknown()
    assert not reports(value, 'crypto.key_kind')
    assert any(d['status'] == 'unknown' for d in reports(value, 'crypto.contract_unknown'))


def test_hmac_formula_does_not_allow_derived_output_as_input_key():
    value = structure()
    key_copy(value, 'derived', 'DerivedKey', 'symmetric')
    op = value['modules']['cryptography']['facts'][0]['fields']
    op.update(primitive=known('HMAC'), key=known('derived'), outputs=known(['derived']),
              composition=known('DerivedKey := HMAC(sk_A, m)'))
    result = reports(value, 'crypto.formula_key')
    assert result and result[0]['expected'] == 'sk'
    op['key'] = known('sk')
    value['modules']['initial_trust']['facts'][0]['fields']['key_kind'] = known('symmetric')
    assert not [d for d in reports(value, 'crypto.') if d['status'] == 'conflict']


def test_hmac_public_key_material_is_not_rejected_as_a_security_policy():
    # HMAC accepts key bytes; secrecy is a protocol property, not its syntax.
    value = structure()
    declaration = value['modules']['initial_trust']['facts'][0]['fields']
    declaration.update(key_kind=known('public key'), uses=known(['mac']))
    op = value['modules']['cryptography']['facts'][0]['fields']
    op.update(primitive=known('HMAC'), composition=known('sig := HMAC(sk_A, m)'))
    assert not [d for d in reports(value, 'crypto.') if d['status'] == 'conflict']


def test_hash_and_xor_inputs_and_assignment_output_are_checked():
    value = structure()
    op = value['modules']['cryptography']['facts'][0]['fields']
    op.update(primitive=known('hash'), key=unknown(status='not_applicable'),
              inputs=known(['sig']), outputs=known(['m']), composition=known('sig := H(m)'))
    assert {d['code'] for d in reports(value, 'crypto.formula_')} == {
        'crypto.formula_inputs', 'crypto.formula_output'}
    op.update(primitive=known('XOR'), inputs=known(['m', 'sk']), outputs=known(['sig']),
              composition=known('sig := m XOR sk_A'))
    assert not [d for d in reports(value, 'crypto.') if d['status'] == 'conflict']
    assert check_structure(value)['input_availability']['sign_m'] == 'available'


def test_opaque_formula_and_ambiguous_alias_never_create_formula_conflicts():
    value = structure()
    op = value['modules']['cryptography']['facts'][0]['fields']
    op['composition'] = known('sign(m, sk_A) followed by an unspecified transform')
    result = reports(value, 'crypto.formula_')
    assert result and all(d['status'] == 'unknown' for d in result)
    op['composition'] = known('sign(m, sk_A)')
    key_copy(value, 'another', 'sk_A', 'signing_private')
    result = reports(value, 'crypto.formula_')
    assert result and all(d['status'] == 'unknown' for d in result)


def test_same_as_public_private_conflicts_but_different_owners_do_not():
    value = structure()
    key_copy(value, 'public', 'pk_A', 'signing_public', ['bob'])
    same_as(value, 'key_a', 'decl_public')
    result = reports(value, 'identity.incompatible')
    assert result and result[0]['status'] == 'conflict'
    value['modules']['initial_trust']['facts'][-1]['fields']['key_kind'] = known('signing_private')
    assert not reports(value, 'identity.incompatible')


def test_explicit_static_dh_private_public_are_distinct_and_dh_is_not_signing():
    value = structure()
    value['modules']['initial_trust']['facts'][0]['fields']['key_kind'] = known('static Diffie-Hellman private key')
    key_copy(value, 'public', 'public_ephemeral', 'static Diffie-Hellman public key')
    same_as(value, 'key_a', 'decl_public')
    assert reports(value, 'identity.incompatible')
    assert reports(value, 'crypto.key_purpose')


def test_scope_difference_alone_is_unknown_and_same_names_do_not_merge():
    value = structure()
    key_copy(value, 'other', 'sk_A', 'signing_private')
    second_session = deepcopy(value['objects'][0])
    second_session.update(id='s2', name='another session')
    value['objects'].append(second_session)
    next(o for o in value['objects'] if o['id'] == 'other')['scope'] = known('s2')
    same_as(value, 'sk', 'other')
    before = deepcopy(value)
    assert not reports(value, 'identity.incompatible')
    assert value == before


def test_constraints_are_invariant_under_id_renaming_and_fact_reordering():
    value = structure()
    value['modules']['initial_trust']['facts'][0]['fields']['key_kind'] = known('signing_public')
    expected = [(d['code'], d['status']) for d in reports(value, 'crypto.')]
    def rename(node):
        if isinstance(node, str):
            return 'opaque_9831' if node == 'sk' else node
        if isinstance(node, list):
            return [rename(item) for item in node]
        if isinstance(node, dict):
            return {key: rename(item) for key, item in node.items()}
        return node
    changed = rename(value)
    changed['modules']['initial_trust']['facts'].reverse()
    assert [(d['code'], d['status']) for d in reports(changed, 'crypto.')] == expected
