"""Receive decomposition must not depend on tuple field order."""
from copy import deepcopy
import pytest
from unit.test_protocol_dsl import challenge_response, var, pair
from sylph_tr.compiler.protocol_dsl import compile_protocol_dsl, validate_protocol_dsl
from sylph_tr.compiler.scoped_protocol_ir import _receive_bindings


def hashed(term):
    return {'kind': 'hash', 'term': term}


@pytest.mark.parametrize('message', [
    pair(var('Na', 'nonce'), hashed(var('Na', 'nonce'))),
    pair(hashed(var('Na', 'nonce')), var('Na', 'nonce')),
    pair(hashed(pair(var('Na', 'nonce'), var('Na', 'nonce'))),
         pair(hashed(var('Na', 'nonce')), var('Na', 'nonce'))),
])
def test_readable_siblings_authorize_hash_comparison_in_both_compiler_layers(message):
    dsl = challenge_response()
    dsl['transitions'][0]['send'] = deepcopy(message)
    dsl['transitions'][1]['receive'] = deepcopy(message)
    checked = validate_protocol_dsl(dsl)
    assert checked['passed'], checked['violations']
    compiled = compile_protocol_dsl(dsl)
    assert compiled['model_spthy']
    readable, hidden = _receive_bindings(message, path='receive', already_bound=set(), available_keys=set())
    assert any(row[0] == 'Na' for row in readable)
    assert hidden == []


@pytest.mark.parametrize('message', [
    hashed(var('Na', 'nonce')),
    hashed(pair(var('Na', 'nonce'), hashed(var('Na', 'nonce')))),
    pair(hashed(var('Na', 'nonce')), var('Other', 'nonce')),
])
def test_opaque_preimages_cannot_supply_their_own_knowledge(message):
    _, hidden = _receive_bindings(message, path='receive', already_bound=set(), available_keys=set())
    assert any(row[0] == 'Na' for row in hidden)
    dsl = challenge_response()
    dsl['transitions'][1]['receive'] = deepcopy(message)
    checked = validate_protocol_dsl(dsl)
    assert not checked['passed']
    assert any(row['code'] == 'dsl.receive.noninvertible_binding' for row in checked['violations'])


def test_existing_prestate_knowledge_remains_usable_without_plaintext():
    _, hidden = _receive_bindings(hashed(var('Na', 'nonce')), path='receive',
        already_bound={'Na'}, available_keys=set())
    assert hidden == []
