"""Public knowledge never authorizes a hidden receiver identity comparison."""
from copy import deepcopy

import pytest

from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan
from unit.test_semantic_action_plan import base_plan
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan, SemanticActionError


def fixture(*, literal):
    source = signed_challenge_requirement_plan()
    source['messages'][1]['fields'].insert(0, 'alice_id')
    if not literal:
        source['base_values'].append(dict(value_id='claimed_identity', kind='agent', source='received', source_role='Bob'))
    occurrence = next(r for r in source['behavior_constraints'] if r.get('message_id') == 'AuthenticationMessage'
                      and r.get('direction') == 'receive_message')
    occurrence['receive_fields'].insert(0, 'alice_id' if literal else 'claimed_identity')
    actions = base_plan()
    for step in actions['steps']:
        for op in step['operations']:
            if op.get('key_ref') == 'alice_sk': op['key_ref'] = 'AliceAuthenticationSigningPrivateKey'
            if op.get('key_ref') == 'alice_pk': op['key_ref'] = 'AliceAuthenticationVerificationKey'
            if op.get('event_id') == 'AliceRunning': op['event_id'] = 'InjectiveAgreementRunning'
            if op.get('event_id') == 'BobCommit': op['event_id'] = 'InjectiveAgreementCommit'
    return source, actions


@pytest.mark.parametrize('literal', [True, False])
def test_receiver_pattern_has_only_the_source_declared_match(literal):
    source, actions = fixture(literal=literal)
    env = elaborate_requirement_semantic_plan(source, source_text='Explicit identity receive policy.')['requirement_environment']
    result = compile_semantic_action_plan(actions, env)
    units = result['compiled_protocol']['codegen_units']
    rule = next(r for r in units if r.get('name') == 'Step_BobAccept')
    incoming = next(p for p in rule['premises'] if p['name'] == 'In')['arguments'][0]
    assert incoming.startswith("<'alice_id',") if literal else incoming.startswith('<claimed_identity,')
    if not literal:
        assert not any(a['name'] == 'Eq' and 'claimed_identity' in str(a['arguments']) for a in rule['actions'])
        assert not any('claimed_identity' in str(r) for r in units if str(r.get('name', '')).startswith('Setup'))


def test_missing_receive_binding_is_not_filled_from_the_public_sender_value():
    source, _ = fixture(literal=False)
    next(r for r in source['behavior_constraints'] if r.get('message_id') == 'AuthenticationMessage'
         and r.get('direction') == 'receive_message').pop('receive_fields')
    original = deepcopy(source)
    with pytest.raises(SemanticActionError, match='receive_pattern_unknown'):
        elaborate_requirement_semantic_plan(source, source_text='Receive a claimed identity.')
    assert source == original


def test_received_variable_is_not_a_fresh_generation_capability():
    source, actions = fixture(literal=False)
    env = elaborate_requirement_semantic_plan(source, source_text='Bob receives an unchecked claimed identity.')['requirement_environment']
    actions['steps'][-1]['operations'].insert(0, dict(kind='fresh_value', value_ref='claimed_identity'))
    with pytest.raises(SemanticActionError, match='capability.fresh_source'):
        compile_semantic_action_plan(actions, env)


def test_development_export_keeps_receiver_pattern_and_discloses_route_limit():
    from sylph_tr.verification.lean_block_export import export_lean_blocks
    source, actions = fixture(literal=False)
    env = elaborate_requirement_semantic_plan(source, source_text='Explicit unchecked receiver identity.')['requirement_environment']
    compiled = compile_semantic_action_plan(actions, env)['compiled_protocol']
    report = export_lean_blocks(env, actions, compiled)
    receive = next(r for r in report['receive_declarations'] if r['message_id'] == 'AuthenticationMessage')
    assert receive['source_fields'][0] == 'claimed_identity'
    limit = next(r for r in report['message_route_limits'] if r['message_id'] == 'AuthenticationMessage')
    assert limit['status'] == 'unsupported' and limit['proof_authority'] == 'none'
    assert limit['sender_fields'][0] == 'alice_id' and limit['receiver_fields'][0] == 'claimed_identity'
    assert report['full_refinement_proved'] is False
