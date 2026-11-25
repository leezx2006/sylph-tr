"""Independent named contracts; Python records are never proof authority."""
from copy import deepcopy
import json

import pytest

from unit.test_actual_authentication import current
from sylph_tr.verification.source_stateful_v6 import prepare, render, export
from sylph_tr.verification.source_contract_v7 import (
    prepare_source_contract, lean_contract_declarations, required_contract_declarations)
from sylph_tr.verification.source_proof_bundle import check_bundle


@pytest.fixture(scope='module')
def candidate():
    env, plan, projection = current()
    return env, plan, projection, prepare(env, plan, projection)


def test_complete_public_named_contract_and_exact_existing_properties(candidate):
    env, plan, _, witness = candidate
    contract = prepare_source_contract(env, plan, witness)
    assert contract['complete'] and contract['status'] == 'closed_check_required'
    assert [len(p['named']['operations']) for p in contract['programs']] == [3, 5, 7, 1]
    assert len(contract['declaration_inventory']['keys']) == 2
    assert contract['static_contract_scope']['threat'] == {'network': 'active_dolev_yao', 'compromises': []}
    assert not contract['raw_json_soundness_proved'] and not contract['official_semantics_proved']
    assert contract['proof_authority'] == 'none' and contract['discharged_blockers'] == []
    assert json.loads(json.dumps(contract)) == contract
    source = render(witness)
    for name in required_contract_declarations(contract) + [
        'actualNamedInjectiveAgreement0', 'actualNamedOperationalExecutability',
        'actualAuthentication0', 'actualUniqueCommit0', 'actualInjectiveAgreement0',
        'actualSourceInjectiveAgreement0', 'actualOperationalExecutability']:
        assert 'theorem '+name in source and '#print axioms '+name in source
    assert 'trace ≠ []' in source
    assert 'actualNamedRunCorrespondence.mp run' in source


def test_independent_contract_does_not_invoke_generator_or_lowerer(candidate, monkeypatch):
    def forbidden(*args, **kwargs):
        pytest.fail('independent source contract invoked expected-answer generator')
    env, plan, _, witness = candidate
    monkeypatch.setattr('sylph_tr.verification.source_stateful_v6.prepare', forbidden)
    monkeypatch.setattr('sylph_tr.verification.canonical_kernel_bridge.lower_candidate', forbidden)
    monkeypatch.setattr('sylph_tr.compiler.semantic_action_compilation.compile_semantic_action_plan', forbidden)
    assert prepare_source_contract(env, plan, witness)['complete']


@pytest.mark.parametrize('mutation,code', [
    ('unknown_plan','unknown_field'), ('unknown_operation','unknown_field'),
    ('missing_operation_field','missing_field'), ('missing_transaction','mismatch'),
    ('duplicate_transaction','duplicate_program'), ('missing_operation','operation_count'),
    ('duplicate_step','duplicate_step'), ('reference_alias','map_alias'),
    ('boolean_reference','map_type'), ('missing_reference','map_domain'),
    ('binder_alias','binder_alias'), ('wrong_receive_order','mismatch'),
])
def test_independent_contract_rejects_structural_drift(candidate, mutation, code):
    env, plan, _, witness = deepcopy(candidate)
    if mutation == 'unknown_plan': plan['ignored_behavior'] = 'extra action'
    elif mutation == 'unknown_operation': plan['steps'][0]['operations'][0]['ignored'] = True
    elif mutation == 'missing_operation_field': del plan['steps'][0]['operations'][0]['value_ref']
    elif mutation == 'missing_transaction': witness['programs'].pop()
    elif mutation == 'duplicate_transaction': witness['programs'].append(deepcopy(witness['programs'][0]))
    elif mutation == 'missing_operation': plan['steps'][1]['operations'].pop()
    elif mutation == 'duplicate_step': plan['steps'].append(deepcopy(plan['steps'][0]))
    elif mutation == 'reference_alias': witness['value_references']['challenge'] = witness['value_references']['alice_id']
    elif mutation == 'boolean_reference': witness['value_references']['challenge'] = True
    elif mutation == 'missing_reference': del witness['value_references']['challenge']
    elif mutation == 'binder_alias':
        receiver = witness['programs'][2]['operations'][1]['operation']['fields']
        # Distinct received challenge/signature origins must not share a binder.
        receiver[-1][1] = receiver[-2][1]
    elif mutation == 'wrong_receive_order':
        receiver = witness['programs'][2]['operations'][1]['operation']['fields']
        receiver.reverse()
    with pytest.raises(ValueError) as error:
        prepare_source_contract(env, plan, witness)
    assert getattr(error.value, 'code', None) == 'source_contract.'+code


def test_unsupported_contract_does_not_gain_a_theorem(candidate):
    env, plan, _, witness = deepcopy(candidate)
    witness['boundaries'].append({'reason': 'unrepresented_operation'})
    contract = prepare_source_contract(env, plan, witness)
    assert not contract['complete']
    assert 'unrepresented_source_or_target_rules' in contract['reasons']
    assert lean_contract_declarations(contract) == ''
    assert required_contract_declarations(contract) == []


@pytest.mark.parametrize('mutation', ['state_persistence', 'event_arity', 'key_persistence'])
def test_actual_signatures_cannot_supply_source_declaration_meaning(candidate, mutation):
    env, plan, _, witness = deepcopy(candidate)
    name = ('State_PendingChallenge' if mutation == 'state_persistence' else
            'Event_InjectiveAgreementCommit' if mutation == 'event_arity' else
            'Ltk_AliceAuthenticationSigningPrivateKey')
    # Modify every occurrence consistently: finite signature consistency alone
    # must not override the independent frozen declaration.
    for fact in witness['actual_facts']:
        signature = fact['signature']
        if signature['name'] == name:
            if mutation == 'event_arity': signature['arity'] += 1
            else: signature['persistent'] = not signature['persistent']
    with pytest.raises(ValueError) as error:
        prepare_source_contract(env, plan, witness)
    assert error.value.code == 'source_contract.mismatch'


@pytest.mark.parametrize('flag', [1, 0, 'true', None])
def test_input_contract_requirement_is_not_truthy(candidate, tmp_path, flag):
    env, plan, projection, _ = candidate
    with pytest.raises(ValueError, match='require_input_contract must be Boolean'):
        check_bundle(tmp_path/'missing', env, plan, projection,
                     output=tmp_path/'report', require_input_contract=flag)
    assert not (tmp_path/'report').exists()


@pytest.mark.real_lean
def test_actual_named_contract_authentication_and_nonempty_witness(candidate, tmp_path):
    env, plan, projection, _ = candidate
    export(tmp_path/'bundle', env, plan, projection)
    report = check_bundle(tmp_path/'bundle', env, plan, projection, output=tmp_path/'checked',
        require_authentication=True, require_input_contract=True, timeout=120)
    assert report['kernel_checked'], report
    assert report['decoded_contract_correspondence_proved']
    assert report['named_contract_authentication_proved'] and report['named_contract_executability_proved']
    assert set(report['required_input_contract_declarations']) <= set(report['axiom_audit']['declarations'])
    assert report['accepted'] is False and report['discharged_blockers'] == []
    assert report['raw_json_correctness_proved'] is False
    assert report['official_tamarin_refinement_proved'] is False
    assert report['model_calls'] == report['tamarin_calls'] == 0
