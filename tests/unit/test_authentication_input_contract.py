"""Independent input-field certificates, including actual public compilation."""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.verification.authentication_input_contract import prepare_contract, lean_declarations
from sylph_tr.verification.proof_input_json import ProofInputError
from sylph_tr.verification.source_stateful_v6 import prepare


@pytest.fixture(scope='module')
def public_candidate():
    root = Path(__file__).resolve().parents[2]
    request = json.loads((root / 'examples/lora-v7/request.json').read_text(encoding='utf-8'))
    env = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],
        source_text=request['source_text'])['requirement_environment']
    plan = request['semantic_action_plan']
    projection = compile_semantic_action_plan(plan, validate_requirement_environment(env))
    return env, plan, prepare(env, plan, projection)


def test_public_candidate_has_all_fields_and_no_proof_authority(public_candidate):
    env, plan, request = public_candidate
    checked = prepare_contract(env, plan, request)
    assert len(checked['ordered_field_clauses']) == 24
    assert not checked['unsupported_steps']
    assert checked['discharged_blockers'] == [] and checked['proof_authority'] == 'none'
    assert not checked['json_translation_soundness_proved'] and not checked['protocol_security_proved']
    events = [c for c in checked['ordered_field_clauses'] if c['label'].endswith('.arguments')]
    assert len(events) == 2
    assert all(c['names'] == ['alice_id', 'bob_id', 'challenge', 'auth_transcript'] for c in events)
    text = lean_declarations(checked)
    assert text.count('AuthenticationInputV6.checked_interpreted_fields') == 24


def test_checker_does_not_call_generator_or_lowerer(public_candidate, monkeypatch):
    env, plan, request = public_candidate
    def forbidden(*args, **kwargs):
        pytest.fail('independent reference checker invoked generator or lowerer')
    monkeypatch.setattr('sylph_tr.verification.source_stateful_v6.prepare', forbidden)
    monkeypatch.setattr('sylph_tr.verification.canonical_kernel_bridge.lower_candidate', forbidden)
    monkeypatch.setattr('sylph_tr.generation.planning.semantic_action_plan.compile_semantic_action_plan', forbidden)
    assert prepare_contract(env, plan, request)['ordered_field_clauses']


@pytest.mark.parametrize('mutation', [
    'value_alias', 'value_missing', 'value_bool', 'state_alias', 'atom_alias',
    'state_owner', 'state_access', 'state_persistent', 'state_fields', 'state_read_order',
    'key_owner', 'key_pair', 'key_bool', 'actor', 'public_value', 'creator',
    'message_order', 'transcript_order', 'comparison_swap', 'signature_message',
    'event_order', 'event_missing', 'event_guard', 'event_role', 'operation_missing', 'extra_program',
])
def test_minimal_export_drift_is_rejected(public_candidate, mutation):
    env, plan, request = deepcopy(public_candidate)
    challenge, response, accept, registration = request['programs']
    if mutation == 'value_alias': request['value_references']['challenge'] = request['value_references']['alice_id']
    elif mutation == 'value_missing': del request['value_references']['challenge']
    elif mutation == 'value_bool': request['value_references']['challenge'] = True
    elif mutation == 'state_alias': request['state_references']['other'] = 0
    elif mutation == 'atom_alias': request['public_atoms']["'Bob'"] = request['public_atoms']["'Alice'"]
    elif mutation == 'state_owner': accept['states'][0]['owner'] += 1
    elif mutation == 'state_access': accept['states'][0]['access'] = []
    elif mutation == 'state_persistent': accept['states'][0]['signature']['persistent'] = True
    elif mutation == 'state_fields': accept['states'][0]['fields'] = []
    elif mutation == 'state_read_order': accept['operations'][0]['bindings'][0][0] = request['value_references']['alice_id']
    elif mutation == 'key_owner': response['base']['keys'][0]['owner'] += 1
    elif mutation == 'key_pair': accept['base']['keys'][1]['identity'] += 1
    elif mutation == 'key_bool': response['base']['keys'][0]['reference'] = False
    elif mutation == 'actor': response['base']['actor'] += 1
    elif mutation == 'public_value': response['base']['public_values'][0][1] += 10
    elif mutation == 'creator': challenge['operations'][0]['creator'] += 1
    elif mutation == 'message_order': response['operations'][4]['operation']['fields'].reverse()
    elif mutation == 'transcript_order': response['operations'][1]['operation']['fields'].reverse()
    elif mutation == 'comparison_swap':
        op = accept['operations'][3]['operation']
        op['left'], op['right'] = op['right'], op['left']
    elif mutation == 'signature_message': response['operations'][2]['operation']['message'] = request['value_references']['challenge']
    elif mutation == 'event_order': response['operations'][3]['operation']['fields'].reverse()
    elif mutation == 'event_missing': accept['operations'][5]['operation']['fields'].pop()
    elif mutation == 'event_guard': accept['operations'][5]['operation']['verified'] = []
    elif mutation == 'event_role':
        # Preserve the plan/program actor correspondence so the independent
        # declaration's emitter permission is the assertion being exercised.
        plan['steps'][1]['role'] = 'Bob'
        response['base']['actor'] = request['public_atoms']["'Bob'"]
    elif mutation == 'operation_missing': accept['operations'].pop()
    elif mutation == 'extra_program':
        row = deepcopy(challenge); row['source_id'] = 'Extra'; request['programs'].append(row)
    with pytest.raises(ProofInputError):
        prepare_contract(env, plan, request)


def test_joint_plan_and_export_reorder_cannot_override_declared_transcript(public_candidate):
    env, plan, request = deepcopy(public_candidate)
    plan['steps'][1]['operations'][1]['components'].reverse()
    request['programs'][1]['operations'][1]['operation']['fields'].reverse()
    with pytest.raises(ProofInputError, match='declared transcript'):
        prepare_contract(env, plan, request)


def test_missing_export_is_explicit_partial_scope(public_candidate):
    env, plan, request = deepcopy(public_candidate)
    request['programs'].pop(2)
    checked = prepare_contract(env, plan, request)
    assert checked['unsupported_steps'] == [{'step_id': 'BobAccept', 'reason': 'no exported source program'}]
    assert checked['discharged_blockers'] == []


@pytest.mark.parametrize('bad', [True, -1, '0)\naxiom injected : False'])
def test_render_reference_injection_is_rejected(public_candidate, bad):
    checked = prepare_contract(*public_candidate)
    checked['ordered_field_clauses'][0]['encoded'][0] = bad
    with pytest.raises(ProofInputError, match='natural reference'):
        lean_declarations(checked)


@pytest.mark.real_lean
def test_real_checked_field_meaning_and_false_certificate(public_candidate, tmp_path):
    from sylph_tr.verification.lean_development import LeanDevelopmentTool
    checked = prepare_contract(*public_candidate)
    tool = LeanDevelopmentTool()
    prefix = 'import SylphTRFormal.AuthenticationInputV6\nopen SylphTRFormal\n'
    path = tmp_path / 'ActualAuthenticationInput.lean'
    path.write_text(prefix + lean_declarations(checked), encoding='utf-8', newline='\n')
    result = tool.run([str(path)], timeout=90)
    (tmp_path / 'positive.log').write_text(result.stdout + result.stderr, encoding='utf-8')
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'actualInputFields23Meaning' in result.stdout and 'sorryAx' not in result.stdout
    # Recompute all hashes or bypass Python: the kernel still rejects a wrong
    # ordered-field certificate. This is a false premise, not a protocol attack.
    changed = deepcopy(checked)
    changed['ordered_field_clauses'][0]['encoded'][0] += 1
    path = tmp_path / 'WrongAuthenticationInput.lean'
    path.write_text(prefix + lean_declarations(changed), encoding='utf-8', newline='\n')
    result = tool.run([str(path)], timeout=90)
    (tmp_path / 'negative.log').write_text(result.stdout + result.stderr, encoding='utf-8')
    assert result.returncode != 0
    assert 'Tactic `decide` proved that the proposition' in result.stdout
