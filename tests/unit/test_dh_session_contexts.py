"""Actual DH-share locators, never a fabricated nonce or authentication proof."""
from copy import deepcopy
from pathlib import Path
import json
import pytest
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.verification.canonical_kernel_bridge import lower_candidate

HERE = Path(__file__).resolve().parents[1] / 'fixtures/encrypted_sign_and_mac'

def source_case():
    return json.loads((HERE / 'request.json').read_text(encoding='utf8'))

def environment(value):
    return elaborate_requirement_semantic_plan(value['requirement_semantic_plan'], source_text=value['source_text'])['requirement_environment']

def test_actual_source_dh_contexts_preserve_all_claims_and_encrypted_wire_payloads():
    value = source_case()
    req = value['requirement_semantic_plan']
    assert not any(v['source'] == 'fresh' for v in req['base_values'])
    assert {g['session_ref'] for g in req['security_intents']} == {'alice_share', 'bob_share'}
    env = environment(value)
    assert validate_requirement_environment(env).normalized == env
    result = compile_semantic_action_plan(value['semantic_action_plan'], env)
    code = result['compiled_protocol']['model_spthy']
    assert code.encode('utf8') == (HERE / 'model.spthy').read_bytes()
    assert 'Out(alice_share)' in code and 'Out(<bob_share, cipher_b>)' in code and 'Out(cipher_a)' in code
    assert 'Out(Envelope' not in code and 'Out(sig_' not in code and 'Out(mac_' not in code
    assert 'sig_b = fst(AuthPairB)' in code and 'mac_b = snd(AuthPairB)' in code
    goals = {u['name'] for u in result['compiled_protocol']['codegen_units'] if u['kind'] == 'lemma'}
    assert {g['goal_id'] for g in req['security_intents']} < goals
    assert len(goals) == 7  # Six source claims plus actual-path executability.
    assert 'derived_aead_keys.concrete_refinement_unproved' in result['compiled_protocol']['compiler_report']['certification_blockers']
    with pytest.raises(Exception) as rejected:
        lower_candidate(env, value['semantic_action_plan'], projection=result)
    assert getattr(rejected.value, 'unsupported', False)

@pytest.mark.parametrize('ref', ['session_key', 'mac_key', 'sig_a', 'alice_id', None])
def test_other_types_cannot_be_promoted_to_session_locators(ref):
    value = source_case()
    goal = next(g for g in value['requirement_semantic_plan']['security_intents'] if g['kind'] == 'secrecy')
    goal['session_ref'] = ref
    goal['data_refs'] = list(dict.fromkeys(['session_key', ref])) if ref is not None else ['session_key']
    with pytest.raises(SemanticActionError) as rejected:
        environment(value)
    assert rejected.value.code == 'requirement_plan.goal_context_conflict'

def test_authentication_locator_must_still_be_carried_by_the_acceptance_state():
    value = source_case()
    next(s for s in value['requirement_semantic_plan']['states'] if s['state_id'] == 'AwaitBob')['fields'].remove('alice_share')
    with pytest.raises(SemanticActionError) as rejected:
        environment(value)
    assert rejected.value.code == 'requirement_plan.goal_context_conflict'

def test_missing_mac_check_cannot_emit_the_original_commit():
    value = source_case()
    step = next(s for s in value['semantic_action_plan']['steps'] if s['step_id'] == 'AliceCheckRespond')
    step['operations'] = [o for o in step['operations'] if o['kind'] != 'verify_mac']
    with pytest.raises(SemanticActionError) as rejected:
        compile_semantic_action_plan(value['semantic_action_plan'], environment(value))
    assert rejected.value.code == 'event.commit_before_verification'

def test_imported_context_does_not_turn_a_key_into_a_dh_share():
    env = environment(source_case())
    secret = next(c for c in env['source_semantics']['secrecy_contexts'] if c['observer_role'] == 'Alice')
    secret['session_ref'] = 'session_key'
    secret['data_refs'] = ['session_key']
    with pytest.raises(SemanticActionError) as rejected:
        validate_requirement_environment(env)
    assert rejected.value.code == 'requirement_plan.goal_context_conflict'

def test_context_support_does_not_allow_fresh_generation_of_a_share():
    value = source_case()
    op = value['semantic_action_plan']['steps'][0]['operations'][0]
    op['value_ref'] = 'alice_share'
    with pytest.raises(SemanticActionError) as rejected:
        compile_semantic_action_plan(value['semantic_action_plan'], environment(value))
    assert rejected.value.code == 'capability.fresh_source'
