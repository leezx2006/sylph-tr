"""Metamorphic source renaming and adversarial captures of real target terms."""
import pytest

from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan, validate_requirement_environment
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.verification.event_compilation import check_event_compilation
from sylph_tr.verification.lean_block_export import export_lean_blocks
from unit.test_canonical_kernel_bridge import fixture, check
from unit.test_event_compilation_check import rerender
from unit.test_source_semantics import mac_requirements, mac_actions


def rename(value, old, new):
    if isinstance(value, str):
        return new if value == old else value
    if isinstance(value, list):
        return [rename(v, old, new) for v in value]
    if isinstance(value, dict):
        return {k: (v if k in {'kind', 'source', 'condition', 'first_kind', 'then_kind', 'schema_version'}
                    else rename(v, old, new)) for k, v in value.items()}
    return value


@pytest.mark.parametrize('new', ['ltk_alice_sk', 'pk_alice_sk', 'ltk_alice_sk__host_1'])
def test_key_like_source_name_preserves_independent_checks_and_export(new):
    env, plan, original = fixture()
    before = export_lean_blocks(env, plan, original['compiled_protocol'])
    changed_env, changed_plan = rename(env, 'challenge', new), rename(plan, 'challenge', new)
    changed = compile_semantic_action_plan(changed_plan, changed_env)
    report = check(changed_env, changed_plan, changed)
    assert report['status'] == 'passed', report
    assert report['local_refinement']['passed']
    assert report['local_refinement']['discharged_blockers'] == []
    after = export_lean_blocks(changed_env, changed_plan, changed['compiled_protocol'])
    # These extracted instructions use semantic slots, not source spellings.
    assert before['blocks'] == after['blocks']
    assert before['covered_operation_count'] == after['covered_operation_count']
    assert not after['full_refinement_proved']
    sender = next(r for r in changed['compiled_protocol']['codegen_units'] if r.get('name') == 'Step_AliceResponse')
    key = next(p['arguments'][-1] for p in sender['premises'] if p['name'] == 'Ltk_alice_sk')
    assert key != new
    assert next(b['term'] for b in sender['let_bindings'] if b['name'] == 'alice_signature') == f'sign(auth_transcript, {key})'


@pytest.mark.parametrize('new', ['key_K1', 'calculated_verified_auth', 'key_K1__host_1'])
def test_mac_key_and_guard_helpers_do_not_capture_the_received_nonce(new):
    requirement = mac_requirements()
    actions = mac_actions(requirement)
    requirement, actions = rename(requirement, 'challenge', new), rename(actions, 'challenge', new)
    env = elaborate_requirement_semantic_plan(requirement, source_text='Explicit key and received nonce.')['requirement_environment']
    compiled = compile_semantic_action_plan(actions, env)['compiled_protocol']
    result = check_event_compilation(validate_requirement_environment(env), actions, compiled)
    assert result['passed'], result
    sender = next(r for r in compiled['codegen_units'] if r.get('name') == 'Step_AliceResponse')
    receiver = next(r for r in compiled['codegen_units'] if r.get('name') == 'Step_BobAccept')
    key = next(p['arguments'][-1] for p in sender['premises'] if p['name'] == 'Shared_K1')
    assert key != new
    assert next(p['arguments'] for p in sender['premises'] if p['name'] == 'In') == [new]
    assert next(b['term'] for b in sender['let_bindings'] if b['name'] == 'alice_signature') == f'mac(auth_transcript, {key})'
    helper = next(b for b in receiver['let_bindings'] if b['term'].startswith('mac('))
    assert helper['name'] != new
    assert any(a['name'] == 'Eq' and a['arguments'] == ['alice_signature', helper['name']] for a in receiver['actions'])


@pytest.mark.parametrize('capture', ['data', 'different_key'])
def test_key_binding_forgery_still_fails_after_render_and_rehash(capture):
    from sylph_tr.hashing import text_sha256
    env, plan, projection = fixture()
    compiled = projection['compiled_protocol']
    sender = next(r for r in compiled['codegen_units'] if r.get('name') == 'Step_AliceResponse')
    key_fact = next(p for p in sender['premises'] if p['name'] == 'Ltk_alice_sk')
    if capture == 'data':
        key_fact['arguments'][-1] = 'challenge'
        next(b for b in sender['let_bindings'] if b['name'] == 'alice_signature')['term'] = 'sign(auth_transcript, challenge)'
    else:
        key_fact['name'] = 'Ltk_other_key'
    rerender(compiled)
    compiled['model_sha256'] = text_sha256(compiled['model_spthy'])
    assert not check_event_compilation(validate_requirement_environment(env), plan, compiled)['passed']
    assert check(env, plan, projection)['status'] == 'rejected'
    with pytest.raises(ValueError, match='compilation evidence'):
        export_lean_blocks(env, plan, compiled)


def test_mac_helper_cannot_alias_source_data_even_with_a_matching_equation():
    requirement = mac_requirements()
    env = elaborate_requirement_semantic_plan(requirement, source_text='Explicit guard.')['requirement_environment']
    actions = mac_actions(requirement)
    compiled = compile_semantic_action_plan(actions, env)['compiled_protocol']
    receiver = next(r for r in compiled['codegen_units'] if r.get('name') == 'Step_BobAccept')
    helper = next(b for b in receiver['let_bindings'] if b['term'].startswith('mac('))
    old = helper['name']; helper['name'] = 'challenge'
    for row in receiver['actions']:
        row['arguments'] = ['challenge' if term == old else term for term in row['arguments']]
    rerender(compiled)
    result = check_event_compilation(validate_requirement_environment(env), actions, compiled)
    assert not result['passed']
    assert any(row['code'] == 'event_compilation.crypto_binding' for row in result['violations'])


def test_network_key_pin_helper_cannot_capture_the_source_nonce():
    from unit.test_signature_public_key import public_key_fixture
    env, plan = public_key_fixture()
    new = 'registered_key_verified_auth'
    env, plan = rename(env, 'challenge', new), rename(plan, 'challenge', new)
    compiled = compile_semantic_action_plan(plan, env)['compiled_protocol']
    report = check_event_compilation(validate_requirement_environment(env), plan, compiled)
    assert report['passed'], report
    receiver = next(r for r in compiled['codegen_units'] if r.get('name') == 'Step_BobAccept')
    pin = next(a['arguments'] for a in receiver['actions'] if a['name'] == 'Eq' and a['arguments'][0] == 'advertised_pk')
    assert pin[1] != new
    assert any(b['name'] == pin[1] and b['term'] == 'pk_alice_sk' for b in receiver['let_bindings'])


def test_escape_name_already_declared_as_data_cannot_be_captured_either():
    env, plan, _ = fixture()
    env, plan = rename(env, 'challenge', 'ltk_alice_sk'), rename(plan, 'challenge', 'ltk_alice_sk')
    env['values'].append(dict(id='ltk_alice_sk__host_1', type={'kind': 'Nonce'},
                              creator='Alice', public=False, source='received'))
    projection = compile_semantic_action_plan(plan, env)
    assert check(env, plan, projection)['status'] == 'passed'
    sender = next(r for r in projection['compiled_protocol']['codegen_units'] if r.get('name') == 'Step_AliceResponse')
    actual = next(f['arguments'][-1] for f in sender['premises'] if f['name'] == 'Ltk_alice_sk')
    assert actual not in {row['id'] for row in env['values']}
