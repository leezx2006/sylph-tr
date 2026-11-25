"""Attacker assumptions must affect executable rules or block admission."""
from copy import deepcopy

import pytest

from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
from sylph_tr.compiler.protocol_dsl import validate_protocol_dsl
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan
from unit.test_semantic_action_plan import base_environment, base_plan


def requirement(compromises):
    plan = signed_challenge_requirement_plan()
    plan['threat_model'] = {'network': 'active_dolev_yao', 'compromises': compromises}
    plan['threat_assumptions'] = ['Active symbolic network; the attacker may reveal the declared signing key.'] if compromises else ['Dolev-Yao network without key compromise.']
    return plan


def test_legacy_explicit_uncompromised_keys_are_mapped_but_unknown_is_blocked():
    plan = signed_challenge_requirement_plan()
    plan['schema_version'] = 'sylph-tr.requirement-semantic-plan/1.0'
    for field in ('threat_model', 'shared_keys', 'behavior_constraints', 'atomic_groups'): plan.pop(field, None)
    result = elaborate_requirement_semantic_plan(plan, source_text='Public independent test')
    assert result['requirement_environment']['threat_model'] == {'network': 'active_dolev_yao', 'compromises': []}
    plan['threat_assumptions'] = ['The adversary controls the network.']
    with pytest.raises(SemanticActionError, match='threat_unknown'):
        elaborate_requirement_semantic_plan(plan, source_text='Public independent test')


def test_textual_post_session_reveal_cannot_be_dropped_into_audit_metadata():
    plan = signed_challenge_requirement_plan()
    plan.pop('threat_model', None)
    plan['threat_assumptions'] = ['Reveal the long-term signing key after a session completes.']
    with pytest.raises(SemanticActionError, match='threat_unsupported'):
        elaborate_requirement_semantic_plan(plan, source_text='Public independent test')


@pytest.mark.parametrize('timing,goal', [('any_time', None), ('after_commit', 'InjectiveAgreement')])
def test_explicit_reveal_resolves_to_the_actual_key_and_completion_event(timing, goal):
    plan = requirement([{'authentication_id': 'AliceAuthentication', 'timing': timing, 'goal_id': goal}])
    env = elaborate_requirement_semantic_plan(plan, source_text='Public independent test')['requirement_environment']
    cap = env['threat_model']['compromises'][0]
    assert cap['key_id'] == 'AliceAuthenticationSigningPrivateKey'
    assert cap['timing'] == timing
    if timing == 'after_commit':
        assert cap['after_event'] == 'InjectiveAgreementCommit'
    assert validate_requirement_environment(env).normalized['threat_model'] == env['threat_model']


@pytest.mark.parametrize('change,code', [
    ({'network': 'passive_only'}, 'threat_unsupported'),
    ({'compromises': None}, 'threat_unknown'),
])
def test_unsupported_and_unknown_structured_models_fail_closed(change, code):
    plan = requirement([])
    plan['threat_model'].update(change)
    with pytest.raises(SemanticActionError, match=code):
        elaborate_requirement_semantic_plan(plan, source_text='Public independent test')


def test_compromise_and_uncompromised_assumptions_cannot_both_be_confirmed():
    plan = requirement([{'authentication_id': 'AliceAuthentication', 'timing': 'any_time', 'goal_id': None}])
    plan['threat_assumptions'] = ['No key compromise.']
    with pytest.raises(SemanticActionError, match='threat_conflict'):
        elaborate_requirement_semantic_plan(plan, source_text='Public independent test')


@pytest.mark.parametrize('timing', ['after_all_sessions', None])
def test_unknown_timing_is_never_coerced_to_unrestricted_or_no_reveal(timing):
    plan = requirement([{'authentication_id': 'AliceAuthentication', 'timing': timing, 'goal_id': None}])
    with pytest.raises(SemanticActionError, match='threat_unsupported'):
        elaborate_requirement_semantic_plan(plan, source_text='Public independent test')


def test_unknown_key_and_completion_goal_are_blocking_references():
    plan = requirement([{'authentication_id': 'Missing', 'timing': 'any_time', 'goal_id': None}])
    with pytest.raises(SemanticActionError, match='threat_reference'):
        elaborate_requirement_semantic_plan(plan, source_text='Public independent test')
    plan['threat_model']['compromises'] = [{'authentication_id': 'AliceAuthentication', 'timing': 'after_commit', 'goal_id': 'Missing'}]
    with pytest.raises(SemanticActionError, match='threat_reference'):
        elaborate_requirement_semantic_plan(plan, source_text='Public independent test')


def compiled(timing):
    environment = base_environment()
    environment['threat_model'] = {'network': 'active_dolev_yao', 'compromises': [] if timing is None else [{
        'id': 'RevealAlice', 'key_id': 'alice_sk', 'timing': timing,
        **({'after_event': 'BobCommit'} if timing == 'after_commit' else {})}]}
    return compile_semantic_action_plan(base_plan(), environment)


def test_supported_capability_changes_the_compiled_tamarin_rule_not_just_provenance():
    safe, revealed = compiled(None), compiled('any_time')
    assert safe['protocol_dsl']['compromise_capabilities'] == []
    assert len(revealed['protocol_dsl']['compromise_capabilities']) == 1
    a, b = safe['compiled_protocol']['model_spthy'], revealed['compiled_protocol']['model_spthy']
    assert 'Compromise_RevealAlice' not in a
    assert 'Compromise_RevealAlice' in b
    assert 'Reveal_alice_sk' in b
    assert 'Out(ltk_alice_sk)' in b
    assert safe['compiled_protocol']['model_sha256'] != revealed['compiled_protocol']['model_sha256']
    # No compromise exception is silently added to weaken the security goal.
    assert all(not prop['compromise_exceptions'] for prop in revealed['protocol_dsl']['security_properties'])


def test_completion_timing_becomes_an_explicit_tamarin_trace_restriction():
    anytime, after = compiled('any_time'), compiled('after_commit')
    assert 'RevealAfter_RevealAlice' not in anytime['compiled_protocol']['model_spthy']
    source = after['compiled_protocol']['model_spthy']
    assert 'restriction RevealAfter_RevealAlice:' in source
    assert 'BobCommit' in source
    assert '#completion_time < #reveal_time' in source
    assert after['compiled_protocol']['dsl_validation']['passed']
    assert after['compiled_protocol']['local_derivability']['passed']


def test_imported_unknown_timing_and_unemitted_gate_cannot_bypass_validation():
    dsl = deepcopy(compiled('after_commit')['protocol_dsl'])
    dsl['compromise_capabilities'][0]['after_event'] = 'Missing'
    assert any(v['code'] == 'dsl.compromise.completion_event' for v in validate_protocol_dsl(dsl)['violations'])
    dsl['compromise_capabilities'][0] = {'id': 'C', 'key_id': 'alice_sk', 'kind': 'reveal_long_term_key', 'timing': 'after_all_sessions'}
    assert any(v['code'] == 'dsl.compromise.fields' for v in validate_protocol_dsl(dsl)['violations'])


def test_legacy_imported_environment_cannot_hide_positive_compromise_in_provenance():
    environment = elaborate_requirement_semantic_plan(signed_challenge_requirement_plan(), source_text='Fixture')['requirement_environment']
    environment.pop('threat_model')
    environment['provenance']['threat_assumptions'] = ['Attacker reveals the signing key after completion.']
    with pytest.raises(SemanticActionError, match='threat_unsupported'):
        validate_requirement_environment(environment)


def test_imported_explicit_model_cannot_disagree_with_its_bound_audit_text():
    environment = elaborate_requirement_semantic_plan(signed_challenge_requirement_plan(), source_text='Fixture')['requirement_environment']
    environment['provenance']['threat_assumptions'] = ['Attacker may reveal the signing private key.']
    with pytest.raises(SemanticActionError, match='threat_conflict'):
        validate_requirement_environment(environment)


def test_completion_condition_cannot_be_replaced_with_anytime_reveal():
    plan = requirement([{'authentication_id': 'AliceAuthentication', 'timing': 'any_time', 'goal_id': None}])
    plan['threat_assumptions'] = ['The signing key may be revealed after session completion.']
    with pytest.raises(SemanticActionError, match='threat_conflict'):
        elaborate_requirement_semantic_plan(plan, source_text='Public independent test')


def test_compromise_in_legacy_abstractions_is_not_ignored_when_threat_list_empty():
    environment = elaborate_requirement_semantic_plan(signed_challenge_requirement_plan(), source_text='Fixture')['requirement_environment']
    environment.pop('threat_model')
    environment['provenance'].update(threat_assumptions=[], modeling_abstractions=['The attacker may reveal the signing key after completion.'])
    with pytest.raises(SemanticActionError, match='threat_unsupported'):
        validate_requirement_environment(environment)


def test_direct_dsl_cannot_silently_restrict_an_anytime_reveal_with_a_second_policy():
    dsl = deepcopy(compiled('any_time')['protocol_dsl'])
    dsl['compromise_capabilities'].append({**dsl['compromise_capabilities'][0], 'id': 'SecondPolicy', 'after_event': 'BobCommit'})
    assert any(v['code'] == 'dsl.compromise.duplicate_key_policy' for v in validate_protocol_dsl(dsl)['violations'])


@pytest.mark.parametrize('text', [
    'The intruder may steal the private signing key.',
    'The attacker can obtain Alice private key.',
    'The signing key is available to the adversary.',
    '攻击者在会话结束后获取 Alice 的私钥。',
])
def test_alternative_private_key_access_wording_is_not_compiled_as_no_compromise(text):
    plan = requirement([])
    plan['threat_assumptions'] = [text]
    with pytest.raises(SemanticActionError, match='threat_conflict'):
        elaborate_requirement_semantic_plan(plan, source_text=text)


def test_access_to_public_key_is_not_itself_a_private_key_compromise():
    plan = requirement([])
    plan['threat_assumptions'] = ['Dolev-Yao without key compromise; the attacker can obtain the public verification key.']
    assert elaborate_requirement_semantic_plan(plan, source_text='Public key known')['requirement_environment']['threat_model']['compromises'] == []
