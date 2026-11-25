"""Finite text bridges must not erase negation, time, scope or capabilities."""
from copy import deepcopy

import pytest

from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan
from unit.test_semantic_action_plan import base_environment, base_plan


def plan_for(text, *, structured=True):
    plan = signed_challenge_requirement_plan()
    plan['threat_assumptions'] = [text]
    if structured:
        plan['threat_model'] = {'network': 'active_dolev_yao', 'compromises': []}
    else:
        plan['schema_version'] = 'sylph-tr.requirement-semantic-plan/1.0'
        for key in ('threat_model', 'shared_keys', 'behavior_constraints', 'atomic_groups'): plan.pop(key, None)
    return plan


def admitted(text, entry, *, structured=True):
    if entry == 'plan':
        return elaborate_requirement_semantic_plan(plan_for(text, structured=structured), source_text=text)['requirement_environment']
    environment = elaborate_requirement_semantic_plan(plan_for('Private keys are not compromised.'), source_text='Fixture')['requirement_environment']
    environment['provenance']['threat_assumptions'] = [text]
    if not structured:
        environment.pop('threat_model')
    return validate_requirement_environment(environment).normalized


@pytest.mark.parametrize('entry', ['plan', 'import'])
@pytest.mark.parametrize('text', [
    'Private keys are never compromised.',
    'The signing key cannot be compromised.',
    'The private key is never revealed to the adversary.',
    '私钥永不泄露。',
    '私钥不会被泄露。',
    "Private keys aren't compromised.",
    'Private keys can never be revealed.',
    'The attacker cannot obtain the private key.',
    'No disclosure of private keys.',
    '私钥永远不会被泄露。',
    '私钥不会被攻击者获取。',
])
def test_unconditional_negative_is_not_a_positive_reveal(text, entry):
    assert admitted(text, entry)['threat_model']['compromises'] == []


@pytest.mark.parametrize('entry', ['plan', 'import'])
@pytest.mark.parametrize('structured', [False, True])
@pytest.mark.parametrize('text', [
    '密钥在第一次会话前不泄露，之后全部公开。',
    'The key is not compromised until the first session; afterwards it is public.',
    'Keys remain uncompromised only before session completion.',
    'Dolev-Yao without key compromise unless Alice is corrupted.',
    'Only Alice\'s signing key is uncompromised; Bob\'s key can be revealed.',
    'Some private keys are never compromised.',
    "For Alice, no key compromise.",
    '发送者的私钥永不泄露。',
])
def test_conditional_or_partial_negative_cannot_become_global_no_reveal(text, entry, structured):
    with pytest.raises(SemanticActionError, match='threat_(?:unknown|unsupported|conflict)'):
        admitted(text, entry, structured=structured)


@pytest.mark.parametrize('entry', ['plan', 'import'])
@pytest.mark.parametrize('text', [
    'Dolev-Yao without key compromise; the attacker can forge signatures.',
    'Private keys are never compromised. The adversary may manufacture valid signatures.',
    'Private keys are never compromised. The attacker can create valid signatures without possessing a private key.',
    '私钥永不泄露。攻击者无需私钥就能生成合法签名。',
    '私钥永不泄露，但攻击者可以伪造签名。',
])
def test_additional_signature_forgery_is_explicitly_unsupported(text, entry):
    with pytest.raises(SemanticActionError, match='threat_unsupported'):
        admitted(text, entry)


@pytest.mark.parametrize('entry', ['plan', 'import'])
@pytest.mark.parametrize('text', [
    'Private keys are not never compromised.',
    'It is not true that private keys are never compromised.',
    'It is false that private keys are never compromised.',
    'It would be incorrect to assume uncompromised private keys.',
    'The allegation that private keys are never compromised is disputed.',
    '私钥永不泄露这一点是不成立的。',
    'The attacker may not obtain the private key.',
    'Private keys are never compromised?',
    '不能保证私钥不泄露。',
    'Private keys are never compromised; the attacker can obtain the signing key.',
])
def test_double_negation_uncertainty_and_conflict_stay_blocking(text, entry):
    with pytest.raises(SemanticActionError, match='threat_(?:unknown|unsupported|conflict)'):
        admitted(text, entry)


def test_accepted_unconditional_negative_compiles_to_no_reveal_rules():
    text = 'The private key is never revealed to the adversary.'
    reviewed = admitted(text, 'plan')
    environment = base_environment()
    environment['threat_model'] = deepcopy(reviewed['threat_model'])
    environment['provenance'] = deepcopy(reviewed['provenance'])
    compiled = compile_semantic_action_plan(base_plan(), environment)
    assert compiled['protocol_dsl']['compromise_capabilities'] == []
    assert 'Compromise_' not in compiled['compiled_protocol']['model_spthy']
    assert 'RevealAfter_' not in compiled['compiled_protocol']['model_spthy']
    assert all(not goal['compromise_exceptions'] for goal in compiled['protocol_dsl']['security_properties'])


@pytest.mark.parametrize('entry', ['plan', 'import'])
@pytest.mark.parametrize('continuation', [
    'After the first session they become public.',
    'Thereafter the attacker can obtain it.',
    '之后全部公开。',
    '随后攻击者能获取它们。',
    'That holds until the first session; then they become public.',
    'That is false.',
    '上述说法不成立。',
    'Except at noon.',
    'But only during setup.',
    'This restriction has exceptions.',
    'Its value becomes public.',
    'Each participant reveals it.',
    'A later message publishes it.',
])
def test_conditions_in_a_separate_bound_text_entry_are_not_lost(entry, continuation):
    plan = plan_for('Private keys are never compromised.')
    plan['modeling_abstractions'] = [continuation]
    if entry == 'plan':
        operation = lambda: elaborate_requirement_semantic_plan(plan, source_text='Fixture')
    else:
        environment = admitted('Private keys are never compromised.', 'plan')
        environment['provenance']['modeling_abstractions'] = [continuation]
        operation = lambda: validate_requirement_environment(environment)
    with pytest.raises(SemanticActionError, match='threat_(?:unknown|unsupported|conflict)'):
        operation()


def multi_key_plan(text, second_kind):
    plan = plan_for(text)
    other = deepcopy(plan['authentications'][0])
    other.update(authentication_id='BobAuthentication', producer_role='Bob', verifier_role='Alice',
                 evidence_ref='bob_evidence', verified_ref='verified_bob', kind=second_kind)
    if second_kind == 'mac':
        other.pop('key_initialization')
        other.update(shared_key_id='ExplicitSharedKey', verification_key_id='ExplicitSharedKey', verification_trust_source='initial')
        plan['shared_keys'].append(dict(key_id='ExplicitSharedKey', owners=['Alice', 'Bob'], kind='initial',
            initialization='at_most_once', instance_scope='global'))
    plan['authentications'].append(other)
    return plan


@pytest.mark.parametrize('entry', ['plan', 'import'])
@pytest.mark.parametrize('second_kind,text', [
    ('signature', 'The signing key cannot be compromised.'),
    ('mac', 'Signing keys are never compromised.'),
    ('mac', '私钥永不泄露。'),
])
def test_a_single_key_or_key_class_cannot_protect_unrelated_keys(entry, second_kind, text):
    plan = multi_key_plan('No key compromise.', second_kind)
    environment = elaborate_requirement_semantic_plan(plan, source_text='Fixture')['requirement_environment']
    assert len([row for row in environment['keys'] if row['kind'] in ('signing_private', 'shared')]) == 2
    if entry == 'plan':
        plan['threat_assumptions'] = [text]
        operation = lambda: elaborate_requirement_semantic_plan(plan, source_text=text)
    else:
        environment['provenance']['threat_assumptions'] = [text]
        operation = lambda: validate_requirement_environment(environment)
    with pytest.raises(SemanticActionError, match='threat_unknown'):
        operation()


def test_separate_unconditional_key_class_claims_can_cover_all_generated_keys():
    plan = multi_key_plan('Signing keys are never compromised.', 'mac')
    plan['threat_assumptions'].append('Shared keys are never compromised.')
    environment = elaborate_requirement_semantic_plan(plan, source_text='Fixture')['requirement_environment']
    assert environment['threat_model']['compromises'] == []
    assert validate_requirement_environment(environment).normalized['threat_model']['compromises'] == []


@pytest.mark.parametrize('entry', ['plan', 'import'])
@pytest.mark.parametrize('extra', [
    'We reject the claim that the attacker cannot forge signatures.',
    'The attacker can impersonate any honest role.',
    'The attacker has an unrecognized supernatural ability.',
    'All keys become public.',
    'Valid signatures are freely available to everybody.',
    'Signatures are somehow generated without restriction.',
])
def test_unknown_outer_negations_and_capability_predicates_require_review(entry, extra):
    plan = plan_for('Private keys are never compromised.')
    plan['threat_assumptions'].append(extra)
    if entry == 'plan':
        operation = lambda: elaborate_requirement_semantic_plan(plan, source_text='Fixture')
    else:
        environment = admitted('Private keys are never compromised.', 'plan')
        environment['provenance']['threat_assumptions'].append(extra)
        operation = lambda: validate_requirement_environment(environment)
    with pytest.raises(SemanticActionError, match='threat_(?:unknown|unsupported|conflict)'):
        operation()


@pytest.mark.parametrize('extra', [
    'The attacker cannot forge signatures.',
    'The attacker can obtain the public verification key.',
    'The adversary controls the public network.',
    'Symbolic ordinary signatures and tuples.',
])
def test_known_neutral_network_public_key_and_negative_forgery_clauses_stay_usable(extra):
    plan = plan_for('Private keys are never compromised.')
    plan['threat_assumptions'].append(extra)
    environment = elaborate_requirement_semantic_plan(plan, source_text='Fixture')['requirement_environment']
    assert environment['threat_model']['compromises'] == []
    assert validate_requirement_environment(environment).normalized['threat_model']['compromises'] == []


@pytest.mark.parametrize('entry', ['plan', 'import'])
@pytest.mark.parametrize('note', [
    'Executable operator elaboration adds a distinct verifier-local transcript alias, '
    'transports every non-public component on its unique legal message edge, and '
    'carries verifier-owned continuation values through one non-initial linear state.',
    'This linear state stores its challenge values and is consumed after verification.',
    'Each message transports its own public components on a legal edge.',
    'The local transcript contains its component list.',
    '线性状态保存其字段并在验证后消费。',
])
def test_concrete_model_operations_do_not_turn_object_possessives_into_threat_claims(entry, note):
    plan = plan_for('Private keys are never compromised.')
    plan['modeling_abstractions'].append(note)
    if entry == 'plan':
        environment = elaborate_requirement_semantic_plan(plan, source_text='Fixture')['requirement_environment']
    else:
        environment = admitted('Private keys are never compromised.', 'plan')
        environment['provenance']['modeling_abstractions'].append(note)
        environment = validate_requirement_environment(environment).normalized
    assert environment['threat_model']['compromises'] == []
