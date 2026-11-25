"""Explicit source adversary claims cannot disappear into unchanged metadata."""
import json
from pathlib import Path
from copy import deepcopy
import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.requirements.semantic_action_environment import validate_canonical_requirement_environment

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize('statement,code', [
    ('The attacker can forge signatures.', 'unsupported'),
    ('The adversary can obtain the signing key.', 'conflict'),
    ('The attacker can invert every hash.', 'unknown'),
    ('攻击者可以伪造签名。', 'unsupported'),
])
@pytest.mark.parametrize('entry', ['elaboration', 'environment'])
def test_direct_source_capability_is_not_ignored(statement, code, entry):
    request = json.loads((ROOT/'examples/lora-v7/request.json').read_text(encoding='utf-8'))
    source = request['source_text']+'\n'+statement
    if entry == 'elaboration':
        with pytest.raises(ValueError, match='threat_'+code):
            elaborate_requirement_semantic_plan(request['requirement_semantic_plan'], source_text=source)
    else:
        env = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],
            source_text=request['source_text'])['requirement_environment']
        env['provenance']['natural_language_sha256'] = canonical_sha256(source.strip())
        with pytest.raises(ValueError, match='threat_'+code):
            validate_canonical_requirement_environment(env, source_text=source)


@pytest.mark.parametrize('statement', [
    'The attacker cannot forge signatures.', 'The attacker cannot obtain the private key.',
    '攻击者不能伪造签名。',
])
def test_known_negative_capabilities_remain_valid(statement):
    request = json.loads((ROOT/'examples/lora-v7/request.json').read_text(encoding='utf-8'))
    source = request['source_text']+'\n'+statement
    env = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'], source_text=source)['requirement_environment']
    assert validate_canonical_requirement_environment(env, source_text=source).normalized['threat_model']['compromises'] == []


@pytest.mark.parametrize('statement', [
    'The attacker controls the network. It can forge signatures.',
    'The attacker controls the network; he can forge signatures.',
    'The attacker controls the network. They can invert hashes.',
    'All private keys become public after the first session.',
    'Private keys are disclosed.',
    'Private keys are never compromised. Afterwards they become public.',
    '私钥永不泄露。第一次会话后全部公开。',
])
@pytest.mark.parametrize('entry', ['elaboration', 'environment'])
def test_source_continuations_and_passive_disclosure_fail_closed(statement, entry):
    request = json.loads((ROOT/'examples/lora-v7/request.json').read_text(encoding='utf-8'))
    source = request['source_text'] + '\n' + statement
    with pytest.raises(ValueError, match='threat_(unsupported|conflict|unknown)'):
        if entry == 'elaboration':
            elaborate_requirement_semantic_plan(request['requirement_semantic_plan'], source_text=source)
        else:
            env = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],
                source_text=request['source_text'])['requirement_environment']
            env['provenance']['natural_language_sha256'] = canonical_sha256(source.strip())
            validate_canonical_requirement_environment(env, source_text=source)


@pytest.mark.parametrize('statement', [
    'The attacker controls the network. It cannot forge signatures.',
    'Private keys are never compromised.', 'The signing key cannot be compromised.',
    'The private key is never revealed to the adversary.', '私钥永不泄露。',
    'The attacker controls the network. Alice signs the challenge.',
    'Bob verifies signatures using the public key.',
    'Keys are uncompromised. This explicit static-role symbolic development model does not claim full standard conformance.',
    'Private keys are never compromised. The message transports its component.',
    'Use a Dolev-Yao network without key compromise and symbolic signatures.',
    'Use an active Dolev-Yao network without key compromise and symbolic hashes.',
    'Require an executable trace, with an active Dolev-Yao network and no key compromise.',
    'Check honest executability and injective agreement under uncompromised signing keys and a Dolev-Yao-controlled network.',
    'Signing keys are repeatably registered, never revealed, and symbolic signatures do not reveal messages.',
])
def test_source_scope_controls_preserve_honest_operations(statement):
    request = json.loads((ROOT/'examples/lora-v7/request.json').read_text(encoding='utf-8'))
    source = request['source_text'] + '\n' + statement
    env = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'], source_text=source)['requirement_environment']
    assert validate_canonical_requirement_environment(env, source_text=source).normalized['threat_model']['compromises'] == []


@pytest.mark.parametrize('statement', ['Private keys are never compromised?', '私钥永不泄露？'])
def test_source_question_is_not_promoted_to_unconditional_policy(statement):
    request = json.loads((ROOT/'examples/lora-v7/request.json').read_text(encoding='utf-8'))
    with pytest.raises(ValueError, match='threat_unknown'):
        elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],
            source_text=request['source_text']+'\n'+statement)


def test_embedded_json_boundaries_do_not_hide_policy_or_create_false_key_access():
    request = json.loads((ROOT/'examples/lora-v7/request.json').read_text(encoding='utf-8'))
    harmless = json.dumps({'key': 'a_reference', 'public': True, 'description': 'Keys are uncompromised.'})
    elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],source_text=request['source_text']+'\n'+harmless)
    for threat in ('All private keys become public after the first session.', 'The attacker can forge signatures.'):
        embedded = json.dumps({'description':threat})
        with pytest.raises(ValueError,match='threat_(conflict|unknown|unsupported)'):
            elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],source_text=request['source_text']+'\n'+embedded)
    for policy in ({'private keys':'become public'}, {'attacker':'can forge signatures'}):
        with pytest.raises(ValueError,match='threat_(conflict|unknown|unsupported)'):
            elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],source_text=request['source_text']+'\n'+json.dumps(policy))


def test_explicit_structured_timing_reference_must_match_actual_contract():
    from sylph_tr.requirements.threat_model import check_source_adversary_declarations
    prefix='The attacker can obtain the shared key. Its explicit structured timing is '
    actual={'network':'active_dolev_yao','compromises':[{'timing':'any_time'}]}
    check_source_adversary_declarations(prefix+'any_time.',actual)
    for tail in ('after_commit.', 'any_time except in the first session.', 'any_time?'):
        with pytest.raises(ValueError,match='threat_unknown'):
            check_source_adversary_declarations(prefix+tail,actual)


@pytest.mark.parametrize('ending',['never revealed before the first session', 'never revealed, but published after acceptance', 'revealed', 'never revealed, but publicly available'])
def test_coordinated_key_policy_retains_positive_and_scoped_disclosure(ending):
    from sylph_tr.requirements.threat_model import check_source_adversary_declarations
    with pytest.raises(ValueError,match='threat_(conflict|unknown)'):
        check_source_adversary_declarations('Signing keys are repeatably registered, '+ending+'.',
            {'network':'active_dolev_yao','compromises':[]})
