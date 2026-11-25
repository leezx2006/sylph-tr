"""Current-v3 shared AEAD contract controls, not protocol-family data."""
from copy import deepcopy
import pytest
from sylph_tr.requirements.requirement_semantic_plan import (
    REQUIREMENT_SEMANTIC_PLAN_VERSION, elaborate_requirement_semantic_plan, requirement_semantic_plan_contract)
from sylph_tr.generation.semantic_action_plan import (
    SEMANTIC_ACTION_PLAN_VERSION, SemanticActionError, compile_semantic_action_plan,
    elaborate_semantic_action_plan, semantic_action_plan_contract, validate_requirement_environment)
from sylph_tr.domain.json_schema import validate_json_schema
from current_requirements import source_message_occurrences, source_atomic_groups
from integration.test_semantic_action_pipeline import _fixture_toolchain_identity  # noqa: F401


def aead_fixture():
    plan = dict(schema_version=SEMANTIC_ACTION_PLAN_VERSION, protocol_id='SharedAeadChallenge', steps=[
        dict(step_id='Challenge',role='Bob',operations=[
            dict(kind='fresh_value',value_ref='challenge'),dict(kind='create_state',state_id='Pending'),
            dict(kind='send_message',message_id='ChallengeMessage')]),
        dict(step_id='Respond',role='Alice',operations=[
            dict(kind='receive_message',message_id='ChallengeMessage'),
            dict(kind='build_transcript',output_ref='payload',components=['alice','bob','challenge']),
            dict(kind='encrypt_shared',key_ref='AB',message_ref='payload',output_ref='cipher'),
            dict(kind='emit_running',event_id='AgreementRunning'),dict(kind='send_message',message_id='ResponseMessage')]),
        dict(step_id='Accept',role='Bob',operations=[
            dict(kind='receive_message',message_id='ResponseMessage'),dict(kind='consume_state',state_id='Pending'),
            dict(kind='build_transcript',output_ref='payload',components=['alice','bob','challenge']),
            dict(kind='decrypt_shared',key_ref='AB',ciphertext_ref='cipher',output_ref='recovered'),
            dict(kind='compare_bound_field',left_ref='recovered',right_ref='payload'),
            dict(kind='verify_shared_ciphertext',key_ref='AB',message_ref='recovered',ciphertext_ref='cipher',output_ref='checked'),
            dict(kind='emit_commit',event_id='AgreementCommit'),dict(kind='terminate')])])
    messages=[dict(message_id='ChallengeMessage',sender='Bob',receiver='Alice',fields=['challenge']),
        dict(message_id='ResponseMessage',sender='Alice',receiver='Bob',fields=['cipher'])]
    comparison=dict(constraint_id='ComparePayload',kind='compare',role='Bob',left_ref='recovered',right_ref='payload',
        acceptance_id='Acceptance',input_message_id=None)
    requirement=dict(schema_version=REQUIREMENT_SEMANTIC_PLAN_VERSION,protocol_id=plan['protocol_id'],
        roles=[dict(role_id=r) for r in ['Alice','Bob']],
        base_values=[dict(value_id='alice',kind='agent',source='public',source_role=None),
            dict(value_id='bob',kind='agent',source='public',source_role=None),
            dict(value_id='challenge',kind='challenge',source='fresh',source_role='Bob')],
        transcripts=[dict(transcript_id='payload',components=['alice','bob','challenge'])],
        authentications=[dict(authentication_id='Envelope',kind='aead',producer_role='Alice',verifier_role='Bob',
            message_ref='payload',evidence_ref='cipher',decrypted_ref='recovered',verified_ref='checked',
            verification_trust_source='initial',shared_key_id='AB',verification_key_id='AB')],
        shared_keys=[dict(key_id='AB',owners=['Alice','Bob'],kind='initial',initialization='at_most_once',instance_scope='global')],
        dh_exchanges=[],hash_bindings=[],messages=messages,
        states=[dict(state_id='Pending',owner='Bob',access_roles=['Bob'],lifecycle='linear',initial=False,fields=['challenge'])],
        security_intents=[dict(goal_id='Agreement',kind='injective_agreement',claimant_role='Alice',verifier_role='Bob',
            agreement_fields=['alice','bob','challenge','payload'],verified_ref='checked',session_ref='challenge',acceptance_id='Acceptance')],
        behavior_constraints=[dict(constraint_id='Acceptance',kind='accept',role='Bob',goal_id='Agreement',state_id='Pending',
            state_access='consume_state',verified_refs=['checked'],condition='all_verified'),comparison,*source_message_occurrences(messages)],
        atomic_groups=source_atomic_groups(plan,[comparison]),
        threat_assumptions=['Dolev-Yao without key compromise.'],
        threat_model=dict(network='active_dolev_yao',compromises=[]),
        modeling_abstractions=['Test-authored fixed-role global shared association; not the full ISO source protocol.'])
    return requirement,plan


def elaborate(requirement):
    return elaborate_requirement_semantic_plan(requirement,source_text='Alice and Bob use a declared shared key for an authenticated encrypted challenge response.')['requirement_environment']


def test_current_contract_and_actual_compiler_preserve_shared_aead():
    requirement,plan=aead_fixture();env=elaborate(requirement)
    assert validate_json_schema(requirement,requirement_semantic_plan_contract(requirement['protocol_id']))['passed']
    assert validate_json_schema(plan,semantic_action_plan_contract(env))['passed']
    typed=next(v['type'] for v in env['values'] if v['id']=='cipher')
    assert typed==dict(kind='AeadCiphertext',owners=['Alice','Bob'],message_type=dict(kind='Transcript'),key_ref='AB')
    compiled=compile_semantic_action_plan(plan,env)
    code=compiled['compiled_protocol']['model_spthy']
    assert 'symmetric-encryption' in code and 'senc(' in code and 'sdec(' in code
    transitions={t['id']:t for t in compiled['protocol_dsl']['transitions']}
    checks=[a for a in transitions['Accept']['emitted_actions'] if a['name']=='Eq']
    assert len(checks)==3  # image condition, source-authored equality, verification
    assert sum(a['arguments'][1].get('kind')=='symmetric_encrypt' for a in checks)==2
    assert {'AgreementRunning','AgreementCommit'} <= {a['name'] for t in transitions.values() for a in t['emitted_actions']}


@pytest.mark.parametrize('mutation',['missing_key','wrong_same_owner_key','untrusted_key','missing_recovered','cross_kind_recovered'])
def test_requirement_rejects_incomplete_or_confused_aead(mutation):
    requirement,_=aead_fixture();auth=requirement['authentications'][0]
    if mutation=='missing_key':auth.pop('shared_key_id')
    elif mutation=='wrong_same_owner_key':
        requirement['shared_keys'].append({**requirement['shared_keys'][0],'key_id':'AB2'});auth['verification_key_id']='AB2'
    elif mutation=='untrusted_key':auth['verification_trust_source']='network'
    elif mutation=='missing_recovered':auth.pop('decrypted_ref')
    else:auth['kind']='mac'
    with pytest.raises(SemanticActionError):elaborate(requirement)


@pytest.mark.parametrize('mutation',['wrong_key','undeclared_cipher','wrong_output','wrong_verification_plaintext','missing_decryption','missing_verification','wrong_role'])
def test_action_mutations_reject_without_changing_source(mutation):
    requirement,plan=aead_fixture()
    requirement['shared_keys'].append({**requirement['shared_keys'][0],'key_id':'AB2'})
    env=elaborate(requirement);ops=plan['steps'][2]['operations']
    decrypt=next(o for o in ops if o['kind']=='decrypt_shared')
    verify=next(o for o in ops if o['kind']=='verify_shared_ciphertext')
    if mutation=='wrong_key':decrypt['key_ref']='AB2'
    elif mutation=='undeclared_cipher':decrypt['ciphertext_ref']='challenge'
    elif mutation=='wrong_output':decrypt['output_ref']='payload'
    elif mutation=='wrong_verification_plaintext':verify['message_ref']='payload'
    elif mutation=='missing_decryption':ops.remove(decrypt)
    elif mutation=='missing_verification':ops.remove(verify)
    else:plan['steps'][2]['role']='Alice'
    with pytest.raises(SemanticActionError):elaborate_semantic_action_plan(plan,env)


def test_raw_environment_rejects_asymmetric_ciphertext_and_local_capability_payload():
    requirement,_=aead_fixture();env=elaborate(requirement)
    cipher=next(v for v in env['values'] if v['id']=='cipher')
    cipher['type']={'kind':'Ciphertext','owner':'Bob','key_ref':'AB','message_type':{'kind':'Transcript'}}
    with pytest.raises(SemanticActionError):validate_requirement_environment(env)
    env=elaborate(requirement);cipher=next(v for v in env['values'] if v['id']=='cipher')
    cipher['type']['message_type']={'kind':'Verified','message_type':{'kind':'Transcript'}}
    with pytest.raises(SemanticActionError):validate_requirement_environment(env)


def test_aead_is_still_not_independently_admitted():
    from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
    from sylph_tr.verification.canonical_source_obligations import BridgeRejected
    requirement,plan=aead_fixture();env=elaborate(requirement)
    projection=compile_semantic_action_plan(plan,env)
    with pytest.raises(BridgeRejected) as caught:
        lower_candidate(env,plan,projection=projection)
    assert caught.value.unsupported and caught.value.code == 'profile.authentication_relation'
    from sylph_tr.acceptance.refinement_policy import concrete_refinement_blockers
    assert 'typed_shared_aead.concrete_refinement_unproved' in concrete_refinement_blockers(
        validate_requirement_environment(env), projection['typed_action_ir'], plan)


def test_source_group_planner_preserves_explicit_shared_crypto_and_comparison():
    from sylph_tr.generation.planning.source_atomic_plan import propose_source_atomic_plan
    requirement, plan = aead_fixture(); env = elaborate(requirement)
    proposed = propose_source_atomic_plan(validate_requirement_environment(env))
    strip_terminate = lambda p: [[o for o in s['operations'] if o['kind'] != 'terminate'] for s in p['steps']]
    assert strip_terminate(proposed) == strip_terminate(plan)
    compile_semantic_action_plan(proposed, env)


@pytest.mark.parametrize('version', ['1.0', '2.0'])
def test_legacy_requirement_versions_cannot_acquire_shared_aead(version):
    requirement, _ = aead_fixture()
    requirement['schema_version'] = 'sylph-tr.requirement-semantic-plan/' + version
    with pytest.raises(SemanticActionError): elaborate(requirement)


def test_decryption_keeps_plaintext_opaque_until_the_explicit_comparison():
    requirement, plan = aead_fixture()
    compiled = compile_semantic_action_plan(plan, elaborate(requirement))
    accept = compiled['typed_action_ir']['transitions'][-1]
    verification = accept['evidence_audit']['verifications']['checked']
    assert verification['subject'] is None  # a shared key does not identify one sender
    assert verification['message_ref'] == 'recovered'
    observations = []
    elaborate_semantic_action_plan(plan, elaborate(requirement), _observations=observations)
    decrypt_index = next(i for i, op in enumerate(plan['steps'][-1]['operations']) if op['kind'] == 'decrypt_shared')
    decrypt = next(row for row in observations if row['step_id'] == 'Accept' and row['operation_index'] == decrypt_index)
    assert 'recovered' not in decrypt['content_dependencies']
    assert decrypt['after_evidence']['bindings']['recovered'] != decrypt['after_evidence']['bindings']['payload']


def test_source_comparison_cannot_be_dropped_from_acceptance():
    requirement, plan = aead_fixture()
    plan['steps'][-1]['operations'] = [o for o in plan['steps'][-1]['operations'] if o['kind'] != 'compare_bound_field']
    with pytest.raises(SemanticActionError): compile_semantic_action_plan(plan, elaborate(requirement))


def secrecy_fixture():
    requirement, plan = aead_fixture()
    requirement['security_intents'].append(dict(goal_id='RecoveredSecrecy', kind='secrecy', secret_ref='recovered',
        observer_role='Bob', scope='session', session_ref='challenge', trigger_kind='decrypt_shared',
        trigger_ref='recovered', data_refs=['challenge', 'recovered'], compromise_exceptions=[]))
    ops = plan['steps'][-1]['operations']
    pos = next(i for i, o in enumerate(ops) if o['kind'] == 'decrypt_shared')
    ops.insert(pos + 1, dict(kind='emit_secret', event_id='RecoveredSecrecySecret'))
    requirement['atomic_groups'] = source_atomic_groups(plan, [c for c in requirement['behavior_constraints'] if c['kind'] == 'compare'])
    return requirement, plan


def test_plaintext_secrecy_observation_is_bound_to_the_actual_decryption():
    requirement, plan = secrecy_fixture(); env = elaborate(requirement)
    assert validate_json_schema(requirement, requirement_semantic_plan_contract(requirement['protocol_id']))['passed']
    compiled = compile_semantic_action_plan(plan, env)
    rule = next(r for r in compiled['compiled_protocol']['codegen_units'] if r.get('name') == 'Step_Accept')
    action = next(a for a in rule['actions'] if a['name'] == 'Event_RecoveredSecrecySecret')
    assert action['arguments'] == ['challenge', 'recovered']
    assert next(b['term'] for b in rule['let_bindings'] if b['name'] == 'recovered') == 'sdec(cipher, key_AB)'
    # A source-chosen observation is not a claim that this public challenge is secret.
    assert 'RecoveredSecrecy' in compiled['compiled_protocol']['model_spthy']


def test_secrecy_cannot_be_observed_before_the_plaintext_exists():
    requirement, plan = secrecy_fixture()
    ops = plan['steps'][-1]['operations']
    event = next(o for o in ops if o['kind'] == 'emit_secret')
    ops.remove(event); ops.insert(0, event)
    with pytest.raises(SemanticActionError): compile_semantic_action_plan(plan, elaborate(requirement))
