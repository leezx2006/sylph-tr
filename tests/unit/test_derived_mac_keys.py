"""Actual derived MAC key use and source-scope counterexamples.

Development controls only; these are not WPA2 translations or quota samples.
"""
from copy import deepcopy
import pytest
from unit.test_shared_association_actions import association_actions_fixture
from current_requirements import source_atomic_groups
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.compiler.protocol_dsl import compile_protocol_dsl
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.requirements.requirement_semantic_plan import requirement_semantic_plan_contract
from sylph_tr.domain.json_schema import validate_json_schema

def fixture():
    req,plan=association_actions_fixture(kind='mac')
    req['protocol_id']=plan['protocol_id']='ExplicitDerivedMacControl'
    req['shared_keys']=[dict(key_id='PTK',kind='derived',owners=['Alice','Bob'],derivation_ref='localPTK')]
    req['transcripts'].append(dict(transcript_id='KdfInput',components=['alice','bob','kAB','challenge']))
    req['hash_bindings'].append(dict(binding_id='Kdf',input_ref='KdfInput',output_ref='localPTK'))
    req['authentications'][0].update(shared_key_id='PTK',verification_key_id='PTK',verification_trust_source='derived')
    for step in plan['steps']:
        for i,op in list(enumerate(step['operations'])):
            if op['kind'] in {'compute_mac','verify_mac'}:
                op['key_ref']='PTK'
                step['operations'][i:i]=[dict(kind='build_transcript',output_ref='KdfInput',components=['alice','bob','kAB','challenge']),
                    dict(kind='hash_value',input_ref='KdfInput',output_ref='localPTK')]
                break
    req['atomic_groups']=source_atomic_groups(plan,[])
    return req,plan

def compile_fixture(req,plan):
    env=elaborate_requirement_semantic_plan(req,source_text='Explicit development source declarations. Active network; no added compromise.')['requirement_environment']
    return env,compile_semantic_action_plan(plan,env)

def test_actual_local_hash_used_without_preshared_setup():
    req,plan=fixture();env,result=compile_fixture(req,plan)
    assert validate_json_schema(req,requirement_semantic_plan_contract(req['protocol_id']))['passed']
    assert validate_requirement_environment(env).normalized==env
    code=result['compiled_protocol']['model_spthy']
    assert 'SetupShared_PTK' not in code and 'Shared_PTK(' not in code and 'key_PTK' not in code
    assert 'localPTK = h(KdfInput)' in code and 'mac(payload, localPTK)' in code
    assert 'derived_mac_keys.concrete_refinement_unproved' in result['compiled_protocol']['compiler_report']['certification_blockers']
    assert all(r['id']!='PTK' for r in result['protocol_dsl']['shared_keys'])
    assert env['keys'][-1]['trust_source']=='derived' or any(k.get('derivation_ref')=='localPTK' for k in env['keys'])

@pytest.mark.parametrize('mutation',['missing_hash','missing_input','wrong_owners','initial_trust','undeclared_hash','duplicate_alias','derived_reveal','derived_aead'])
def test_bad_source_or_local_scope_is_rejected(mutation):
    req,plan=fixture()
    if mutation in {'missing_hash','missing_input'}:
        plan['steps'][1]['operations']=[o for o in plan['steps'][1]['operations'] if o['kind']!=('hash_value' if mutation=='missing_hash' else 'build_transcript') or o.get('output_ref') not in {'localPTK','KdfInput'}]
        req['atomic_groups']=source_atomic_groups(plan,[])
    elif mutation=='wrong_owners':req['shared_keys'][0]['owners']=['Alice','Unknown']
    elif mutation=='initial_trust':req['authentications'][0]['verification_trust_source']='initial'
    elif mutation=='undeclared_hash':req['shared_keys'][0]['derivation_ref']='notDeclared'
    elif mutation=='duplicate_alias':req['shared_keys'].append(dict(req['shared_keys'][0],key_id='AnotherPTK'))
    elif mutation=='derived_reveal':req['threat_model']['compromises']=[dict(key_id='PTK',timing='any_time',goal_id=None)]
    elif mutation=='derived_aead':req['authentications'][0].update(kind='aead',decrypted_ref='payload')
    with pytest.raises((SemanticActionError,ValueError)):compile_fixture(req,plan)

def test_import_cannot_add_registration_or_drop_derivation_binding():
    req,plan=fixture();env,_=compile_fixture(req,plan)
    for mutation in ('initialization','missing_relations','wrong_type'):
        changed=deepcopy(env);key=next(k for k in changed['keys'] if k['id']=='PTK')
        if mutation=='initialization':key['initialization']='at_most_once'
        elif mutation=='missing_relations':changed.pop('semantic_relations')
        else:next(v for v in changed['values'] if v['id']=='localPTK')['type']={'kind':'Payload'}
        with pytest.raises(SemanticActionError):validate_requirement_environment(changed)

def test_direct_dsl_requires_explicit_opt_in():
    req,plan=fixture();_,result=compile_fixture(req,plan)
    with pytest.raises(ValueError,match='experimental_derived_mac_keys'):
        compile_protocol_dsl(result['protocol_dsl'],allow_experimental_shared_associations=True)

def test_derived_key_may_be_carried_by_explicit_state_but_not_ownership():
    req,plan=fixture()
    first=plan['steps'][0]['operations'];at=next(i for i,o in enumerate(first) if o['kind']=='create_state')
    first[at:at]=[dict(kind='build_transcript',output_ref='KdfInput',components=['alice','bob','kAB','challenge']),dict(kind='hash_value',input_ref='KdfInput',output_ref='localPTK')]
    req['states'][0]['fields'].append('localPTK')
    plan['steps'][2]['operations']=[o for o in plan['steps'][2]['operations'] if o.get('output_ref') not in {'KdfInput','localPTK'}]
    req['atomic_groups']=source_atomic_groups(plan,[])
    _,result=compile_fixture(req,plan)
    accept=next(t for t in result['protocol_dsl']['transitions'] if t['id']=='Accept')
    assert any(t.get('name')=='localPTK' for t in accept['pre_state']['arguments'])
    req['states'][0]['fields'].remove('localPTK')
    with pytest.raises((SemanticActionError,ValueError)):compile_fixture(req,plan)

def test_declared_wrong_mac_key_is_reported_as_unsupported():
    from unit.test_source_semantics import mac_requirements,mac_actions
    from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
    req=mac_requirements(mismatch=True);plan=mac_actions(req)
    env,result=compile_fixture(req,plan)
    with pytest.raises(Exception) as caught:lower_candidate(env,plan,projection=result)
    assert getattr(caught.value,'unsupported',False) and getattr(caught.value,'code',None)=='profile.mac_key_contrast'
