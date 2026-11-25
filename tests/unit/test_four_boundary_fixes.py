"""Regression for explicit secrecy and initialization contracts; no external tools."""
from copy import deepcopy
import pytest
from sylph_tr.compiler.protocol_dsl import compile_protocol_dsl, validate_protocol_dsl, protocol_dsl_contract
from sylph_tr.compiler.tamarin_ast import render_formula
from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan, requirement_semantic_plan_contract
from unit.test_protocol_dsl import challenge_response, var
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan


def secrecy_fixture():
    d=challenge_response()
    event=deepcopy(d['security_properties'][0]['events'][0])
    d['security_properties'].append(dict(id='AuditSecret',kind='secrecy',events=[event],secret=var('Na','nonce'),compromise_exceptions=[]))
    return d


@pytest.mark.parametrize('count',[0,2,3])
def test_secrecy_rejects_event_count_in_schema_and_validation(count):
    d=secrecy_fixture(); p=d['security_properties'][-1]; p['events']*=count
    assert not validate_json_schema(d,protocol_dsl_contract())['passed']
    result=validate_protocol_dsl(d)
    assert any(v['code']=='dsl.property.secrecy_event_count' for v in result['violations'])
    with pytest.raises(ValueError,match='secrecy_event_count'): compile_protocol_dsl(d)


def test_distinct_secrecy_events_are_rejected_not_truncated():
    d=secrecy_fixture(); d['security_properties'][-1]['events'].append(deepcopy(d['security_properties'][0]['events'][1]))
    assert not validate_protocol_dsl(d)['passed']


@pytest.mark.parametrize('secret,code',[
    (var('Nb','nonce'),'dsl.property.secrecy_unbound'),
    (var('Na','message'),'dsl.property.secrecy_type'),
    ({'kind':'hash','term':var('Nb','nonce')},'dsl.property.secrecy_unbound'),
    ({'kind':'symmetric_decrypt','message':var('Na','nonce'),'key':var('Na','nonce')},'dsl.property.secrecy_term'),
])
def test_bad_secret_rejected_before_compilation(secret,code):
    d=secrecy_fixture();d['security_properties'][-1]['secret']=secret
    assert any(v['code']==code for v in validate_protocol_dsl(d)['violations'])
    with pytest.raises(ValueError): compile_protocol_dsl(d)


def test_no_secret_and_empty_trigger_cannot_invent_secret():
    d=secrecy_fixture(); d['transitions'][0]['emitted_actions'].append(dict(name='Empty',arguments=[]))
    p=d['security_properties'][-1]; p.pop('secret');p['events']=[dict(action='Empty',arguments=[])]
    assert any(v['code']=='dsl.property.secrecy_secret_missing' for v in validate_protocol_dsl(d)['violations'])


def test_legal_secrecy_and_two_explicit_properties_preserved():
    d=secrecy_fixture(); second=deepcopy(d['security_properties'][-1]);second['id']='AnotherSecret'
    d['security_properties'].append(second)
    c=compile_protocol_dsl(d)
    assert [p['id'] for p in c['property_ast']['properties']][-2:]==['AuditSecret','AnotherSecret']
    assert render_formula(c['property_ast']['properties'][-1]['formula_ast'])=="All Na #i. (Event_SendChallenge('Alice', 'Bob', Na) @ #i) ==> (not (Ex #j. K(Na) @ #j))"


def test_nested_bound_secret_and_inferred_trigger_type_remain_legal():
    d=secrecy_fixture()
    d['security_properties'][-1]['events'][0]['arguments'][-1].pop('type')
    d['security_properties'][-1]['secret']={'kind':'hash','term':var('Na','nonce')}
    assert compile_protocol_dsl(d)['property_ast']


def test_private_compiler_boundary_rejects_zero_secrecy_events():
    from sylph_tr.compiler.protocol_dsl import _compile_protocol_properties
    with pytest.raises(ValueError,match='secrecy_event_count'):
        _compile_protocol_properties(dict(security_properties=[dict(id='Bad',kind='secrecy',events=[])]),{})


@pytest.mark.parametrize('group',['authentications','encryptions'])
@pytest.mark.parametrize('missing',[True,False])
def test_asymmetric_initialization_must_be_explicit(group,missing):
    p=signed_challenge_requirement_plan()
    p['authentications'][0]['key_initialization']='repeatable'
    if group=='encryptions':
        p['encryptions']=[dict(encryption_id='Enc',key_pair_id='EncKey',producer_role='Alice',recipient_role='Bob',message_ref='challenge',ciphertext_ref='cipher',decrypted_ref='challenge',encryption_trust_source='initial')]
    p[group][0]['key_initialization']='repeatable'
    assert validate_json_schema(p,requirement_semantic_plan_contract('SignedChallenge'))['passed']
    if missing:p[group][0].pop('key_initialization',None)
    else:p[group][0]['key_initialization']=None
    assert not validate_json_schema(p,requirement_semantic_plan_contract('SignedChallenge'))['passed']
    with pytest.raises(ValueError,match='key_initialization'): elaborate_requirement_semantic_plan(p,source_text='test')


@pytest.mark.parametrize('policy',['repeatable','at_most_once'])
def test_explicit_key_policy_preserved(policy):
    p=signed_challenge_requirement_plan();p['authentications'][0]['key_initialization']=policy
    e=elaborate_requirement_semantic_plan(p,source_text='test')['requirement_environment']
    assert next(k for k in e['keys'] if k['kind']=='signing_private')['initialization']==policy


def test_mac_does_not_require_asymmetric_policy():
    p=signed_challenge_requirement_plan();p['authentications'][0].update(kind='mac',verification_trust_source='initial')
    p['shared_keys'] = [dict(key_id='SharedAB', kind='initial', owners=['Alice', 'Bob'],
        initialization='at_most_once', instance_scope='global')]
    p['authentications'][0].update(shared_key_id='SharedAB', verification_key_id='SharedAB')
    p['threat_assumptions'] = ['Dolev-Yao without key compromise.']
    p['threat_model'] = {'network': 'active_dolev_yao', 'compromises': []}
    p['authentications'][0].pop('key_initialization',None)
    p['authentications'][0].pop('key_pair_id',None)
    assert elaborate_requirement_semantic_plan(p,source_text='test')['requirement_environment']


@pytest.mark.parametrize('count',[0,2])
def test_online_property_schema_does_not_advertise_multiple_secrecy_events(count):
    from sylph_tr.generation.online_actions import OPERATION_REGISTRY, _validate_schema, OnlineOperationError
    params=dict(property_id='S',kind='secrecy',goal='secret',events=secrecy_fixture()['security_properties'][-1]['events']*count,secret=var('Na','nonce'),compromise_exceptions=[])
    schema=OPERATION_REGISTRY['AddSecurityProperty'].parameter_schema
    assert not validate_json_schema(params,schema)['passed']
    with pytest.raises(OnlineOperationError): _validate_schema(params,schema,path='parameters')
