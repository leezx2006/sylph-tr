"""Overlapping sessions must become explicit obligations, never weaker aliases.

These tests catch dropped witness metadata, reused per-session variables,
weakened honest-trace coverage, or unvalidated caller-supplied witness fields.
"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path

import pytest
from sylph_tr.generation.json_schema import validate_json_schema

from sylph_tr.generation.planning.semantic_action_plan import (
    compile_semantic_action_plan, validate_requirement_environment, SemanticActionError,
)
from sylph_tr.requirements.requirement_semantic_plan import (
    elaborate_requirement_semantic_plan, requirement_semantic_plan_contract,
)
from sylph_tr.compiler.protocol_dsl import validate_protocol_dsl
from sylph_tr.runtime.providers.structured_plan_transport import (
    compile_structured_plan_schema, validate_structured_plan_response, StructuredPlanResponseError,
)
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan

ROOT=Path(__file__).resolve().parents[2]

def inputs():
    raw=json.loads((ROOT/'benchmarks/rag_experiment_drafts/one-shot-session-source-id-probe-v2-20261002.json').read_text(encoding='utf-8'))
    return raw['requirement_environment'],raw['semantic_action_plan']

def witness(session_ref='nonce',keys=None,count=2):
    return {'schema_version':'sylph-tr.execution-witness/1.0','kind':'overlapping_sessions',
        'session_ref':session_ref,'session_count':count,'single_setup_keys':['sk'] if keys is None else keys}

def with_goal(env,spec=None):
    env=deepcopy(env)
    env['security_goals'].append({'id':'ConcurrentCompletion','kind':'exists_trace',
        'running_event':None,'commit_event':None,'secret_ref':None,
        'execution_witness':witness() if spec is None else spec})
    return env

def nodes(value):
    if isinstance(value,dict):
        yield value
        for child in value.values():yield from nodes(child)
    elif isinstance(value,list):
        for child in value:yield from nodes(child)

@pytest.mark.parametrize('count',[2,3,4])
def test_native_witness_requires_every_step_for_each_distinct_session(count):
    env,plan=inputs()
    base=compile_semantic_action_plan(plan,env)
    result=compile_semantic_action_plan(plan,with_goal(env,witness(count=count)))
    assert result['protocol_dsl']['transitions']==base['protocol_dsl']['transitions']
    props={p['id']:p for p in result['compiled_protocol']['property_ast']['properties']}
    assert set(props)=={'HostDerivedExecutability','ReceiptInjectiveAgreement','ConcurrentCompletion'}
    concurrent=props['ConcurrentCompletion']
    assert concurrent['trace_quantifier']=='exists-trace'
    assert [e['action'] for e in concurrent['events']]==(
        ['HostStepReached_Request']*count+
        ['HostStepReached_IssueReceipt','HostStepReached_AcceptReceipt']*count)
    starts=[e['arguments'][0]['name'] for e in concurrent['events'][:count]]
    assert len(set(starts))==count
    for number in range(count):
        issue,accept=concurrent['events'][count+number*2:count+number*2+2]
        assert issue['arguments'][0]['name']==accept['arguments'][0]['name']==starts[number]
        assert issue['arguments'][1]['name']==accept['arguments'][1]['name']
    formula=concurrent['formula_ast']
    # Distinct nonces and exactly one setup are obligations, not new rules or restrictions.
    assert sum(n.get('kind')=='not' for n in nodes(formula))==count*(count-1)//2
    assert any(n.get('kind')=='quantifier' and n.get('quantifier')=='all' for n in nodes(formula))
    assert result['compiled_protocol']['dsl_validation']['passed']

def test_requirement_intent_preserves_closed_witness_through_host_elaboration():
    plan=signed_challenge_requirement_plan()
    # This older fixture includes legacy role hints; the current model-facing
    # schema derives them from authentication provenance instead.
    for intent in plan['security_intents']:
        intent.pop('claimant_role',None)
        intent.pop('verifier_role',None)
    original=elaborate_requirement_semantic_plan(plan,source_text='Development source fixture.')
    key=next(k['id'] for k in original['requirement_environment']['keys'] if k['kind']=='signing_private')
    spec=witness('challenge',[key])
    plan['security_intents'].append({'goal_id':'ConcurrentCompletion','kind':'exists_trace','execution_witness':spec})
    assert validate_json_schema(plan,requirement_semantic_plan_contract(plan['protocol_id']))['passed']
    result=elaborate_requirement_semantic_plan(plan,source_text='Development source fixture.')
    goal=next(g for g in result['requirement_environment']['security_goals'] if g['id']=='ConcurrentCompletion')
    assert goal['execution_witness']==spec
    assert result['requirement_environment_sha256']!=original['requirement_environment_sha256']
    assert result['llm_supplied_types_keys_events_or_property_ast'] is False
    contract=requirement_semantic_plan_contract(plan['protocol_id'])
    wire=compile_structured_plan_schema(contract)
    assert validate_structured_plan_response(contract,wire,{'result':plan})==plan
    corrupt=deepcopy(plan)
    corrupt['security_intents'][-1]['execution_witness']['session_count']=True
    with pytest.raises(StructuredPlanResponseError):
        validate_structured_plan_response(contract,wire,{'result':corrupt})

@pytest.mark.parametrize('field,value',[
    ('session_count',True),('session_count',1),('session_count',5),('session_count','2'),
    ('session_ref','operation'),('session_ref','absent'),
    ('single_setup_keys',['pk']),('single_setup_keys',['absent']),('single_setup_keys',['sk','sk']),
    ('schema_version','sylph-tr.execution-witness/9.0'),('kind','sequential_sessions'),
])
def test_invalid_witness_rejected_before_compilation(field,value):
    env,_=inputs();spec=witness();spec[field]=value
    with pytest.raises(SemanticActionError,match='requirement.execution_witness'):
        validate_requirement_environment(with_goal(env,spec))

def test_unknown_witness_fields_and_wrong_goal_kind_are_rejected():
    env,_=inputs();spec=witness();spec['formula']='true'
    with pytest.raises(SemanticActionError,match='requirement.execution_witness'):
        validate_requirement_environment(with_goal(env,spec))
    env['security_goals'][0]['execution_witness']=witness()
    with pytest.raises(SemanticActionError,match='requirement.execution_witness'):
        validate_requirement_environment(env)

def test_ambiguous_fresh_producer_cannot_become_a_concurrency_witness():
    env,plan=inputs()
    # Add a second genuine producer in a separate transition. The old single
    # execution trace can still compile, but the requested session start is ambiguous.
    plan['steps'].append({'step_id':'OtherStart','role':'requester',
        'operations':[{'kind':'fresh_value','value_ref':'nonce'}]})
    with pytest.raises(SemanticActionError,match='execution_witness'):
        compile_semantic_action_plan(plan,with_goal(env))

@pytest.mark.parametrize('mutation',['weaken_events','missing_fresh','wrong_kind','extra_field'])
def test_direct_dsl_cannot_weaken_or_bypass_witness_constraints(mutation):
    env,plan=inputs();dsl=compile_semantic_action_plan(plan,env)['protocol_dsl']
    prop=deepcopy(dsl['security_properties'][0]);prop['id']='ConcurrentCompletion';prop['execution_witness']=witness()
    dsl['security_properties'].append(prop)
    if mutation=='weaken_events':prop['events']=prop['events'][:1]
    elif mutation=='missing_fresh':dsl['transitions'][0]['fresh']=[]
    elif mutation=='wrong_kind':prop['kind']='secrecy'
    else:prop['execution_witness']['formula']='true'
    report=validate_protocol_dsl(dsl)
    assert not report['passed']
    assert any(v['code']=='dsl.property.execution_witness' for v in report['violations'])


def test_legacy_candidate_still_compiles_to_the_fixed_pre_feature_model():
    env,plan=inputs()
    result=compile_semantic_action_plan(plan,env)
    # H17 source-ID-aligned compiler output, independently fixed before this feature.
    expected_sha256='a7e4d4b2133941f7f056f709ba03b0a88820b05686789f1a4e0e62efe49b13a9'
    assert hashlib.sha256(result['compiled_protocol']['model_spthy'].encode('utf-8')).hexdigest()==expected_sha256
