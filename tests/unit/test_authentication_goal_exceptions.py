"""Explicit shared-key goal alternatives must not alter protocol behavior."""
from copy import deepcopy
import pytest
from unit.test_semantic_shared_aead import aead_fixture
from integration.test_semantic_action_pipeline import _fixture_toolchain_identity  # noqa: F401
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan,requirement_semantic_plan_contract
from sylph_tr.requirements.semantic_action_environment import validate_requirement_environment
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.compiler.protocol_dsl import validate_protocol_dsl
from sylph_tr.domain.json_schema import validate_json_schema
from sylph_tr.domain.semantic_types import SemanticActionError
from sylph_tr.verification.event_compilation import check_event_compilation
from sylph_tr.verification.canonical_kernel_bridge import lower_candidate
from sylph_tr.verification.canonical_source_obligations import BridgeRejected
from sylph_tr.acceptance.refinement_policy import concrete_refinement_blockers


def fixture(timing='any_time',correspondence=False,kind='injective_agreement'):
    req,plan=aead_fixture()
    req['threat_assumptions']=['Active Dolev-Yao network. Shared key disclosure is allowed.']
    req['threat_model']['compromises']=[dict(key_id='AB',timing='any_time',goal_id=None)]
    goal=req['security_intents'][0];goal['kind']=kind
    goal['authentication_exceptions']=[dict(key_id='AB',timing=timing)]
    if correspondence:goal['received_agreement_fields']=list(goal['agreement_fields'])
    return req,plan


def elaborate(req):
    return elaborate_requirement_semantic_plan(req,source_text='Alice and Bob use a global shared key. The attacker can obtain the shared key. Its explicit structured timing is any_time. Goal alternatives use exactly their declared timing.')['requirement_environment']


@pytest.mark.parametrize('timing',['any_time','before_commit'])
@pytest.mark.parametrize('correspondence',[False,True])
@pytest.mark.parametrize('kind',['injective_agreement','noninjective_agreement'])
def test_explicit_goal_exception_preserves_rules_and_exact_time(timing,correspondence,kind):
    req,plan=fixture(timing,correspondence,kind)
    assert validate_json_schema(req,requirement_semantic_plan_contract(req['protocol_id']))['passed']
    env=elaborate(req);result=compile_semantic_action_plan(plan,env)
    declared=req['security_intents'][0]['authentication_exceptions']
    assert env['security_goals'][0]['authentication_exceptions']==declared
    assert env['source_semantics']['goal_contexts'][0]['authentication_exceptions']==declared
    prop=result['protocol_dsl']['security_properties'][1];assert prop['authentication_exceptions']==declared
    formula=next(u for u in result['compiled_protocol']['codegen_units'] if u['kind']=='lemma' and u['name']=='Agreement')['formula']
    from sylph_tr.compiler.tamarin_ast import render_formula
    text=render_formula(formula)
    assert "Reveal_AB('Alice', 'Bob') @ #auth_shared_reveal_1" in text
    assert ('#auth_shared_reveal_1 < #j' in text)==(timing=='before_commit')
    assert ('not (Ex #i2' in text)==(kind=='injective_agreement')
    assert check_event_compilation(validate_requirement_environment(env),{'steps':result['typed_action_ir']['transitions']},result['compiled_protocol'])['passed']
    ordinary=deepcopy(req);ordinary['security_intents'][0].pop('authentication_exceptions')
    baseline=compile_semantic_action_plan(plan,elaborate(ordinary))
    old_formula=next(u['formula'] for u in baseline['compiled_protocol']['codegen_units'] if u['kind']=='lemma' and u['name']=='Agreement')
    assert 'Reveal_AB' not in render_formula(old_formula)  # disclosure alone never inserts an exception
    keep=lambda r:[u for u in r['compiled_protocol']['codegen_units'] if u['kind']!='lemma' or u['name']=='HostDerivedExecutability']
    assert keep(result)==keep(baseline)  # no added restrictions or protocol behavior
    assert 'authentication_goal_exceptions.concrete_refinement_unproved' in concrete_refinement_blockers(validate_requirement_environment(env),result['typed_action_ir'],plan)
    with pytest.raises(BridgeRejected) as caught:lower_candidate(env,plan,projection=result)
    assert caught.value.unsupported and caught.value.code=='profile.authentication_exceptions'


@pytest.mark.parametrize('mutation',['missing_capability','wrong_key','missing_timing','unsupported_time','empty','duplicate_key','unknown_field','string_row','wrong_scope','source_goal_mismatch'])
def test_invalid_or_unbound_exceptions_do_not_enter_environment(mutation):
    req,_=fixture();row=req['security_intents'][0]['authentication_exceptions'][0]
    if mutation=='missing_capability':req['threat_model']['compromises']=[];req['threat_assumptions']=['Dolev-Yao without key compromise.']
    elif mutation=='wrong_key':row['key_id']='OtherKey'
    elif mutation=='missing_timing':row.pop('timing')
    elif mutation=='unsupported_time':row['timing']='after_commit'
    elif mutation=='empty':req['security_intents'][0]['authentication_exceptions']=[]
    elif mutation=='duplicate_key':req['security_intents'][0]['authentication_exceptions'].append(dict(key_id='AB',timing='before_commit'))
    elif mutation=='unknown_field':row['goal_id']='Agreement'
    elif mutation=='string_row':req['security_intents'][0]['authentication_exceptions']=['AB']
    elif mutation=='wrong_scope':req['shared_keys'][0].update(initialization='repeatable',instance_scope='transition')
    else:
        env=elaborate(req);env['source_semantics']['goal_contexts'][0]['authentication_exceptions'][0]['timing']='before_commit'
        with pytest.raises(SemanticActionError):validate_requirement_environment(env)
        return
    with pytest.raises(SemanticActionError):elaborate(req)


@pytest.mark.parametrize('mutation',['missing_producer','wrong_producer','missing_reveal','repeatable_key','mixed_contracts','empty','unsupported_time'])
def test_dsl_cannot_insert_unbound_or_ambiguous_shared_exceptions(mutation):
    req,plan=fixture(correspondence=True);dsl=compile_semantic_action_plan(plan,elaborate(req))['protocol_dsl']
    prop=dsl['security_properties'][1]
    if mutation=='missing_producer':prop['events'][0].pop('producer_transition')
    elif mutation=='wrong_producer':prop['events'][0]['producer_transition']='Challenge'
    elif mutation=='missing_reveal':dsl['compromise_capabilities']=[]
    elif mutation=='repeatable_key':dsl['shared_keys'][0]['initialization']='repeatable'
    elif mutation=='mixed_contracts':prop['compromise_exceptions']=['ThreatReveal_AB'];prop['authentication_compromise_timing']='before_commit'
    elif mutation=='empty':prop['authentication_exceptions']=[]
    else:prop['authentication_exceptions'][0]['timing']='after_commit'
    result=validate_protocol_dsl(dsl)
    assert not result['passed'] and any(r['code']=='dsl.property.authentication_exceptions' for r in result['violations'])


@pytest.mark.parametrize('timing',['any_time','before_commit'])
def test_exception_time_binder_does_not_capture_source_data(timing):
    req,plan=fixture(timing)
    def rename(value,key=None):
        if isinstance(value,list):return [rename(x) for x in value]
        if isinstance(value,dict):return {k:rename(v,k) for k,v in value.items()}
        return 'auth_shared_reveal_1' if value=='challenge' and key!='kind' else value
    req,plan=rename(req),rename(plan)
    result=compile_semantic_action_plan(plan,elaborate(req))
    from sylph_tr.compiler.tamarin_ast import render_formula
    formula=render_formula(next(u['formula'] for u in result['compiled_protocol']['codegen_units'] if u['kind']=='lemma' and u['name']=='Agreement'))
    assert '#auth_shared_reveal_1_fresh' in formula
    assert "Reveal_AB('Alice', 'Bob') @ #auth_shared_reveal_1_fresh" in formula


def test_legacy_source_version_cannot_gain_new_exception_contract():
    req,_=fixture();req['schema_version']='sylph-tr.requirement-semantic-plan/2.0';req.pop('atomic_groups')
    with pytest.raises(SemanticActionError):elaborate(req)
