"""Task-bound local premises over real host scope; source cards remain pending.

These task inputs are explicit synthetic fixtures, not protocol source facts or
independent reviews. Removing operation binding, input scope or conflict checks
must fail these cases.
"""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.generation.planning.semantic_action_context import dependency_context
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from unit.test_semantic_action_plan import base_environment, SEMANTIC_ACTION_PLAN_VERSION

ROOT=Path(__file__).resolve().parents[2]
VERIFY=["verify_registered_signature", "verify_received_signature"]


def reference(field, kinds=None):
    return {"scope":"current_operation", "field":field, "operation_kinds":kinds or VERIFY}


def card():
    value=json.loads((ROOT/'knowledge_base/rag_cards/development/candidate-53.json').read_text(encoding='utf-8'))['documents'][0]
    value=deepcopy(value)
    value['knowledge']['schema_version']='sylph-tr.public-knowledge/1.1'
    value['knowledge']['requirements']=[
        {'kind':'key','ref':reference('key_ref'),'property':'kind','equals':'verification_public'},
        {'kind':'key','ref':reference('key_ref'),'property':'trust_source','one_of':['initial','registered','certificate']},
        {'kind':'value','role':reference('role'),'ref':reference('message_ref')}]
    return value


def task(trust='registered', *, message_initial=True):
    env=base_environment()
    env['security_goals']=[]
    env['roles'][1]['initial_values']=['alice_signature']+(['auth_transcript'] if message_initial else [])
    env['keys'][1]['trust_source']=trust
    plan={'schema_version':SEMANTIC_ACTION_PLAN_VERSION,'protocol_id':env['protocol_id'],
        'steps':[{'step_id':'Target','role':'Bob','operations':[
            {'kind':'verify_registered_signature','key_ref':'alice_pk','message_ref':'auth_transcript',
                'signature_ref':'alice_signature','output_ref':'verified_auth'}, {'kind':'terminate'}]}]}
    return env,plan


def evaluate(value, env, plan):
    deps=dependency_context(env,plan=plan,candidate_id='current',failed_step_id='Target',include_operation_bindings=True)
    return knowledge_eligibility(value,env,phase='repair',operator_ids=['verify_signature','check_equality'],dependency_context=deps)


def test_current_declared_key_and_before_scope_bind_typed_card_without_execution_authority():
    env,plan=task()
    result=evaluate(card(),env,plan)
    assert result['applicability']['state']=='ready'
    assert result['applicability']['execution_authorized'] is False
    assert result['applicability']['premises'][0]['premise']['ref']=='alice_pk'
    assert result['applicability']['premises'][2]['premise']=={'kind':'value','role':'Bob','ref':'auth_transcript'}


def test_wrong_current_key_is_not_rescued_by_another_trusted_key():
    env,plan=task('network')
    env['keys'].append({'id':'other_pk','kind':'verification_public','owner':'Alice','owners':[],
        'trust_source':'registered','paired_with':'alice_sk'})
    result=evaluate(card(),env,plan)
    assert result['status']=='excluded' and result['applicability']['state']=='conflict'
    assert result['reason']=='encoded_premise_conflict'


def test_unavailable_input_does_not_use_other_role_initial_value_or_future_producer():
    env,plan=task(message_initial=False)
    env['roles'][0]['initial_values']=['auth_transcript']
    plan['steps'].append({'step_id':'Future','role':'Bob','operations':[
        {'kind':'build_transcript','components':['alice_id','bob_id'],'output_ref':'auth_transcript'}]})
    result=evaluate(card(),env,plan)
    assert result['applicability']['state']=='unknown'
    assert result['applicability']['dependency_witnesses']==[]


def test_initial_unbound_card_keeps_requirements_and_unknown_instead_of_guessing_unique_key():
    env,_=task()
    result=knowledge_eligibility(card(),env,phase='initial',operator_ids=['verify_signature','check_equality'])
    assert result['applicability']['state']=='unknown'
    assert result['applicability']['execution_authorized'] is False
    assert len(result['applicability']['premises'])==3


def test_operation_binding_projection_uses_current_compiler_observation_and_omits_outputs():
    env,plan=task()
    deps=dependency_context(env,plan=plan,candidate_id='current',failed_step_id='Target',include_operation_bindings=True)
    assert deps['schema_version']=='sylph-tr.semantic-dependency-context/1.1'
    bindings=deps['operation_frontiers'][0]['public_operation_bindings']
    assert bindings=={'kind':'verify_registered_signature','role':'Bob','key_ref':'alice_pk',
        'message_ref':'auth_transcript','signature_ref':'alice_signature'}
    assert 'security_goals' not in bindings and 'output_ref' not in bindings


@pytest.mark.parametrize('field',['output_ref','security_goals','before_verified','private_property'])
def test_private_or_future_reference_selector_is_rejected(field):
    value=card()
    value['knowledge']['requirements'][0]['ref']=reference(field)
    with pytest.raises(ValueError,match='premise|binding|selector'):
        knowledge_eligibility(value,None,phase='initial',operator_ids=['verify_signature','check_equality'])


def test_old_schema_cannot_smuggle_a_parameter_reference():
    value=card()
    value['knowledge']['schema_version']='sylph-tr.public-knowledge/1.0'
    with pytest.raises(ValueError,match='premise'):
        knowledge_eligibility(value,None,phase='initial',operator_ids=['verify_signature','check_equality'])


def test_context_from_different_public_environment_cannot_supply_binding():
    env,plan=task()
    deps=dependency_context(env,plan=plan,candidate_id='current',failed_step_id='Target',include_operation_bindings=True)
    changed=deepcopy(env)
    changed['keys'][1]['trust_source']='network'
    result=knowledge_eligibility(card(),changed,phase='repair',operator_ids=['verify_signature','check_equality'],dependency_context=deps)
    assert result['applicability']['state']=='unknown'


def test_legacy_literal_key_requirement_is_still_readable():
    env,_=task()
    value=card()
    value['knowledge']['schema_version']='sylph-tr.public-knowledge/1.0'
    value['knowledge']['requirements']=[{'kind':'key','ref':'alice_pk','property':'trust_source','equals':'registered'}]
    result=knowledge_eligibility(value,env,phase='initial',operator_ids=['verify_signature','check_equality'])
    assert result['applicability']['state']=='ready' and result['applicability']['execution_authorized'] is False


def native_policy(value):
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
    manifest={'schema_version':'sylph-tr.benchmark-rag-policy/1.0','policy_version':'test-only-synthetic-host-policy',
        'family_aliases':{},'tasks':{'fixture':{'target_family_ids':['withheld-family']}},
        'documents':[{'document_id':value['document_id'],'kind':'protocol_unit','family_ids':[value['family_id']],
            'source_ids':value['source_ids'],'content_sha256':canonical_sha256(value),'derived_from':[]}]}
    return resolve_benchmark_rag_policy('fixture',host_manifest=manifest)


@pytest.mark.parametrize('strategy',['A','B','C'])
def test_six_module_native_boundary_enables_current_binding_and_delivers_decisions(strategy):
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context,validate_retrieval_search_context
    from unit.test_layer1_retrieval import bundle
    value=card()
    policy=native_policy(value)
    env,plan=task()
    context=prepare_retrieval_search_context(natural_language='signature public key',candidate_id='current',
        phase='repair',failed_step_id='Target',rag_enabled=True,requirement_environment=env,plan=plan,
        trusted_catalog=[value],benchmark_policy=policy,layer1_output=bundle(),layer1_query_strategy=strategy)
    check=context['ranking']['compatibility'][value['document_id']]['applicability']
    assert check['state']=='ready' and check['execution_authorized'] is False
    assert context['prompt_context']['dependency_context']['schema_version']=='sylph-tr.semantic-dependency-context/1.1'
    assert context['prompt_context']['knowledge_applicability'][value['document_id']]==check
    validate_retrieval_search_context(context,benchmark_policy=policy)


@pytest.mark.parametrize('mode',['disabled','atomic_only','excluded_family'])
def test_unavailable_parameterized_card_cannot_change_host_dependency_projection(mode):
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context
    from unit.test_layer1_retrieval import bundle
    value=card()
    env,plan=task()
    options={'rag_enabled':mode!='disabled','atomic_only':mode=='atomic_only',
        'excluded_family_ids':[value['family_id']] if mode=='excluded_family' else []}
    common={'natural_language':'signature public key','candidate_id':'current','phase':'repair',
        'failed_step_id':'Target','requirement_environment':env,'plan':plan,
        'benchmark_policy':native_policy(value),'layer1_output':bundle(),**options}
    before=prepare_retrieval_search_context(trusted_catalog=[],**common)
    after=prepare_retrieval_search_context(trusted_catalog=[value],**common)
    assert after['prompt_context']['dependency_context']==before['prompt_context']['dependency_context']
    assert after['prompt_context']['retrieved_cross_family_semantics']==[]


def test_native_current_key_conflict_is_excluded_from_whole_card_delivery():
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context,validate_retrieval_search_context
    from unit.test_layer1_retrieval import bundle
    value=card()
    policy=native_policy(value)
    env,plan=task('network')
    context=prepare_retrieval_search_context(natural_language='signature public key',candidate_id='current',
        phase='repair',failed_step_id='Target',rag_enabled=True,requirement_environment=env,plan=plan,
        trusted_catalog=[value],benchmark_policy=policy,layer1_output=bundle())
    decision=context['ranking']['compatibility'][value['document_id']]
    assert decision['status']=='excluded' and decision['applicability']['state']=='conflict'
    assert value['document_id'] not in context['prompt_context']['knowledge_applicability']
    assert context['prompt_context']['retrieved_cross_family_semantics']==[]
    validate_retrieval_search_context(context,benchmark_policy=policy)
