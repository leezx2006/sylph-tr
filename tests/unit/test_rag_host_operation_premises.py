"""A local compiler result is a scoped predicate, never a source or proof verdict.

The fixtures are synthetic. Removing version gates, selecting a different step,
or accepting a failed compiler observation must break the literal expectations.
"""
from copy import deepcopy

import pytest

from sylph_tr.generation.planning.semantic_action_context import dependency_context
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from unit.test_rag_parameterized_premises import card,task,native_policy


def host_card(kinds=None):
    value=card()
    value['knowledge']['schema_version']='sylph-tr.public-knowledge/1.2'
    value['knowledge']['requirements']=[{'kind':'host_operation',
        'operation_kinds':kinds or ['verify_registered_signature'],'checked':True}]
    value['knowledge']['unresolved_conditions']=['Source-specific signer identity and format conditions are unresolved.']
    return value


def evaluate(value,env,plan,step='Target',dependencies=None):
    deps=dependencies if dependencies is not None else dependency_context(env,plan=plan,
        candidate_id='synthetic-host-condition',failed_step_id=step,include_operation_bindings=True)
    return knowledge_eligibility(value,env,phase='repair',
        operator_ids=['verify_signature','check_equality'],dependency_context=deps)


def test_host_checked_operation_retains_residual_source_conditions_and_no_authority():
    env,plan=task()
    result=evaluate(host_card(),env,plan)
    check=result['applicability']
    assert result['status']=='conditional' and check['state']=='unknown'
    assert check['reason']=='unresolved_source_conditions'
    assert check['premises'][0]['state']=='ready'
    witness=check['premises'][0]['bindings']['operation']
    assert witness['kind']=='verify_registered_signature' and witness['role']=='Bob'
    assert witness['step_id']=='Target' and witness['operation_index']==0
    assert witness['checked'] is True and len(witness['operation_sha256'])==64
    assert check['execution_authorized'] is False and check['proof_authority']=='none'


def test_failed_current_operation_stays_unknown_even_if_another_step_compiles():
    env,plan=task(message_initial=False)
    plan['steps'].append({'step_id':'Future','role':'Alice','operations':[{'kind':'terminate'}]})
    result=evaluate(host_card(),env,plan)
    assert result['status']=='conditional' and result['applicability']['state']=='unknown'
    assert result['applicability']['premises'][0]['state']=='unknown'
    assert result['applicability']['premises'][0]['reason']=='host_operation_not_locally_checked'
    assert result['applicability']['premises'][0]['bindings']['operation']['checked'] is False


def test_different_current_operation_cannot_be_replaced_by_another_operation_kind():
    env,plan=task()
    result=evaluate(host_card(['sign_registered']),env,plan)
    assert result['applicability']['premises'][0]['state']=='unknown'
    assert result['applicability']['premises'][0]['reason']=='current_operation_kind_not_established'


@pytest.mark.parametrize('step',[None,'not-a-current-step'])
def test_no_selected_current_step_keeps_operation_predicate_unknown(step):
    env,plan=task()
    result=evaluate(host_card(),env,plan,step=step)
    assert result['applicability']['premises'][0]['state']=='unknown'
    assert result['applicability']['premises'][0]['bindings']=={}


def test_stale_public_environment_cannot_reuse_a_previous_compile_result():
    env,plan=task()
    deps=dependency_context(env,plan=plan,candidate_id='synthetic-host-condition',
        failed_step_id='Target',include_operation_bindings=True)
    env['keys'][1]['trust_source']='network'
    result=evaluate(host_card(),env,plan,dependencies=deps)
    assert result['applicability']['premises'][0]['state']=='unknown'
    assert result['applicability']['premises'][0]['bindings']=={}


def test_omitted_operation_frontiers_cannot_supply_a_local_check():
    env,plan=task()
    deps=dependency_context(env,plan=plan,candidate_id='synthetic-host-condition',
        failed_step_id='Target',include_operation_bindings=True)
    deps['omissions']['ranges']['operation_frontiers']={'omitted':1}
    result=evaluate(host_card(),env,plan,dependencies=deps)
    assert result['applicability']['premises'][0]['state']=='unknown'


@pytest.mark.parametrize('version',['1.0','1.1'])
def test_older_card_versions_reject_host_operation_predicates(version):
    env,plan=task()
    value=host_card()
    value['knowledge']['schema_version']='sylph-tr.public-knowledge/'+version
    with pytest.raises(ValueError):evaluate(value,env,plan)


@pytest.mark.parametrize('update',[
    {'operation_kinds':['unknown_action']},{'operation_kinds':['fresh_value','fresh_value']},
    {'operation_kinds':[]},{'operation_kinds':'verify_registered_signature'},
    {'checked':False},{'checked':1},{'checked':'true'},{'proof_authority':'verified'}])
def test_local_check_predicate_is_closed_and_cannot_request_unsupported_authority(update):
    env,plan=task()
    value=host_card()
    value['knowledge']['requirements'][0].update(update)
    with pytest.raises(ValueError):evaluate(value,env,plan)


def test_native_six_module_boundary_supplies_new_version_current_operation_bindings():
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context,validate_retrieval_search_context
    from unit.test_layer1_retrieval import bundle
    env,plan=task()
    value=host_card()
    policy=native_policy(value)
    context=prepare_retrieval_search_context(natural_language='signature public key origin',
        candidate_id='synthetic-host-condition',phase='repair',failed_step_id='Target',rag_enabled=True,
        requirement_environment=env,plan=plan,trusted_catalog=[value],benchmark_policy=policy,
        layer1_output=bundle())
    check=context['prompt_context']['knowledge_applicability'][value['document_id']]
    assert check['state']=='unknown' and check['premises'][0]['state']=='ready'
    assert check['premises'][0]['bindings']['operation']['role']=='Bob'
    assert check['execution_authorized'] is False
    validate_retrieval_search_context(context,benchmark_policy=policy)


@pytest.mark.parametrize('mode',['disabled','atomic_only','excluded_family'])
def test_disabled_or_forbidden_new_version_card_does_not_change_public_dependency_projection(mode):
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context
    from unit.test_layer1_retrieval import bundle
    env,plan=task();value=host_card()
    options={'rag_enabled':mode!='disabled','atomic_only':mode=='atomic_only',
        'excluded_family_ids':[value['family_id']] if mode=='excluded_family' else []}
    common={'natural_language':'signature public key','candidate_id':'synthetic-host-condition','phase':'repair',
        'failed_step_id':'Target','requirement_environment':env,'plan':plan,
        'benchmark_policy':native_policy(value),'layer1_output':bundle(),**options}
    before=prepare_retrieval_search_context(trusted_catalog=[],**common)
    after=prepare_retrieval_search_context(trusted_catalog=[value],**common)
    assert after['prompt_context']['dependency_context']==before['prompt_context']['dependency_context']
    assert after['prompt_context']['retrieved_cross_family_semantics']==[]
