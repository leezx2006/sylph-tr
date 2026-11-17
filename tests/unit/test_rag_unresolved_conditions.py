"""Unmodeled source conditions cannot turn local input checks into full readiness."""
import pytest

from sylph_tr.rag.knowledge_claim_review import card_claims
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from unit.test_rag_parameterized_premises import card,task,evaluate,native_policy

CONDITION='Attributing a signature to a party requires authenticated origin of the public key.'


def unresolved_card():
    value=card()
    value['knowledge']['unresolved_conditions']=[CONDITION]
    return value


def test_local_inputs_satisfied_but_unmodeled_source_condition_remains_unknown():
    env,plan=task()
    result=evaluate(unresolved_card(),env,plan)
    assert result['status']=='conditional'
    assert result['pending']==['unresolved_source_conditions']
    assert result['applicability']['state']=='unknown'
    assert result['applicability']['reason']=='unresolved_source_conditions'
    assert result['applicability']['unresolved_conditions']==[CONDITION]
    assert all(row['state']=='ready' for row in result['applicability']['premises'])
    assert result['applicability']['execution_authorized'] is False


def test_unmodeled_condition_does_not_mask_a_known_current_key_conflict():
    env,plan=task('network')
    result=evaluate(unresolved_card(),env,plan)
    assert result['status']=='excluded' and result['applicability']['state']=='conflict'
    assert result['reason']=='encoded_premise_conflict'


def test_unmodeled_condition_is_included_in_mechanical_claim_inventory():
    claims=card_claims(unresolved_card())
    residual=[row for row in claims if row['field_path']=='/knowledge/unresolved_conditions/0']
    assert len(residual)==1 and residual[0]['text']==CONDITION


@pytest.mark.parametrize('invalid',['not a list',[None],[''],['same','same']])
def test_invalid_unmodeled_conditions_are_rejected(invalid):
    value=unresolved_card()
    value['knowledge']['unresolved_conditions']=invalid
    with pytest.raises(ValueError):
        knowledge_eligibility(value,None,phase='initial',operator_ids=['verify_signature','check_equality'])


def test_legacy_schema_cannot_claim_support_for_unmodeled_condition_metadata():
    value=unresolved_card()
    value['knowledge']['schema_version']='sylph-tr.public-knowledge/1.0'
    value['knowledge']['requirements']=[{'kind':'key','ref':'alice_pk','property':'trust_source','equals':'registered'}]
    with pytest.raises(ValueError):
        knowledge_eligibility(value,None,phase='initial',operator_ids=['verify_signature','check_equality'])


def test_explicitly_empty_residual_list_keeps_local_premise_readiness():
    value=card()
    value['knowledge']['unresolved_conditions']=[]
    env,plan=task()
    result=evaluate(value,env,plan)
    assert result['applicability']['state']=='ready'
    assert result['applicability']['execution_authorized'] is False


def test_six_module_native_delivery_preserves_unresolved_conditions_and_unknown():
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context,validate_retrieval_search_context
    from unit.test_layer1_retrieval import bundle
    value=unresolved_card()
    env,plan=task()
    policy=native_policy(value)
    context=prepare_retrieval_search_context(natural_language='signature public key',candidate_id='current',
        phase='repair',failed_step_id='Target',rag_enabled=True,requirement_environment=env,plan=plan,
        trusted_catalog=[value],benchmark_policy=policy,layer1_output=bundle())
    check=context['prompt_context']['knowledge_applicability'][value['document_id']]
    assert check['state']=='unknown' and check['unresolved_conditions']==[CONDITION]
    assert check['execution_authorized'] is False
    validate_retrieval_search_context(context,benchmark_policy=policy)
