"""State availability is a boolean host observation, not identifier membership.

These explicitly synthetic tasks use the real compiler and six-module boundary.
They catch unavailable resources promoted to ready and known access conflicts
delivered as advice. Actual source cards stay pending and grant no authority.
"""
from copy import deepcopy
import json
from pathlib import Path

import pytest

from sylph_tr.generation.planning.semantic_action_context import dependency_context, public_requirement_environment
from sylph_tr.rag.applicability import assess_applicability
from sylph_tr.rag.public_knowledge import knowledge_eligibility
from unit.test_rag_parameterized_premises import native_policy
from unit.test_rag_source_card_task_cases import source_task, source_handoff

ROOT = Path(__file__).resolve().parents[2]
CATALOG = ROOT / 'knowledge_base/rag_cards/development/candidate-56-event-message-source-conditions-v1-20261002.json'
CARD_ID = 'knowledge-tamarin-state-resources'


def state_task(scenario, *, persistent=False):
    env, plan = source_task(CARD_ID)
    state = env['states'][0]
    state.update(persistent=persistent, initial=scenario != 'not_created')
    kind = 'read_persistent_state' if persistent else 'consume_state'
    plan['steps'][0]['operations'][0]['kind'] = kind
    if scenario == 'consumed':
        plan['steps'].insert(0, {'step_id': 'Earlier', 'role': 'Bob',
            'operations': [{'kind': 'consume_state', 'state_id': 'PendingChallenge'}]})
    elif scenario == 'unauthorized':
        state.update(owner='Alice', access_roles=['Alice'])
    elif scenario == 'delegated':
        state.update(owner='Alice', access_roles=['Alice', 'Bob'])
    env = public_requirement_environment(env)
    deps = dependency_context({**env, 'security_goals': []}, plan=plan,
        candidate_id='synthetic-state-h11', failed_step_id='Target', include_operation_bindings=True)
    selector = lambda field: {'scope': 'current_operation', 'field': field, 'operation_kinds': [kind]}
    req = {'kind': 'state', 'ref': selector('state_id'), 'role': selector('role'), 'persistent': persistent}
    return env, plan, deps, req


@pytest.mark.parametrize('scenario,persistent', [('not_created', False), ('not_created', True), ('consumed', False)])
def test_unavailable_compiler_resource_never_becomes_ready_from_its_name(scenario, persistent):
    env, _, deps, req = state_task(scenario, persistent=persistent)
    current = [row for row in deps['operation_frontiers'] if row['step_id'] == 'Target'][0]
    assert current['before_states']['PendingChallenge'] is False
    result = assess_applicability([req], environment=env, dependency_context=deps, parameterized=True,
                                 allow_dependency_completion=True)
    assert result['state'] == 'unknown'
    assert result['premises'][0]['state'] == 'unknown'
    assert result['dependency_witnesses'] == []
    assert result['execution_authorized'] is False


@pytest.mark.parametrize('persistent', [False, True])
def test_explicit_state_access_denial_is_a_conflict(persistent):
    env, _, deps, req = state_task('unauthorized', persistent=persistent)
    assert deps['local_check']['code'] == 'capability.state_access'
    result = assess_applicability([req], environment=env, dependency_context=deps, parameterized=True)
    assert result['state'] == 'conflict'
    assert result['premises'][0]['reason'] == 'explicit_state_access_denied'
    assert result['execution_authorized'] is False


@pytest.mark.parametrize('scenario,persistent', [('available', False), ('available', True),
                                               ('delegated', False), ('delegated', True)])
def test_available_owner_or_explicit_delegate_keeps_local_state_premise_ready(scenario, persistent):
    env, _, deps, req = state_task(scenario, persistent=persistent)
    result = assess_applicability([req], environment=env, dependency_context=deps, parameterized=True)
    assert result['state'] == 'ready'
    assert result['execution_authorized'] is False and result['proof_authority'] == 'none'


@pytest.mark.parametrize('availability', [None, 0, 1, 'true', 'false'])
def test_incomplete_or_non_boolean_availability_cannot_become_ready(availability):
    env, _, deps, req = state_task('available')
    # Fault injection into the public boundary: no proof or real host receipt.
    for row in deps['operation_frontiers']:
        row['before_states']['PendingChallenge'] = availability
    result = assess_applicability([req], environment=env, dependency_context=deps, parameterized=True)
    assert result['state'] == 'unknown'


@pytest.mark.parametrize('metadata', [{}, {'owner': 'Alice'}, {'owner': 'unknown', 'access_roles': []}])
def test_incomplete_legacy_access_metadata_remains_unknown(metadata):
    env = {'roles': [{'id': 'Alice', 'initial_values': []}, {'id': 'Bob', 'initial_values': []}],
           'values': [], 'states': [{'id': 's', 'persistent': False, 'initial': True, **metadata}]}
    result = assess_applicability([{'kind': 'state', 'ref': 's', 'role': 'Bob', 'persistent': False}], environment=env)
    assert result['state'] == 'unknown'


def actual_card():
    return deepcopy(next(row for row in json.loads(CATALOG.read_text(encoding='utf-8'))['documents']
                         if row['document_id'] == CARD_ID))


@pytest.mark.parametrize('scenario,wanted', [('not_created', 'unknown'), ('consumed', 'unknown'),
                                            ('unauthorized', 'conflict'), ('delegated', 'ready')])
def test_current_source_card_preserves_the_actual_state_premise(scenario, wanted):
    env, _, deps, _ = state_task(scenario)
    decision = knowledge_eligibility(actual_card(), env, phase='repair',
        operator_ids=['create_state', 'consume_state', 'load_state'], dependency_context=deps)
    assert decision['applicability']['premises'][1]['state'] == wanted
    assert decision['applicability']['state'] == ('conflict' if wanted == 'conflict' else 'unknown')
    assert decision['status'] == ('excluded' if wanted == 'conflict' else 'conditional')


@pytest.mark.parametrize('strategy', ['A', 'B', 'C'])
@pytest.mark.parametrize('scenario,wanted', [('not_created', 'unknown'), ('unauthorized', 'conflict')])
def test_native_six_module_retrieval_excludes_denial_and_preserves_unknown(strategy, scenario, wanted):
    from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context, validate_retrieval_search_context
    env, plan, _, _ = state_task(scenario)
    card = actual_card()
    policy = native_policy(card)
    context = prepare_retrieval_search_context(natural_language='Tamarin linear state consumption one-time resource.',
        candidate_id='synthetic-state-h11', phase='repair', failed_step_id='Target', rag_enabled=True,
        requirement_environment={**env, 'security_goals': []}, plan=plan, trusted_catalog=[card], benchmark_policy=policy,
        layer1_output=source_handoff(CARD_ID), layer1_query_strategy=strategy)
    check = context['ranking']['compatibility'][CARD_ID]['applicability']
    assert check['premises'][1]['state'] == wanted
    assert check['state'] == wanted
    if wanted == 'conflict':
        assert CARD_ID not in context['prompt_context']['knowledge_applicability']
        assert context['prompt_context']['retrieved_cross_family_semantics'] == []
    else:
        assert context['prompt_context']['knowledge_applicability'][CARD_ID]['premises'][1]['state'] == 'unknown'
    validate_retrieval_search_context(context, benchmark_policy=policy)
