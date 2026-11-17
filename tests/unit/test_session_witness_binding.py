"""A per-session completion witness must identify every claimed session step.

These cases catch accepting a start nonce together with unrelated later events.
They exercise the existing compiler, without asserting source interpretation.
"""
from copy import deepcopy

import pytest

from sylph_tr.compiler.protocol_dsl import validate_protocol_dsl
from sylph_tr.generation.planning.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
from unit.test_native_session_witness import inputs, with_goal, witness


def unbound_step(position=3):
    env, plan = inputs()
    env['messages'].append({'id': 'unrelated_report', 'sender': 'requester',
                            'receiver': 'responder', 'fields': ['operation']})
    plan['steps'].insert(position, {'step_id': 'UnrelatedReport', 'role': 'requester',
                                  'operations': [{'kind': 'send_message', 'message_id': 'unrelated_report'}]})
    return env, plan


@pytest.mark.parametrize('position', [1, 3])
def test_direct_dsl_cannot_associate_an_unrelated_step_with_each_identified_session(position):
    env, plan = unbound_step(position)
    dsl = compile_semantic_action_plan(plan, env)['protocol_dsl']
    prop = deepcopy(dsl['security_properties'][0])
    prop.update(id='ConcurrentCompletion', execution_witness=witness())
    dsl['security_properties'].append(prop)
    result = validate_protocol_dsl(dsl)
    assert not result['passed']
    assert any(row['code'] == 'dsl.property.execution_witness' for row in result['violations'])


@pytest.mark.parametrize('position', [1, 3])
def test_native_goal_cannot_count_an_unrelated_public_report_as_each_sessions_completion(position):
    env, plan = unbound_step(position)
    # The report is an admissible protocol step. Only the stronger claim that
    # this occurrence belongs to each identified session must be rejected.
    ordinary = compile_semantic_action_plan(plan, env)
    assert ordinary['compiled_protocol']['dsl_validation']['passed']
    with pytest.raises(SemanticActionError, match='projection.execution_witness'):
        compile_semantic_action_plan(plan, with_goal(env))
