"""Validate the emitted JSON Schema with an independent implementation."""
from copy import deepcopy
from itertools import permutations

import pytest

jsonschema = pytest.importorskip('jsonschema', reason='install isolated jsonschema test dependency; not a production dependency')
from unit.test_sketch_guidance import public_fixture
from sylph_tr.generation.semantic_action_plan import semantic_action_plan_contract, compile_semantic_action_plan


def test_full_plan_schema_correlates_operation_capability_with_step_role():
    env, plan = public_fixture()
    operation = next(o for s in plan['steps'] for o in s['operations'] if o['kind'] == 'sign_registered')
    schema = semantic_action_plan_contract(env)
    jsonschema.Draft202012Validator.check_schema(schema)
    instance = {**plan, 'steps': [{'step_id': 'OnlyStep', 'role': 'Alice', 'operations': [operation]}]}
    jsonschema.validate(instance, schema)
    instance['steps'][0]['role'] = 'Bob'
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance, schema)


@pytest.mark.parametrize('order', list(permutations(('alice_id', 'bob_id', 'challenge'))))
def test_legal_transcript_orders_are_not_reduced_to_one_template(order):
    env, plan = public_fixture()
    env['semantic_relations']['transcripts']['auth_transcript'] = list(order)
    for step in plan['steps']:
        for operation in step['operations']:
            if operation['kind'] == 'build_transcript':
                operation['components'] = list(order)
    # Requirement-local choice, not an edit to any frozen task.
    compile_semantic_action_plan(plan, env)
    jsonschema.validate(plan, semantic_action_plan_contract(env))


def test_schema_does_not_reject_a_plan_the_host_can_reorder():
    env, plan = public_fixture()
    plan['steps'] = [plan['steps'][1], plan['steps'][0], plan['steps'][2]]
    compile_semantic_action_plan(plan, env)
    jsonschema.validate(plan, semantic_action_plan_contract(env))
