"""Validate the emitted JSON Schema with an independent implementation."""
from copy import deepcopy
from itertools import permutations

import pytest

jsonschema = pytest.importorskip('jsonschema', reason='install isolated jsonschema test dependency; not a production dependency')
from unit.test_sketch_guidance import public_fixture
from sylph_tr.generation.semantic_action_plan import semantic_action_plan_contract, compile_semantic_action_plan
from sylph_tr.generation.json_schema import validate_json_schema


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


@pytest.mark.parametrize('maximum,expected', [(1, True), (8, True), (0, False), (9, False), (True, False), ('8', False)])
def test_published_signature_goal_maximum_matches_independent_validator(maximum, expected):
    from sylph_tr.generation.search.signature_goal_search import signature_goal_contract
    from unit.test_signature_goal_search import signature_goal
    goal = signature_goal()
    goal.update(schema_version='sylph-tr.signature-goal/3.0', signing_key_available=True,
        commit_order='after_verification', anonymity_required=False, unavailable_verifier_fields=[],
        max_messages=maximum)
    schema = signature_goal_contract(goal['protocol_id'])
    jsonschema.Draft202012Validator.check_schema(schema)
    assert jsonschema.Draft202012Validator(schema).is_valid(goal) is expected
    assert validate_json_schema(goal, schema)['passed'] is expected


@pytest.mark.parametrize('field,length,expected', [
    ('rationale', 1, True), ('rationale', 1000, True), ('rationale', 1001, False),
    ('expected_failure_codes', 160, True), ('expected_failure_codes', 161, False),
])
def test_published_repair_text_lengths_match_independent_validator(field, length, expected):
    from sylph_tr.generation.repair.dsl_repair import protocol_dsl_patch_contract
    schema = protocol_dsl_patch_contract()
    jsonschema.Draft202012Validator.check_schema(schema)
    text_schema = schema['properties'][field]
    if field == 'expected_failure_codes':
        text_schema = text_schema['items']
    # JSON Schema counts Unicode characters, not UTF-8 bytes.
    value = '界' * length
    assert jsonschema.Draft202012Validator(text_schema).is_valid(value) is expected
    assert validate_json_schema(value, text_schema)['passed'] is expected
