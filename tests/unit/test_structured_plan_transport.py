"""Transport language tests use an independent JSON Schema implementation."""
from copy import deepcopy
from itertools import product

import pytest

jsonschema = pytest.importorskip('jsonschema', reason='independent validator: use the isolated test-deps directory')

from sylph_tr.benchmark.codex_cli_provider import codex_output_schema
from sylph_tr.generation.requirement_semantic_plan import requirement_semantic_plan_contract
from sylph_tr.generation.semantic_action_plan import semantic_action_plan_contract
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan
from unit.test_semantic_action_plan import base_environment, base_plan


def strict(properties, required):
    return {'type': 'object', 'additionalProperties': False,
            'properties': properties, 'required': required,
            'x-sylph-tr-structured-output': 'required'}


def valid(instance, schema):
    return jsonschema.Draft202012Validator(schema).is_valid(instance)


@pytest.mark.parametrize('kind', ['action', 'requirement'])
def test_complete_plan_has_inner_structured_constraints(kind):
    schema = (semantic_action_plan_contract(base_environment()) if kind == 'action'
              else requirement_semantic_plan_contract('SignedChallenge'))
    instance = base_plan() if kind == 'action' else signed_challenge_requirement_plan()
    if kind == 'requirement':
        # The legacy elaborator fixture includes these two migration fields;
        # they were never allowed by the model-facing contract. Test the public
        # contract rather than relaxing it to accept that historical fixture.
        instance['security_intents'][0].pop('claimant_role')
        instance['security_intents'][0].pop('verifier_role')
    assert valid(instance, schema)
    transport = codex_output_schema(schema)
    assert 'result' in transport['properties'], 'plan must not fall back to a free JSON string'
    jsonschema.Draft202012Validator.check_schema(transport)
    assert valid({'result': instance}, transport)
    assert not valid({'result': {'steps': []}}, transport)


def test_optional_missing_null_and_empty_keep_identity_semantics():
    schema = strict({'must': {'type': 'string'},
                     'note': {'anyOf': [{'type': 'string'}, {'type': 'null'}]},
                     'items': {'type': 'array', 'items': {'type': 'string'}}}, ['must'])
    wire = codex_output_schema(schema)
    assert wire['required'] == ['result']
    candidates = [{'must': 'x'}, {'must': 'x', 'note': None},
                  {'must': 'x', 'note': ''}, {'must': 'x', 'items': []},
                  {'must': 'x', 'note': None, 'items': []}, {},
                  {'must': 'x', 'extra': 1}, {'must': None},
                  {'must': 'x', 'items': None}, {'must': 'x', 'note': 3}]
    expected = [True, True, True, True, True, False, False, False, False, False]
    assert [valid(x, schema) for x in candidates] == expected
    assert [valid({'result': x}, wire) for x in candidates] == expected


def test_bounded_optional_field_presence_language_is_unchanged():
    schema = strict({'required': {'type': 'string'},
                     'a': {'type': 'integer'}, 'b': {'type': 'array', 'items': {'type': 'string'}},
                     'c': {'type': 'null'}}, ['required'])
    wire = codex_output_schema(schema)
    missing = object()
    for a, b, c in product([missing, 1, 'bad'], [missing, [], ['x'], None], [missing, None, False]):
        x = {'required': 'yes', **{k: v for k, v in [('a', a), ('b', b), ('c', c)] if v is not missing}}
        assert valid(x, schema) == valid({'result': x}, wire), x


def test_conversion_is_deterministic_does_not_mutate_input_or_leak_annotations():
    schema = requirement_semantic_plan_contract('SignedChallenge')
    schema['x-sylph-tr-private-review'] = {'secret': 'PRIVATE_SENTINEL'}
    before = deepcopy(schema)
    wire = codex_output_schema(schema)
    assert wire == codex_output_schema(deepcopy(schema))
    assert schema == before
    assert 'PRIVATE_SENTINEL' not in str(wire)
    assert 'result_json' not in wire['properties']


@pytest.mark.parametrize('branch', [
    {'type': 'object', 'additionalProperties': True, 'properties': {}, 'required': []},
    {'type': 'string', 'not': {'const': 'x'}},
    {'type': 'array', 'items': {'type': 'string'}, 'contains': {'const': 'x'}},
    {'oneOf': [{'type': 'integer'}, {'type': 'number'}]},
    {'allOf': [{'type': 'string'}]},
    {'type': ['string', 'null']},
])
def test_unsupported_structured_contract_fails_with_schema_path(branch):
    with pytest.raises(ValueError, match=r'\$.*properties.*value'):
        codex_output_schema(strict({'value': branch}, ['value']))


def test_disjoint_oneof_can_be_encoded_as_anyof():
    schema = strict({'value': {'oneOf': [{'type': 'string'}, {'type': 'null'}]}}, ['value'])
    wire = codex_output_schema(schema)
    for x in ['a', None, 2, []]:
        assert valid({'value': x}, schema) == valid({'result': {'value': x}}, wire)


def test_known_plan_version_cannot_downgrade_by_deleting_marker():
    schema = semantic_action_plan_contract(base_environment())
    schema.pop('x-sylph-tr-structured-output', None)
    schema['additionalProperties'] = True
    with pytest.raises(ValueError, match='additionalProperties'):
        codex_output_schema(schema)


def test_unknown_structured_policy_cannot_select_legacy_fallback():
    schema = strict({'value': {'type': 'string'}}, ['value'])
    schema['x-sylph-tr-structured-output'] = 'future-unreviewed'
    with pytest.raises(ValueError, match='structured-output'):
        codex_output_schema(schema)


@pytest.mark.parametrize('operation', ['missing', 'null', 'empty', 'present'])
def test_optional_verification_public_key_preserves_host_language(operation):
    env = base_environment()
    env['values'].append({'id': 'derived_pk', 'type': {'kind': 'VerificationKey', 'owner': 'Alice'},
                          'creator': None, 'public': False})
    schema = semantic_action_plan_contract(env)
    plan = base_plan()
    verify = next(o for s in plan['steps'] for o in s['operations'] if o['kind'] == 'verify_registered_signature')
    if operation != 'missing':
        verify['public_key_ref'] = {'null': None, 'empty': '', 'present': 'derived_pk'}[operation]
    expected = operation in {'missing', 'present'}
    assert valid(plan, schema) is expected
    assert valid({'result': plan}, codex_output_schema(schema)) is expected


def test_runtime_revalidation_preserves_union_siblings():
    from sylph_tr.benchmark.structured_plan_transport import validate_structured_plan_response, StructuredPlanResponseError
    schema = strict({'value': {'type': 'string', 'enum': ['ok'],
                              'anyOf': [{'type': 'string'}, {'type': 'null'}]}}, ['value'])
    wire = codex_output_schema(schema)
    assert validate_structured_plan_response(schema, wire, {'result': {'value': 'ok'}}) == {'value': 'ok'}
    for x in ['not-ok', None, 1]:
        assert not valid({'result': {'value': x}}, wire)
        with pytest.raises(StructuredPlanResponseError, match='transport rejected'):
            validate_structured_plan_response(schema, wire, {'result': {'value': x}})
