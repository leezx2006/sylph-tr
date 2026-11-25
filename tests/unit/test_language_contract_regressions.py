"""Current language boundary regressions; no provider or prover execution."""
from copy import deepcopy
import math

import pytest

from sylph_tr.acceptance.signature_operator_fidelity import review_signature_goal_fidelity
from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.generation.signature_operator_search import synthesize_signature_operator_graph
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline
from sylph_tr.requirements.semantic_action_environment import (
    validate_requirement_environment, validate_canonical_requirement_environment,
)
from unit.test_signature_goal_search import signature_goal
from unit.test_structured_requirement_review import review_request, semantic_proposal


def _composition():
    result = synthesize_signature_operator_graph(signature_goal(), max_candidates=16)
    assert result['supported'], result.get('diagnostics')
    return result


def _review(composition):
    return review_signature_goal_fidelity(signature_goal=signature_goal(),
        operator_composition=composition, evaluator='offline-regression')


def _rehash_composition(composition):
    composition['composition_sha256'] = canonical_sha256({key: value for key, value in composition.items()
        if key != 'composition_sha256'})


def test_fresh_search_schedule_passes_independent_fidelity_with_budget_metadata():
    composition = _composition()
    assert 'budget_report' in composition['goal_search']['state_plan']
    report = _review(composition)
    assert report['passed'], report['violations']


def test_search_audit_metadata_does_not_change_state_semantic_identity():
    composition = _composition()
    schedule = composition['goal_search']['state_plan']
    original_hash = schedule['plan_sha256']
    schedule['budget_report']['limits']['max_generated_nodes'] += 1
    _rehash_composition(composition)
    assert schedule['plan_sha256'] == original_hash
    report = _review(composition)
    assert report['passed'], report['violations']


@pytest.mark.parametrize('mutation', ['unknown', 'bad_budget', 'forged_hash', 'semantic_drift', 'composition_hash'])
def test_independent_state_review_still_rejects_tampering(mutation):
    composition = _composition()
    schedule = composition['goal_search']['state_plan']
    if mutation == 'unknown':
        schedule['attacker_override'] = True
    elif mutation == 'bad_budget':
        schedule['budget_report']['usage']['expanded_nodes'] = True
    elif mutation == 'forged_hash':
        schedule['plan_sha256'] = '0' * 64
    elif mutation == 'semantic_drift':
        schedule['blocks'][0]['role'] = next(role for role in ('Applicant', 'Authority')
            if role != schedule['blocks'][0]['role'])
        schedule['plan_sha256'] = canonical_sha256({key: value for key, value in schedule.items()
            if key not in {'found', 'plan_sha256', 'expanded_nodes', 'generated_nodes', 'budget_report'}})
    if mutation == 'composition_hash':
        composition['composition_sha256'] = '0' * 64
    else:
        _rehash_composition(composition)
    assert not _review(composition)['passed']


@pytest.mark.parametrize(('value', 'schema', 'code'), [
    (4, {'type': 'integer', 'maximum': 3}, 'schema.maximum'),
    ('abcd', {'type': 'string', 'maxLength': 3}, 'schema.max_length'),
    (True, {'type': 'integer'}, 'schema.type'),
    (False, {'enum': [0]}, 'schema.enum'),
    (1, {'const': True}, 'schema.const'),
    (math.inf, {'type': 'number'}, 'schema.non_finite'),
    (2, {'type': 'integer', 'oneOf': [{'const': 2}], 'maximum': 1}, 'schema.maximum'),
    ('abc', {'$defs': {'s': {'type': 'string'}}, '$ref': '#/$defs/s', 'maxLength': 2}, 'schema.max_length'),
    ({'a': [4]}, {'type': 'object', 'properties': {'a': {'type': 'array', 'items': {'maximum': 3}}}}, 'schema.maximum'),
    ('a', {'type': 'string', 'format': 'uri'}, 'schema.unsupported_keyword'),
    (1, {'type': 'integer', 'maximum': True}, 'schema.invalid_schema'),
    (1, {'oneOf': [True, {'type': 'integer', 'unknownConstraint': True}]}, 'schema.unsupported_keyword'),
    (1, {'$ref': '#/$defs/missing'}, 'schema.invalid_schema'),
    ({'unconstrained': math.nan}, {'type': 'object'}, 'schema.non_finite'),
    (2, {'minimum': 1, 'maximum': 2, 'exclusiveMaximum': 2}, 'schema.exclusive_maximum'),
    (0.3, {'minimum': 1}, 'schema.minimum'),
    (0.3, {'multipleOf': 0.2}, 'schema.multiple_of'),
    ('abc', {'pattern': '['}, 'schema.invalid_schema'),
])
def test_local_schema_constraints_fail_closed(value, schema, code):
    report = validate_json_schema(value, schema)
    assert not report['passed']
    assert code in {row['constraint_id'] for row in report['violations']}


def test_schema_bounds_accept_endpoints_and_boolean_schemas():
    for value in (0, 3):
        assert validate_json_schema(value, {'type': 'integer', 'minimum': 0, 'maximum': 3})['passed']
    assert validate_json_schema('abc', {'minLength': 3, 'maxLength': 3})['passed']
    assert validate_json_schema({}, True)['passed']
    assert not validate_json_schema({}, False)['passed']
    assert validate_json_schema('prefix-value', {'pattern': 'value'})['passed']
    assert validate_json_schema(0.3, {'multipleOf': 0.1})['passed']


def test_local_validator_rejects_cycles_and_python_only_values_without_crashing():
    cyclic = []
    cyclic.append(cyclic)
    for value in (cyclic, {1: 'bad-key'}, {'unconstrained': object()}):
        report = validate_json_schema(value, {})
        assert not report['passed']
        assert report['violations'][0]['constraint_id'] == 'schema.invalid_json'


def test_unsupported_threat_draft_is_not_ready_for_confirmation():
    proposal = semantic_proposal()
    proposal['semantic_plan']['threat_model'] = {'network': 'passive_only', 'compromises': []}
    draft = build_outline(review_request(), proposal)
    assert any(issue['kind'] == 'unsupported_semantics' for issue in draft['issues'])
    assert draft['status'] == 'unsupported_semantics'
    assert draft['ready_to_resolve'] is False
    assert draft['accepted'] is False


def _confirmed_environment():
    draft = build_outline(review_request(), semantic_proposal())
    resolved = resolve_outline(draft, {'draft_sha256': draft['draft_sha256'], 'confirmed': True, 'patches': []})
    return deepcopy(resolved['generation_input']['requirement_environment'])


def test_current_confirmed_environment_has_explicit_canonical_semantics():
    environment = _confirmed_environment()
    result = validate_canonical_requirement_environment(environment, source_text=review_request()['natural_language'])
    assert result.semantic_contract['mode'] == 'explicit_semantics'
    # Completeness by itself grants neither confirmation nor independent review.
    assert result.semantic_contract['user_confirmation_proved'] is False
    assert result.semantic_contract['semantic_fidelity_proved'] is False


@pytest.mark.parametrize('missing', ['threat_model', 'provenance', 'initialization', 'source_changed'])
def test_current_admission_refuses_legacy_defaults_and_changed_source(missing):
    environment = _confirmed_environment()
    if missing == 'initialization':
        next(row for row in environment['keys'] if row['kind'] == 'signing_private').pop('initialization')
    elif missing != 'source_changed':
        environment.pop(missing)
    source = review_request()['natural_language'] + (' Changed.' if missing == 'source_changed' else '')
    legacy = validate_requirement_environment(environment)
    if missing != 'source_changed':
        assert legacy.semantic_contract['mode'] == 'legacy_structural_only'
    with pytest.raises(ValueError, match='explicit_semantics_required|source_binding'):
        validate_canonical_requirement_environment(environment, source_text=source)
