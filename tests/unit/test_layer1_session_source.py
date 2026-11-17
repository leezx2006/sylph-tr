"""Source session identities survive the real six-module contracts and review."""
from copy import deepcopy
import json

import pytest
from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.requirements.layer1_bundle import validate_structure, validate_handoff
from sylph_tr.requirements.layer1_checks import check_structure
from sylph_tr.requirements.layer1_queries import build_layer1_queries
from sylph_tr.requirements.layer1_schema import structure_schema
from sylph_tr.requirements.requirement_outline import build_outline
from unit._session_source_fixture import session_source_inputs, session_handoff, specified


def test_source_session_definition_survives_outline_confirmation_and_handoff():
    request, proposal = session_source_inputs()
    draft = build_outline(request, proposal)
    assert draft['structure']['modules']['participants']['facts'][-1] == proposal['structure']['modules']['participants']['facts'][-1]
    bundle = session_handoff()
    assert validate_handoff(bundle) == bundle
    assert bundle['structure']['schema_version'] == 'sylph-tr.layer1-structure/1.4'
    assert bundle['structure']['modules']['participants']['facts'][-1]['source']['spans']
    assert not bundle['coverage']['semantic_coverage_certified']


@pytest.mark.parametrize('version', ['1.0', '1.1', '1.2', '1.3'])
def test_older_structure_versions_do_not_silently_accept_new_session_facts(version):
    _, proposal = session_source_inputs()
    structure = proposal['structure']; structure['schema_version'] = 'sylph-tr.layer1-structure/' + version
    if version in {'1.0', '1.1'}:structure.pop('logic_groups', None)
    assert not validate_json_schema(structure, structure_schema(version=structure['schema_version']))['passed']


@pytest.mark.parametrize('field,value,code', [
    ('session', 'nonce', 'reference.kind'),
    ('session', 'protocol', 'reference.missing'),
    ('identity_values', [], 'session.empty_identity'),
    ('identity_values', ['nonce', 'nonce'], 'session.duplicate_reference'),
    ('creation_facts', ['requester_role'], 'session.creation_kind'),
    ('participants', ['nonce'], 'reference.kind'),
])
def test_session_declaration_rejects_invalid_identity_and_creation_references(field, value, code):
    request, proposal = session_source_inputs()
    proposal['structure']['modules']['participants']['facts'][-1]['fields'][field] = specified(value)
    validated = validate_structure(proposal['structure'], [{'id': 'original', 'kind': 'original', 'text': request['natural_language']}])
    report = check_structure(validated)
    assert not report['consistent']
    assert any(row['code'] == code and row['fact_ids'] == ['session_definition'] for row in report['diagnostics'])


@pytest.mark.parametrize('strategy', ['A', 'B', 'C'])
def test_session_identity_is_preserved_in_existing_six_module_queries(strategy):
    bundle = session_handoff(); original = deepcopy(bundle)
    query_plan = build_layer1_queries(bundle, strategy=strategy)
    contents = [json.loads(query['text']) for query in query_plan['queries']]
    facts = [fact for content in contents for fact in content['facts']
             if fact['id'] == 'session_definition']
    assert facts and facts[0]['fields']['identity_values'] == {'status': 'specified', 'value': ['nonce']}
    if strategy == 'A':
        assert any(any(obj['id'] == 'session' for obj in fact['objects']) for fact in facts)
    else:
        assert any('session' in fact['object_ids'] for fact in facts)
        assert any(any(obj['id'] == 'session' for obj in content['objects']) for content in contents)
    assert bundle == original
