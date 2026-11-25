"""Model-boundary regression: evidence accompanies each declared relation."""
from copy import deepcopy
import json
from unittest.mock import patch

import pytest

from integration.test_requirement_clarification_runtime import isolate_host_configuration
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_structured_requirement_review import semantic_proposal, review_request


def inline_proposal(proposal=None):
    result = deepcopy(proposal or semantic_proposal())
    from sylph_tr.requirements.structured_requirement_review import IDS
    ids = IDS
    citations = {r['target']: r['quotes'] for r in result.pop('provenance')}
    for group, identity in ids.items():
        for row in result['semantic_plan'].get(group, []):
            row['source_quotes'] = citations[f'{group}/{row[identity]}']
    result['assumption_quotes'] = {group: citations.get(group, []) for group in (
        'threat_assumptions', 'modeling_abstractions')}
    return result


def request(runtime, response, seen):
    def provider(**kwargs):
        seen.append(kwargs)
        return {'choices': [{'message': {'content': json.dumps(response)}, 'finish_reason': 'stop'}]}
    with patch.object(runtime, '_codex_app_readiness', return_value={'ready': True}), patch.object(
            runtime, '_call_generation_chat', side_effect=provider):
        return runtime.prepare_requirement_clarification(review_request())


def test_actual_request_binds_source_ids_inside_each_relation_and_preserves_plan(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        seen = []
        draft = request(runtime, inline_proposal(), seen)
        assert draft['status'] == 'needs_outline_confirmation', draft['issues']
        assert draft['semantic_plan'] == semantic_proposal()['semantic_plan']
        assert draft['provenance']['roles/Alice']['source_spans']
        wire = seen[0]['response_schema']
        assert 'source_citation_ids' in wire['properties']['semantic_plan']['properties']['roles']['items']['required']
        prompt = json.loads(seen[0]['messages'][1]['content'])
        assert prompt['source_catalog']['segments'][0]['id'] == 'source_0001'
        assert prompt['source_catalog']['segments'][0]['text'] in review_request()['natural_language']
        assert 'provenance' not in wire['properties']
        assert len(seen) == 1
        assert not draft['accepted']
    finally:
        runtime.close()


@pytest.mark.parametrize('bad', ['missing', 'fabricated', 'empty', 'wrong_identity', 'legacy_wire', 'group_only'])
def test_bad_per_relation_evidence_cannot_confirm_or_trigger_retry(tmp_path, bad):
    runtime = _runtime(tmp_path)
    try:
        proposal = inline_proposal()
        row = proposal['semantic_plan']['roles'][0]
        if bad == 'missing': del row['source_quotes']
        if bad == 'fabricated': row['source_quotes'] = ['A statement not present in the source.']
        if bad == 'empty': row['source_quotes'] = []
        if bad == 'wrong_identity': row['role_id'] = 'wrong/path'
        if bad in ('legacy_wire', 'group_only'): proposal = semantic_proposal()
        if bad == 'group_only':
            proposal['provenance'] = [{'target': 'roles', 'quotes': [review_request()['natural_language']]}]
        seen = []
        draft = request(runtime, proposal, seen)
        assert draft['status'] == 'extraction_invalid'
        assert draft['ready_to_resolve'] is False
        assert len(seen) == 1
        with pytest.raises(ValueError):
            runtime.resolve_requirement_clarification(draft['clarification_id'], {
                'draft_sha256': draft['draft_sha256'], 'confirmed': True, 'patches': []})
        assert runtime.history_payload()['items'] == []
    finally:
        runtime.close()


def test_provider_schema_compilation_retains_inline_citation_obligation():
    from sylph_tr.requirements.structured_requirement_review import review_model_contract
    from sylph_tr.runtime.providers.structured_plan_transport import (
        compile_structured_plan_schema, validate_structured_plan_response, StructuredPlanResponseError,
    )
    host = review_model_contract('SignedChallenge')
    wire = compile_structured_plan_schema(host)
    response = inline_proposal()
    assert validate_structured_plan_response(host, wire, {'result': response}) == response
    del response['semantic_plan']['roles'][0]['source_quotes']
    with pytest.raises(StructuredPlanResponseError):
        validate_structured_plan_response(host, wire, {'result': response})


def test_missing_trust_remains_a_question_not_a_transport_failure(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        proposal = inline_proposal()
        proposal['semantic_plan']['authentications'][0]['verification_trust_source'] = None
        draft = request(runtime, proposal, [])
        assert draft['status'] == 'needs_outline_confirmation', draft['issues']
        assert any(i['kind'] == 'needs_clarification' for i in draft['issues'])
        resolved = runtime.resolve_requirement_clarification(draft['clarification_id'], {
            'draft_sha256': draft['draft_sha256'], 'confirmed': True, 'patches': []})
        assert resolved['status'] == 'needs_clarification'
        assert not resolved['generation_input']
    finally:
        runtime.close()
