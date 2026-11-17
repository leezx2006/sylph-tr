"""A source screen must retain document authority through review."""

from copy import deepcopy
import json
from types import SimpleNamespace

import pytest

from integration.test_layer1_registry_runtime import valid_case
from sylph_tr.requirements.layer1_multi_source_extraction import (
    MULTIDOCUMENT_EXTRACTION_VERSION, compile_multidocument_extraction,
)
from sylph_tr.requirements.layer1_schema import STRUCTURE_VERSION_13
from sylph_tr.requirements.layer1_source_versions import (
    append_source_document, create_source_version,
)
from sylph_tr.requirements.source_agreement import (
    build_source_agreement_request, source_agreement_schema,
    validate_source_agreement_response,
)
from sylph_tr.requirements.source_review import create_review, validate_review
from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline
from sylph_tr.requirements.layer1_bundle import validate_handoff
from sylph_tr.requirements.layer1_manual_revision import validate_manual_revision
from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.runtime.api.runtime_clarification import _screen_source_agreement


def _case(source_kind='user_requirement'):
    request, proposal = valid_case()
    version = append_source_document(create_source_version(request['natural_language']),
        document_id='user_req_1', source_kind=source_kind,
        text='The new design shall reject replay.', parent_candidate_sha256='a' * 64)
    candidate = deepcopy(proposal)
    candidate['schema_version'] = MULTIDOCUMENT_EXTRACTION_VERSION
    candidate['source_version_sha256'] = version['source_version_sha256']
    candidate['structure']['schema_version'] = STRUCTURE_VERSION_13
    for row in [*candidate['structure']['objects'], *candidate['structure']['relations'],
                *candidate['structure']['statements'], *candidate['structure']['logic_groups']]:
        row['source']['document_id'] = 'original'
        row['source']['citation_ids'] = ['original__' + key for key in row['source']['citation_ids']]
    for module in candidate['structure']['modules'].values():
        for bucket in module.values():
            for row in bucket:
                row['source']['document_id'] = 'original'
                row['source']['citation_ids'] = ['original__' + key for key in row['source']['citation_ids']]
    for section in candidate['sections'].values():
        section['citation_ids'] = ['original__' + key for key in section['citation_ids']]
    candidate['structure']['objects'][0]['source'] = {
        'document_id': 'user_req_1', 'kind': {
            'original_addendum': 'original_explicit',
            'user_requirement': 'user_supplement',
            'modeling_choice': 'modeling_choice'}[source_kind],
        'citation_ids': ['user_req_1__source_0001']}
    return candidate, version


def _response(query, *, finding=None):
    return {'schema_version': query['schema_version'],
        'source_version_sha256': query['source_version_sha256'],
        'request_sha256': query['request_sha256'],
        'reviewed_fact_ids': [row['fact_id'] for row in query['probes']], 'findings': [],
        'reviewed_source_segment_ids': [row['id'] for row in query['source_probes']],
        'coverage_findings': [],
        'reviewed_entity_ids': [row['id'] for row in query['entity_probes']],
        'entity_findings': [finding] if finding else []}


def test_multidocument_screen_keeps_probes_and_review_bound_to_source_version():
    candidate, version = _case()
    query = build_source_agreement_request(candidate, version, revision='4.0')
    assert query['source_version_sha256'] == version['source_version_sha256']
    assert {row['document_id'] for row in query['source_probes']} == {'original', 'user_req_1'}
    assert {row['source_kind'] for row in query['source_probes']} == {'original', 'user_requirement'}
    object_probe = next(row for row in query['entity_probes'] if row['id'] == candidate['structure']['objects'][0]['id'])
    assert object_probe['document_id'] == 'user_req_1'
    assert object_probe['source_segment_ids'] == ['user_req_1__source_0001']
    agreement = validate_source_agreement_response(query, _response(query))
    review = create_review(candidate, version, agreement)
    assert review['schema_version'] == 'sylph-tr.source-review/1.2'
    assert review['source_sha256'] == version['original_source_sha256']
    assert review['source_version_sha256'] == version['source_version_sha256']
    assert review['handoff_ready'] is False
    validate_review(review, candidate, version, agreement)
    assert validate_json_schema(_response(query), source_agreement_schema(revision='4.0'))['passed']

    changed = append_source_document(version, document_id='choice_1',
        source_kind='modeling_choice', text='Use a linear replay state.',
        parent_candidate_sha256='b' * 64)
    with pytest.raises(ValueError, match='binding|schema'):
        build_source_agreement_request(candidate, changed, revision='4.0')
    with pytest.raises(ValueError, match='binding'):
        validate_review(review, candidate, changed, agreement)


def test_multidocument_screen_rejects_cross_document_finding_and_spoofed_document():
    candidate, version = _case()
    query = build_source_agreement_request(candidate, version, revision='4.0')
    probe = next(row for row in query['entity_probes'] if row['document_id'] == 'user_req_1')
    finding = {'entity_id': probe['id'], 'entity_kind': probe['kind'],
        'path': probe['path_prefix'] + '/kind', 'document_id': probe['document_id'],
        'verdict': 'insufficient', 'source_segment_ids': probe['source_segment_ids'],
        'candidate_interpretation': 'Candidate object kind',
        'source_interpretation': 'Source only names the design requirement',
        'reason': 'Fixture uncertainty'}
    response = _response(query, finding=finding)
    agreement = validate_source_agreement_response(query, response)
    review = create_review(candidate, version, agreement)
    assert review['findings'][0]['state'] == 'pending_review'

    cross = deepcopy(response)
    cross['entity_findings'][0]['source_segment_ids'] = ['original__source_0001']
    with pytest.raises(ValueError, match='source'):
        validate_source_agreement_response(query, cross)
    spoofed = deepcopy(response)
    spoofed['entity_findings'][0]['document_id'] = 'original'
    with pytest.raises(ValueError, match='document'):
        validate_source_agreement_response(query, spoofed)
    stale = deepcopy(response)
    stale['source_version_sha256'] = 'f' * 64
    with pytest.raises(ValueError, match='binding'):
        validate_source_agreement_response(query, stale)
    segment = next(row for row in query['source_probes'] if row['document_id'] == 'user_req_1')
    coverage = deepcopy(response)
    coverage['entity_findings'] = []
    coverage['coverage_findings'] = [{'source_segment_id': segment['id'],
        'document_id': 'original', 'candidate_gap': 'Missing requirement',
        'source_interpretation': segment['text'], 'reason': 'Fixture omission'}]
    with pytest.raises(ValueError, match='document'):
        validate_source_agreement_response(query, coverage)
    malformed = deepcopy(coverage)
    malformed['coverage_findings'][0]['source_segment_id'] = {}
    with pytest.raises(ValueError, match='source|format'):
        validate_source_agreement_response(query, malformed)
    malformed = deepcopy(response)
    malformed['entity_findings'][0]['entity_id'] = []
    with pytest.raises(ValueError, match='format'):
        validate_source_agreement_response(query, malformed)


def test_runtime_screen_selects_section_aware_version_and_retains_document_authority():
    candidate, version = _case()
    calls = []

    class Runtime:
        _model_call_context = SimpleNamespace()

        def _call_generation_chat(self, **kwargs):
            calls.append(kwargs)
            query = json.loads(kwargs['messages'][1]['content'])['source_agreement_request']
            return {'choices': [{'finish_reason': 'stop', 'message': {'content': json.dumps(_response(query))}}]}

        def _extract_deepseek_result(self, output):
            return json.loads(output['choices'][0]['message']['content'])

    query, raw, agreement, error = _screen_source_agreement(
        Runtime(), {'natural_language': version['documents'][0]['text']},
        'fixture-model', candidate, source_version=version)
    assert error is None
    assert raw is not None
    assert query['schema_version'] == 'sylph-tr.layer1-source-agreement/6.0'
    assert any(p['kind'] == 'section' for p in query['entity_probes'])
    assert agreement['source_version_sha256'] == version['source_version_sha256']
    assert calls[0]['response_schema'] == source_agreement_schema(revision='6.0')
    assert {row['source_kind'] for row in query['source_probes']} == {'original', 'user_requirement'}


@pytest.mark.parametrize('source_kind', ['original_addendum', 'modeling_choice'])
def test_addendum_and_modeling_choice_keep_their_own_screen_authority(source_kind):
    candidate, version = _case(source_kind)
    query = build_source_agreement_request(candidate, version, revision='4.0')
    probe = next(row for row in query['entity_probes'] if row['document_id'] == 'user_req_1')
    assert probe['source_segments'][0]['source_kind'] == source_kind
    assert any(row['source_kind'] == source_kind for row in query['source_probes'])


def test_outline_accepts_document_local_section_spans_without_rewriting_original():
    candidate, version = _case()
    candidate['sections']['interaction']['citation_ids'] = ['user_req_1__source_0001']
    compiled, receipt = compile_multidocument_extraction(candidate, source_version=version)
    request, _ = valid_case()
    draft = build_outline(request, compiled,
        section_source_spans=receipt['section_source_spans'], source_version=version)
    assert draft['source_sha256'] == version['original_source_sha256']
    assert draft['source_manifest']['source_version_sha256'] == version['source_version_sha256']
    assert draft['sections']['interaction']['source_spans'][0]['document_id'] == 'user_req_1'
    assert draft['structure']['objects'][0]['source']['document_id'] == 'user_req_1'
    response = {'draft_sha256': draft['draft_sha256'], 'confirmed': True,
        'sections': {name: {'text': row['text'], 'retain_unknown': bool(row['question'])}
                     for name, row in draft['sections'].items()},
        'structure_review': {'decisions': [], 'supplements': []}}
    resolved = resolve_outline(draft, response)
    bundle = validate_handoff(resolved['generation_input']['layer1_output'])
    assert {row['id'] for row in bundle['source_documents']} == {'original', 'user_req_1'}
    assert bundle['binding']['source_sha256'] == version['original_source_sha256']
    assert bundle['structure']['objects'][0]['source']['document_id'] == 'user_req_1'

    wrong = deepcopy(receipt['section_source_spans'])
    wrong['interaction'][0]['document_id'] = 'original'
    with pytest.raises(ValueError, match='source_spans'):
        build_outline(request, compiled, section_source_spans=wrong, source_version=version)


def test_multidocument_manual_evidence_uses_the_changed_entity_document():
    parent, version = _case()
    revised = deepcopy(parent)
    revised['structure']['objects'][0]['name'] += ' revised'
    object_id = revised['structure']['objects'][0]['id']
    evidence = [{'kind': 'object', 'id': object_id,
        'source_segment_ids': ['user_req_1__source_0001'],
        'reason': 'Fixture reviewer checked the separate user requirement'}]
    result = validate_manual_revision(parent, revised, evidence, version)
    assert result['changed_entities'] == [{'kind': 'object', 'id': object_id}]
    wrong = deepcopy(evidence)
    wrong[0]['source_segment_ids'] = ['original__source_0001']
    with pytest.raises(ValueError, match='source'):
        validate_manual_revision(parent, revised, wrong, version)
