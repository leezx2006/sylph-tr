"""Summary prose must be screened and edits require confirmed source findings."""
from copy import deepcopy
import pytest
from unit.test_layer1_audit_repair import case, SOURCE, apply
from sylph_tr.requirements.source_agreement import build_source_agreement_request, validate_source_agreement_response, source_agreement_schema
from sylph_tr.requirements.source_review import create_review, transition_review
from sylph_tr.requirements.layer1_source_repair import inspect_candidate, build_repair_context
from sylph_tr.generation.json_schema import validate_json_schema


def response(query, findings=()):
    return {'schema_version': query['schema_version'], 'request_sha256': query['request_sha256'],
            'reviewed_fact_ids': [p['fact_id'] for p in query['probes']], 'findings': [],
            'reviewed_source_segment_ids': [p['id'] for p in query['source_probes']], 'coverage_findings': [],
            'reviewed_entity_ids': [p['id'] for p in query['entity_probes']], 'entity_findings': list(findings),
            **({'source_version_sha256': query['source_version_sha256']} if 'source_version_sha256' in query else {})}


def test_summary_text_and_unknown_questions_are_in_screen_not_just_candidate_hash():
    _, candidate = case('baseline')
    first = build_source_agreement_request(candidate, SOURCE, revision='5.0')
    candidate['sections']['cryptography']['text'] = 'Alice does not sign N.'
    candidate['sections']['goals'].update(text='', citation_ids=[], question='Does Alice sign N?')
    second = build_source_agreement_request(candidate, SOURCE, revision='5.0')
    assert first['entity_probes'] != second['entity_probes']
    sections = [p for p in second['entity_probes'] if p['kind'] == 'section']
    assert len(sections) == 6
    assert next(p for p in sections if p['path_prefix'] == '/sections/cryptography')['fields']['text'] == 'Alice does not sign N.'
    assert next(p for p in sections if p['path_prefix'] == '/sections/goals')['source_segments']
    assert validate_json_schema(response(second), source_agreement_schema(revision='5.0'))['passed']
    missing = response(second); missing['reviewed_entity_ids'].pop()
    with pytest.raises(ValueError, match='coverage'):
        validate_source_agreement_response(second, missing)


def test_section_suspicion_only_authorizes_text_edit_after_review():
    request, candidate = case('baseline')
    candidate['sections']['cryptography']['text'] = 'Alice does not sign N.'
    query = build_source_agreement_request(candidate, SOURCE, revision='5.0')
    probe = next(p for p in query['entity_probes'] if p['path_prefix'] == '/sections/cryptography')
    finding = {'entity_id': probe['id'], 'entity_kind': 'section', 'path': '/sections/cryptography/text',
               'verdict': 'contradicted', 'source_segment_ids': ['source_0002'],
               'candidate_interpretation': 'Alice does not sign N.', 'source_interpretation': 'Alice signs N.',
               'reason': 'Summary negates the explicit signing action.'}
    agreement = validate_source_agreement_response(query, response(query, [finding]))
    review = create_review(candidate, SOURCE, agreement)
    report = inspect_candidate(candidate, source_text=SOURCE, source_agreement=agreement, source_review=review)
    assert not report['allowed'].get('section_text_paths')
    review = transition_review(review, {'review_sha256': review['review_sha256'], 'source_assessment': 'not_reviewed',
        'decisions': [{'id': review['findings'][0]['id'], 'state': 'confirmed_error', 'reason': 'Verified sentence 2.',
                       'source_segment_ids': ['source_0002']}]}, candidate, SOURCE, agreement=agreement)
    report = inspect_candidate(candidate, source_text=SOURCE, source_agreement=agreement, source_review=review)
    context = build_repair_context(request, {}, candidate, report, round_index=1, source_agreement=agreement, source_review=review)
    assert '/sections/cryptography/text' in context['allowed']['section_text_paths']
    repaired, receipt = apply(candidate, context, [{'op': 'replace_section_text', 'path': finding['path'],
        'value': 'Alice signs nonce N using SK.', 'source_segment_ids': ['source_0002'], 'reason': 'Restore the explicit signing action.'}])
    assert repaired['sections']['cryptography']['text'] == 'Alice signs nonce N using SK.'
    assert repaired['structure'] == candidate['structure']
    assert not receipt['semantic_fidelity_passed']


def test_multidocument_sections_retain_document_authority_and_old_contract():
    from unit.test_layer1_multi_source_agreement import _case
    candidate, version = _case()
    candidate['sections']['goals']['citation_ids'].append('user_req_1__source_0001')
    old = build_source_agreement_request(candidate, version, revision='4.0')
    current = build_source_agreement_request(candidate, version, revision='6.0')
    assert not any(p['kind'] == 'section' for p in old['entity_probes'])
    probes = [p for p in current['entity_probes'] if p['path_prefix'] == '/sections/goals']
    assert {p['document_id'] for p in probes} == {'original', 'user_req_1'}
    report = validate_source_agreement_response(current, response(current))
    assert not create_review(candidate, version, report)['handoff_ready']


def test_actual_screen_message_contains_summary_text():
    import json
    from types import SimpleNamespace
    from sylph_tr.runtime.api.runtime_clarification import _screen_source_agreement
    from integration.test_layer1_source_agreement_runtime import _completion
    request, candidate = case('baseline')
    candidate['sections']['cryptography']['text'] = 'Alice does not sign N.'
    sent = []
    def model(**kwargs):
        query = json.loads(kwargs['messages'][1]['content'])['source_agreement_request']
        sent.append(query)
        return _completion(response(query))
    runtime = SimpleNamespace(_model_call_context=SimpleNamespace(), _call_generation_chat=model,
                              _extract_deepseek_result=lambda out: json.loads(out['choices'][0]['message']['content']))
    query, _, _, error = _screen_source_agreement(runtime, request, 'mock', candidate)
    assert error is None
    assert any(p['kind'] == 'section' and p['fields']['text'] == 'Alice does not sign N.' for p in sent[0]['entity_probes'])


def test_multidocument_confirmed_section_can_be_locally_revised():
    from unit.test_layer1_multi_source_agreement import _case
    from sylph_tr.requirements.layer1_multidocument_source_repair import build_multidocument_source_repair_context, apply_multidocument_source_repair_patch
    candidate, version = _case()
    query = build_source_agreement_request(candidate, version, revision='6.0')
    probe = next(p for p in query['entity_probes'] if p['path_prefix'] == '/sections/cryptography')
    finding = {'entity_id': probe['id'], 'entity_kind': 'section', 'path': probe['path_prefix'] + '/text',
        'verdict': 'contradicted', 'source_segment_ids': probe['source_segment_ids'],
        'document_id': probe['document_id'], 'candidate_interpretation': 'A summary needing correction.',
        'source_interpretation': probe['source_segments'][0]['text'], 'reason': 'Fixture reviewed correction.'}
    agreement = validate_source_agreement_response(query, response(query, [finding]))
    review = create_review(candidate, version, agreement)
    review = transition_review(review, {'review_sha256': review['review_sha256'], 'source_assessment': 'not_reviewed',
        'decisions': [{'id': review['findings'][0]['id'], 'state': 'confirmed_error', 'reason': 'Checked the source.',
                       'source_segment_ids': finding['source_segment_ids']}]}, candidate, version, agreement=agreement)
    context = build_multidocument_source_repair_context(candidate, version, {}, review, agreement,
        round_index=1, parent_attempt_sha256='a'*64)
    patch = {'schema_version': 'sylph-tr.layer1-multidocument-source-repair-patch/1.0',
        'context_sha256': context['context_sha256'], 'decision': 'patch', 'reason': 'Correct the summary.',
        'edits': [{'op': 'replace_entity_field', 'path': finding['path'], 'value': finding['source_interpretation'],
                  'document_id': finding['document_id'], 'source_segment_ids': finding['source_segment_ids'],
                  'affected_reference_ids': [], 'reason': 'Restore the quoted source meaning.'}]}
    revised, receipt = apply_multidocument_source_repair_patch(candidate, patch, context, version, {}, review, agreement)
    assert revised['sections']['cryptography']['text'] == finding['source_interpretation']
    assert revised['structure'] == candidate['structure']
    assert not receipt['semantic_fidelity_passed']
