"""Known facts and optional question answers have separate review semantics."""
from copy import deepcopy

import pytest

from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline, validate_outline_request

SOURCE = 'Alice sends a fresh nonce to Bob. Bob signs it. Alice verifies.'
KEYS = ('participants', 'cryptography', 'initial_trust', 'interaction', 'state_and_threat', 'goals')


@pytest.mark.parametrize('effort', ['max', 'ultra'])
def test_codex_extended_effort_survives_outline_admission(effort):
    request = dict(intent='extract_protocol_requirements', natural_language=SOURCE,
                   protocol_id='Test', task_mode='model_existing', confirm_model_calls=True,
                   provider='codex_app_cli', reasoning_effort=effort)
    validate_outline_request(request)
    with pytest.raises(ValueError, match='outline.reasoning'):
        validate_outline_request({**request, 'provider': 'deepseek'})


def draft_and_response():
    draft = build_outline({
        'intent': 'extract_protocol_requirements', 'natural_language': SOURCE,
        'protocol_id': 'ReviewFixture', 'task_mode': 'synthesize_new',
        'provider': 'deepseek', 'confirm_model_calls': True,
    }, {'sections': {key: {
        'text': '' if key == 'initial_trust' else SOURCE,
        'quotes': [] if key == 'initial_trust' else [SOURCE],
        'question': f'Please specify {key}.',
    } for key in KEYS}})
    response = {
        'draft_sha256': draft['draft_sha256'], 'confirmed': True,
        'sections': {key: {'text': row['text'], 'retain_unknown': True}
                     for key, row in draft['sections'].items()},
        'question_answers': {key: '' for key in KEYS},
    }
    return draft, response


def test_confirm_known_facts_with_six_unanswered_questions_preserves_all_gaps():
    draft, response = draft_and_response()
    before = deepcopy(draft)
    result = resolve_outline(draft, response)
    assert result['reviewed_sections']['participants']['text'] == SOURCE
    assert result['reviewed_sections']['participants']['origin'] == 'confirmed_proposal'
    assert [row['section'] for row in result['open_questions']] == list(KEYS)
    assert result['reviewed_sections']['initial_trust']['text'] == ''
    assert result['reviewed_sections']['initial_trust']['retain_unknown'] is True
    assert result['accepted'] is False and result['semantic_fidelity_passed'] is False
    assert result['generation_input']['document_contract'] is None
    assert 'Please specify initial_trust.' in result['generation_input']['natural_language']
    assert draft == before


def test_editing_known_text_does_not_silently_answer_a_separate_question():
    draft, response = draft_and_response()
    response['sections']['participants']['text'] = 'Alice and Bob are the participants.'
    result = resolve_outline(draft, response)
    row = result['reviewed_sections']['participants']
    assert row['retain_unknown'] is True
    assert row['question_status'] == 'pending'
    assert row['origin'] == 'user_supplement'


def test_explicit_answer_is_bound_as_user_supplement_not_source_or_security_proof():
    draft, response = draft_and_response()
    response['question_answers']['initial_trust'] = "Alice has Bob's pinned public key."
    response['sections']['initial_trust']['retain_unknown'] = False
    result = resolve_outline(draft, response)
    row = result['reviewed_sections']['initial_trust']
    assert row['text'] == ''
    assert row['clarification_answer'] == "Alice has Bob's pinned public key."
    assert row['answer_origin'] == 'user_supplement'
    assert row['question_status'] == 'user_answered'
    assert row['retain_unknown'] is False
    assert len(result['open_questions']) == 5
    assert "Alice has Bob's pinned public key." in result['generation_input']['natural_language']
    assert result['accepted'] is False


@pytest.mark.parametrize('mutation', ['false_confirmation', 'stale_hash', 'missing_section',
    'missing_answer', 'extra_answer', 'non_string_answer', 'long_answer', 'false_unknown', 'whitespace_answer'])
def test_new_review_transport_cannot_drop_gaps_or_change_binding(mutation):
    draft, response = draft_and_response()
    if mutation == 'false_confirmation': response['confirmed'] = False
    if mutation == 'stale_hash': response['draft_sha256'] = '0' * 64
    if mutation == 'missing_section': del response['sections']['participants']
    if mutation == 'missing_answer': del response['question_answers']['participants']
    if mutation == 'extra_answer': response['question_answers']['invented'] = 'No gap'
    if mutation == 'non_string_answer': response['question_answers']['participants'] = False
    if mutation == 'long_answer': response['question_answers']['participants'] = 'a' * 3001
    if mutation == 'false_unknown': response['sections']['participants']['retain_unknown'] = False
    if mutation == 'whitespace_answer':
        response['question_answers']['participants'] = '   '
        response['sections']['participants']['retain_unknown'] = False
    with pytest.raises(ValueError):
        resolve_outline(draft, response)
