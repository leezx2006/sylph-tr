"""New Layer 1 source inputs are English-only; old records remain readable."""

import pytest

from sylph_tr.requirements.requirement_outline import validate_outline_request
from sylph_tr.requirements.layer1_source_versions import (
    append_source_document, create_source_version, replace_original_source,
    validate_source_version,
)


def _request(source):
    return {'intent': 'extract_protocol_requirements',
            'natural_language': source, 'protocol_id': 'Example',
            'task_mode': 'model_existing', 'provider': 'deepseek',
            'outline_format': 'structured_v2_3', 'confirm_model_calls': True}


def test_new_extraction_accepts_english_and_preserves_exact_text():
    source = 'The server MAY reject a reused proof.\n\nThe client signs a nonce.'
    assert validate_outline_request(_request(source)) is None
    assert create_source_version(source)['documents'][0]['text'] == source


@pytest.mark.parametrize('source', [
    'The server 验证 the proof.',
    '服务器验证 proof。',
    'Сервер verifies the proof.',
    'サーバー verifies the proof.',
    '１２３４',
    '1234',
])
def test_new_extraction_rejects_non_english_script(source):
    with pytest.raises(ValueError, match='English'):
        validate_outline_request(_request(source))


@pytest.mark.parametrize('kind', ['original_addendum', 'user_requirement', 'modeling_choice'])
def test_new_supplement_rejects_non_english_script(kind):
    root = create_source_version('The server verifies the proof.')
    with pytest.raises(ValueError, match='English'):
        append_source_document(root, document_id='new_source', source_kind=kind,
            text='服务器拒绝重复使用。', parent_candidate_sha256='a' * 64)


def test_new_original_replacement_rejects_non_english_script():
    root = create_source_version('The server verifies the proof.')
    with pytest.raises(ValueError, match='English'):
        replace_original_source(root, '服务器验证证明。', parent_candidate_sha256='a' * 64)


def test_historical_non_english_manifest_remains_readable():
    old = create_source_version('服务器验证证明。')
    assert validate_source_version(old) == old


def test_new_supplement_cannot_reenter_non_english_historical_original():
    old = create_source_version('服务器验证证明。')
    with pytest.raises(ValueError, match='English'):
        append_source_document(old, document_id='new_source',
            source_kind='user_requirement', text='Reject replay.',
            parent_candidate_sha256='a' * 64)
