"""A failed 2.4 coverage statement can be reviewed against its own document."""

import pytest

from unit.test_layer1_multi_source_agreement import _case
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_multidocument_repair import inspect_multidocument_candidate
from sylph_tr.runtime.api.runtime_clarification import _working_statement_review_target


def test_multidocument_working_review_binds_document_and_source_version():
    candidate, version = _case()
    statement = candidate['structure']['statements'][0]
    statement['fact_ids'] = []
    current = {'status': 'working_candidate',
        'input': {'natural_language': version['documents'][0]['text']},
        'source_manifest': version,
        'revision_editor': {'candidate': candidate},
        'inspection': inspect_multidocument_candidate(candidate, version)}
    payload = {'action': 'review_working_statement',
        'parent_candidate_sha256': canonical_sha256(candidate),
        'parent_review_sha256': None,
        'source_version_sha256': version['source_version_sha256'],
        'document_id': statement['source']['document_id'],
        'statement_id': statement['id'], 'decision': 'needs_new_fact',
        'target_fact_id': None,
        'source_segment_ids': statement['source']['citation_ids'],
        'reason': 'The statement lacks a fact backed by this document.'}
    _, diagnostic = _working_statement_review_target(current, payload)
    assert diagnostic['statement_id'] == statement['id']
    assert diagnostic['document_id'] == payload['document_id']
    for changed in ({**payload, 'document_id': 'user_req_1'},
                    {**payload, 'source_version_sha256': '0' * 64},
                    {**payload, 'source_segment_ids': ['user_req_1__source_0001']}):
        with pytest.raises(ValueError, match='binding|source'):
            _working_statement_review_target(current, changed)
