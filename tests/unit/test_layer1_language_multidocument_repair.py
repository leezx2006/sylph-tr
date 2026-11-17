"""Atomic relation repair retains document-local citation authority."""
from copy import deepcopy

import pytest

from unit.test_layer1_language_atomic_additions import prepared, context, patch, apply
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from sylph_tr.requirements.layer1_language_alignment import check_language_alignment
from sylph_tr.requirements.layer1_language_review import create_language_review, transition_language_review
from sylph_tr.requirements.layer1_source_versions import create_source_version, append_source_document


def multidocument_case():
    source, parent, _, _, _, _, _, values, permissions = prepared()
    version = append_source_document(create_source_version(source), document_id='supplement',
        source_kind='user_requirement', text='The audit channel MAY be separate.',
        parent_candidate_sha256='a' * 64)
    parent['schema_version'] = 'sylph-tr.layer1-extraction/2.4'
    parent['source_version_sha256'] = version['source_version_sha256']
    parent['structure']['schema_version'] = 'sylph-tr.layer1-structure/1.3'
    rows = [*parent['structure']['objects'], *parent['structure']['statements'],
            *parent['structure']['relations'], *parent['structure']['logic_groups']]
    rows.extend(f for m in parent['structure']['modules'].values() for b in m.values() for f in b)
    for row in rows + [v for *_, v in values]:
        row['source'] = {**row['source'], 'document_id': 'original',
            'citation_ids': ['original__' + i for i in row['source']['citation_ids']]}
    for row in parent['sections'].values():
        row['citation_ids'] = ['original__' + i for i in row['citation_ids']]
    for permission in permissions:
        permission['source_segment_ids'] = ['original__' + i for i in permission['source_segment_ids']]
    record = build_language_relation_record(version)
    report = check_language_alignment(record, parent, source=version)
    statement = next(s for s in record['statements'] if 'a receipt message' in s['text'])
    relation = next(r for r in record['relations'] if r['statement_id'] == statement['statement_id'])
    review = create_language_review(record, report, parent, source=version)
    diagnostic = next(d for d in report['diagnostics'] if d['source_statement_id'] == statement['statement_id'])
    review = transition_language_review(review, {'review_sha256': review['review_sha256'], 'decisions': [{
        'relation_id': relation['relation_id'], 'source_state': 'confirmed', 'alignment_state': 'confirmed_error',
        'evidence_start': statement['start'], 'evidence_end': statement['end'], 'quote': statement['text'],
        'candidate_path': diagnostic['candidate_path'], 'reason': 'Synthetic omitted receipt requirement.'}]},
        record, report, parent, source=version)
    return version, parent, record, report, review, relation['relation_id'], statement, values, permissions


def test_multidocument_atomic_addition_runs_full_schema_source_and_consistency_checks():
    data = multidocument_case()
    ctx = context(data)
    before = deepcopy(data[1])
    child, receipt = apply(data, patch(data, ctx), ctx)
    assert data[1] == before
    assert child['source_version_sha256'] == data[0]['source_version_sha256']
    assert child['structure']['objects'][-1]['source']['document_id'] == 'original'
    assert receipt['inspection']['schema_passed']
    assert not receipt['inspection']['deterministic_diagnostics']
    assert receipt['semantic_fidelity_passed'] is False


@pytest.mark.parametrize('mutation', ['quote_document', 'entity_document', 'entity_authority'])
def test_multidocument_patch_cannot_swap_documents_or_source_authority(mutation):
    data = multidocument_case()
    ctx = context(data)
    value = patch(data, ctx)
    if mutation == 'quote_document':
        value['edits'][0]['evidence'][0]['document_id'] = 'supplement'
    elif mutation == 'entity_document':
        value['edits'][0]['value']['source']['document_id'] = 'supplement'
    else:
        value['edits'][0]['value']['source']['kind'] = 'user_supplement'
    before = deepcopy(data[1])
    with pytest.raises(ValueError, match='language_repair'):
        apply(data, value, ctx)
    assert data[1] == before
