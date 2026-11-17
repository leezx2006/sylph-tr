"""Unsigned declarations cannot authorize source-language handoff."""
from copy import deepcopy
import importlib
import importlib.util

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

from unit.test_layer2_training import sample
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer2_input import validate_layer2_input
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from sylph_tr.requirements.layer1_language_alignment import check_language_alignment
from sylph_tr.requirements.layer1_language_review import create_language_review, transition_language_review


def api():
    name = 'sylph_tr.requirements.layer1_language_handoff'
    assert importlib.util.find_spec(name) is not None, 'language handoff gate is missing'
    return importlib.import_module(name)


def inputs():
    bundle = validate_layer2_input(sample()['input'])
    source = next(d['text'] for d in bundle['source_documents'] if d['id'] == 'original')
    candidate = {'structure': deepcopy(bundle['structure'])}
    record = build_language_relation_record(source)
    report = check_language_alignment(record, candidate, source=source)
    review = create_language_review(record, report, candidate, source=source)
    return bundle, source, candidate, record, report, review


def build(data, **kwargs):
    bundle, source, candidate, record, report, review = data
    return api().build_language_handoff_manifest(bundle, candidate, record, report, review, source=source, **kwargs)


def reviewed(data):
    bundle, source, candidate, record, report, review = data
    decisions = []
    for finding in review['findings']:
        s = next(s for s in record['statements'] if s['statement_id'] == finding['statement_id'])
        d = next(d for d in report['diagnostics'] if d['source_statement_id'] == s['statement_id'])
        decisions.append({'relation_id': finding['relation_id'], 'source_state': 'confirmed',
            'alignment_state': 'dismissed', 'evidence_start': s['start'], 'evidence_end': s['end'],
            'quote': s['text'], 'candidate_path': d['candidate_path'], 'reason': 'Synthetic gate fixture only.'})
    updated = transition_language_review(review, {'review_sha256': review['review_sha256'], 'decisions': decisions},
        record, report, candidate, source=source)
    return bundle, source, candidate, record, report, updated


def signed_assessment(data, mutate=None):
    baseline = build(data)
    body = {'schema_version': 'sylph-tr.layer1-language-task-review/1.0',
        'bindings': baseline['bindings'], 'task_id': baseline['task_id'],
        'task_description': 'Synthetic workflow gate test, no real protocol approval.',
        'reviewer_ids': ['reviewer-a', 'reviewer-b'], 'adjudication_status': 'final',
        'statements': [{'source_statement_id': s['statement_id'], 'relevance': 'essential',
            'source_interpretation': 'reviewed', 'coverage': 'preserved',
            'candidate_fact_ids': data[4]['mappings'][i]['candidate_fact_ids'],
            'unknown_reason': None, 'blocks_modeling': False,
            'evidence': {'document_id': s['source_document_id'], 'start': s['start'], 'end': s['end'], 'quote': s['text']},
            'reason': 'Synthetic fixture explicitly approved for this test.'}
            for i, s in enumerate(data[3]['statements'])]}
    if mutate is not None:
        mutate(body)
    keys = {name: Ed25519PrivateKey.generate() for name in body['reviewer_ids']}
    registry = {name: {'role': 'independent_source_reviewer', 'public_key_hex': key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()} for name, key in keys.items()}
    digest = canonical_sha256(body)
    assessment = {**body, 'assessment_sha256': digest,
        'signatures': [{'reviewer_id': name, 'signature_hex': key.sign(bytes.fromhex(digest)).hex()}
                       for name, key in keys.items()]}
    return assessment, registry


def test_default_denies_handoff_and_preserves_bundle_hash():
    data = inputs()
    before = deepcopy(data[0])
    manifest = build(data)
    assert manifest['handoff_authorized'] is False
    assert 'independent_task_review_missing' in manifest['blockers']
    assert manifest['bindings']['bundle_content_sha256'] == data[0]['content_sha256']
    assert manifest['bindings']['candidate_sha256'] == data[4]['candidate_sha256']
    assert manifest['security_verified'] is False
    assert data[0] == before


def test_two_configured_signers_and_complete_task_review_enable_workflow_only():
    data = reviewed(inputs())
    assessment, registry = signed_assessment(data)
    manifest = build(data, task_review=assessment, reviewer_registry=registry)
    assert manifest['handoff_authorized'] is True
    assert manifest['reviewer_signatures_verified'] is True
    assert manifest['semantic_fidelity_passed'] is False
    assert manifest['security_verified'] is False


@pytest.mark.parametrize('fault', ['self_declared', 'same_key', 'stale_candidate', 'missing_statement', 'blocking_unknown', 'pending_local_review'])
def test_unsigned_stale_incomplete_or_unreviewed_assessment_cannot_authorize(fault):
    data = inputs() if fault == 'pending_local_review' else reviewed(inputs())
    def mutate(body):
        if fault == 'stale_candidate':
            body['bindings']['candidate_sha256'] = '0' * 64
        elif fault == 'missing_statement':
            body['statements'] = []
        elif fault == 'blocking_unknown':
            body['statements'][0].update(unknown_reason='missing_context', blocks_modeling=True)
    assessment, registry = signed_assessment(data, mutate)
    if fault == 'self_declared':
        registry = {}
    elif fault == 'same_key':
        registry['reviewer-b'] = registry['reviewer-a']
    manifest = build(data, task_review=assessment, reviewer_registry=registry)
    assert manifest['handoff_authorized'] is False
    expected = {'self_declared': 'independent_reviewer_signatures_invalid',
        'same_key': 'independent_reviewer_signatures_invalid', 'stale_candidate': 'independent_task_review_binding_invalid',
        'missing_statement': 'task_statement_review_incomplete', 'blocking_unknown': 'task_relevant_unknown_blocks_modeling',
        'pending_local_review': 'unreviewed_relevant_findings'}
    assert expected[fault] in manifest['blockers']


def test_manifest_cannot_be_rehashed_to_approve_unreviewed_candidate():
    data = inputs()
    manifest = build(data)
    manifest['handoff_authorized'] = True
    manifest['blockers'] = []
    manifest['manifest_sha256'] = canonical_sha256({k: v for k, v in manifest.items() if k != 'manifest_sha256'})
    with pytest.raises(ValueError, match='binding'):
        bundle, source, candidate, record, report, review = data
        api().validate_language_handoff_manifest(manifest, bundle, candidate, record, report, review, source=source)


@pytest.mark.parametrize('field', ['relevance', 'unknown_reason', 'coverage'])
def test_signed_malformed_task_labels_fail_closed_without_crashing(field):
    data = reviewed(inputs())
    assessment, registry = signed_assessment(data, lambda body: body['statements'][0].update({field: []}))
    assert not build(data, task_review=assessment, reviewer_registry=registry)['handoff_authorized']
