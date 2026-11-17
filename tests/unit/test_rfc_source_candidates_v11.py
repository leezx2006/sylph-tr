"""A new RFC candidate may mark inferred relations without rewriting v10."""

import importlib.util
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_bundle import _relation_cites_statement
from sylph_tr.requirements.requirement_outline import build_legacy_outline


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / 'artifacts/layer1-handoff-20260923'


def _api():
    spec = importlib.util.spec_from_file_location(
        'prepare_rfc_source_candidates_v11',
        ROOT / 'tools/evaluation/prepare_rfc_source_candidates_v11.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _verifier():
    spec = importlib.util.spec_from_file_location(
        'verify_rfc_v11_sources', ROOT / 'tools/evaluation/verify_rfc_v11_sources.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_v11_reclassifies_all_nine_inferred_relations_and_preserves_frozen_source():
    cases = _api().prepare_revision(ROOT)
    assert set(cases) == {'rfc6238_fragment', 'rfc9449_fragment'}
    assert sum(len(case['proposal']['structure']['relations']) for case in cases.values()) == 9
    for identity, case in cases.items():
        old_folder = BASE / 'real-source-review-v10'
        old = {kind: json.loads((old_folder / f'{identity}-{kind}.json').read_text(encoding='utf8'))
               for kind in ('request', 'proposal', 'draft', 'audit')}
        request, proposal, draft, audit = (case[kind] for kind in ('request', 'proposal', 'draft', 'audit'))
        assert request == old['request']
        assert proposal['structure']['statements'] == old['proposal']['structure']['statements']
        assert proposal['structure']['modules'] == old['proposal']['structure']['modules']
        assert proposal['structure']['objects'] == old['proposal']['structure']['objects']
        assert draft == build_legacy_outline(request, proposal)
        assert audit['revision'] == 11
        assert audit['proposal_sha256'] == canonical_sha256(proposal)
        assert audit['draft_sha256'] == draft['draft_sha256']
        assert audit['independent_semantic_review'] is False
        assert audit['runtime_admission_granted'] is False
        assert audit['normal_generation_eligible'] is False
        for old_relation, relation in zip(old['proposal']['structure']['relations'],
                                          proposal['structure']['relations']):
            assert {k: v for k, v in relation.items() if k != 'source'} == {
                k: v for k, v in old_relation.items() if k != 'source'}
            assert relation['source'] == {**old_relation['source'], 'kind': 'model_interpretation'}
            assert any(_relation_cites_statement(relation, statement)
                       for statement in proposal['structure']['statements'])


def test_v11_source_verifier_binds_parent_text_lineage_and_interpretive_edges():
    report = _verifier().build_report(ROOT)
    assert report['schema_version'] == 'sylph-tr.rfc-v11-source-verification/1.0'
    assert sum(case['verified_source_span_count'] for case in report['cases'].values()) == 116
    assert sum(case['interpreted_relation_count'] for case in report['cases'].values()) == 9
    assert report['independent_semantic_review'] is False
    assert report['runtime_admission_granted'] is False
    assert report['report_sha256'] == canonical_sha256({
        key: value for key, value in report.items() if key != 'report_sha256'})

    cases = _api().prepare_revision(ROOT)
    cases['rfc9449_fragment']['proposal']['structure']['relations'][0]['source']['kind'] = 'original_explicit'
    with pytest.raises(ValueError, match='relation'):
        _verifier().verify_case(ROOT, 'rfc9449_fragment', cases['rfc9449_fragment'])


def test_v11_interpreted_relations_reach_gate_and_task_readiness_without_admission():
    matrix_spec = importlib.util.spec_from_file_location(
        'build_rfc_model_gate_matrix', ROOT / 'tools/evaluation/build_rfc_model_gate_matrix.py')
    matrix_api = importlib.util.module_from_spec(matrix_spec)
    matrix_spec.loader.exec_module(matrix_api)
    matrix = matrix_api.build_matrix(ROOT, candidate_revision='v11')
    assert matrix['schema_version'] == 'sylph-tr.rfc-model-gate-matrix/7.0'
    assert sum(len(case['source_relations']) for case in matrix['cases'].values()) == 9
    assert all(relation['source']['kind'] == 'model_interpretation'
               for case in matrix['cases'].values() for relation in case['source_relations'])
    assert matrix['runtime_admission_granted'] is False

    readiness_spec = importlib.util.spec_from_file_location(
        'build_rfc_task_readiness', ROOT / 'tools/evaluation/build_rfc_task_readiness.py')
    readiness_api = importlib.util.module_from_spec(readiness_spec)
    readiness_spec.loader.exec_module(readiness_api)
    readiness = readiness_api.build_report(ROOT, candidate_revision='v11')
    assert readiness['schema_version'] == 'sylph-tr.rfc-task-readiness/5.0'
    assert readiness == json.loads((BASE / 'rfc-task-readiness-v5.json').read_text(encoding='utf8'))
    assert readiness['tasks']['totp_validation_core_shared_secret']['status'] == 'incomplete'
    assert readiness['tasks']['dpop_bound_resource_access']['status'] == 'incomplete'
    assert readiness['runtime_admission_granted'] is False

    for task in readiness['tasks'].values():
        assert task['task_scope_review_status'] == 'analyst_proposal_pending_independent_review'
        assert task['blocking_interpretation_review_obligation_ids'] == [
            row['id'] for row in task['source_obligations']]
        assert all(row['independent_interpretation_review_needed'] is True
                   for row in task['source_obligations'])
        assert all(row['independent_interpretation_review_needed'] is True
                   for row in task['advisory_source_obligations'])
        assert all(row['independent_interpretation_review_needed'] is True
                   for row in task['profile_specific_source_obligations'])
    totp = readiness['tasks']['totp_validation_core_shared_secret']
    mapped = next(row for row in totp['source_obligations']
                  if row['id'] == 'successful_otp_single_use')
    assert mapped['source_status'] == 'mapped'
    assert mapped['source_review_needed'] is False
    assert mapped['independent_interpretation_review_needed'] is True
    dpop = readiness['tasks']['dpop_bound_resource_access']
    boundary = next(row for row in dpop['source_obligations']
                    if row['id'] == 'proof_key_network_origin')
    assert boundary['source_status'] == 'mapped'
    assert boundary['source_review_needed'] is True
    assert boundary['independent_interpretation_review_needed'] is True
