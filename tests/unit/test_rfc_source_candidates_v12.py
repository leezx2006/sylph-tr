"""The network JWK is an observed input, never an initial trust root."""
import importlib.util
import json
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.requirement_outline import build_legacy_outline


ROOT = Path(__file__).resolve().parents[2]
BASE = ROOT / 'artifacts/layer1-handoff-20260923'


def _api():
    spec = importlib.util.spec_from_file_location(
        'prepare_rfc_source_candidates_v12',
        ROOT / 'tools/evaluation/prepare_rfc_source_candidates_v12.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _verifier():
    spec = importlib.util.spec_from_file_location(
        'verify_rfc_v12_sources', ROOT / 'tools/evaluation/verify_rfc_v12_sources.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_v12_moves_only_received_proof_key_and_keeps_old_cases_frozen():
    cases = _api().prepare_revision(ROOT)
    old_folder = BASE / 'real-source-review-v11'
    for identity, case in cases.items():
        old = {kind: json.loads((old_folder / f'{identity}-{kind}.json').read_text(encoding='utf8'))
               for kind in ('request', 'proposal', 'draft', 'audit')}
        assert case['request'] == old['request']
        assert case['proposal']['structure']['statements'] == old['proposal']['structure']['statements']
        assert case['proposal']['structure']['relations'] == old['proposal']['structure']['relations']
        assert case['proposal']['structure']['objects'] == old['proposal']['structure']['objects']
        assert case['draft'] == build_legacy_outline(case['request'], case['proposal'])
        assert case['audit']['revision'] == 12
        assert case['audit']['proposal_sha256'] == canonical_sha256(case['proposal'])
        assert case['audit']['independent_semantic_review'] is False
        assert case['audit']['runtime_admission_granted'] is False
        if identity == 'rfc6238_fragment':
            assert case['proposal'] == old['proposal']
        else:
            old_key = old['proposal']['structure']['modules']['initial_trust']['facts'][0]
            structure = case['proposal']['structure']
            assert structure['schema_version'] == 'sylph-tr.layer1-structure/1.1'
            assert structure['modules']['initial_trust']['facts'] == []
            assert structure['modules']['interaction']['facts'][-1] == old_key
            assert old_key['fields']['acquisition']['value'] == 'network'
            modules = {fact['id']: module for module, buckets in structure['modules'].items()
                       for members in buckets.values() for fact in members}
            relations = {row['id']: row for row in structure['relations']}
            for row in case['audit']['relation_source_matrix']:
                relation = relations[row['relation_id']]
                assert row['cross_module'] == (modules[relation['from_id']] != modules[relation['to_id']])


def test_v12_source_lineage_inherits_exact_old_citations_without_approval():
    report = _verifier().build_report(ROOT)
    assert report['schema_version'] == 'sylph-tr.rfc-v12-source-verification/1.0'
    assert sum(row['verified_source_span_count'] for row in report['cases'].values()) == 116
    assert sum(row['interpreted_relation_count'] for row in report['cases'].values()) == 9
    assert report['parent_rechecked_now'] is False
    assert report['independent_semantic_review'] is False
    assert report['runtime_admission_granted'] is False
    assert report['report_sha256'] == canonical_sha256({k: v for k, v in report.items() if k != 'report_sha256'})
