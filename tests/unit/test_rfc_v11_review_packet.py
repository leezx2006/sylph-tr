"""A review packet must expose every v11 source item without granting review."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path
import shutil

import pytest


ROOT = Path(__file__).resolve().parents[2]
BASE = Path('artifacts/layer1-handoff-20260923')


def api():
    path = ROOT / 'tools/evaluation/build_rfc_v11_review_packet.py'
    spec = importlib.util.spec_from_file_location('build_rfc_v11_review_packet', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def isolated_sources(tmp_path):
    destination = tmp_path / BASE
    destination.mkdir(parents=True)
    for filename in ('rfc-v11-source-verification-v1.json', 'rfc-task-readiness-v5.json',
                     'rfc-task-readiness-v6.json'):
        shutil.copyfile(ROOT / BASE / filename, destination / filename)
    candidate_dir = destination / 'real-source-review-v11'
    candidate_dir.mkdir()
    for case in ('rfc6238_fragment', 'rfc9449_fragment'):
        for kind in ('proposal', 'audit'):
            filename = f'{case}-{kind}.json'
            shutil.copyfile(ROOT / BASE / 'real-source-review-v11' / filename,
                            candidate_dir / filename)
    return tmp_path


def test_packet_enumerates_every_statement_relation_and_unassigned_scope(tmp_path):
    packet = api().build_packet(isolated_sources(tmp_path))
    assert packet['schema_version'] == 'sylph-tr.rfc-v11-review-packet/5.0'
    assert packet['independent_semantic_review'] is False
    assert packet['runtime_admission_granted'] is False
    assert sum(len(case['statements']) for case in packet['tasks'].values()) == 36
    assert sum(len(case['relations']) for case in packet['tasks'].values()) == 9
    assert sum(len(case['objects']) for case in packet['tasks'].values()) == 19
    assert sum(len(fact['field_reviews']) for case in packet['tasks'].values()
               for fact in case['facts']) == 224
    assert all(statement['interpretation_review'] == {'verdict': None, 'rationale': None}
               and statement['task_scope_review'] == {'disposition': None, 'rationale': None}
               and 'review_decision' not in statement
               for case in packet['tasks'].values() for statement in case['statements'])
    assert all(relation['semantic_review'] == {'verdict': None, 'rationale': None}
               and relation['task_scope_review'] == {'disposition': None, 'rationale': None}
               and 'review_decision' not in relation
               for case in packet['tasks'].values() for relation in case['relations'])
    assert all(field['interpretation_review'] == {'verdict': None, 'rationale': None}
               for case in packet['tasks'].values() for fact in case['facts']
               for field in fact['field_reviews'])
    assert all(obj['interpretation_review'] == {'verdict': None, 'rationale': None}
               for case in packet['tasks'].values() for obj in case['objects'])
    totp = packet['tasks']['totp_validation_core_shared_secret']
    assert next(row for row in totp['statements']
                if row['id'] == 'provisioning_out_of_scope')['task_classification'] == 'scope_decision_needed'
    assert next(row for row in totp['statements']
                if row['id'] == 'r2_secret_alternatives')['fact_ids'] == ['shared_secret_requirement']
    assert next(row for row in totp['statements']
                if row['id'] == 'time_range_after_2038')['task_classification'] == 'core'
    source_statement = next(row for row in totp['statements'] if row['id'] == 'r2_secret_alternatives')
    assert source_statement['candidate_note']
    assert source_statement['candidate_facts'][0]['fact']['id'] == 'shared_secret_requirement'
    assert source_statement['candidate_facts'][0]['fact']['fields']['acquisition']['value'].startswith('Either shared')
    assert source_statement['task_obligation_details'][0]['obligation']['condition'] == 'always'
    relation = totp['relations'][0]
    assert relation['candidate_relation']['id'] == relation['id']
    assert [item['endpoint'] for item in relation['endpoint_facts']] == ['from', 'to']
    assert [item['fact']['id'] for item in relation['endpoint_facts']] == [relation['from_id'], relation['to_id']]
    assert totp['source_interpretation_review_status'] == 'pending_independent_review'
    assert totp['relation_semantic_review_status'] == 'pending_independent_review'
    assert totp['source_url'] == 'https://www.rfc-editor.org/rfc/rfc6238.txt'
    assert len(totp['objects']) == 9
    assert len(totp['facts']) == 15
    assert sum(len(row['field_reviews']) for row in totp['facts']) == 92
    assert all(row['interpretation_review'] == {'verdict': None, 'rationale': None}
               for row in totp['objects'])
    assert all(field['interpretation_review'] == {'verdict': None, 'rationale': None}
               for fact in totp['facts'] for field in fact['field_reviews'])
    assert any(not fact['statement_ids'] for fact in totp['facts'])
    prior_v4 = api().build_packet(tmp_path, packet_revision=4)
    assert prior_v4['schema_version'] == 'sylph-tr.rfc-v11-review-packet/4.0'
    assert 'facts' not in prior_v4['tasks']['totp_validation_core_shared_secret']
    v3 = api().build_packet(tmp_path, packet_revision=3)
    assert v3['schema_version'] == 'sylph-tr.rfc-v11-review-packet/3.0'
    assert 'candidate_facts' not in v3['tasks']['totp_validation_core_shared_secret']['statements'][0]
    prior = api().build_packet(tmp_path, packet_revision=2)
    assert prior['schema_version'] == 'sylph-tr.rfc-v11-review-packet/2.0'
    assert all(row['review_decision'] is None for case in prior['tasks'].values()
               for row in case['statements'])
    historical = api().build_packet(tmp_path, readiness_revision=5)
    assert historical['schema_version'] == 'sylph-tr.rfc-v11-review-packet/1.0'
    assert next(row for row in historical['tasks']['totp_validation_core_shared_secret']['statements']
                if row['id'] == 'time_range_after_2038')['task_classification'] == 'scope_decision_needed'


def test_packet_v5_inventory_matches_every_current_proposal_field_and_object(tmp_path):
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.requirements.layer1_schema import iter_facts

    root = isolated_sources(tmp_path)
    packet = api().build_packet(root)
    for task in packet['tasks'].values():
        proposal = json.loads((root / BASE / 'real-source-review-v11' /
                               f"{task['case_id']}-proposal.json").read_text(encoding='utf8'))
        structure = proposal['structure']
        expected_facts = list(iter_facts(structure))
        assert [row['id'] for row in task['objects']] == [obj['id'] for obj in structure['objects']]
        assert [(row['module'], row['path'], row['id']) for row in task['facts']] == [
            (module, path, fact['id']) for module, path, fact in expected_facts]
        for row, (_, _, fact) in zip(task['facts'], expected_facts):
            assert row['candidate_fact'] == fact
            assert row['fact_sha256'] == canonical_sha256(fact)
            assert [field['id'] for field in row['field_reviews']] == [
                f"{fact['id']}/{name}" for name in fact['fields']]
            for field in row['field_reviews']:
                name = field['name']
                assert field['cell'] == fact['fields'][name]
                assert field['source'] == fact['source']
                assert field['snapshot_sha256'] == canonical_sha256({
                    'fact': fact, 'field': name, 'field_source': fact['source']})
        for row, obj in zip(task['objects'], structure['objects']):
            assert row['candidate_object'] == obj
            assert row['snapshot_sha256'] == canonical_sha256(obj)


@pytest.mark.parametrize('target', ['proposal', 'readiness', 'audit'])
def test_packet_rejects_changed_candidate_or_task_readiness(tmp_path, target):
    root = isolated_sources(tmp_path)
    if target == 'proposal':
        path = root / BASE / 'real-source-review-v11/rfc6238_fragment-proposal.json'
        data = json.loads(path.read_text(encoding='utf8'))
        data['structure']['statements'][0]['note'] += ' changed'
    elif target == 'readiness':
        path = root / BASE / 'rfc-task-readiness-v6.json'
        data = json.loads(path.read_text(encoding='utf8'))
        data['tasks']['totp_validation_core_shared_secret']['status'] = 'sufficient'
    else:
        path = root / BASE / 'real-source-review-v11/rfc6238_fragment-audit.json'
        data = json.loads(path.read_text(encoding='utf8'))
        data['independent_semantic_review'] = True
    path.write_text(json.dumps(data, ensure_ascii=False), encoding='utf8')
    with pytest.raises(ValueError, match='stale|changed|hash'):
        api().build_packet(root)
