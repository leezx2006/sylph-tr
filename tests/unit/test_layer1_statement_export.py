import importlib
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256, text_sha256
from tests.layer1_constraint_cases import wire_case


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, ensure_ascii=False), encoding='utf-8')


def inputs(tmp_path):
    request, candidate = wire_case()
    audit = tmp_path/'audit'
    stages, rows = [], []
    for identity, value in [('sample_r1--initial', candidate), ('sample_r2--initial', None)]:
        file = Path('candidates')/(identity+'.json'); write(tmp_path/file, value)
        stages.append({'stage_id': identity, 'case_id': 'sample', 'role': 'first_pass',
            'candidate_available': value is not None, 'candidate_sha256': canonical_sha256(value) if value else None,
            'source_sha256': text_sha256(request['natural_language']), 'attempt_sha256': identity,
            'parent_candidate_sha256': None, 'round_index_from_record': 0})
        rows.append({'file': file.as_posix(), 'candidate_sha256': canonical_sha256(value),
                     'source_sha256': text_sha256(request['natural_language'])})
    write(audit/'evidence/cases/sample/request.json', request)
    write(audit/'inventory.json', {'cases': [{'case_id': 'sample', 'protocol': 'example',
        'source_sha256': text_sha256(request['natural_language'])}], 'stages': stages,
        'verified_applied_edges': [], 'physical_runs': [{'status': 'request_failed'}]})
    baseline = tmp_path/'baseline.json'; write(baseline, {'rows': rows})
    return audit, baseline


def test_export_keeps_failed_stages_and_every_diagnostic_without_claiming_effect(tmp_path):
    module = importlib.import_module('tools.evaluation.export_layer1_statement_review')
    audit, baseline = inputs(tmp_path)
    result = module.export(audit, baseline, tmp_path/'out', repository_root=tmp_path)
    assert result['first_stage_denominator'] == 2
    assert result['readable_first_candidates'] == 1
    assert result['new_model_calls'] == 0 and result['new_generation_effect'] == 'not_executed'
    assert result['independent_semantic_reviews'] == 0
    rows = json.loads((tmp_path/'out/stages.json').read_text(encoding='utf-8'))
    assert len(rows) == 2
    for row in rows:
        report = json.loads((tmp_path/'out'/row['review_file']).read_text(encoding='utf-8'))
        raw = [d['diagnostic_id'] for d in report['raw_diagnostics']]
        grouped = [key for item in report['items'] for key in item['diagnostic_ids']]
        assert sorted(raw) == sorted(grouped)
        assert all(item['human_decision'] is None for item in report['items'])
        assert report['accounting_status'] == 'not_available'
    assert '尚未执行' in (tmp_path/'out/index.html').read_text(encoding='utf-8')
    assert (tmp_path/'out/cases/sample/generation-plan.json').exists()
    assert (tmp_path/'out/stages/sample_r2--initial/review.html').exists()


def test_export_rejects_changed_candidate_or_source_before_writing_report(tmp_path):
    module = importlib.import_module('tools.evaluation.export_layer1_statement_review')
    audit, baseline = inputs(tmp_path)
    write(tmp_path/'candidates/sample_r1--initial.json', {'changed': True})
    with pytest.raises(ValueError, match='binding'):
        module.export(audit, baseline, tmp_path/'out', repository_root=tmp_path)
    assert not (tmp_path/'out').exists()


def test_host_evidence_export_uses_the_authenticated_attempt_reader_and_omits_store_key(tmp_path):
    from sylph_tr.acceptance.host_contracts import HostContractStore
    module = importlib.import_module('tools.evaluation.build_layer1_statement_demonstrations')
    store = HostContractStore(tmp_path/'store', {'schema_version': 'sylph-tr.host-task-registry/1.0', 'tasks': {}})
    identity = 'a'*24
    store.save_extraction_attempt(identity, 0, {'candidate': None})
    store.save_clarification(identity, 'draft', {'readable': True})
    module.export_host_records(store, identity, tmp_path/'out')
    assert json.loads((tmp_path/'out/extraction-0.json').read_text()) == {'candidate': None}
    assert json.loads((tmp_path/'out/draft.json').read_text()) == {'readable': True}
    assert not (tmp_path/'out/.host-evidence-key').exists()
