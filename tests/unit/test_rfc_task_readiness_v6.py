"""The mandatory TOTP wide-counter source item remains a core obligation."""
import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def api():
    path = ROOT / 'tools/evaluation/build_rfc_task_readiness_v6.py'
    spec = importlib.util.spec_from_file_location('build_rfc_task_readiness_v6', path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_wide_time_step_is_core_and_previous_v5_remains_unchanged():
    from sylph_tr.hashing import canonical_sha256

    previous = json.loads((ROOT / 'artifacts/layer1-handoff-20260923/rfc-task-readiness-v5.json')
                          .read_text(encoding='utf8'))
    report = api().build_report(ROOT)
    assert report['schema_version'] == 'sylph-tr.rfc-task-readiness/6.0'
    assert report['previous_report_sha256'] == previous['report_sha256']
    assert report['report_sha256'] == canonical_sha256({
        key: value for key, value in report.items() if key != 'report_sha256'})
    task = report['tasks']['totp_validation_core_shared_secret']
    row = next(item for item in task['source_obligations']
               if item['statement_id'] == 'time_range_after_2038')
    assert row['id'] == 'wide_time_step_support'
    assert row['source_status'] == 'unsupported'
    assert row['fact_ids'] == []
    assert row['machine_enforced'] is False
    assert row['id'] in task['blocking_source_obligation_ids']
    assert row['id'] in task['blocking_model_obligation_ids']
    assert row['id'] in task['blocking_interpretation_review_obligation_ids']
    assert report['runtime_admission_granted'] is False
    assert json.loads((ROOT / 'artifacts/layer1-handoff-20260923/rfc-task-readiness-v5.json')
                      .read_text(encoding='utf8')) == previous

