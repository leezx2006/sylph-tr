import json
import subprocess
import sys
from pathlib import Path

from sylph_tr.hashing import text_sha256
from tests.layer1_constraint_cases import wire_case


def test_real_runner_preflight_exports_source_plan_and_declares_pre_registry_schema(tmp_path, monkeypatch):
    monkeypatch.setenv('SYLPH_TR_LAYER1_STATEMENT_GENERATION_MODE', 'on')
    request, _ = wire_case()
    request.update(task_mode='model_existing', provider='deepseek', model='deepseek-chat',
                   intent='extract_protocol_requirements', confirm_model_calls=True)
    source = tmp_path/'request.json'; source.write_text(json.dumps(request), encoding='utf-8')
    out = tmp_path/'preflight'
    root = Path(__file__).resolve().parents[2]
    run = subprocess.run([sys.executable, '-X', 'utf8', str(root/'tools/evaluation/run_rfc_v21_observed_extraction.py'),
        '--request-file', str(source), '--expected-source-sha256', text_sha256(request['natural_language']),
        '--outline-format', 'structured_v2_3', '--object-registry-gate', '--output-dir', str(out)],
        cwd=root, capture_output=True, text=True, encoding='utf-8')
    assert run.returncode == 0, run.stderr
    report = json.loads((out/'report.json').read_text(encoding='utf-8'))
    assert report['model_calls'] == 0 and report['call_limit'] == 4
    assert report['statement_generation']['mode'] == 'on'
    assert report['statement_generation']['schema_binding_stage'] == 'before_object_registry'
    for name in ['requirements/layer1_statement_generation.py', 'requirements/layer1_review_items.py',
                 'runtime/api/layer1_statement_runtime.py', 'runtime/api/layer1_experiment_workflow.py',
                 'runtime/api/layer1_workflow.py']:
        assert 'src/sylph_tr/'+name in report['source_code_sha256']
    plan = json.loads((out/'statement-generation-plan.json').read_text(encoding='utf-8'))
    assert plan['statements'] and plan['objects'] == []
    schema = json.loads((out/'statement-generation-response-schema.json').read_text(encoding='utf-8'))
    assert schema['properties']['schema_version']['const'] == 'sylph-tr.layer1-statement-generation-output/1.0'
