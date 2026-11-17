"""Actual command-line preparation, without model or prover calls."""
from pathlib import Path
import json
import subprocess
import sys

from unit.test_layer1_rag_comparison import inputs
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer2_input import build_layer2_input, validate_layer2_input

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / 'tools/evaluation/prepare_layer1_rag_comparison.py'


def test_cli_prepares_three_public_requests_and_refuses_to_overwrite(tmp_path):
    assert CLI.exists(), 'replayable six-module comparison command is missing'
    spec = inputs()
    policy = spec.pop('benchmark_policy')
    spec.update(host_manifest=policy.manifest, task_id=policy.task_id)
    path = tmp_path / 'spec.json'; out = tmp_path / 'comparison'
    path.write_text(json.dumps(spec), encoding='utf8')
    command = [sys.executable, str(CLI), '--spec', str(path), '--output', str(out)]
    run = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=40)
    assert run.returncode == 0, run.stderr
    result = json.loads(run.stdout)
    assert result['model_calls'] == 0 and result['prover_calls'] == 0
    assert result['prompt_revision'] == '1.2'
    comparison = json.loads((out / 'comparison.json').read_text(encoding='utf8'))
    assert comparison['schema_version'] == 'sylph-tr.layer1-rag-comparison/1.2'
    assert comparison['query_projection_version'] == 'sylph-tr.layer1-query-plan/1.6'
    for arm in ('A', 'B', 'C'):
        request = json.loads((out / (arm + '-request.json')).read_text(encoding='utf8'))
        assert request['messages'] == comparison['arms'][arm]['messages']
        assert request['max_tokens'] == 4096
        assert 'PRIVATE_REFERENCE' not in json.dumps(request)
        assert 'hidden canary' not in json.dumps(request)
    before = {p.name:p.read_bytes() for p in out.iterdir()}
    repeated = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, timeout=40)
    assert repeated.returncode != 0 and 'exists' in repeated.stderr.lower()
    assert before == {p.name:p.read_bytes() for p in out.iterdir()}


def test_cli_rejects_private_fields_inside_model_packet_before_writing(tmp_path):
    assert CLI.exists(), 'replayable six-module comparison command is missing'
    spec = inputs(); spec.pop('benchmark_policy')
    spec.update(host_manifest=None, task_id=None, trusted_catalog=[])
    spec['model_input']['reference_answer'] = 'HIDDEN_ANSWER'
    path = tmp_path / 'bad.json'; out = tmp_path / 'comparison'
    path.write_text(json.dumps(spec), encoding='utf8')
    run = subprocess.run([sys.executable, str(CLI), '--spec', str(path), '--output', str(out)],
                         cwd=ROOT, capture_output=True, text=True, timeout=40)
    assert run.returncode != 0
    assert not out.exists()


def test_cli_existing_protocol_writes_retrieval_comparison_without_generation_requests(tmp_path):
    spec = inputs()
    spec.pop('benchmark_policy')
    spec.update(host_manifest=None, task_id=None, trusted_catalog=[])
    packet = spec['model_input']
    bundle = validate_layer2_input(packet)
    bundle['binding']['task_mode'] = 'model_existing'
    bundle['content_sha256'] = canonical_sha256({k: v for k, v in bundle.items() if k != 'content_sha256'})
    spec['model_input'] = build_layer2_input(bundle, operation_contract=packet['operation_contract'],
                                             retrieval_context={}, environment_public=packet['environment_public'])
    path = tmp_path / 'existing.json'
    out = tmp_path / 'comparison'
    path.write_text(json.dumps(spec), encoding='utf8')
    run = subprocess.run([sys.executable, str(CLI), '--spec', str(path), '--output', str(out)],
                         cwd=ROOT, capture_output=True, text=True, timeout=40)
    assert run.returncode == 0, run.stderr
    comparison = json.loads((out / 'comparison.json').read_text(encoding='utf8'))
    assert comparison['generation_scope'] == 'retrieval_only_fixed_model_generation_disallowed'
    assert not list(out.glob('*-request.json'))


def test_cli_can_pin_historical_query_revision_for_all_three_arms(tmp_path):
    spec = inputs()
    policy = spec.pop('benchmark_policy')
    spec.update(host_manifest=policy.manifest, task_id=policy.task_id,
                layer1_query_revision='1.5')
    path, out = tmp_path / 'v15.json', tmp_path / 'v15-comparison'
    path.write_text(json.dumps(spec), encoding='utf8')
    run = subprocess.run([sys.executable, str(CLI), '--spec', str(path), '--output', str(out)],
                         cwd=ROOT, capture_output=True, text=True, timeout=40)
    assert run.returncode == 0, run.stderr
    comparison = json.loads((out / 'comparison.json').read_text(encoding='utf8'))
    assert 'query_projection_version' not in comparison
    assert all(arm['retrieval']['query_context']['layer1']['schema_version']
               == 'sylph-tr.layer1-query-plan/1.5'
               for arm in comparison['arms'].values())


def test_cli_can_pin_clean_query_analysis_for_all_three_arms(tmp_path):
    spec = inputs()
    policy = spec.pop('benchmark_policy')
    spec.update(host_manifest=policy.manifest, task_id=policy.task_id,
                layer1_query_revision='1.7', query_analysis_revision='1.1')
    path, out = tmp_path / 'clean.json', tmp_path / 'clean-comparison'
    path.write_text(json.dumps(spec), encoding='utf8')
    run = subprocess.run([sys.executable, str(CLI), '--spec', str(path), '--output', str(out)],
                         cwd=ROOT, capture_output=True, text=True, timeout=40)
    assert run.returncode == 0, run.stderr
    comparison = json.loads((out / 'comparison.json').read_text(encoding='utf8'))
    assert comparison['query_analysis_revision'] == '1.1'
    assert all(arm['retrieval']['binding']['query_analysis_revision'] == '1.1'
               for arm in comparison['arms'].values())


def test_cli_can_pin_public_card_document_analysis_for_all_three_arms(tmp_path):
    spec = inputs()
    policy = spec.pop('benchmark_policy')
    spec.update(host_manifest=policy.manifest, task_id=policy.task_id,
                layer1_query_revision='1.7', query_analysis_revision='1.1',
                document_analysis_revision='1.1')
    path, out = tmp_path / 'card-analysis.json', tmp_path / 'card-analysis-comparison'
    path.write_text(json.dumps(spec), encoding='utf8')
    run = subprocess.run([sys.executable, str(CLI), '--spec', str(path), '--output', str(out)],
                         cwd=ROOT, capture_output=True, text=True, timeout=40)
    assert run.returncode == 0, run.stderr
    comparison = json.loads((out / 'comparison.json').read_text(encoding='utf8'))
    assert comparison['document_analysis_revision'] == '1.1'
    assert all(arm['retrieval']['binding']['document_analysis_revision'] == '1.1'
               for arm in comparison['arms'].values())


def test_cli_can_pin_historical_prompt_revision_without_changing_the_current_default(tmp_path):
    spec = inputs()
    spec.pop('benchmark_policy')
    spec.update(host_manifest=None, task_id=None, trusted_catalog=[], prompt_revision='1.0')
    path, out = tmp_path / 'old-prompt.json', tmp_path / 'old-prompt-comparison'
    path.write_text(json.dumps(spec), encoding='utf8')
    run = subprocess.run([sys.executable, str(CLI), '--spec', str(path), '--output', str(out)],
                         cwd=ROOT, capture_output=True, text=True, timeout=40)
    assert run.returncode == 0, run.stderr
    comparison = json.loads((out / 'comparison.json').read_text(encoding='utf8'))
    assert comparison['schema_version'] == 'sylph-tr.layer1-rag-comparison/1.0'
    assert all('field/statement/object targets' in arm['messages'][0]['content']
               for arm in comparison['arms'].values())


def test_cli_rejects_unknown_query_revision_before_creating_output(tmp_path):
    spec = inputs()
    spec.pop('benchmark_policy')
    spec.update(host_manifest=None, task_id=None, trusted_catalog=[],
                layer1_query_revision='1.9')
    path, out = tmp_path / 'bad-revision.json', tmp_path / 'comparison'
    path.write_text(json.dumps(spec), encoding='utf8')
    run = subprocess.run([sys.executable, str(CLI), '--spec', str(path), '--output', str(out)],
                         cwd=ROOT, capture_output=True, text=True, timeout=40)
    assert run.returncode != 0
    assert not out.exists()
