import json
from pathlib import Path
import subprocess
import sys

from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from tests.unit.test_layer1_semantic_experiment import case, patch, PATH

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / 'tools/evaluation/run_layer1_semantic_experiment.py'


def write(path, value):
    path.write_text(json.dumps(value), encoding='utf-8')
    return str(path)


def test_cli_saves_success_and_failure_without_changing_parent_or_approving(tmp_path):
    source, parent = case()
    candidate = write(tmp_path / 'parent.json', parent)
    raw = write(tmp_path / 'raw.json', {'fixture': 'hand_authored'})
    request = write(tmp_path / 'request.json', {'natural_language': source})
    scope = write(tmp_path / 'scope.json', {'source_statement_ids': [s['statement_id']
        for s in build_language_relation_record(source)['statements']], 'allowed_paths': [PATH]})
    prepared = tmp_path / 'prepared'
    command = [sys.executable, '-X', 'utf8', str(CLI)]
    first = subprocess.run([*command, 'prepare', '--candidate', candidate, '--raw-response', raw,
        '--request', request, '--scope', scope, '--output', str(prepared)], capture_output=True, text=True)
    assert first.returncode == 0, first.stderr
    model_request = json.loads((prepared / 'model-request.json').read_text(encoding='utf-8'))
    assert model_request['max_provider_calls'] == 1
    assert model_request['execution_authorized'] is False
    assert json.loads(model_request['messages'][1]['content'])['parent_candidate'] == parent
    ctx = json.loads((prepared / 'context.json').read_text(encoding='utf-8'))
    proposal = patch(source, ctx)
    proposal_path = write(tmp_path / 'patch.json', proposal)
    second = subprocess.run([*command, 'apply', '--prepared', str(prepared), '--patch', proposal_path,
        '--output', str(tmp_path / 'accepted')], capture_output=True, text=True)
    assert second.returncode == 0, second.stderr
    receipt = json.loads((tmp_path / 'accepted/receipt.json').read_text(encoding='utf-8'))
    assert receipt['handoff_authorized'] is False
    proposal['edits'][0]['op'] = 'remove'
    write(Path(proposal_path), proposal)
    third = subprocess.run([*command, 'apply', '--prepared', str(prepared), '--patch', proposal_path,
        '--output', str(tmp_path / 'rejected')], capture_output=True, text=True)
    assert third.returncode == 2
    assert (tmp_path / 'rejected/failure.json').is_file()
    assert (tmp_path / 'rejected/patch.json').is_file()
    assert not (tmp_path / 'rejected/experimental-candidate.json').exists()
    assert json.loads(Path(candidate).read_text(encoding='utf-8')) == parent
    Path(proposal_path).write_text('{ invalid JSON', encoding='utf-8')
    broken = subprocess.run([*command, 'apply', '--prepared', str(prepared), '--patch', proposal_path,
        '--output', str(tmp_path / 'malformed')], capture_output=True, text=True)
    assert broken.returncode == 2
    assert (tmp_path / 'malformed/patch-raw.txt').read_text(encoding='utf-8') == '{ invalid JSON'
    assert json.loads((tmp_path / 'malformed/failure.json').read_text(encoding='utf-8'))['stage'] == 'parse'
