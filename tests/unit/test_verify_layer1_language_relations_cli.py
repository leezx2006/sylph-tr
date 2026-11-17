"""Offline verifier saves immutable, source-bound records without approval."""
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).parents[2]
TOOL = ROOT / 'tools/evaluation/verify_layer1_language_relations.py'


def test_cli_writes_source_record_and_alignment_once(tmp_path):
    source = tmp_path / 'source.txt'
    source.write_text('If the signature is valid, the server MUST accept B.', encoding='utf-8')
    candidate = tmp_path / 'candidate.json'
    candidate.write_text(json.dumps({'structure': {'modules': {}, 'statements': []}}), encoding='utf-8')
    output = tmp_path / 'relations.json'
    report = tmp_path / 'alignment.json'
    args = [sys.executable, str(TOOL), '--source', str(source),
        '--candidate', str(candidate), '--record-output', str(output),
        '--output', str(report)]
    first = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
    assert first.returncode == 1, first.stderr
    data = json.loads(output.read_text(encoding='utf-8'))
    alignment = json.loads(report.read_text(encoding='utf-8'))
    assert data['source_sha256'] == alignment['source_sha256']
    assert alignment['coverage']['unmapped_source_statement_ids']
    assert alignment['handoff_authorized'] is False
    second = subprocess.run(args, cwd=ROOT, capture_output=True, text=True)
    assert second.returncode == 2
    assert json.loads(output.read_text(encoding='utf-8')) == data


def test_cli_rejects_stale_source_record(tmp_path):
    source = tmp_path / 'source.txt'
    source.write_text('The server MUST accept B.', encoding='utf-8')
    output = tmp_path / 'relations.json'
    create = subprocess.run([sys.executable, str(TOOL), '--source', str(source),
        '--record-output', str(output)], cwd=ROOT, capture_output=True, text=True)
    assert create.returncode == 1, create.stderr
    source.write_text('The server MUST reject B.', encoding='utf-8')
    verify = subprocess.run([sys.executable, str(TOOL), '--source', str(source),
        '--relation-record', str(output)], cwd=ROOT, capture_output=True, text=True)
    assert verify.returncode == 2
    assert 'binding' in verify.stderr


def test_cli_reports_unresolved_quantifier_as_needing_review(tmp_path):
    source = tmp_path / 'source.txt'
    source.write_text('Each prover has a unique secret.', encoding='utf-8')
    output = tmp_path / 'relations.json'
    run = subprocess.run([sys.executable, str(TOOL), '--source', str(source),
        '--record-output', str(output)], cwd=ROOT, capture_output=True, text=True)
    assert run.returncode == 1, run.stdout
    assert json.loads(output.read_text(encoding='utf-8'))['unresolved_cues']
