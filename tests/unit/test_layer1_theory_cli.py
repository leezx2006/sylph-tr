"""The reproducible verifier must compare real reference checks with literal expectations."""
import json
from pathlib import Path
import subprocess
import sys


def test_finite_reference_verifier_keeps_positive_negative_cases_and_no_semantic_authority(tmp_path):
    repo = Path(__file__).resolve().parents[2]
    script = repo / 'tools/evaluation/verify_layer1_theory_contract.py'
    assert script.is_file(), 'reproducible finite correspondence verifier is missing'
    output = tmp_path / 'new-evidence'
    result = subprocess.run([sys.executable, str(script), '--output-dir', str(output),
                             '--python-only'], cwd=repo, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr + result.stdout
    saved = (output / 'summary.json').read_text(encoding='utf-8')
    report = json.loads(saved)
    cases = report['reference_cases']
    positive = next(r for r in cases if r['field'] == 'actor' and r['target'] == 'alice')
    wrong_type = next(r for r in cases if r['field'] == 'key' and r['target'] == 'alice')
    missing = next(r for r in cases if r['field'] == 'inputs' and r['target'] == 'missing')
    assert positive['expected'] is True and positive['python_valid'] is True
    assert wrong_type['expected'] is False and wrong_type['python_valid'] is False
    assert missing['expected'] is False and missing['python_valid'] is False
    assert report['lean_checked'] is False
    assert report['model_calls'] == 0 and report['semantic_fidelity_passed'] is False
    # Existing evidence must not be overwritten to obtain a new passing result.
    repeated = subprocess.run([sys.executable, str(script), '--output-dir', str(output),
                               '--python-only'], cwd=repo, capture_output=True, text=True)
    assert repeated.returncode != 0
    assert (output / 'summary.json').read_text(encoding='utf-8') == saved
