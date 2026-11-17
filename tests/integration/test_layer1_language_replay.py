"""Replay uses the 32 selected frozen runs, including malformed first outputs."""
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).parents[2]
EXPERIMENT = ROOT / 'artifacts/layer1-cross-protocol-20260930'
TOOL = ROOT / 'tools/evaluation/replay_layer1_language_relations.py'


def test_selected_frozen_first_outputs_are_replayed_without_model_calls(tmp_path):
    output = tmp_path / 'replay'
    run = subprocess.run([sys.executable, str(TOOL), '--experiment-root',
        str(EXPERIMENT), '--output-dir', str(output)], cwd=ROOT,
        capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    summary = json.loads((output / 'summary.json').read_text(encoding='utf-8'))
    assert summary['selected_trials'] == 32
    assert summary['model_calls'] == 0
    assert summary['source_coverage']['recorded_segments'] == summary['source_coverage']['catalog_segments']
    # The existing source catalogue is frozen at 1,156 textual segments.
    # More detailed list statements must not silently change that denominator.
    assert summary['source_coverage']['catalog_segments'] == 1156
    assert summary['source_coverage']['recorded_segments'] == 1156
    assert summary['source_coverage']['recorded_statements'] > 1156
    assert summary['independent_semantic_approval'] is False
    assert len(summary['runs']) == 32
    assert all((output / row['run_id'] / 'relations.json').exists() for row in summary['runs'])
    again = subprocess.run([sys.executable, str(TOOL), '--experiment-root',
        str(EXPERIMENT), '--output-dir', str(output)], cwd=ROOT,
        capture_output=True, text=True)
    assert again.returncode == 2
