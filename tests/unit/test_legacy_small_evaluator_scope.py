"""Legacy evaluator lifecycle and labels; no provider, oracle or prover access."""
import importlib.util
from pathlib import Path


PATH = Path(__file__).resolve().parents[2] / 'tools/generation/evaluate_current_small.py'
SPEC = importlib.util.spec_from_file_location('legacy_small_evaluator', PATH)
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def test_cancelled_compatibility_job_is_terminal_without_more_http_waiting(monkeypatch):
    def forbidden(*_args, **_kwargs):
        raise AssertionError('terminal cancellation must not continue polling')
    monkeypatch.setattr(MODULE, 'http_json', forbidden)
    monkeypatch.setattr(MODULE.time, 'sleep', forbidden)
    job = {'state': 'cancelled', 'job_id': 'synthetic-cancelled-job'}
    assert MODULE.wait_for_job('http://controlled-backend.invalid', job, 1) is job
    result = MODULE.summarize([{'case_id': 'fixture', 'error': 'cancelled', 'metrics': {}}], 1)
    assert result['sample_size'] == 1 and result['full_pipeline_successes'] == 0


def test_compatibility_job_still_waits_for_a_real_terminal_state(monkeypatch):
    requests = []
    replies = iter([{'state': 'running', 'job_id': 'fixture'}, {'state': 'succeeded', 'job_id': 'fixture'}])
    def controlled(_base, path, **_kwargs):
        requests.append(path)
        return next(replies)
    monkeypatch.setattr(MODULE, 'http_json', controlled)
    monkeypatch.setattr(MODULE.time, 'sleep', lambda _duration: None)
    result = MODULE.wait_for_job('http://controlled-backend.invalid', {'state': 'queued', 'job_id': 'fixture'}, 1)
    assert result['state'] == 'succeeded' and requests == ['/api/runs/fixture', '/api/runs/fixture']
    assert 'not the canonical review chain' in MODULE.__doc__
