"""Record actual consumption and failures without manufacturing metrics."""
import json
import pytest


def recorder_class():
    from sylph_tr.training import experiment_records
    return experiment_records.ExperimentRecorder


def test_accumulated_batches_are_counted_without_prompt_or_padding(tmp_path):
    # Dropping a microbatch or counting padded labels must break these literals.
    clock = iter([10.0, 12.0])
    recorder = recorder_class()(tmp_path, clock=lambda: next(clock))
    recorder.begin_step(1)
    recorder.record_batch(input_tokens=5, supervised_tokens=3,
                          causal_loss_tokens=3, examples=1)
    recorder.record_batch(input_tokens=3, supervised_tokens=2,
                          causal_loss_tokens=2, examples=1)
    recorder.end_step(1, memory={}, cuda_synchronized=False)
    recorder.record_metrics(1, {'loss': 2.5, 'learning_rate': 0.0001})
    report = recorder.complete(1)
    assert report['actual_input_tokens'] == 8
    assert report['actual_supervised_tokens'] == 5
    assert report['actual_causal_loss_tokens'] == 5
    assert report['microbatches'] == 2
    assert report['processed_examples'] == 2
    events = [json.loads(line) for line in (tmp_path / 'events.jsonl').read_text().splitlines()]
    step = next(item for item in events if item['event'] == 'optimizer_step')
    assert step['optimizer_step'] == 1
    assert step['elapsed_seconds'] == 2.0
    assert step['input_tokens'] == 8
    assert step['supervised_tokens'] == 5
    assert step['input_tokens_per_second'] == 4.0
    assert next(item for item in events if item['event'] == 'training_metrics')['metrics']['loss'] == 2.5
    assert all('input_ids' not in item and 'labels' not in item for item in events)


def test_nonfinite_metrics_are_identified_in_strict_json(tmp_path):
    recorder = recorder_class()(tmp_path)
    recorder.record_metrics(0, {'loss': float('nan'), 'grad_norm': float('inf'),
                              'learning_rate': 0.001})
    event = json.loads((tmp_path / 'events.jsonl').read_text().splitlines()[-1],
                       parse_constant=lambda value: pytest.fail('nonstandard JSON: ' + value))
    assert event['metrics']['loss'] is None
    assert event['metrics']['grad_norm'] is None
    assert event['nonfinite_fields'] == ['grad_norm', 'loss']
    assert event['metrics']['learning_rate'] == 0.001


def test_failure_preserves_events_and_omits_exception_secrets(tmp_path):
    recorder = recorder_class()(tmp_path)
    recorder.record_metrics(0, {'loss': 1.5})
    recorder.fail(RuntimeError('private password that must not enter research metadata'))
    summary = json.loads((tmp_path / 'summary.json').read_text())
    assert summary['status'] == 'failed'
    assert summary['error_type'] == 'RuntimeError'
    assert summary['optimizer_steps'] == 0
    assert 'private password' not in (tmp_path / 'events.jsonl').read_text()
    assert 'private password' not in (tmp_path / 'summary.json').read_text()
    assert len((tmp_path / 'events.jsonl').read_text().splitlines()) == 3
    with pytest.raises(FileExistsError):
        recorder_class()(tmp_path)


@pytest.mark.parametrize('counts', [(-1, 0, 0, 1), (3, 4, 3, 1),
                                   (3, 2, 3, 1), (3, 2, 2, 0)])
def test_impossible_consumption_cannot_be_recorded_as_measured(tmp_path, counts):
    recorder = recorder_class()(tmp_path)
    recorder.begin_step(1)
    with pytest.raises(ValueError):
        recorder.record_batch(input_tokens=counts[0], supervised_tokens=counts[1],
                              causal_loss_tokens=counts[2], examples=counts[3])
