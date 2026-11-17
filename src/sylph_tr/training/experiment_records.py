"""Measured single-process training events; no source text or review claims."""
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import time


class ExperimentRecorder:
    def __init__(self, directory: Path, *, clock=time.perf_counter):
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.events_path = self.directory / 'events.jsonl'
        with self.events_path.open('x', encoding='utf8'):
            pass
        self.clock = clock
        self.optimizer_steps = 0
        self.pending = None
        self.totals = {'microbatches': 0, 'processed_examples': 0,
                       'actual_input_tokens': 0, 'actual_supervised_tokens': 0,
                       'actual_causal_loss_tokens': 0}
        self._event('created', measurement_scope='single_process',
                    timing_method='optimizer boundary wall time; CUDA synchronized when available',
                    memory_scope='allocator values at boundary; peaks are cumulative process values',
                    input_tokens_definition='attention_mask nonzero tokens, excluding padding',
                    supervised_tokens_definition='labels other than -100, including position zero',
                    causal_loss_tokens_definition='labels[:,1:] other than -100')

    def _event(self, event, **fields):
        value = {'schema_version': 'sylph-tr.training-event/1.0', 'event': event,
                 'time_utc': datetime.now(timezone.utc).isoformat(), **fields}
        with self.events_path.open('a', encoding='utf8') as stream:
            stream.write(json.dumps(value, ensure_ascii=False, allow_nan=False) + '\n')

    def begin_step(self, step):
        if self.pending is not None or step != self.optimizer_steps + 1:
            raise ValueError('experiment_records: optimizer step ordering changed')
        self.pending = {'step': step, 'started': self.clock(), 'before': dict(self.totals)}

    def record_batch(self, *, input_tokens, supervised_tokens, causal_loss_tokens, examples):
        values = (input_tokens, supervised_tokens, causal_loss_tokens, examples)
        if (self.pending is None or any(type(value) is not int for value in values)
                or not 0 <= causal_loss_tokens <= supervised_tokens <= input_tokens
                or examples < 1):
            raise ValueError('experiment_records: impossible measured batch counts')
        for key, value in zip(self.totals, (1, examples, input_tokens,
                                           supervised_tokens, causal_loss_tokens)):
            self.totals[key] += value

    def end_step(self, step, *, memory, cuda_synchronized):
        if self.pending is None or self.pending['step'] != step:
            raise ValueError('experiment_records: step end has no matching start')
        elapsed = self.clock() - self.pending['started']
        delta = {key: value - self.pending['before'][key] for key, value in self.totals.items()}
        self._event('optimizer_step', optimizer_step=step,
                    elapsed_seconds=elapsed, cuda_synchronized=cuda_synchronized,
                    microbatches=delta['microbatches'], examples=delta['processed_examples'],
                    input_tokens=delta['actual_input_tokens'],
                    supervised_tokens=delta['actual_supervised_tokens'],
                    causal_loss_tokens=delta['actual_causal_loss_tokens'],
                    input_tokens_per_second=(delta['actual_input_tokens'] / elapsed
                                             if elapsed > 0 else None),
                    memory=memory)
        self.optimizer_steps = step
        self.pending = None

    def record_metrics(self, step, metrics):
        numeric = {key: value for key, value in metrics.items()
                   if type(value) in {int, float} or value is None}
        nonfinite = sorted(key for key, value in numeric.items()
                           if type(value) is float and not math.isfinite(value))
        for key in nonfinite:
            numeric[key] = None
        self._event('training_metrics', optimizer_step=step, metrics=numeric,
                    nonfinite_fields=nonfinite,
                    omitted_nonnumeric_fields=sorted(set(metrics) - set(numeric)))

    def _summary(self, status, **fields):
        summary = {'schema_version': 'sylph-tr.training-records/1.0',
                   'status': status, 'measurement_scope': 'single_process',
                   'optimizer_steps': self.optimizer_steps, **self.totals, **fields,
                   'events_path': str(self.events_path),
                   'events_sha256': hashlib.sha256(self.events_path.read_bytes()).hexdigest()}
        target = self.directory / 'summary.json'
        temporary = self.directory / 'summary.json.tmp'
        temporary.write_text(json.dumps(summary, ensure_ascii=False, indent=2,
                                         allow_nan=False) + '\n', encoding='utf8')
        temporary.replace(target)
        return summary

    def complete(self, step):
        if self.pending is not None or step != self.optimizer_steps:
            raise ValueError('experiment_records: incomplete optimizer trace')
        self._event('optimizer_training_completed', optimizer_step=step)
        return self._summary('optimizer_training_completed')

    def fail(self, exception):
        # Exception text may contain credentials; only the type enters metadata.
        self._event('failed', optimizer_step=self.optimizer_steps,
                    error_type=type(exception).__name__)
        return self._summary('failed', error_type=type(exception).__name__)


def make_recording_trainer(torch):
    """Keep Trainer's optimizer/loss intact and count successfully consumed batches."""
    from transformers import Trainer, TrainerCallback

    def synchronize():
        if torch.cuda.is_available():
            torch.cuda.synchronize()

    class _Callback(TrainerCallback):
        def __init__(self, recorder):
            self.recorder = recorder

        def on_step_begin(self, args, state, control, **kwargs):
            synchronize()
            self.recorder.begin_step(state.global_step + 1)

        def on_step_end(self, args, state, control, **kwargs):
            synchronize()
            memory = {}
            if torch.cuda.is_available():
                memory = {'allocated_bytes': torch.cuda.memory_allocated(),
                          'reserved_bytes': torch.cuda.memory_reserved(),
                          'cumulative_peak_allocated_bytes': torch.cuda.max_memory_allocated(),
                          'cumulative_peak_reserved_bytes': torch.cuda.max_memory_reserved()}
            self.recorder.end_step(state.global_step, memory=memory,
                                   cuda_synchronized=torch.cuda.is_available())

        def on_log(self, args, state, control, logs=None, **kwargs):
            self.recorder.record_metrics(state.global_step, logs or {})

    class RecordingTrainer(Trainer):
        def __init__(self, *args, experiment_recorder, **kwargs):
            self.experiment_recorder = experiment_recorder
            callbacks = list(kwargs.pop('callbacks', None) or [])
            super().__init__(*args, callbacks=[*callbacks, _Callback(experiment_recorder)], **kwargs)
            if self.args.world_size != 1 or self.args.n_gpu > 1:
                raise ValueError('experiment_records: token accounting is validated for one process and GPU')

        def training_step(self, model, inputs, num_items_in_batch=None):
            counts = {
                'input_tokens': int(inputs['attention_mask'].ne(0).sum().item()),
                'supervised_tokens': int(inputs['labels'].ne(-100).sum().item()),
                'causal_loss_tokens': int(inputs['labels'][:, 1:].ne(-100).sum().item()),
                'examples': int(inputs['input_ids'].shape[0]),
            }
            loss = super().training_step(model, inputs, num_items_in_batch)
            self.experiment_recorder.record_batch(**counts)
            return loss

    return RecordingTrainer
