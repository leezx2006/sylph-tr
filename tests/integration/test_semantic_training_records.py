"""Measure real Trainer batches including padding and gradient accumulation."""
import json
import pytest


def test_real_lora_epochs_record_consumed_tokens_and_loss(tmp_path):
    torch = pytest.importorskip('torch')
    if not torch.cuda.is_available():
        pytest.skip('actual CUDA experiment-record acceptance')
    from transformers import Qwen2Config, Qwen2ForCausalLM
    from sylph_tr.training.semantic_runner import fit_lora_model
    torch.manual_seed(7)
    model = Qwen2ForCausalLM(Qwen2Config(
        vocab_size=128, hidden_size=32, intermediate_size=64,
        num_hidden_layers=1, num_attention_heads=2, num_key_value_heads=2,
        max_position_embeddings=128, pad_token_id=0)).cuda()
    examples = [
        {'input_ids': [1, 4, 5, 6, 2], 'attention_mask': [1] * 5,
         'labels': [-100, -100, 5, 6, 2]},
        {'input_ids': [1, 9, 2, 0], 'attention_mask': [1, 1, 1, 0],
         'labels': [-100, 9, 2, -100]},
        {'input_ids': [1, 4, 5, 7, 8, 2], 'attention_mask': [1] * 6,
         'labels': [-100, -100, -100, 7, 8, 2]},
    ]
    report = fit_lora_model(model, examples, pad_token_id=0,
        lora={'r': 2, 'alpha': 4, 'dropout': 0.0, 'target_modules': ['q_proj', 'v_proj']},
        training={'epochs': 2, 'learning_rate': 0.01, 'batch_size': 2,
                  'gradient_accumulation': 2, 'seed': 7},
        output_dir=tmp_path, use_liger_kernel=True)
    assert report['optimizer_steps'] == 2
    assert report['adapter_parameter_delta_l2'] > 0
    assert 'experiment_records' in report, 'real training does not yet produce per-step research records'
    recorded = report['experiment_records']
    assert recorded['microbatches'] == 4
    assert recorded['processed_examples'] == 6
    assert recorded['actual_input_tokens'] == 28
    assert recorded['actual_supervised_tokens'] == 16
    assert recorded['actual_causal_loss_tokens'] == 16
    events = [json.loads(l) for l in (tmp_path / 'experiment-records/events.jsonl').read_text().splitlines()]
    steps = [e for e in events if e['event'] == 'optimizer_step']
    assert [e['optimizer_step'] for e in steps] == [1, 2]
    assert all(e['elapsed_seconds'] > 0 for e in steps)
    assert all(e['memory']['allocated_bytes'] > 0 for e in steps)
    metrics = [e for e in events if e['event'] == 'training_metrics' and 'loss' in e['metrics']]
    assert len(metrics) == 2
    assert all(e['metrics']['loss'] >= 0 and e['metrics']['learning_rate'] >= 0 for e in metrics)
    assert (tmp_path / 'adapter/adapter_model.safetensors').is_file()
    (tmp_path / 'fit-report.json').write_text(json.dumps(report, indent=2))
