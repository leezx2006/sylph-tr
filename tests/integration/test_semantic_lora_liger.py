"""GPU checks for masked fused-loss equivalence and the adapter lifecycle."""
import copy
import pytest


def gpu_assets():
    torch = pytest.importorskip('torch')
    transformers = pytest.importorskip('transformers')
    if not torch.cuda.is_available() or not torch.cuda.is_bf16_supported():
        pytest.skip('BF16 CUDA device required')
    pytest.importorskip('liger_kernel')
    torch.manual_seed(17)
    config = transformers.Qwen2Config(
        vocab_size=128, hidden_size=64, intermediate_size=128,
        num_hidden_layers=1, num_attention_heads=4, num_key_value_heads=2,
        max_position_embeddings=64, attention_dropout=0.0,
        bos_token_id=1, eos_token_id=2, pad_token_id=0)
    return torch, transformers.Qwen2ForCausalLM(config).cuda()


@pytest.mark.parametrize('normalizer_multiplier', [1, 3])
def test_fused_loss_preserves_masked_causal_loss_and_gradient(normalizer_multiplier):
    torch, reference = gpu_assets()
    from liger_kernel.transformers import apply_liger_kernel_to_qwen2
    fused = copy.deepcopy(reference)
    apply_liger_kernel_to_qwen2(model=fused, rope=False, rms_norm=False,
        swiglu=False, cross_entropy=False, fused_linear_cross_entropy=True)
    ids = torch.randint(3, 100, (2, 12), device='cuda')
    labels = ids.clone()
    labels[:, :8] = -100
    labels[1, -1] = -100
    normalizer = labels[:, 1:].ne(-100).sum() * normalizer_multiplier
    with torch.autocast('cuda', dtype=torch.bfloat16):
        expected = reference(input_ids=ids, labels=labels,
                             num_items_in_batch=normalizer).loss
        observed = fused(input_ids=ids, labels=labels,
                         num_items_in_batch=normalizer).loss
    torch.testing.assert_close(observed, expected, rtol=0.005, atol=0.005)
    expected.backward()
    observed.backward()
    relative_errors, absolute_errors, relative_max_errors = [], [], []
    for (name, left), (right_name, right) in zip(reference.named_parameters(), fused.named_parameters()):
        assert name == right_name
        assert torch.isfinite(left.grad).all() and torch.isfinite(right.grad).all()
        delta = (right.grad - left.grad).float()
        relative = (delta.norm() / left.grad.float().norm().clamp_min(1e-6)).item()
        absolute = delta.abs().max().item()
        relative_errors.append(relative)
        absolute_errors.append(absolute)
        relative_max = absolute / left.grad.abs().max().clamp_min(1e-6).item()
        relative_max_errors.append(relative_max)
        # BF16 roundoff is assessed by tensor norm; elementwise relative error
        # near zero is unbounded even when the absolute difference is tiny.
        assert relative < 3 * torch.finfo(torch.bfloat16).eps, (name, relative)
        assert relative_max < 3 * torch.finfo(torch.bfloat16).eps, (name, relative_max)
    print({'normalizer_multiplier': normalizer_multiplier,
           'max_gradient_relative_l2': max(relative_errors),
           'max_gradient_absolute_error': max(absolute_errors),
           'max_gradient_relative_linf': max(relative_max_errors),
           'loss_absolute_error': abs(observed.item() - expected.item())})


def test_fused_loss_training_updates_saves_and_reloads_adapter(tmp_path):
    torch, base = gpu_assets()
    from peft import PeftModel
    from sylph_tr.training.semantic_runner import fit_lora_model
    report = fit_lora_model(base,
        [{'input_ids': [1, 4, 5, 6, 2], 'attention_mask': [1] * 5,
          'labels': [-100, -100, 5, 6, 2]}],
        pad_token_id=0,
        lora={'r': 2, 'alpha': 4, 'dropout': 0.0, 'target_modules': ['q_proj', 'v_proj']},
        training={'epochs': 1, 'learning_rate': 0.01, 'batch_size': 1,
                  'gradient_accumulation': 1, 'seed': 17},
        output_dir=tmp_path, max_steps=1, use_liger_kernel=True)
    assert report['optimizer_steps'] == 1
    assert report['adapter_parameter_delta_l2'] > 0
    assert report['mixed_precision'] == 'bf16'
    assert report['fused_linear_cross_entropy'] is True
    assert (tmp_path / 'adapter/adapter_model.safetensors').is_file()
    _, fresh_base = gpu_assets()
    loaded = PeftModel.from_pretrained(fresh_base, tmp_path / 'adapter')
    loaded.eval()
    with torch.no_grad():
        assert loaded(input_ids=torch.tensor([[1, 4, 5]], device='cuda')).logits.shape == (1, 3, 128)
