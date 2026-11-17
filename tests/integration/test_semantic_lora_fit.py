"""Exercise an actual optimizer step and saved PEFT adapter on a tiny model."""

import pytest
from pathlib import Path
from unit.test_layer2_training import sample


def test_real_lora_step_changes_adapter_and_reload_works(tmp_path):
    torch = pytest.importorskip("torch")
    transformers = pytest.importorskip("transformers")
    peft = pytest.importorskip("peft")
    from sylph_tr.training.semantic_runner import fit_lora_model

    torch.manual_seed(17)
    base = transformers.GPT2LMHeadModel(transformers.GPT2Config(
        vocab_size=32, n_positions=32, n_ctx=32, n_embd=16, n_layer=1, n_head=2,
        bos_token_id=1, eos_token_id=2))
    examples = [{"input_ids": [1, 4, 5, 6, 2], "attention_mask": [1] * 5,
                 "labels": [-100, -100, 5, 6, 2]}]
    report = fit_lora_model(
        base, examples, pad_token_id=0,
        lora={"r": 2, "alpha": 4, "dropout": 0.0, "target_modules": ["c_attn"]},
        training={"epochs": 1, "learning_rate": 0.01, "batch_size": 1,
                  "gradient_accumulation": 1, "seed": 17},
        output_dir=tmp_path, max_steps=2)

    assert report["optimizer_steps"] == 2
    assert report["trainable_parameters"] > 0
    assert report["adapter_parameter_delta_l2"] > 0
    assert (tmp_path / "adapter" / "adapter_config.json").is_file()
    reloaded_base = transformers.GPT2LMHeadModel(base.config)
    loaded = peft.PeftModel.from_pretrained(reloaded_base, tmp_path / "adapter")
    with torch.no_grad():
        assert loaded(input_ids=torch.tensor([[1, 4, 5]])).logits.shape == (1, 3, 32)


def test_local_smoke_assets_preserve_the_three_structured_runtime_packets(tmp_path):
    pytest.importorskip("transformers")
    from sylph_tr.training.semantic_runner import build_tiny_smoke_assets, prepare_semantic_examples
    from transformers import AutoTokenizer

    rows = [sample(task) for task in
            ("SemanticPlanGenerate", "SemanticPlanRepair", "SemanticPlanClarify")]
    for index, row in enumerate(rows):
        row["id"] += str(index)
    config = build_tiny_smoke_assets(rows, tmp_path)
    tokenizer = AutoTokenizer.from_pretrained(tmp_path / "tokenizer", local_files_only=True)
    receipt, examples = prepare_semantic_examples(
        rows, config, tokenizer, allow_synthetic_smoke=True)

    assert receipt["sample_count"] == 3
    assert all(len(example["input_ids"]) <= config["max_length"] for example in examples)
    assert all(any(label != -100 for label in example["labels"]) for example in examples)
    assert all(any(label == -100 for label in example["labels"]) for example in examples)


def test_end_to_end_smoke_trains_saves_reloads_and_runs_inference(tmp_path):
    pytest.importorskip("transformers")
    from sylph_tr.training.semantic_runner import (
        build_tiny_smoke_assets, evaluate_semantic_adapter, run_semantic_training)

    rows = [sample("SemanticPlanClarify")]
    assets = tmp_path / "assets"
    config = build_tiny_smoke_assets(rows, assets)
    report = run_semantic_training(
        rows, config, tmp_path / "run", mode="lora", max_steps=1,
        allow_synthetic_smoke=True)

    assert report["training"]["optimizer_steps"] == 1
    assert report["training"]["adapter_parameter_delta_l2"] > 0
    assert report["adapter_reload_inference_passed"] is True
    assert report["synthetic_smoke_only"] is True
    assert report["independent_fidelity_evaluated"] is False
    assert report["software_versions"]["torch"]
    assert report["software_versions"]["transformers"]
    assert report["software_versions"]["peft"]
    assert (tmp_path / "run" / "report.json").is_file()
    evaluation = evaluate_semantic_adapter(
        rows, tmp_path / "run", tmp_path / "evaluation.json",
        max_new_tokens=4, allow_train_smoke=True)
    assert evaluation["sample_count"] == 1
    assert evaluation["strict_success_count"] == 0
    assert evaluation["results"][0]["independent_fidelity_passed"] is False


def test_qwen_chat_template_keeps_chatml_bytes_and_masks_only_answer(tmp_path):
    pytest.importorskip("transformers")
    from sylph_tr.training.semantic_runner import build_tiny_smoke_assets
    from transformers import AutoTokenizer

    build_tiny_smoke_assets([sample("SemanticPlanClarify")], tmp_path)
    tokenizer = AutoTokenizer.from_pretrained(tmp_path / "tokenizer", local_files_only=True)
    template = Path(__file__).resolve().parents[2] / "configs/training/qwen25-assistant-mask.jinja"
    tokenizer.chat_template = template.read_text(encoding="utf8")
    messages = [{"role": "system", "content": "System."},
                {"role": "user", "content": "User."},
                {"role": "assistant", "content": "Answer."}]
    rendered = tokenizer.apply_chat_template(messages, tokenize=False)
    assert rendered == ("<|im_start|>system\nSystem.<|im_end|>\n"
                        "<|im_start|>user\nUser.<|im_end|>\n"
                        "<|im_start|>assistant\nAnswer.<|im_end|>\n")
    encoded = tokenizer.apply_chat_template(
        messages, tokenize=True, return_dict=True, return_assistant_tokens_mask=True)
    assert 0 < sum(encoded["assistant_masks"]) < len(encoded["input_ids"])
    last_eos = max(index for index, token in enumerate(encoded["input_ids"])
                   if token == tokenizer.eos_token_id)
    assert encoded["assistant_masks"][last_eos] == 1
