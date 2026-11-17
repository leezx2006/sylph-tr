"""The semantic LoRA gate checks real labels and full assistant loss masks."""
from copy import deepcopy
import importlib.util
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.training.semantic_lora import preflight_semantic_lora
from unit.test_layer2_training import sample


def config(max_length=4096):
    return {"schema_version": "sylph-tr.semantic-lora-config/1.0",
            "base_model": {"id": "local-test-model", "revision": "a" * 40},
            "tokenizer": {"id": "local-test-tokenizer", "revision": "b" * 40},
            "max_length": max_length, "assistant_only_loss": True, "packing": False,
            "lora": {"r": 16, "alpha": 32, "dropout": 0.05,
                     "target_modules": ["q_proj", "v_proj"]},
            "training": {"epochs": 3, "learning_rate": 0.0001,
                         "batch_size": 1, "gradient_accumulation": 16, "seed": 7}}


class FakeTokenizer:
    chat_template = "{% for message in messages %}{% generation %}{{ message.content }}{% endgeneration %}{% endfor %}"

    def __init__(self, *, mask_mode="valid", multiplier=1):
        self.mask_mode = mask_mode
        self.multiplier = multiplier
        self.calls = []

    def apply_chat_template(self, messages, **kwargs):
        self.calls.append(kwargs)
        ids = []
        mask = []
        for message in messages:
            count = max(1, len(message["content"]) // 100) * self.multiplier
            ids.extend([1] * count)
            mask.extend([int(message["role"] == "assistant")] * count)
        if self.mask_mode == "zero":
            mask = [0] * len(ids)
        if self.mask_mode == "all":
            mask = [1] * len(ids)
        return {"input_ids": ids, "assistant_masks": mask}


def test_preflight_requires_explicit_synthetic_smoke_and_keeps_full_labels():
    rows = [sample(task) for task in
            ("SemanticPlanGenerate", "SemanticPlanRepair", "SemanticPlanClarify")]
    for index, row in enumerate(rows):
        row["id"] += str(index)
    tokenizer = FakeTokenizer()
    with pytest.raises(ValueError, match="reviewed_correct"):
        preflight_semantic_lora(rows, config(), tokenizer)
    report = preflight_semantic_lora(rows, config(), tokenizer, allow_synthetic_smoke=True)
    assert report["sample_count"] == 3
    assert set(report["task_counts"]) == {row["task"] for row in rows}
    assert all(item["assistant_tokens"] > 0 and item["assistant_tokens"] < item["tokens"]
               for item in report["samples"])
    assert report["synthetic_smoke_only"] is True
    assert report["preflight_sha256"] == canonical_sha256({
        key: value for key, value in report.items() if key != "preflight_sha256"})
    assert all(call["truncation"] is False and call["return_assistant_tokens_mask"] is True
               for call in tokenizer.calls)


@pytest.mark.parametrize("mode,expected", [
    ("zero", "assistant mask"), ("all", "prompt tokens"),
])
def test_preflight_rejects_invalid_assistant_loss_mask(mode, expected):
    with pytest.raises(ValueError, match=expected):
        preflight_semantic_lora([sample()], config(), FakeTokenizer(mask_mode=mode),
                                allow_synthetic_smoke=True)


def test_preflight_rejects_full_sequence_overflow_without_truncation():
    with pytest.raises(ValueError, match="exceeds max_length"):
        preflight_semantic_lora([sample()], config(max_length=8), FakeTokenizer(multiplier=3),
                                allow_synthetic_smoke=True)


def test_preflight_accepts_jinja_whitespace_trimmed_generation_markers():
    tokenizer = FakeTokenizer()
    tokenizer.chat_template = "{%- generation -%}{{ content }}{%- endgeneration -%}"
    report = preflight_semantic_lora([sample()], config(), tokenizer,
                                     allow_synthetic_smoke=True)
    assert report["sample_count"] == 1


def test_preflight_rejects_unmasked_or_unpinned_configuration():
    bad = deepcopy(config())
    bad["assistant_only_loss"] = False
    with pytest.raises(ValueError, match="assistant_only_loss"):
        preflight_semantic_lora([sample()], bad, FakeTokenizer(), allow_synthetic_smoke=True)
    bad = deepcopy(config())
    bad["base_model"]["revision"] = "main"
    with pytest.raises(ValueError, match="revision"):
        preflight_semantic_lora([sample()], bad, FakeTokenizer(), allow_synthetic_smoke=True)


def test_preflight_rejects_malformed_audit_through_dataset_contract():
    row = sample()
    row["audit"] = None
    with pytest.raises(ValueError, match="dataset validation failed"):
        preflight_semantic_lora([row], config(), FakeTokenizer(), allow_synthetic_smoke=True)


def test_cli_writes_only_a_preflight_receipt_and_refuses_overwrite(tmp_path, monkeypatch, capsys):
    script = Path(__file__).resolve().parents[2] / "tools/training/preflight_semantic_lora.py"
    spec = importlib.util.spec_from_file_location("semantic_lora_cli", script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(module, "_load_tokenizer", lambda *_args, **_kwargs: FakeTokenizer())
    dataset_path = tmp_path / "samples.jsonl"
    dataset_path.write_text(json.dumps(sample(), ensure_ascii=False) + "\n", encoding="utf8")
    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps(config()), encoding="utf8")
    output = tmp_path / "preflight.json"
    args = ["--dataset", str(dataset_path), "--config", str(config_path),
            "--output", str(output), "--allow-synthetic-smoke"]
    module.main(args)
    receipt = json.loads(output.read_text(encoding="utf8"))
    assert receipt["sample_count"] == 1
    assert receipt["synthetic_smoke_only"] is True
    assert receipt["training_executed"] is False
    with pytest.raises(SystemExit):
        module.main(args)
    assert "already exists" in capsys.readouterr().err
