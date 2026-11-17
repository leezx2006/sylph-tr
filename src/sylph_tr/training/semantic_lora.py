"""Dependency-free gate before training the three structured semantic tasks.

This checks the exported conversations with the tokenizer that a host supplies.
It neither loads model weights nor certifies review identities or LoRA targets.
"""
from collections import Counter
from collections.abc import Mapping, Sequence
import math
import re

from sylph_tr.hashing import canonical_sha256
from sylph_tr.training.layer2 import LAYER2_TASKS
from sylph_tr.training.pipeline import export_sft_rows


CONFIG_VERSION = "sylph-tr.semantic-lora-config/1.0"
_COMMIT = re.compile(r"[0-9a-f]{40}\Z")


def _pinned_reference(value, label):
    if (not isinstance(value, Mapping) or set(value) != {"id", "revision"}
            or not isinstance(value["id"], str) or not value["id"].strip()
            or not isinstance(value["revision"], str)
            or not _COMMIT.fullmatch(value["revision"])):
        raise ValueError(f"semantic_lora.{label}: model ID and immutable commit revision required")


def validate_semantic_lora_config(config):
    if (not isinstance(config, Mapping) or set(config) != {
            "schema_version", "base_model", "tokenizer", "max_length",
            "assistant_only_loss", "packing", "lora", "training"}
            or config["schema_version"] != CONFIG_VERSION):
        raise ValueError("semantic_lora.config: exact versioned configuration required")
    _pinned_reference(config["base_model"], "base_model")
    _pinned_reference(config["tokenizer"], "tokenizer")
    if type(config["max_length"]) is not int or config["max_length"] < 1:
        raise ValueError("semantic_lora.max_length: positive token limit required")
    if config["assistant_only_loss"] is not True or config["packing"] is not False:
        raise ValueError("semantic_lora.assistant_only_loss: assistant-only, unpacked training required")
    lora = config["lora"]
    if (not isinstance(lora, Mapping) or set(lora) != {"r", "alpha", "dropout", "target_modules"}
            or type(lora["r"]) is not int or lora["r"] < 1
            or type(lora["alpha"]) is not int or lora["alpha"] < 1
            or type(lora["dropout"]) not in (int, float)
            or not math.isfinite(lora["dropout"]) or not 0 <= lora["dropout"] < 1
            or not isinstance(lora["target_modules"], list) or not lora["target_modules"]
            or any(not isinstance(name, str) or not name.strip() for name in lora["target_modules"])
            or len(set(lora["target_modules"])) != len(lora["target_modules"])):
        raise ValueError("semantic_lora.lora: explicit rank, scaling and target modules required")
    training = config["training"]
    if (not isinstance(training, Mapping) or set(training) != {
            "epochs", "learning_rate", "batch_size", "gradient_accumulation", "seed"}
            or any(type(training[key]) is not int or training[key] < 1
                   for key in ("epochs", "batch_size", "gradient_accumulation"))
            or type(training["seed"]) is not int or training["seed"] < 0
            or type(training["learning_rate"]) not in (int, float)
            or not math.isfinite(training["learning_rate"])
            or training["learning_rate"] <= 0):
        raise ValueError("semantic_lora.training: positive finite training settings required")
    return dict(config)


def preflight_semantic_lora(rows: Sequence[Mapping], config, tokenizer, *,
                            allow_synthetic_smoke: bool = False):
    """Reject incomplete, truncated or unmasked data before any LoRA optimizer step."""
    config = validate_semantic_lora_config(config)
    if not isinstance(rows, Sequence) or isinstance(rows, (str, bytes)) or not rows:
        raise ValueError("semantic_lora.dataset: nonempty structured sample sequence required")
    if any(not isinstance(row, Mapping) or row.get("task") not in LAYER2_TASKS for row in rows):
        raise ValueError("semantic_lora.dataset: only three structured semantic tasks are supported")
    train_rows = [row for row in rows if row.get("split") == "train"]
    if not train_rows:
        raise ValueError("semantic_lora.dataset: at least one train sample required")
    exported = export_sft_rows(rows)
    kinds = {row.get("audit", {}).get("layer1_input_kind") for row in train_rows}
    if kinds != {"reviewed_correct"}:
        if not (allow_synthetic_smoke and kinds == {"synthetic_fixture"}):
            raise ValueError("semantic_lora.dataset: reviewed_correct data required; synthetic fixtures need an explicit smoke flag")
    template = getattr(tokenizer, "chat_template", None)
    if (not isinstance(template, str)
            or re.search(r"{%-?\s*generation\s*-?%}", template) is None
            or re.search(r"{%-?\s*endgeneration\s*-?%}", template) is None):
        raise ValueError("semantic_lora.chat_template: assistant generation markers required")
    samples = []
    for item in exported:
        try:
            encoded = tokenizer.apply_chat_template(
                item["messages"], tokenize=True, add_generation_prompt=False,
                return_dict=True, return_assistant_tokens_mask=True, truncation=False)
        except Exception as exc:
            raise ValueError(f"semantic_lora.tokenizer: failed to tokenize sample {item['id']}") from exc
        if not isinstance(encoded, Mapping):
            raise ValueError("semantic_lora.tokenizer: token IDs and assistant mask required")
        ids = encoded.get("input_ids")
        mask = encoded.get("assistant_masks", encoded.get("assistant_tokens_mask"))
        if (not isinstance(ids, list) or not isinstance(mask, list)
                or not ids or len(ids) != len(mask)
                or any(type(value) is not int or value not in (0, 1) for value in mask)):
            raise ValueError("semantic_lora.assistant mask: aligned token IDs and binary mask required")
        assistant_tokens = sum(mask)
        if assistant_tokens == 0:
            raise ValueError("semantic_lora.assistant mask: zero assistant tokens")
        if assistant_tokens == len(ids):
            raise ValueError("semantic_lora.prompt tokens: system and user text must stay outside assistant loss")
        if len(ids) > config["max_length"]:
            raise ValueError(f"semantic_lora.length: sample {item['id']} exceeds max_length without truncation")
        samples.append({"id": item["id"], "task": item["task"], "tokens": len(ids),
                        "assistant_tokens": assistant_tokens,
                        "messages_sha256": canonical_sha256(item["messages"])})
    body = {"schema_version": "sylph-tr.semantic-lora-preflight/1.0",
            "config_sha256": canonical_sha256(config),
            "exported_messages_sha256": canonical_sha256([item["messages"] for item in exported]),
            "chat_template_sha256": canonical_sha256(template),
            "sample_count": len(samples),
            "task_counts": dict(sorted(Counter(item["task"] for item in samples).items())),
            "samples": samples,
            "synthetic_smoke_only": kinds == {"synthetic_fixture"},
            "model_weights_loaded": False, "lora_target_modules_verified": False,
            "training_executed": False, "semantic_fidelity_verified": False}
    return {**body, "preflight_sha256": canonical_sha256(body)}
