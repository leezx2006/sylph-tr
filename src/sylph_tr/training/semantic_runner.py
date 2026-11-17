"""Prepare checked semantic-plan conversations for causal-LM adapter training."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from functools import partial
import gc
import hashlib
from importlib.metadata import version
import json
from pathlib import Path
import re

from sylph_tr.training.pipeline import export_sft_rows
from sylph_tr.training.pipeline import build_manifest, validate_dataset
from sylph_tr.training.semantic_lora import preflight_semantic_lora
from sylph_tr.training.semantic_lora import validate_semantic_lora_config


TOP_VENUES = frozenset({
    "CRYPTO", "EUROCRYPT", "ASIACRYPT", "IEEE S&P",
    "USENIX Security", "ACM CCS", "NDSS", "IEEE CSF",
})


def prepare_semantic_examples(
    rows: Sequence[Mapping], config: Mapping, tokenizer, *,
    allow_synthetic_smoke: bool = False,
) -> tuple[dict, list[dict[str, list[int]]]]:
    """Return a preflight receipt and complete, assistant-masked token sequences."""
    receipt = preflight_semantic_lora(
        rows, config, tokenizer, allow_synthetic_smoke=allow_synthetic_smoke)
    exported = export_sft_rows(rows)
    examples = []
    for row, checked in zip(exported, receipt["samples"], strict=True):
        encoded = tokenizer.apply_chat_template(
            row["messages"], tokenize=True, add_generation_prompt=False,
            return_dict=True, return_assistant_tokens_mask=True, truncation=False)
        ids = encoded["input_ids"]
        mask = encoded.get("assistant_masks", encoded.get("assistant_tokens_mask"))
        if (len(ids) != checked["tokens"] or len(mask) != len(ids)
                or sum(mask) != checked["assistant_tokens"]):
            raise ValueError("semantic_lora.tokenizer: tokenization changed after preflight")
        examples.append({
            "input_ids": ids,
            "attention_mask": [1] * len(ids),
            "labels": [token if selected else -100 for token, selected in zip(ids, mask)],
        })
    return receipt, examples


def collate_semantic_examples(features: Sequence[Mapping], *, pad_token_id: int):
    """Right-pad a batch while keeping prompt and padding out of the loss."""
    import torch

    width = max(len(item["input_ids"]) for item in features)
    return {
        "input_ids": torch.tensor([
            item["input_ids"] + [pad_token_id] * (width - len(item["input_ids"]))
            for item in features], dtype=torch.long),
        "attention_mask": torch.tensor([
            item["attention_mask"] + [0] * (width - len(item["attention_mask"]))
            for item in features], dtype=torch.long),
        "labels": torch.tensor([
            item["labels"] + [-100] * (width - len(item["labels"]))
            for item in features], dtype=torch.long),
    }


def validate_target_modules(module_names: Sequence[str], targets: Sequence[str]) -> dict[str, int]:
    """Fail if PEFT would silently skip any configured projection family."""
    counts = {target: sum(name == target or name.endswith("." + target)
                          for name in module_names) for target in targets}
    missing = [target for target, count in counts.items() if count == 0]
    if missing:
        raise ValueError(f"semantic_lora.target_modules: absent in base model: {', '.join(missing)}")
    return counts


def validate_paper_manifest(
    rows: Sequence[Mapping], paper_manifest: Mapping | None, *,
    synthetic_smoke_only: bool,
) -> dict:
    """Require traceable conference-paper evidence for every real train label."""
    if synthetic_smoke_only:
        return {"paper_count": 0, "status": "synthetic_smoke_exempt"}
    if not isinstance(paper_manifest, Mapping):
        raise ValueError("semantic_lora.paper manifest: required for real training")
    urls = set()
    for row in rows:
        if row.get("split") != "train":
            continue
        item = paper_manifest.get(row["id"])
        if not isinstance(item, Mapping):
            raise ValueError(f"semantic_lora.paper manifest: missing {row['id']}")
        if (not isinstance(item.get("venue"), str) or not item["venue"].strip()
                or type(item.get("year")) is not int or not 2013 <= item["year"] <= 2100
                or not isinstance(item.get("title"), str) or not item["title"].strip()
                or not isinstance(item.get("publication_url"), str)
                or not item["publication_url"].startswith("https://")
                or not isinstance(item.get("pdf_sha256"), str)
                or re.fullmatch(r"[0-9a-f]{64}", item["pdf_sha256"]) is None
                or item.get("label_basis") not in {
                    "published_tamarin_artifact", "independently_reviewed_annotation"}):
            raise ValueError(f"semantic_lora.paper manifest: invalid paper identity for {row['id']}")
        if item["venue"] not in TOP_VENUES:
            raise ValueError(f"semantic_lora.paper manifest: unsupported venue for {row['id']}")
        if (item["label_basis"] == "published_tamarin_artifact"
                and (not isinstance(item.get("artifact_url"), str)
                     or not item["artifact_url"].startswith("https://"))):
            raise ValueError(f"semantic_lora.paper manifest: artifact_url required for {row['id']}")
        evidence = item.get("evidence")
        if (not isinstance(evidence, list) or not evidence
                or any(not isinstance(e, Mapping) or type(e.get("page")) is not int
                       or e["page"] < 1 or not isinstance(e.get("quote"), str)
                       or not e["quote"].strip() for e in evidence)):
            raise ValueError(f"semantic_lora.paper manifest: located evidence required for {row['id']}")
        urls.add(item["publication_url"])
    return {"paper_count": len(urls), "status": "paper_metadata_present_not_fidelity_certificate"}


def build_split_lock(rows: Sequence[Mapping]) -> dict[str, list[str]]:
    """Record train-side identities without retaining source or target text."""
    train = [row for row in rows if row.get("split") == "train"]
    return {
        "protocol_family": sorted({row["protocol_family"] for row in train}),
        "source_sha256": sorted({row["source"]["sha256"] for row in train}),
        "source_group": sorted({row["lineage"]["source_group"] for row in train}),
        "structure_group": sorted({row["lineage"]["structure_group"] for row in train}),
        "parent_ids": sorted({parent for row in train for parent in row["lineage"]["parent_ids"]}),
    }


def reject_split_overlap(rows: Sequence[Mapping], split_lock: Mapping) -> None:
    """Keep evaluation protocol families and derivative groups out of train."""
    for row in rows:
        identities = {
            "protocol_family": [row["protocol_family"]],
            "source_sha256": [row["source"]["sha256"]],
            "source_group": [row["lineage"]["source_group"]],
            "structure_group": [row["lineage"]["structure_group"]],
            "parent_ids": row["lineage"]["parent_ids"],
        }
        for key, values in identities.items():
            if set(values) & set(split_lock[key]):
                raise ValueError(f"semantic_lora.eval: {key} overlaps train for {row['id']}")


def score_generated_candidate(row: Mapping, generated_text: str) -> dict:
    """Apply public contract and host mechanics; never self-certify fidelity."""
    from sylph_tr.generation.json_schema import validate_json_schema
    from sylph_tr.training.layer2 import validate_layer2_sample

    result = {"json_valid": False, "contract_valid": False,
              "mechanical_valid": False, "independent_fidelity_passed": False,
              "tamarin_proved": False}
    try:
        candidate = json.loads(generated_text)
    except json.JSONDecodeError as exc:
        return {**result, "diagnostic": f"json: {exc.msg}"}
    result["json_valid"] = True
    schema_report = validate_json_schema(candidate, row["input"]["operation_contract"])
    if not schema_report["passed"]:
        return {**result, "diagnostic": "operation_contract: invalid output"}
    result["contract_valid"] = True
    try:
        validate_layer2_sample({**row, "output": candidate})
    except (ValueError, TypeError, KeyError) as exc:
        return {**result, "diagnostic": f"host_check: {exc}"}
    return {**result, "mechanical_valid": True}


def fit_lora_model(
    model, examples: Sequence[Mapping], *, pad_token_id: int,
    lora: Mapping, training: Mapping, output_dir: Path, max_steps: int | None = None,
    use_liger_kernel: bool = False,
) -> dict:
    """Optimize and save a real PEFT adapter; model loading is the caller's job."""
    import torch
    from peft import LoraConfig, TaskType, get_peft_model
    from transformers import TrainingArguments
    from sylph_tr.training.experiment_records import ExperimentRecorder, make_recording_trainer

    if not examples:
        raise ValueError("semantic_lora.train: no checked training examples")
    if max_steps is not None and max_steps < 1:
        raise ValueError("semantic_lora.train: max_steps must be positive")
    if use_liger_kernel and (not torch.cuda.is_available()
                             or model.config.model_type != "qwen2"):
        raise ValueError("semantic_lora.liger: fused loss currently requires CUDA and Qwen2")
    targets = validate_target_modules(
        [name for name, _ in model.named_modules()], lora["target_modules"])
    model.config.use_cache = False
    adapted = get_peft_model(model, LoraConfig(
        task_type=TaskType.CAUSAL_LM, r=lora["r"], lora_alpha=lora["alpha"],
        lora_dropout=lora["dropout"], target_modules=lora["target_modules"]))
    trainable = {name: parameter for name, parameter in adapted.named_parameters()
                 if parameter.requires_grad}
    if not trainable:
        raise ValueError("semantic_lora.train: adapter has no trainable parameters")
    initial = {name: parameter.detach().float().cpu().clone()
               for name, parameter in trainable.items()}

    class _Dataset(torch.utils.data.Dataset):
        def __len__(self):
            return len(examples)

        def __getitem__(self, index):
            return dict(examples[index])

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    args = TrainingArguments(
        output_dir=str(output_dir / "trainer"),
        per_device_train_batch_size=training["batch_size"],
        gradient_accumulation_steps=training["gradient_accumulation"],
        num_train_epochs=training["epochs"], max_steps=max_steps or -1,
        learning_rate=training["learning_rate"], seed=training["seed"],
        save_strategy="steps", save_steps=50, save_total_limit=2,
        logging_strategy="steps", logging_steps=1, report_to="none",
        remove_unused_columns=False, dataloader_num_workers=0,
        dataloader_pin_memory=False, disable_tqdm=True,
        optim="adamw_torch",
        bf16=bool(torch.cuda.is_available() and torch.cuda.is_bf16_supported()),
        use_liger_kernel=use_liger_kernel,
        liger_kernel_config=({"rope": False, "rms_norm": False, "swiglu": False,
                              "cross_entropy": False, "fused_linear_cross_entropy": True}
                             if use_liger_kernel else None),
    )
    recorder = ExperimentRecorder(output_dir / "experiment-records")
    trainer = make_recording_trainer(torch)(
        model=adapted, args=args, train_dataset=_Dataset(),
        experiment_recorder=recorder,
        data_collator=partial(collate_semantic_examples, pad_token_id=pad_token_id))
    if (use_liger_kernel
            and not adapted.get_base_model().forward.__module__.startswith("liger_kernel")):
        raise RuntimeError("semantic_lora.liger: fused loss patch was not activated")
    try:
        result = trainer.train()
        squared_delta = sum(float(torch.sum(
            (parameter.detach().float().cpu() - initial[name]) ** 2))
            for name, parameter in trainable.items())
        if squared_delta <= 0:
            raise RuntimeError("semantic_lora.train: optimizer did not update adapter weights")
        adapter_dir = output_dir / "adapter"
        adapted.save_pretrained(adapter_dir, safe_serialization=True)
        trainer.save_state()
        experiment_records = recorder.complete(trainer.state.global_step)
    except BaseException as exc:
        recorder.fail(exc)
        raise
    return {
        "optimizer_steps": trainer.state.global_step,
        "training_loss": result.training_loss,
        "trainable_parameters": sum(parameter.numel() for parameter in trainable.values()),
        "adapter_parameter_delta_l2": squared_delta ** 0.5,
        "mixed_precision": "bf16" if args.bf16 else "none",
        "fused_linear_cross_entropy": use_liger_kernel,
        "liger_kernel_version": version("liger-kernel") if use_liger_kernel else None,
        "target_module_counts": targets,
        "adapter_dir": str(adapter_dir),
        "experiment_records": experiment_records,
    }


SMOKE_CHAT_TEMPLATE = (
    "{% for message in messages %}"
    "{{ '<|im_start|>' + message['role'] + '\\n' }}"
    "{% if message['role'] == 'assistant' %}"
    "{% generation %}{{ message['content'] + '<|im_end|>' }}{% endgeneration %}"
    "{% else %}{{ message['content'] + '<|im_end|>' }}{% endif %}"
    "{{ '\\n' }}"
    "{% endfor %}"
    "{% if add_generation_prompt %}{{ '<|im_start|>assistant\\n' }}{% endif %}"
)


def build_tiny_smoke_assets(rows: Sequence[Mapping], output_dir: Path) -> dict:
    """Create a random tiny local LM to exercise the same PEFT training path."""
    from tokenizers import Tokenizer, models, pre_tokenizers, trainers
    from transformers import GPT2Config, GPT2LMHeadModel, PreTrainedTokenizerFast

    output_dir = Path(output_dir)
    if output_dir.exists() and any(output_dir.iterdir()):
        raise ValueError("semantic_lora.smoke: output directory must be empty")
    output_dir.mkdir(parents=True, exist_ok=True)
    exported = export_sft_rows(rows)
    core = Tokenizer(models.BPE(unk_token="[UNK]"))
    core.pre_tokenizer = pre_tokenizers.WhitespaceSplit()
    core.train_from_iterator(
        (message["content"] for row in exported for message in row["messages"]),
        trainers.BpeTrainer(vocab_size=4096, min_frequency=1,
                            special_tokens=["[UNK]", "<|im_start|>", "<|im_end|>", "<|pad|>"]))
    tokenizer = PreTrainedTokenizerFast(
        tokenizer_object=core, unk_token="[UNK]", eos_token="<|im_end|>",
        pad_token="<|pad|>", additional_special_tokens=["<|im_start|>"])
    tokenizer.chat_template = SMOKE_CHAT_TEMPLATE
    lengths = [len(tokenizer.apply_chat_template(
        row["messages"], tokenize=True, add_generation_prompt=False)) for row in exported]
    max_length = max(lengths) + 16
    model_dir = output_dir / "base_model"
    tokenizer_dir = output_dir / "tokenizer"
    GPT2LMHeadModel(GPT2Config(
        vocab_size=len(tokenizer), n_positions=max_length + 64,
        n_ctx=max_length + 64, n_embd=32, n_layer=1, n_head=2,
        bos_token_id=tokenizer.convert_tokens_to_ids("<|im_start|>"),
        eos_token_id=tokenizer.eos_token_id)).save_pretrained(model_dir, safe_serialization=True)
    tokenizer.save_pretrained(tokenizer_dir)
    config = {
        "schema_version": "sylph-tr.semantic-lora-config/1.0",
        "base_model": {"id": str(model_dir.resolve()),
                       "revision": hashlib.sha1((model_dir / "config.json").read_bytes()).hexdigest()},
        "tokenizer": {"id": str(tokenizer_dir.resolve()),
                      "revision": hashlib.sha1((tokenizer_dir / "tokenizer.json").read_bytes()).hexdigest()},
        "max_length": max_length, "assistant_only_loss": True, "packing": False,
        "lora": {"r": 2, "alpha": 4, "dropout": 0.0, "target_modules": ["c_attn"]},
        "training": {"epochs": 1, "learning_rate": 0.01, "batch_size": 1,
                     "gradient_accumulation": 1, "seed": 17},
    }
    (output_dir / "smoke-config.json").write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    (output_dir / "smoke-dataset.jsonl").write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows), encoding="utf8")
    return config


def run_semantic_training(
    rows: Sequence[Mapping], config: Mapping, output_dir: Path, *,
    mode: str = "qlora", max_steps: int | None = None,
    allow_synthetic_smoke: bool = False, allow_download: bool = False,
    chat_template_path: Path | None = None,
    paper_manifest: Mapping | None = None,
    use_liger_kernel: bool = False,
) -> dict:
    """Run the checked data -> PEFT optimizer -> adapter reload lifecycle."""
    import torch
    from peft import PeftModel, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig

    config = validate_semantic_lora_config(config)
    if mode not in {"lora", "qlora"}:
        raise ValueError("semantic_lora.mode: expected lora or qlora")
    if mode == "qlora" and not torch.cuda.is_available():
        raise RuntimeError("semantic_lora.qlora: CUDA GPU is required")
    output_dir = Path(output_dir)
    if output_dir.exists() and any(output_dir.iterdir()):
        raise ValueError("semantic_lora.output: output directory must be empty")
    tokenizer = AutoTokenizer.from_pretrained(
        config["tokenizer"]["id"], revision=config["tokenizer"]["revision"],
        local_files_only=not allow_download, trust_remote_code=False)
    if chat_template_path is not None:
        tokenizer.chat_template = Path(chat_template_path).read_text(encoding="utf8")
    if tokenizer.pad_token_id is None:
        tokenizer.pad_token = tokenizer.eos_token
    receipt, examples = prepare_semantic_examples(
        rows, config, tokenizer, allow_synthetic_smoke=allow_synthetic_smoke)
    paper_gate = validate_paper_manifest(
        rows, paper_manifest, synthetic_smoke_only=receipt["synthetic_smoke_only"])
    validation = validate_dataset(rows)
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "preflight.json").write_text(
        json.dumps(receipt, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    (output_dir / "dataset-manifest.json").write_text(
        json.dumps(build_manifest(rows, validation), ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    (output_dir / "split-lock.json").write_text(
        json.dumps(build_split_lock(rows), ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    (output_dir / "training-config.json").write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    tokenizer.save_pretrained(output_dir / "tokenizer")

    quantization = None
    if mode == "qlora":
        quantization = BitsAndBytesConfig(
            load_in_4bit=True, bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=(torch.bfloat16 if torch.cuda.is_bf16_supported()
                                    else torch.float16))

    def load_base():
        kwargs = {"revision": config["base_model"]["revision"],
                  "local_files_only": not allow_download, "trust_remote_code": False}
        if quantization is not None:
            kwargs.update(quantization_config=quantization,
                          device_map={"": torch.cuda.current_device()})
        return AutoModelForCausalLM.from_pretrained(config["base_model"]["id"], **kwargs)

    base = load_base()
    if mode == "qlora":
        base = prepare_model_for_kbit_training(base)
    training_report = fit_lora_model(
        base, examples, pad_token_id=tokenizer.pad_token_id,
        lora=config["lora"], training=config["training"],
        output_dir=output_dir, max_steps=max_steps, use_liger_kernel=use_liger_kernel)
    del base
    gc.collect()
    if torch.cuda.is_available():
        torch.cuda.empty_cache()
    reloaded_base = load_base()
    adapter = PeftModel.from_pretrained(
        reloaded_base, output_dir / "adapter", is_trainable=False)
    adapter.eval()
    short_probe = tokenizer.apply_chat_template(
        [{"role": "user", "content": "{}"}], tokenize=True,
        add_generation_prompt=True, return_tensors="pt")
    short_probe = short_probe.to(next(adapter.parameters()).device)
    with torch.no_grad():
        generated = adapter.generate(
            short_probe, max_new_tokens=2, do_sample=False,
            pad_token_id=tokenizer.pad_token_id)
    reload_passed = generated.shape[-1] > short_probe.shape[-1]
    report = {
        "schema_version": "sylph-tr.semantic-lora-run/1.0",
        "mode": mode, "base_model": config["base_model"],
        "tokenizer": config["tokenizer"],
        "software_versions": {
            "torch": torch.__version__,
            "transformers": version("transformers"),
            "peft": version("peft"),
            "accelerate": version("accelerate"),
            "bitsandbytes": version("bitsandbytes") if mode == "qlora" else None,
        },
        "compute_device": (torch.cuda.get_device_name() if torch.cuda.is_available()
                           else "cpu"),
        "preflight_sha256": receipt["preflight_sha256"],
        "synthetic_smoke_only": receipt["synthetic_smoke_only"],
        "paper_provenance": paper_gate,
        "training": training_report,
        "adapter_reload_inference_passed": bool(reload_passed),
        "independent_fidelity_evaluated": False,
        "tamarin_evaluated": False,
    }
    (output_dir / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    return report


def evaluate_semantic_adapter(
    rows: Sequence[Mapping], run_dir: Path, output_path: Path, *,
    max_new_tokens: int = 1024, allow_train_smoke: bool = False,
    allow_download: bool = False,
) -> dict:
    """Generate on held-out packets and report host checks without fidelity claims."""
    import torch
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig
    from sylph_tr.requirements.layer2_input import layer2_instructions

    if max_new_tokens < 1:
        raise ValueError("semantic_lora.eval: max_new_tokens must be positive")
    run_dir = Path(run_dir)
    run_report = json.loads((run_dir / "report.json").read_text(encoding="utf8"))
    config = validate_semantic_lora_config(json.loads(
        (run_dir / "training-config.json").read_text(encoding="utf8")))
    lock = json.loads((run_dir / "split-lock.json").read_text(encoding="utf8"))
    validation = validate_dataset(rows)
    if not validation["passed"]:
        raise ValueError(f"semantic_lora.eval: invalid dataset: {validation['violations'][:5]}")
    if allow_train_smoke:
        if not run_report["synthetic_smoke_only"] or any(
                row["audit"]["layer1_input_kind"] != "synthetic_fixture" for row in rows):
            raise ValueError("semantic_lora.eval: train reuse is for synthetic smoke only")
    else:
        if any(row["split"] not in {"dev", "test", "ood"} for row in rows):
            raise ValueError("semantic_lora.eval: held-out split required")
        reject_split_overlap(rows, lock)
    tokenizer = AutoTokenizer.from_pretrained(run_dir / "tokenizer", local_files_only=True)
    quantization = None
    if run_report["mode"] == "qlora":
        if not torch.cuda.is_available():
            raise RuntimeError("semantic_lora.eval: CUDA GPU required for QLoRA adapter")
        quantization = BitsAndBytesConfig(
            load_in_4bit=True, bnb_4bit_quant_type="nf4",
            bnb_4bit_use_double_quant=True,
            bnb_4bit_compute_dtype=(torch.bfloat16 if torch.cuda.is_bf16_supported()
                                    else torch.float16))
    kwargs = {"revision": config["base_model"]["revision"],
              "local_files_only": not allow_download, "trust_remote_code": False}
    if quantization is not None:
        kwargs.update(quantization_config=quantization,
                      device_map={"": torch.cuda.current_device()})
    base = AutoModelForCausalLM.from_pretrained(config["base_model"]["id"], **kwargs)
    model = PeftModel.from_pretrained(base, run_dir / "adapter", is_trainable=False)
    model.eval()
    results = []
    for row in rows:
        packet = row["input"]
        messages = [
            {"role": "system", "content": layer2_instructions(packet)},
            {"role": "user", "content": json.dumps(
                packet, ensure_ascii=False, sort_keys=True, separators=(",", ":"))},
        ]
        prompt = tokenizer.apply_chat_template(
            messages, tokenize=True, add_generation_prompt=True, return_tensors="pt")
        if prompt.shape[-1] + max_new_tokens > config["max_length"]:
            raise ValueError(f"semantic_lora.eval: {row['id']} exceeds context budget")
        prompt = prompt.to(next(model.parameters()).device)
        with torch.no_grad():
            tokens = model.generate(
                prompt, max_new_tokens=max_new_tokens, do_sample=False,
                pad_token_id=tokenizer.pad_token_id)
        generated_text = tokenizer.decode(tokens[0, prompt.shape[-1]:],
                                          skip_special_tokens=True)
        result = score_generated_candidate(row, generated_text)
        results.append({"id": row["id"], "task": row["task"], "split": row["split"],
                        "generated_text": generated_text, **result})
    report = {
        "schema_version": "sylph-tr.semantic-lora-eval/1.0",
        "sample_count": len(results),
        "json_valid_count": sum(item["json_valid"] for item in results),
        "mechanical_valid_count": sum(item["mechanical_valid"] for item in results),
        "strict_success_count": 0,
        "independent_fidelity_evaluated": False,
        "tamarin_evaluated": False,
        "synthetic_train_smoke": allow_train_smoke,
        "results": results,
    }
    output_path = Path(output_path)
    if output_path.exists():
        raise ValueError("semantic_lora.eval: output already exists")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf8")
    return report
