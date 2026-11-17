"""Check structured SFT data and the pinned tokenizer before any LoRA run."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.training.pipeline import validate_dataset
from sylph_tr.training.semantic_lora import (
    preflight_semantic_lora, validate_semantic_lora_config,
)


def _load_tokenizer(config, *, local_files_only=True):
    try:
        from transformers import AutoTokenizer
    except ImportError as exc:
        raise RuntimeError("semantic LoRA preflight requires the optional transformers package") from exc
    return AutoTokenizer.from_pretrained(
        config["tokenizer"]["id"], revision=config["tokenizer"]["revision"],
        trust_remote_code=False, local_files_only=local_files_only)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True, help="validated source rows in JSONL")
    parser.add_argument("--config", type=Path, required=True, help="pinned semantic LoRA configuration")
    parser.add_argument("--output", type=Path, required=True, help="new preflight receipt path")
    parser.add_argument("--allow-synthetic-smoke", action="store_true",
                        help="admit synthetic fixtures for a pipeline smoke test only")
    parser.add_argument("--allow-download", action="store_true",
                        help="allow fetching the pinned tokenizer revision")
    args = parser.parse_args(argv)
    if args.output.exists():
        parser.error("output already exists; inspect the old receipt before a new preflight")
    config = validate_semantic_lora_config(json.loads(args.config.read_text(encoding="utf8")))
    rows = [json.loads(line) for line in args.dataset.read_text(encoding="utf8").splitlines()
            if line.strip()]
    validation = validate_dataset(rows)
    if not validation["passed"]:
        raise ValueError(f"semantic_lora.dataset: source validation failed: {validation['violations'][:5]}")
    tokenizer = _load_tokenizer(config, local_files_only=not args.allow_download)
    report = preflight_semantic_lora(
        rows, config, tokenizer, allow_synthetic_smoke=args.allow_synthetic_smoke)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf8")
    print(json.dumps({"preflight_sha256": report["preflight_sha256"],
                      "sample_count": report["sample_count"],
                      "training_executed": False}, ensure_ascii=False))


if __name__ == "__main__":
    main()
