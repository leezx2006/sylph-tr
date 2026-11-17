"""Check full semantic QLoRA data and paper provenance without loading model weights."""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.training.semantic_runner import prepare_semantic_examples, validate_paper_manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--paper-manifest", type=Path)
    parser.add_argument("--chat-template", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--allow-synthetic-smoke", action="store_true")
    parser.add_argument("--allow-download", action="store_true")
    args = parser.parse_args(argv)
    if args.output.exists():
        parser.error("output already exists")
    from transformers import AutoTokenizer

    rows = [json.loads(line) for line in args.dataset.read_text(encoding="utf8").splitlines()
            if line.strip()]
    config = json.loads(args.config.read_text(encoding="utf8"))
    manifest = json.loads(args.paper_manifest.read_text(encoding="utf8")) if args.paper_manifest else None
    tokenizer = AutoTokenizer.from_pretrained(
        config["tokenizer"]["id"], revision=config["tokenizer"]["revision"],
        trust_remote_code=False, local_files_only=not args.allow_download)
    tokenizer.chat_template = args.chat_template.read_text(encoding="utf8")
    receipt, _ = prepare_semantic_examples(
        rows, config, tokenizer, allow_synthetic_smoke=args.allow_synthetic_smoke)
    paper = validate_paper_manifest(
        rows, manifest, synthetic_smoke_only=receipt["synthetic_smoke_only"])
    report = {**receipt, "paper_provenance": paper}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf8")
    print(json.dumps({"sample_count": report["sample_count"],
                      "preflight_sha256": report["preflight_sha256"],
                      "paper_count": paper["paper_count"],
                      "training_executed": False}, ensure_ascii=False))


if __name__ == "__main__":
    main()
