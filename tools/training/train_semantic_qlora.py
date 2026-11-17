"""Train a source-checked semantic-plan LoRA/QLoRA adapter."""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.training.semantic_runner import run_semantic_training


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True, help="validated source JSONL")
    parser.add_argument("--config", type=Path, required=True, help="pinned semantic LoRA config")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--paper-manifest", type=Path,
                        help="JSON object keyed by training sample ID; required for real data")
    parser.add_argument("--chat-template", type=Path,
                        help="assistant-mask chat template; saved with the adapter")
    parser.add_argument("--mode", choices=["lora", "qlora"], default="qlora")
    parser.add_argument("--max-steps", type=int, help="bounded engineering smoke only")
    parser.add_argument("--allow-synthetic-smoke", action="store_true")
    parser.add_argument("--allow-download", action="store_true")
    parser.add_argument("--use-liger-kernel", action="store_true",
                        help="Qwen2 CUDA fused loss; requires liger-kernel")
    args = parser.parse_args(argv)
    rows = [json.loads(line) for line in args.dataset.read_text(encoding="utf8").splitlines()
            if line.strip()]
    config = json.loads(args.config.read_text(encoding="utf8"))
    paper_manifest = (json.loads(args.paper_manifest.read_text(encoding="utf8"))
                      if args.paper_manifest else None)
    report = run_semantic_training(
        rows, config, args.output_dir, mode=args.mode, max_steps=args.max_steps,
        allow_synthetic_smoke=args.allow_synthetic_smoke,
        allow_download=args.allow_download, chat_template_path=args.chat_template,
        paper_manifest=paper_manifest, use_liger_kernel=args.use_liger_kernel)
    print(json.dumps(report, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
