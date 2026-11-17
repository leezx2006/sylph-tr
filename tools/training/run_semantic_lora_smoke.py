"""Run a real one-step LoRA lifecycle on synthetic structured tasks."""

import argparse
import importlib.util
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.training.semantic_runner import build_tiny_smoke_assets, run_semantic_training


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.output_dir.exists() and any(args.output_dir.iterdir()):
        parser.error("output directory must be empty")
    example_path = ROOT / "examples/layer1-structured-handoff/build_examples.py"
    spec = importlib.util.spec_from_file_location("layer1_synthetic_examples", example_path)
    example_module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(example_module)
    rows = example_module.build_samples()
    config = build_tiny_smoke_assets(rows, args.output_dir / "assets")
    report = run_semantic_training(
        rows, config, args.output_dir / "run", mode="lora", max_steps=1,
        allow_synthetic_smoke=True)
    print(json.dumps({"output_dir": str(args.output_dir.resolve()), "report": report},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
