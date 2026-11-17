"""Reload a semantic-plan adapter and score held-out generated candidates."""

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.training.semantic_runner import evaluate_semantic_adapter


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dataset", type=Path, required=True)
    parser.add_argument("--run-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--max-new-tokens", type=int, default=1024)
    parser.add_argument("--allow-train-smoke", action="store_true",
                        help="only for the synthetic local smoke")
    parser.add_argument("--allow-download", action="store_true")
    args = parser.parse_args(argv)
    rows = [json.loads(line) for line in args.dataset.read_text(encoding="utf8").splitlines()
            if line.strip()]
    report = evaluate_semantic_adapter(
        rows, args.run_dir, args.output, max_new_tokens=args.max_new_tokens,
        allow_train_smoke=args.allow_train_smoke, allow_download=args.allow_download)
    print(json.dumps({"sample_count": report["sample_count"],
                      "json_valid_count": report["json_valid_count"],
                      "mechanical_valid_count": report["mechanical_valid_count"],
                      "strict_success_count": report["strict_success_count"]},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
