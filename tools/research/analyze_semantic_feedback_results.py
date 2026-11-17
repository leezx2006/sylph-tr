"""Validate and analyze a completed paired semantic-feedback experiment."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from sylph_tr.adequacy.research import analyze_semantic_feedback_results


def _write_json(path: Path, payload: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(
        json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    os.replace(temporary, path)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--public-design", type=Path, required=True)
    parser.add_argument("--results", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--bootstrap-samples", type=int, default=10_000)
    parser.add_argument("--bootstrap-seed", type=int, default=20260821)
    args = parser.parse_args()
    public = json.loads(args.public_design.read_text(encoding="utf-8"))
    results = json.loads(args.results.read_text(encoding="utf-8"))
    analysis = analyze_semantic_feedback_results(
        public,
        results,
        bootstrap_samples=args.bootstrap_samples,
        bootstrap_seed=args.bootstrap_seed,
    )
    _write_json(args.output, analysis)
    print(json.dumps(analysis, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
