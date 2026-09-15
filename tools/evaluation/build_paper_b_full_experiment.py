"""Freeze the 720-workflow Paper-B confirmatory experiment."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.paper_b_experiment import (  # noqa: E402
    build_frozen_experiment,
    write_json,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--source",
        type=Path,
        default=ROOT / "benchmarks" / "effectiveness" / "phase5-full-evaluation-v1.json",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "benchmarks" / "paper-b" / "full-experiment-v4.json",
    )
    parser.add_argument("--repetitions", type=int, default=3)
    args = parser.parse_args()
    source = json.loads(args.source.resolve().read_text(encoding="utf-8"))
    frozen = build_frozen_experiment(source, repetitions=args.repetitions)
    write_json(args.output, frozen)
    print(
        json.dumps(
            {
                "output": str(args.output.resolve()),
                "experiment_sha256": frozen["experiment_sha256"],
                "task_count": frozen["task_count"],
                "method_count": frozen["method_count"],
                "workflow_count": frozen["workflow_count"],
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
