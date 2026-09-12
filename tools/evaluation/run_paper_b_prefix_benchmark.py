"""Run the deterministic gold-prefix benchmark with local or Lean boundaries."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.paper_b_experiment import (  # noqa: E402
    evaluate_gold_prefix,
    write_json,
)
from sylph_tr.generation.lean_kernel_client import LeanKernelClient  # noqa: E402
from sylph_tr.generation.online_constraint_engine import (  # noqa: E402
    ProofBackedConstraintEngine,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--experiment",
        type=Path,
        default=ROOT / "benchmarks" / "paper-b" / "full-experiment-v4.json",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts" / "paper-b-full" / "prefix-benchmark-v4.json",
    )
    parser.add_argument("--lean", action="store_true")
    parser.add_argument(
        "--lake", type=Path, default=Path(r"D:\Lean4\elan\bin\lake.exe")
    )
    parser.add_argument("--lean-timeout", type=float, default=180.0)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    experiment = json.loads(args.experiment.resolve().read_text(encoding="utf-8"))
    engine = None
    if args.lean:
        kernel = LeanKernelClient.discover(
            formal_root=ROOT / "formal",
            lake_path=str(args.lake.resolve()),
            timeout_seconds=args.lean_timeout,
        )
        engine = ProofBackedConstraintEngine(kernel)
    completed: dict[str, dict] = {}
    if args.resume and args.output.is_file():
        previous = json.loads(args.output.read_text(encoding="utf-8"))
        if previous.get("experiment_sha256") != experiment["experiment_sha256"]:
            raise RuntimeError("resume output belongs to a different experiment")
        completed = {str(row["task_id"]): dict(row) for row in previous.get("results", [])}

    def snapshot() -> dict:
        rows = list(completed.values())
        return {
            "schema_version": "sylph-tr.paper-b-prefix-results/1.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "experiment_sha256": experiment["experiment_sha256"],
            "mode": "lean" if args.lean else "local",
            "task_count": len(experiment["tasks"]),
            "completed_tasks": len(rows),
            "passed": sum(bool(row["passed"]) for row in rows),
            "failed": sum(not bool(row["passed"]) for row in rows),
            "prefix_count": sum(int(row["prefix_count"]) for row in rows),
            "schema_covered_prefixes": sum(int(row["schema_covered_prefixes"]) for row in rows),
            "false_rejection_rate": (
                sum(not bool(row["passed"]) for row in rows) / len(rows) if rows else None
            ),
            "lean_checks": sum(int(row["lean_checks"]) for row in rows),
            "results": rows,
        }

    for index, task in enumerate(experiment["tasks"], 1):
        task_id = str(task["task_id"])
        if task_id in completed:
            continue
        result = evaluate_gold_prefix(task, engine=engine)
        completed[task_id] = result.to_data()
        write_json(args.output, snapshot())
        print(
            json.dumps(
                {
                    "progress": f"{index}/{len(experiment['tasks'])}",
                    "task_id": task_id,
                    "passed": result.passed,
                    "lean_checks": result.lean_checks,
                },
                ensure_ascii=False,
            ),
            flush=True,
        )
    payload = snapshot()
    print(json.dumps({key: payload[key] for key in ("mode", "task_count", "passed", "failed", "prefix_count", "false_rejection_rate", "lean_checks")}, ensure_ascii=False))
    return 0 if payload["completed_tasks"] == payload["task_count"] and payload["failed"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
