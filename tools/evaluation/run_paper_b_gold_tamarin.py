"""Run real Tamarin syntax/wellformedness checks over all frozen gold states."""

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
    materialize_gold_state,
    write_json,
)
from sylph_tr.generation.tamarin_sealer import run_tamarin_checkpoint  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--experiment",
        type=Path,
        default=ROOT / "benchmarks" / "paper-b" / "full-experiment-v4.json",
    )
    parser.add_argument(
        "--tamarin",
        type=Path,
        default=ROOT / "tools" / "environment" / "tamarin-wsl.cmd",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "artifacts" / "paper-b-full" / "gold-tamarin-v4.json",
    )
    parser.add_argument("--timeout", type=float, default=120.0)
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    experiment = json.loads(args.experiment.resolve().read_text(encoding="utf-8"))
    completed: dict[str, dict] = {}
    if args.resume and args.output.is_file():
        previous = json.loads(args.output.read_text(encoding="utf-8"))
        if previous.get("experiment_sha256") != experiment["experiment_sha256"]:
            raise RuntimeError("resume output belongs to a different experiment")
        completed = {str(row["task_id"]): dict(row) for row in previous.get("results", [])}

    def snapshot() -> dict:
        rows = list(completed.values())
        return {
            "schema_version": "sylph-tr.paper-b-gold-tamarin/1.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "experiment_sha256": experiment["experiment_sha256"],
            "scope": "canonical renderer syntax and wellformedness only",
            "security_goal_proved": False,
            "task_count": len(experiment["tasks"]),
            "completed_tasks": len(rows),
            "passed": sum(bool(row["accepted"]) for row in rows),
            "failed": sum(not bool(row["accepted"]) for row in rows),
            "results": rows,
        }

    for index, task in enumerate(experiment["tasks"], 1):
        task_id = str(task["task_id"])
        if task_id in completed:
            continue
        state = materialize_gold_state(task)
        rendered, evidence, report = run_tamarin_checkpoint(
            state,
            tamarin=str(args.tamarin.resolve()),
            timeout_seconds=args.timeout,
        )
        row = {
            "task_id": task_id,
            "protocol_family": task["protocol_family"],
            "state_sha256": state.state_sha256,
            "source_sha256": rendered.source_sha256,
            "accepted": evidence.accepted,
            "status": evidence.status,
            "syntax_ok": evidence.syntax_ok,
            "wellformed_ok": evidence.wellformed_ok,
            "return_code": evidence.return_code,
            "tamarin_version": evidence.tamarin_version,
            "duration_seconds": report["duration_seconds"],
            "evidence_sha256": evidence.to_data()["evidence_sha256"],
            "security_goal_proved": False,
        }
        completed[task_id] = row
        write_json(args.output, snapshot())
        print(
            json.dumps(
                {
                    "progress": f"{index}/{len(experiment['tasks'])}",
                    "task_id": task_id,
                    "accepted": evidence.accepted,
                    "status": evidence.status,
                },
                ensure_ascii=False,
            ),
            flush=True,
        )
    payload = snapshot()
    print(json.dumps({key: payload[key] for key in ("task_count", "completed_tasks", "passed", "failed", "security_goal_proved")}, ensure_ascii=False))
    return 0 if payload["completed_tasks"] == payload["task_count"] and payload["failed"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
