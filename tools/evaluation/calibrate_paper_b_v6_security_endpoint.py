"""Re-evaluate one structurally successful V5 source with the V6 proof endpoint."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.paper_b_experiment import write_json  # noqa: E402
from sylph_tr.benchmark.paper_b_security_endpoint import (  # noqa: E402
    evaluate_paper_b_security_endpoint,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--experiment",
        type=Path,
        default=ROOT / "benchmarks" / "paper-b" / "small-validation-v6-security-proof.json",
    )
    parser.add_argument("--task-id", default="p5-test-vpn_secure_channel-01")
    parser.add_argument(
        "--source",
        type=Path,
        default=(
            ROOT
            / "artifacts"
            / "paper-b-full"
            / "v5-codex-sol"
            / "small-validation-30"
            / "sources"
            / "p5-test-vpn_secure_channel-01--posthoc_action_sequence--s1.spthy"
        ),
    )
    parser.add_argument(
        "--tamarin",
        type=Path,
        default=ROOT / "tools" / "environment" / "tamarin-wsl.cmd",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "artifacts" / "paper-b-v6-security-calibration",
    )
    args = parser.parse_args()
    experiment = json.loads(args.experiment.resolve().read_text(encoding="utf-8"))
    task = next(row for row in experiment["tasks"] if row["task_id"] == args.task_id)
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    result = evaluate_paper_b_security_endpoint(
        args.source.resolve().read_text(encoding="utf-8"),
        task,
        output_path=output / "proof-source.spthy",
        tamarin=str(args.tamarin.resolve()),
        timeout_seconds=120,
    )
    write_json(output / "result.json", result)
    print(
        json.dumps(
            {
                "status": result["status"],
                "executability_proved": result["executability_proved"],
                "security_goal_proved": result["security_goal_proved"],
                "primary_endpoint_passed": result["primary_endpoint_passed"],
                "proofs": [
                    {
                        "lemma": row["lemma"],
                        "status": row["status"],
                        "steps": row["steps"],
                    }
                    for row in result["proofs"]
                ],
                "result": str(output / "result.json"),
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
