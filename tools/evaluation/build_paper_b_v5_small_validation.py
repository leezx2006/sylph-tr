"""Build the frozen 30-workflow Codex-Sol validation subset."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.paper_b_experiment import canonical_sha256, write_json  # noqa: E402


SOURCE = ROOT / "benchmarks" / "paper-b" / "full-experiment-v5-codex-sol.json"
OUTPUT = ROOT / "benchmarks" / "paper-b" / "small-validation-v5-codex-sol.json"
TASK_IDS = (
    "p5-test-vpn_secure_channel-01",
    "p5-test-openid4vci_holder_binding-02",
    "p5-test-stateful_access_control-04",
    "p5-test-post_quantum_key_exchange-03",
    "p5-test-business_process_collaboration-03",
)


def main() -> int:
    experiment = json.loads(SOURCE.read_text(encoding="utf-8"))
    tasks_by_id = {str(task["task_id"]): task for task in experiment["tasks"]}
    missing = sorted(set(TASK_IDS) - set(tasks_by_id))
    if missing:
        raise RuntimeError(f"small-validation tasks missing from source: {missing}")
    experiment.update(
        {
            "schema_version": "sylph-tr.paper-b-small-validation/1.0",
            "status": "pilot_validation",
            "runner_protocol_revision": "paper-b-v5-codex-sol-small-30",
            "task_count": len(TASK_IDS),
            "repetitions": 1,
            "seeds": [1],
            "workflow_count": len(TASK_IDS) * len(experiment["methods"]),
            "tasks": [tasks_by_id[task_id] for task_id in TASK_IDS],
            "selection_policy": {
                "kind": "fixed_stratified_validation_subset",
                "declared_before_subset_execution": True,
                "protocol_family_unique": True,
                "normal_task_count": 2,
                "intentional_error_task_count": 3,
                "criteria": [
                    "five distinct protocol families",
                    "normal authentication and compromise scenarios",
                    "fault-property and fault-local scenarios",
                    "diverse frozen expected-failure labels",
                ],
                "task_ids": list(TASK_IDS),
            },
        }
    )
    experiment["runner_protocol_changes"] = [
        *experiment.get("runner_protocol_changes", []),
        "fixed stratified 5-task by 6-method by 1-repetition validation subset",
    ]
    experiment["analysis_policy"] = {
        **experiment["analysis_policy"],
        "inference_status": "pilot only; descriptive comparison, no confirmatory p-values",
        "expansion_gate": (
            "expand only after all six methods execute end-to-end and the online methods "
            "show interpretable acceptance, rejection, and cost evidence"
        ),
    }
    experiment.pop("experiment_sha256", None)
    experiment.pop("generated_at", None)
    experiment["experiment_sha256"] = canonical_sha256(experiment)
    experiment["generated_at"] = datetime.now(timezone.utc).isoformat()
    write_json(OUTPUT, experiment)
    print(
        json.dumps(
            {
                "output": str(OUTPUT),
                "experiment_sha256": experiment["experiment_sha256"],
                "task_count": experiment["task_count"],
                "workflow_count": experiment["workflow_count"],
            },
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
