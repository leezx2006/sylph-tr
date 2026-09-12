"""Persistently resume the remaining Paper-B V6 cells with bounded concurrency."""

from __future__ import annotations

from collections import deque
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
EXPERIMENT = ROOT / "benchmarks" / "paper-b" / "full-experiment-v6-security-proof.json"
PARTS = ROOT / "artifacts" / "paper-b-full" / "v6-security-proof" / "full-720-parts"
STATE = ROOT / "artifacts" / "paper-b-full" / "v6-security-proof" / "resume-supervisor"
ANALYSIS = ROOT / "artifacts" / "paper-b-full" / "v6-security-proof" / "full-720-analysis"
RUNNER = ROOT / "tools" / "evaluation" / "run_paper_b_full_experiment.py"
ANALYZER = ROOT / "tools" / "evaluation" / "analyze_paper_b_results.py"
EXPECTED_EXPERIMENT_SHA256 = "7f821fff7803c1dd3036b1d157eb92724ef64c3ab797f4e46eb7777bb8c835d9"
MAX_CONCURRENCY = 2
MAX_RESTARTS = 20


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def record_count(output_dir: Path) -> int:
    return len(list((output_dir / "records").glob("*.json")))


def atomic_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    os.replace(temporary, path)


def runner_command(job: dict[str, Any]) -> list[str]:
    command = [
        sys.executable,
        str(RUNNER),
        "--experiment",
        str(EXPERIMENT),
        "--output-dir",
        str(job["output_dir"]),
        "--provider",
        "codex_app_cli",
        "--codex-model",
        "gpt-5.6-sol",
        "--codex-reasoning-effort",
        "low",
        "--methods",
        *job["methods"],
    ]
    if job.get("task_ids"):
        command.extend(["--task-ids", *job["task_ids"]])
    return command


def public_job(job: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": job["name"],
        "output_dir": str(job["output_dir"]),
        "methods": list(job["methods"]),
        "task_count": len(job.get("task_ids") or []),
        "expected_records": job["expected_records"],
        "observed_records": record_count(job["output_dir"]),
        "restarts": job["restarts"],
    }


def main() -> int:
    experiment = json.loads(EXPERIMENT.read_text(encoding="utf-8"))
    if experiment.get("experiment_sha256") != EXPECTED_EXPERIMENT_SHA256:
        raise RuntimeError("refusing to resume: V6 experiment hash changed")
    if int(experiment.get("workflow_count", 0)) != 720:
        raise RuntimeError("refusing to resume: expected 720 frozen workflows")

    task_ids = [str(row["task_id"]) for row in experiment["tasks"]]
    remaining_tasks = task_ids[1:]
    jobs = [
        {
            "name": "proof",
            "output_dir": PARTS / "proof",
            "methods": ["online_proof_backed", "online_proof_backed_retry"],
            "task_ids": task_ids,
            "expected_records": 240,
            "restarts": 0,
        },
        {
            "name": "offline-a",
            "output_dir": PARTS / "offline-a",
            "methods": ["raw_text", "static_action_schema"],
            "task_ids": remaining_tasks[::2],
            "expected_records": 120,
            "restarts": 0,
        },
        {
            "name": "offline-b",
            "output_dir": PARTS / "offline-b",
            "methods": ["raw_text", "static_action_schema"],
            "task_ids": remaining_tasks[1::2],
            "expected_records": 114,
            "restarts": 0,
        },
        {
            "name": "semantic",
            "output_dir": PARTS / "semantic",
            "methods": ["posthoc_action_sequence", "online_local"],
            "task_ids": task_ids,
            "expected_records": 240,
            "restarts": 0,
        },
    ]
    STATE.mkdir(parents=True, exist_ok=True)
    environment = dict(os.environ)
    source_path = str(ROOT / "src")
    environment["PYTHONPATH"] = source_path + os.pathsep + environment.get("PYTHONPATH", "")

    pending = deque(job for job in jobs if record_count(job["output_dir"]) < job["expected_records"])
    active: dict[str, dict[str, Any]] = {}
    completed = [job for job in jobs if job not in pending]

    def write_status(status: str, *, error: str | None = None) -> None:
        all_records = sum(record_count(path) for path in PARTS.iterdir() if path.is_dir())
        atomic_json(
            STATE / "status.json",
            {
                "schema_version": "sylph-tr.paper-b-v6-resume-supervisor/1.0",
                "status": status,
                "updated_at": utc_now(),
                "supervisor_pid": os.getpid(),
                "experiment_sha256": EXPECTED_EXPERIMENT_SHA256,
                "expected_total_records": 720,
                "observed_total_records": all_records,
                "remaining_records": 720 - all_records,
                "max_concurrency": MAX_CONCURRENCY,
                "active": [
                    {**public_job(row["job"]), "pid": row["process"].pid}
                    for row in active.values()
                ],
                "pending": [public_job(job) for job in pending],
                "completed": [public_job(job) for job in completed],
                "error": error,
            },
        )

    write_status("starting")
    while pending or active:
        while pending and len(active) < MAX_CONCURRENCY:
            job = pending.popleft()
            log_root = STATE / job["name"]
            log_root.mkdir(parents=True, exist_ok=True)
            stdout_handle = (log_root / "stdout.log").open("ab")
            stderr_handle = (log_root / "stderr.log").open("ab")
            creationflags = 0
            if os.name == "nt":
                creationflags = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
            process = subprocess.Popen(
                runner_command(job),
                cwd=ROOT,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=stdout_handle,
                stderr=stderr_handle,
                creationflags=creationflags,
            )
            active[job["name"]] = {
                "job": job,
                "process": process,
                "stdout": stdout_handle,
                "stderr": stderr_handle,
            }
            write_status("running")

        time.sleep(5)
        for name, row in list(active.items()):
            process: subprocess.Popen[bytes] = row["process"]
            return_code = process.poll()
            if return_code is None:
                continue
            row["stdout"].close()
            row["stderr"].close()
            job = row["job"]
            del active[name]
            observed = record_count(job["output_dir"])
            if observed >= job["expected_records"]:
                completed.append(job)
            else:
                job["restarts"] += 1
                if job["restarts"] > MAX_RESTARTS:
                    message = (
                        f"{name} remained incomplete after {MAX_RESTARTS} restarts "
                        f"({observed}/{job['expected_records']}, rc={return_code})"
                    )
                    write_status("failed", error=message)
                    raise RuntimeError(message)
                pending.append(job)
            write_status("running")
        if active:
            write_status("running")

    write_status("analyzing")
    analysis_log = (STATE / "analysis-stdout.log").open("ab")
    analysis_error = (STATE / "analysis-stderr.log").open("ab")
    try:
        completed_analysis = subprocess.run(
            [
                sys.executable,
                str(ANALYZER),
                "--experiment",
                str(EXPERIMENT),
                "--parts-root",
                str(PARTS),
                "--output-dir",
                str(ANALYSIS),
            ],
            cwd=ROOT,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=analysis_log,
            stderr=analysis_error,
            check=False,
        )
    finally:
        analysis_log.close()
        analysis_error.close()
    if completed_analysis.returncode != 0:
        message = f"analysis failed with return code {completed_analysis.returncode}"
        write_status("analysis_failed", error=message)
        raise RuntimeError(message)
    write_status("complete")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
