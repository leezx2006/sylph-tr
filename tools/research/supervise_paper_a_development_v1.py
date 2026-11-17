#!/usr/bin/env python3
"""Wait for Paper B to release Codex, then run Paper A development generation."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[2]


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--paper-b-status", type=Path, required=True)
    parser.add_argument("--python", type=Path, required=True)
    parser.add_argument("--cli-path", type=Path, required=True)
    parser.add_argument("--tamarin", type=Path, required=True)
    parser.add_argument("--tamarin-executable-sha256", required=True)
    parser.add_argument("--poll-seconds", type=int, default=30)
    args = parser.parse_args()
    output = ROOT / "artifacts/research/paper-a-codex-native-development-v1"
    status_path = output / "SUPERVISOR-STATUS.json"
    log_path = output / "SUPERVISOR.log"
    output.mkdir(parents=True, exist_ok=True)

    def status(state: str, **extra: Any) -> None:
        write_json(status_path, {
            "schema_version": "sylph-tr.paper-a-development-supervisor/1.0",
            "updated_at": utc_now(),
            "pid": os.getpid(),
            "state": state,
            "paper_b_status_path": str(args.paper_b_status.resolve()),
            **extra,
        })

    status("waiting_for_paper_b")
    while True:
        try:
            paper_b = json.loads(args.paper_b_status.read_text(encoding="utf-8"))
        except Exception as exc:
            status("waiting_for_paper_b_status", error=f"{type(exc).__name__}: {exc}")
            time.sleep(max(5, args.poll_seconds))
            continue
        remaining = int(paper_b.get("remaining_records", -1))
        paper_b_state = str(paper_b.get("status", "unknown"))
        if remaining == 0 and paper_b_state in {"completed", "succeeded", "complete"}:
            break
        if paper_b_state in {"failed", "error", "blocked"}:
            status("blocked_by_paper_b_failure", paper_b_state=paper_b_state, remaining_records=remaining)
            return 2
        status("waiting_for_paper_b", paper_b_state=paper_b_state, remaining_records=remaining)
        time.sleep(max(5, args.poll_seconds))

    status("paper_b_released_cooldown")
    time.sleep(60)
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(ROOT / "src")
    generation_command = [
        str(args.python),
        str(ROOT / "tools/research/run_codex_native_development_v1.py"),
        "--cli-path", str(args.cli_path),
        "--output", str(output),
    ]
    tamarin_output = output / "tamarin-validation"
    tamarin_command = [
        str(args.python),
        str(ROOT / "tools/research/run_direct_tamarin_development_v1.py"),
        "--generation-manifest", str(output / "generation-manifest.json"),
        "--candidate-dir", str(output / "candidates"),
        "--output", str(tamarin_output),
        "--tamarin", str(args.tamarin),
        "--tamarin-executable-sha256", args.tamarin_executable_sha256,
        "--workers", "2",
    ]
    with log_path.open("a", encoding="utf-8") as log:
        status("running_generation", command=generation_command)
        generation = subprocess.run(generation_command, cwd=ROOT, env=environment, stdout=log, stderr=subprocess.STDOUT, check=False)
        if generation.returncode != 0:
            status("generation_runner_failed", return_code=generation.returncode)
            return generation.returncode
        status("running_tamarin", command=tamarin_command)
        tamarin = subprocess.run(tamarin_command, cwd=ROOT, env=environment, stdout=log, stderr=subprocess.STDOUT, check=False)
        if tamarin.returncode != 0:
            status("tamarin_runner_failed", return_code=tamarin.returncode)
            return tamarin.returncode
    status("completed_generation_and_tamarin", generation_return_code=0, tamarin_return_code=0)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
