#!/usr/bin/env python3
"""Run Phase-2 acceptance layers and persist command-level evidence."""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
VECTOR_PYTHON = ROOT / ".venv-vector/Scripts/python.exe"


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def main() -> int:
    commands = [
        ("new_unit_and_governance_negative", [sys.executable, "-m", "unittest", "-v", "tests.unit.test_rag_governance", "tests.unit.test_model_level_rag"]),
        ("all_existing_rag_and_integration", [str(VECTOR_PYTHON), "tools/testing/run_test_group.py", "vector"]),
        ("backend_api_regression", [sys.executable, "tools/testing/run_test_group.py", "api"]),
        ("backend_core_regression", [sys.executable, "tools/testing/run_test_group.py", "core"]),
        ("vector_integrity", [str(VECTOR_PYTHON), "tools/rag/validate_vector_store.py", "--root", "knowledge_base/vector_store"]),
        ("independent_retrieval_benchmark", [sys.executable, "tools/rag/evaluate_model_retrieval.py"]),
        ("git_diff_check", ["git", "diff", "--check"]),
    ]
    results = []
    for name, command in commands:
        started = time.perf_counter()
        environment = os.environ.copy()
        if command[0] == str(VECTOR_PYTHON):
            environment["SYLPH_TR_VECTOR_MODEL_CACHE"] = str(ROOT / ".cache/fastembed")
        completed = subprocess.run(
            command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=environment,
        )
        results.append({
            "name": name,
            "command": command,
            "return_code": completed.returncode,
            "duration_seconds": round(time.perf_counter() - started, 3),
            "stdout_sha256": digest(completed.stdout),
            "stderr_sha256": digest(completed.stderr),
            "stdout_tail": "\n".join(completed.stdout.decode("utf-8", errors="replace").splitlines()[-25:]),
            "stderr_tail": "\n".join(completed.stderr.decode("utf-8", errors="replace").splitlines()[-25:]),
        })
        print(f"{name}: rc={completed.returncode} seconds={results[-1]['duration_seconds']}", flush=True)
    payload = {
        "schema_version": "1.0",
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "commands": len(results),
            "passed": sum(row["return_code"] == 0 for row in results),
            "failed": sum(row["return_code"] != 0 for row in results),
        },
        "results": results,
    }
    payload["content_sha256"] = digest(json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    destination = ROOT / "artifacts/phase2-test-results.json"
    destination.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"artifact": str(destination), "summary": payload["summary"], "content_sha256": payload["content_sha256"]}, indent=2))
    return 0 if payload["summary"]["failed"] == 0 else 2


if __name__ == "__main__":
    raise SystemExit(main())
