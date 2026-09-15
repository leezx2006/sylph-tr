"""Smoke-test a running VM API without model calls or remote shell access."""

from __future__ import annotations

import argparse
import base64
import json
import os
import time
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen


def request(base: str, path: str, *, payload: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {"Accept": "application/json"}
    console_token = os.environ.get("SYLPH_TR_CONSOLE_TOKEN", "").strip()
    if console_token:
        headers["Authorization"] = f"Bearer {console_token}"
    if data is not None:
        headers.update({"Content-Type": "application/json", "X-Sylph-TR-Client": "benchmark-console"})
    try:
        with urlopen(Request(base.rstrip("/") + path, data=data, headers=headers, method="POST" if data else "GET"), timeout=60) as response:
            return response.status, json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--repository-root", default=".")
    parser.add_argument("--restored-run-id")
    args = parser.parse_args()
    failures: list[str] = []
    health_status, health = request(args.base_url, "/api/health")
    if health_status != 200 or not health.get("checks", {}).get("tamarin", {}).get("ready") or not health.get("checks", {}).get("rag", {}).get("ready"):
        failures.append("health readiness failed")
    status, rag = request(args.base_url, "/api/rag/retrieve", payload={"query": "Tamarin executable trace", "obligation_ids": ["O_proof"], "max_total_hits": 3})
    if status != 200 or not rag.get("hits"):
        failures.append("RAG query failed")
    smoke = Path(args.repository_root).resolve() / "benchmarks" / "sylph_tr_legacy" / "cases" / "smoke_executable" / "reference.spthy"
    status, job = request(args.base_url, "/api/checks", payload={"candidate": {"name": "smoke.spthy", "content_base64": base64.b64encode(smoke.read_bytes()).decode("ascii")}, "timeout_seconds": 60})
    if status != 202:
        failures.append("generic check was not accepted")
    else:
        run_id = job["job_id"]
        for _ in range(120):
            _status, job = request(args.base_url, f"/api/runs/{run_id}")
            if job.get("state") not in {"queued", "running"}:
                break
            time.sleep(1)
        if job.get("state") != "succeeded":
            failures.append(f"generic check ended as {job.get('state')}")
        print(json.dumps({"run_id": run_id, "state": job.get("state"), "summary": job.get("summary")}, ensure_ascii=False))
    if args.restored_run_id:
        status, restored = request(args.base_url, f"/api/runs/{args.restored_run_id}")
        if status != 200 or restored.get("job_id") != args.restored_run_id:
            failures.append("restored run id is not queryable")
    print(json.dumps({"ok": not failures, "failures": failures, "health_status": health_status}, ensure_ascii=False))
    return 0 if not failures else 1


if __name__ == "__main__":
    raise SystemExit(main())
