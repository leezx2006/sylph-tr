#!/usr/bin/env python3
"""Submit one saved candidate to the production generic-check endpoint.

This is deliberately independent of the generation workflow: it replays the
exact candidate bytes through the VM-backed Tamarin job runner and records the
public job evidence without touching credentials or benchmark oracles.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


def request_json(url: str, *, body: dict | None = None) -> dict:
    data = None if body is None else json.dumps(body).encode("utf-8")
    request = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json"} if data is not None else {},
        method="POST" if data is not None else "GET",
    )
    # Local production endpoints must not be routed through a host HTTP proxy;
    # in particular, Windows NO_PROXY commonly omits the IPv6 loopback address.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=180) as response:
        return json.load(response)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("candidate", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--base-url", default="http://localhost:3000/api/sylph")
    parser.add_argument("--timeout-seconds", type=int, default=120)
    parser.add_argument("--wall-timeout-seconds", type=int, default=600)
    args = parser.parse_args()

    content = args.candidate.read_bytes()
    health_before = request_json(f"{args.base_url.rstrip('/')}/api/health")
    started = request_json(
        f"{args.base_url.rstrip('/')}/api/checks",
        body={
            "candidate": {
                "name": args.candidate.name,
                "content_base64": base64.b64encode(content).decode("ascii"),
            },
            "timeout_seconds": args.timeout_seconds,
        },
    )
    job_id = str(started["job_id"])
    deadline = time.monotonic() + args.wall_timeout_seconds
    job = started
    while job.get("state") in {"queued", "running", "cancelling"}:
        if time.monotonic() >= deadline:
            raise TimeoutError(f"generic check {job_id} exceeded wall timeout")
        time.sleep(1)
        job = request_json(f"{args.base_url.rstrip('/')}/api/runs/{job_id}")
    health_after = request_json(f"{args.base_url.rstrip('/')}/api/health")

    evidence = {
        "schema_version": "1.0",
        "recorded_at": datetime.now(timezone.utc).isoformat(),
        "purpose": "independent_real_tamarin_replay_of_saved_generation_candidate",
        "candidate_path": args.candidate.as_posix(),
        "candidate_sha256": hashlib.sha256(content).hexdigest(),
        "candidate_bytes": len(content),
        "endpoint": "/api/checks",
        "runtime_before": {
            "build_id": health_before.get("release", {}).get("build_id"),
            "release_verified": health_before.get("release", {}).get("verified"),
            "manifest_sha256": health_before.get("release", {}).get("manifest_sha256"),
            "tamarin_version": health_before.get("checks", {}).get("tamarin", {}).get("version"),
            "tamarin_binary_sha256": health_before.get("checks", {}).get("tamarin", {}).get("binary_sha256"),
        },
        "runtime_after": {
            "build_id": health_after.get("release", {}).get("build_id"),
            "release_verified": health_after.get("release", {}).get("verified"),
            "manifest_sha256": health_after.get("release", {}).get("manifest_sha256"),
            "tamarin_version": health_after.get("checks", {}).get("tamarin", {}).get("version"),
            "tamarin_binary_sha256": health_after.get("checks", {}).get("tamarin", {}).get("binary_sha256"),
        },
        "job": job,
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    encoded = (json.dumps(evidence, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    args.output.write_bytes(encoded)
    print(json.dumps({
        "job_id": job_id,
        "state": job.get("state"),
        "candidate_sha256": evidence["candidate_sha256"],
        "evidence_sha256": hashlib.sha256(encoded).hexdigest(),
        "output": str(args.output),
    }, ensure_ascii=False))
    return 0 if job.get("state") == "succeeded" else 1


if __name__ == "__main__":
    raise SystemExit(main())
