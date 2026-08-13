#!/usr/bin/env python3
"""Validate security-property fixture pairs through the real Tamarin VM API."""

from __future__ import annotations

import argparse
import base64
import json
import subprocess
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_LIBRARY = ROOT / "knowledge_base" / "security_property_templates"


def _http_json(
    base_url: str,
    path: str,
    *,
    payload: dict[str, Any] | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    headers = {"Accept": "application/json"}
    data = None
    method = "GET"
    if payload is not None:
        method = "POST"
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers.update(
            {
                "Content-Type": "application/json",
                "X-Sylph-TR-Client": "benchmark-console",
            }
        )
    request = urllib.request.Request(
        base_url.rstrip("/") + path,
        data=data,
        headers=headers,
        method=method,
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} for {path}: {detail[:2000]}") from exc


def _run_check(base_url: str, name: str, model: str, timeout_seconds: int) -> dict[str, Any]:
    job = _http_json(
        base_url,
        "/api/checks",
        payload={
            "candidate": {
                "name": name,
                "content_base64": base64.b64encode(model.encode("utf-8")).decode("ascii"),
            },
            "timeout_seconds": timeout_seconds,
        },
    )
    deadline = time.monotonic() + timeout_seconds * 4 + 120
    while job["state"] not in {"succeeded", "failed"}:
        if time.monotonic() > deadline:
            raise TimeoutError(f"generic check {job['job_id']} did not finish")
        time.sleep(0.5)
        job = _http_json(base_url, f"/api/runs/{job['job_id']}", timeout=30)
    return job


def _observed(job: dict[str, Any], lemma_name: str) -> tuple[str, dict[str, Any] | None]:
    for stage in job.get("results", [{}])[0].get("stages", []):
        for obligation in stage.get("details", {}).get("obligations", []):
            if obligation.get("lemma") == lemma_name:
                return str(obligation.get("observed", "unknown")), obligation
    return "not_found", None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8788")
    parser.add_argument("--library", type=Path, default=DEFAULT_LIBRARY)
    parser.add_argument("--timeout-seconds", type=int, default=120)
    args = parser.parse_args()
    library = args.library.resolve()
    health = _http_json(args.base_url, "/api/health", timeout=20)
    tamarin = health["checks"]["tamarin"]
    if not tamarin.get("ok"):
        raise RuntimeError(f"Tamarin is unavailable: {tamarin}")

    templates = [
        json.loads(line)
        for line in (library / "templates.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    raw_root = library / "validation_raw"
    raw_root.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    for index, template in enumerate(templates, start=1):
        print(f"[{index}/{len(templates)}] {template['template_id']}", flush=True)
        fixture_results: dict[str, Any] = {}
        toolchain: dict[str, Any] | None = None
        for polarity in ("positive", "negative"):
            fixture = template["fixtures"][polarity]
            path = library / fixture["path"]
            job = _run_check(
                args.base_url,
                path.name,
                path.read_text(encoding="utf-8"),
                args.timeout_seconds,
            )
            observed, obligation = _observed(job, fixture["lemma_name"])
            stage0 = job.get("results", [{}])[0].get("stages", [{}])[0]
            syntax_ok = bool(stage0.get("details", {}).get("syntax_ok"))
            wellformed_ok = bool(stage0.get("details", {}).get("wellformed_ok"))
            matched = observed == fixture["expected"] and syntax_ok and wellformed_ok
            fixture_results[polarity] = {
                "path": fixture["path"],
                "lemma_name": fixture["lemma_name"],
                "expected": fixture["expected"],
                "observed": observed,
                "syntax_ok": syntax_ok,
                "wellformed_ok": wellformed_ok,
                "matched": matched,
                "job_id": job.get("job_id"),
                "obligation": obligation,
            }
            raw_dir = raw_root / template["template_id"]
            raw_dir.mkdir(parents=True, exist_ok=True)
            (raw_dir / f"{polarity}.json").write_text(
                json.dumps(job, ensure_ascii=False, indent=2), encoding="utf-8"
            )
            if job.get("summary"):
                metadata = job["summary"]["metadata"]
                toolchain = metadata.get("toolchain") or {
                    "tamarin_version_full": tamarin.get("version", "unknown"),
                    "tamarin_binary": metadata.get("tamarin_binary"),
                    "tamarin_binary_sha256": None,
                    "maude_version": None,
                }
            print(
                f"  {polarity}: expected={fixture['expected']} observed={observed} "
                f"syntax={syntax_ok} wellformed={wellformed_ok}",
                flush=True,
            )
        record = {
            "schema_version": "1.0",
            "template_id": template["template_id"],
            "validated_at": datetime.now(timezone.utc).isoformat(),
            "pair_passed": all(item["matched"] for item in fixture_results.values()),
            "fixtures": fixture_results,
            "tamarin_version": toolchain["tamarin_version_full"].splitlines()[0] if toolchain else tamarin.get("version"),
            "tamarin_binary_sha256": toolchain.get("tamarin_binary_sha256") if toolchain else None,
            "maude_version": toolchain.get("maude_version") if toolchain else None,
        }
        records.append(record)
        (library / "validation_results.jsonl").write_text(
            "".join(json.dumps(item, ensure_ascii=False) + "\n" for item in records),
            encoding="utf-8",
        )

    subprocess.run(
        [
            sys.executable,
            str(ROOT / "tools" / "rag" / "build_security_property_templates.py"),
            "--output",
            str(library),
        ],
        cwd=ROOT,
        check=True,
    )
    passed = sum(record["pair_passed"] for record in records)
    print(f"verified_pairs={passed}/{len(records)}")
    return 0 if passed == len(records) else 2


if __name__ == "__main__":
    raise SystemExit(main())
