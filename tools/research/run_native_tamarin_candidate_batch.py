#!/usr/bin/env python3
"""Submit a candidate-blind batch of native .spthy files to real Tamarin.

This runner deliberately uses the generic-check endpoint.  It never invokes
the requirement-analysis, Protocol DSL, patch, or generation constraint gates.
Every scheduled source receives a terminal row and its complete returned stage
records are retained.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import time
from typing import Any, Mapping
import urllib.error
import urllib.request


SCHEMA_VERSION = "sylph-tr.native-tamarin-batch/1.0"
TERMINAL_STATES = {"succeeded", "failed", "cancelled", "interrupted"}
ROOT = Path(__file__).resolve().parents[2]


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(
            value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
        ).encode("utf-8")
    ).hexdigest()


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    os.replace(temporary, path)


def http_json(
    base_url: str,
    path: str,
    *,
    payload: Mapping[str, Any] | None = None,
    timeout: int = 300,
) -> dict[str, Any]:
    headers = {"Accept": "application/json"}
    token = os.environ.get("SYLPH_TR_CONSOLE_TOKEN", "").strip()
    if token:
        headers["Authorization"] = f"Bearer {token}"
    method, data = "GET", None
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
            value = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:4000]
        raise RuntimeError(f"HTTP {exc.code} for {path}: {detail}") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"non-object response for {path}")
    return value


def wait_job(base_url: str, job_id: str, *, deadline_seconds: int) -> dict[str, Any]:
    deadline = time.monotonic() + deadline_seconds
    while True:
        current = http_json(base_url, f"/api/runs/{job_id}", timeout=180)
        if current.get("state") in TERMINAL_STATES:
            return current
        if time.monotonic() >= deadline:
            raise TimeoutError(f"generic check {job_id} exceeded deadline")
        time.sleep(1.0)


def stage_projection(job: Mapping[str, Any]) -> list[dict[str, Any]]:
    projected: list[dict[str, Any]] = []
    results = job.get("results")
    if not isinstance(results, list):
        return projected
    for result in results:
        if not isinstance(result, Mapping):
            continue
        stages = result.get("stages")
        if not isinstance(stages, list):
            continue
        for stage in stages:
            if not isinstance(stage, Mapping):
                continue
            projected.append(
                {
                    "name": stage.get("name"),
                    "outcome": stage.get("outcome"),
                    "observed_status": stage.get("observed_status"),
                    "return_code": stage.get("return_code"),
                    "output_truncated": (
                        stage.get("details", {}).get("output_truncated")
                        if isinstance(stage.get("details"), Mapping)
                        else None
                    ),
                }
            )
    return projected


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generation-manifest", type=Path, required=True)
    parser.add_argument("--candidate-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--base-url", default="http://127.0.0.1:8788")
    parser.add_argument("--timeout-seconds", type=int, default=300)
    parser.add_argument("--deadline-seconds", type=int, default=900)
    args = parser.parse_args()

    generation_manifest = json.loads(
        args.generation_manifest.read_text(encoding="utf-8")
    )
    if not isinstance(generation_manifest, Mapping):
        raise ValueError("generation manifest must be an object")
    candidates = generation_manifest.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise ValueError("generation manifest must schedule candidates")
    attestation = generation_manifest.get("candidate_blind_attestation")
    generation_mode = generation_manifest.get("generation_mode")
    controlled_mutation = bool(
        generation_mode == "controlled_native_mutation"
        and isinstance(attestation, Mapping)
        and attestation.get("controlled_mutation") is True
        and attestation.get("generated_candidate_claim") is False
    )
    attested = bool(
        attestation is True
        or (
            isinstance(attestation, Mapping)
            and attestation.get("attested") is True
            and attestation.get("private_oracle_accessed") is False
            and attestation.get("private_contract_accessed") is False
            and attestation.get("contract_content_used") is False
            and attestation.get("protocol_dsl_used") is False
        )
    )
    if not attested and not controlled_mutation:
        raise ValueError("candidate-blind generation or explicit controlled-mutation attestation is required")
    source_design = generation_manifest.get("source_design")
    if not isinstance(source_design, Mapping):
        raise ValueError("public source-design binding is required")
    design_relative = source_design.get("path")
    if not isinstance(design_relative, str):
        raise ValueError("public source-design path is required")
    design_path = (ROOT / design_relative).resolve()
    if ROOT.resolve() not in design_path.parents or not design_path.is_file():
        raise ValueError("public source-design path is invalid")
    if source_design.get("file_sha256") != file_hash(design_path):
        raise ValueError("public source-design hash binding failed")
    public_design = json.loads(design_path.read_text(encoding="utf-8"))
    public_requirements = {
        str(row["case_id"]): str(row["input_packet_sha256"])
        for row in public_design.get("requirements", [])
        if isinstance(row, Mapping)
        and isinstance(row.get("case_id"), str)
        and isinstance(row.get("input_packet_sha256"), str)
    }

    health = http_json(args.base_url, "/api/health", timeout=360)
    checks = health.get("checks") if isinstance(health.get("checks"), Mapping) else {}
    tamarin = checks.get("tamarin") if isinstance(checks.get("tamarin"), Mapping) else {}
    release = health.get("release") if isinstance(health.get("release"), Mapping) else {}
    if health.get("status") != "ok" or tamarin.get("ready") is not True:
        raise ValueError("a ready real Tamarin backend is required")
    if release.get("verified") is not True:
        raise ValueError("a verified backend release is required")

    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    seen_requirements: set[str] = set()
    for index, row in enumerate(candidates, start=1):
        if not isinstance(row, Mapping):
            raise ValueError("candidate manifest row must be an object")
        case_id = row.get("case_id")
        requirement_case_id = row.get("requirement_case_id", case_id)
        generation_status = row.get("generation_status", "succeeded")
        filename = row.get("filename", f"{case_id}.spthy")
        if (
            not isinstance(case_id, str)
            or not case_id
            or case_id in seen
        ):
            raise ValueError("candidate identity is invalid")
        seen.add(case_id)
        seen_requirements.add(str(requirement_case_id))
        if public_requirements.get(requirement_case_id) != row.get(
            "public_requirement_sha256"
        ):
            raise ValueError(f"public requirement hash binding failed: {case_id}")
        if generation_status != "succeeded":
            record = {
                "case_id": case_id,
                "source_sha256": None,
                "state": "generation_failed",
                "return_code": None,
                "pipeline_passed": False,
                "syntax_passed": False,
                "wellformed_passed": False,
                "executability_verified": False,
                "property_verified": False,
                "stages": [],
                "latency_seconds": 0.0,
                "error": row.get("generation_error")
                or f"candidate generation ended with status {generation_status}",
            }
            record["record_sha256"] = canonical_hash(record)
            records.append(record)
            write_json(output / "records.json", records)
            print(
                f"[{index}/{len(candidates)}] {case_id}: retained generation failure",
                flush=True,
            )
            continue
        if (
            not isinstance(filename, str)
            or Path(filename).name != filename
            or not filename.endswith(".spthy")
        ):
            raise ValueError("candidate filename is invalid")
        source_path = (args.candidate_dir / filename).resolve()
        if source_path.parent != args.candidate_dir.resolve() or not source_path.is_file():
            raise ValueError(f"candidate source is missing: {case_id}")
        source_sha256 = file_hash(source_path)
        if row.get("source_sha256") != source_sha256:
            raise ValueError(f"candidate hash binding failed: {case_id}")

        print(f"[{index}/{len(candidates)}] {case_id}", flush=True)
        started = time.monotonic()
        try:
            created = http_json(
                args.base_url,
                "/api/checks",
                payload={
                    "candidate": {
                        "name": filename,
                        "content_base64": base64.b64encode(
                            source_path.read_bytes()
                        ).decode("ascii"),
                    },
                    "timeout_seconds": args.timeout_seconds,
                },
                timeout=300,
            )
            job = wait_job(
                args.base_url,
                str(created["job_id"]),
                deadline_seconds=args.deadline_seconds,
            )
            write_json(output / "jobs" / f"{case_id}.json", job)
            summary = (
                job.get("summary", {}).get("summary", {})
                if isinstance(job.get("summary"), Mapping)
                and isinstance(job.get("summary", {}).get("summary"), Mapping)
                else {}
            )
            record = {
                "case_id": case_id,
                "source_sha256": source_sha256,
                "job_id": job.get("job_id"),
                "state": job.get("state"),
                "return_code": job.get("return_code"),
                "pipeline_passed": summary.get("pipeline_pass_rate") == 1.0,
                "syntax_passed": summary.get("syntax_passed") == 1,
                "wellformed_passed": summary.get("wellformed_passed") == 1,
                "executability_verified": summary.get("reachability_verified") == 1,
                "property_verified": (
                    summary.get("property_total", 0) > 0
                    and summary.get("property_correct")
                    == summary.get("property_total")
                ),
                "stages": stage_projection(job),
                "latency_seconds": round(time.monotonic() - started, 3),
                "error": job.get("error"),
            }
        except Exception as exc:
            record = {
                "case_id": case_id,
                "source_sha256": source_sha256,
                "state": "error",
                "return_code": None,
                "pipeline_passed": False,
                "syntax_passed": False,
                "wellformed_passed": False,
                "executability_verified": False,
                "property_verified": False,
                "stages": [],
                "latency_seconds": round(time.monotonic() - started, 3),
                "error": f"{type(exc).__name__}: {exc}",
            }
        record["record_sha256"] = canonical_hash(record)
        records.append(record)
        write_json(output / "records.json", records)

    if not controlled_mutation and seen_requirements != set(public_requirements):
        raise ValueError("candidate set does not match the public requirement set")
    if controlled_mutation and not seen_requirements.issubset(set(public_requirements)):
        raise ValueError("controlled mutation references an unknown public requirement")

    result = {
        "schema_version": SCHEMA_VERSION,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "generation_model": generation_manifest.get("model"),
        "candidate_blind_attestation": attestation,
        "generation_manifest_sha256": file_hash(args.generation_manifest),
        "generation_path": "native_spthy_to_generic_tamarin_check",
        "bypassed_components": [
            "requirement_analysis_generation_gate",
            "typed_protocol_dsl",
            "patch_schema",
            "static_generation_constraint_routing",
        ],
        "not_bypassed": [
            "tamarin_syntax_and_wellformedness",
            "tamarin_executability",
            "tamarin_property_verification",
            "fail_closed_unknown_handling",
        ],
        "backend": {
            "release": release,
            "tamarin_version": tamarin.get("version"),
            "tamarin_binary_sha256": tamarin.get("binary_sha256"),
        },
        "scheduled": len(records),
        "pipeline_passed": sum(row["pipeline_passed"] for row in records),
        "syntax_passed": sum(row["syntax_passed"] for row in records),
        "wellformed_passed": sum(row["wellformed_passed"] for row in records),
        "executability_verified": sum(
            row["executability_verified"] for row in records
        ),
        "property_verified": sum(row["property_verified"] for row in records),
        "records": records,
    }
    result["result_sha256"] = canonical_hash(result)
    write_json(output / "TAMARIN-SUMMARY.json", result)
    hashes = {
        path.relative_to(output).as_posix(): file_hash(path)
        for path in sorted(output.rglob("*"))
        if path.is_file() and path.name != "ARTIFACT-HASHES.json"
    }
    write_json(output / "ARTIFACT-HASHES.json", hashes)
    print(
        json.dumps(
            {
                "scheduled": result["scheduled"],
                "pipeline_passed": result["pipeline_passed"],
                "result_sha256": result["result_sha256"],
                "output": output.as_posix(),
            },
            ensure_ascii=False,
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
