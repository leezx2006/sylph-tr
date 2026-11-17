#!/usr/bin/env python3
"""Run every Paper-A development generation result through real Tamarin."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import time
from typing import Any, Mapping


ROOT = Path(__file__).resolve().parents[2]
SUMMARY_RE = re.compile(
    r"(?m)^\s*([A-Za-z][A-Za-z0-9_]*)\s+\((exists-trace|all-traces)\):\s+([A-Za-z_-]+)\b"
)


def canonical_hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def file_hash(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def kill_tree(process: subprocess.Popen[str]) -> None:
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        process.kill()


def run(command: list[str], *, cwd: Path, timeout: float) -> dict[str, Any]:
    started = time.perf_counter()
    flags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    process = subprocess.Popen(
        command,
        cwd=cwd,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        creationflags=flags,
    )
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        timed_out = True
        kill_tree(process)
        stdout, stderr = process.communicate()
    combined = stdout + "\n" + stderr
    summaries = [
        {
            "lemma": match.group(1),
            "trace_quantifier": match.group(2),
            "status": match.group(3).lower(),
        }
        for match in SUMMARY_RE.finditer(combined)
    ]
    return {
        "outcome": "timeout" if timed_out else ("pass" if process.returncode == 0 else "fail"),
        "return_code": process.returncode,
        "timed_out": timed_out,
        "duration_seconds": round(time.perf_counter() - started, 6),
        "command": command,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
        "lemma_summaries": summaries,
    }


def save_transcript(output: Path, case_id: str, stage: str, result: Mapping[str, Any]) -> dict[str, Any]:
    relative = Path("transcripts") / case_id / f"{stage}.txt.gz"
    target = output / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    payload = (
        "COMMAND\n"
        + json.dumps(result["command"], ensure_ascii=False)
        + "\n\nSTDOUT\n"
        + str(result["stdout"])
        + "\n\nSTDERR\n"
        + str(result["stderr"])
    ).encode("utf-8")
    with target.open("wb") as raw:
        with gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as handle:
            handle.write(payload)
    return {
        "path": relative.as_posix(),
        "uncompressed_bytes": len(payload),
        "uncompressed_sha256": hashlib.sha256(payload).hexdigest(),
        "gzip_sha256": file_hash(target),
    }


def public_stage(output: Path, case_id: str, stage: str, result: dict[str, Any]) -> dict[str, Any]:
    transcript = save_transcript(output, case_id, stage, result)
    return {key: value for key, value in result.items() if key not in {"stdout", "stderr"}} | {
        "transcript": transcript
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--generation-manifest", type=Path, required=True)
    parser.add_argument("--candidate-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--tamarin", type=Path, required=True)
    parser.add_argument("--tamarin-executable-sha256", required=True)
    parser.add_argument("--workers", type=int, default=2)
    parser.add_argument("--parse-timeout", type=float, default=60.0)
    parser.add_argument("--wellformed-timeout", type=float, default=120.0)
    parser.add_argument("--proof-timeout", type=float, default=300.0)
    parser.add_argument("--bound", type=int, default=8)
    args = parser.parse_args()

    if not re.fullmatch(r"[0-9a-f]{64}", args.tamarin_executable_sha256):
        raise ValueError("the actual Linux Tamarin executable SHA-256 is required")
    manifest_path = args.generation_manifest.resolve()
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    candidates = manifest.get("candidates") if isinstance(manifest, Mapping) else None
    scheduled = int(manifest.get("scheduled", len(candidates) if isinstance(candidates, list) else -1))
    if not isinstance(candidates, list) or len(candidates) != scheduled:
        raise ValueError("generation manifest must retain every scheduled candidate")
    attestation = manifest.get("candidate_blind_attestation")
    if not isinstance(attestation, Mapping) or attestation.get("attested") is not True:
        raise ValueError("candidate-blind generation attestation is required")
    if any(attestation.get(key) is not False for key in (
        "private_oracle_accessed", "private_contract_accessed", "contract_content_used", "protocol_dsl_used"
    )):
        raise ValueError("candidate generation is not independent")
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    candidate_dir = args.candidate_dir.resolve()
    tamarin = args.tamarin.resolve()
    version_result = run([str(tamarin), "--version"], cwd=ROOT, timeout=30)
    if version_result["outcome"] != "pass":
        raise RuntimeError("real Tamarin version check failed")
    version_text = version_result["stdout"] + "\n" + version_result["stderr"]
    version_match = re.search(r"tamarin-prover\s+([^,\r\n]+)|Tamarin version\s+([^\r\n]+)", version_text)
    version = next((group for group in version_match.groups() if group), "unknown") if version_match else "unknown"
    write_json(output / "TAMARIN-RUNTIME.json", {
        "adapter_path": str(tamarin),
        "adapter_sha256": file_hash(tamarin),
        "linux_executable_sha256": args.tamarin_executable_sha256,
        "version": version,
        "version_stdout_sha256": version_result["stdout_sha256"],
        "version_stderr_sha256": version_result["stderr_sha256"],
    })

    def execute(row: Mapping[str, Any]) -> dict[str, Any]:
        case_id = str(row["case_id"])
        generation_status = row.get("generation_status", "succeeded")
        if generation_status != "succeeded":
            result = {
                "case_id": case_id,
                "family": row.get("family"),
                "generation_status": generation_status,
                "state": "generation_failed",
                "source_sha256": None,
                "parse_passed": False,
                "wellformed_passed": False,
                "executability_verified": False,
                "property_verified": False,
                "pipeline_passed": False,
                "stages": {},
                "error": row.get("generation_error"),
            }
            result["record_sha256"] = canonical_hash(result)
            return result
        filename = row.get("filename")
        if filename is None and isinstance(row.get("source_path"), str):
            filename = Path(str(row["source_path"])).name
        if not isinstance(filename, str) or Path(filename).name != filename:
            raise ValueError(f"invalid filename for {case_id}")
        source_path = (candidate_dir / filename).resolve()
        if source_path.parent != candidate_dir or not source_path.is_file() or file_hash(source_path) != row.get("source_sha256"):
            raise ValueError(f"candidate source binding failed for {case_id}")
        parse = run([str(tamarin), str(source_path), "--parse-only"], cwd=ROOT, timeout=args.parse_timeout)
        stages: dict[str, Any] = {"parse": public_stage(output, case_id, "parse", parse)}
        if parse["outcome"] == "pass":
            wellformed = run(
                [str(tamarin), str(source_path), "--quit-on-warning", "--precompute-only", f"--bound={args.bound}"],
                cwd=ROOT,
                timeout=args.wellformed_timeout,
            )
            stages["wellformed"] = public_stage(output, case_id, "wellformed", wellformed)
        else:
            wellformed = {"outcome": "not_run"}
            stages["wellformed"] = wellformed
        if wellformed.get("outcome") == "pass":
            proof = run(
                [str(tamarin), str(source_path), "--quit-on-warning", "--prove", f"--bound={args.bound}"],
                cwd=ROOT,
                timeout=args.proof_timeout,
            )
            stages["proof"] = public_stage(output, case_id, "proof", proof)
        else:
            proof = {"outcome": "not_run", "lemma_summaries": []}
            stages["proof"] = proof
        summaries = list(proof.get("lemma_summaries", []))
        exists = [row for row in summaries if row["trace_quantifier"] == "exists-trace"]
        properties = [row for row in summaries if row["trace_quantifier"] == "all-traces"]
        executability = bool(exists) and all(row["status"] == "verified" for row in exists)
        property_verified = bool(properties) and all(row["status"] == "verified" for row in properties)
        result = {
            "case_id": case_id,
            "family": row.get("family"),
            "generation_status": "succeeded",
            "state": "completed",
            "source_sha256": row["source_sha256"],
            "parse_passed": parse["outcome"] == "pass",
            "wellformed_passed": wellformed.get("outcome") == "pass",
            "executability_verified": executability,
            "property_verified": property_verified,
            "pipeline_passed": (
                parse["outcome"] == "pass"
                and wellformed.get("outcome") == "pass"
                and proof.get("outcome") == "pass"
                and executability
                and property_verified
            ),
            "lemma_summaries": summaries,
            "stages": stages,
            "error": None,
        }
        result["record_sha256"] = canonical_hash(result)
        return result

    records: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        futures = {pool.submit(execute, row): row for row in candidates}
        for future in as_completed(futures):
            row = futures[future]
            try:
                records.append(future.result())
            except Exception as exc:
                failed = {
                    "case_id": row.get("case_id"),
                    "family": row.get("family"),
                    "generation_status": row.get("generation_status", "succeeded"),
                    "state": "runner_error",
                    "source_sha256": row.get("source_sha256"),
                    "parse_passed": False,
                    "wellformed_passed": False,
                    "executability_verified": False,
                    "property_verified": False,
                    "pipeline_passed": False,
                    "stages": {},
                    "error": f"{type(exc).__name__}: {exc}",
                }
                failed["record_sha256"] = canonical_hash(failed)
                records.append(failed)
            records.sort(key=lambda item: item["case_id"])
            write_json(output / "records.json", records)
    summary = {
        "schema_version": "sylph-tr.direct-tamarin-development/1.0",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "scope": "development_only_not_confirmatory",
        "generation_manifest_sha256": file_hash(manifest_path),
        "scheduled": len(candidates),
        "generation_succeeded": sum(row.get("generation_status") == "succeeded" for row in records),
        "generation_failed": sum(row.get("generation_status") != "succeeded" for row in records),
        "parse_passed": sum(row["parse_passed"] for row in records),
        "wellformed_passed": sum(row["wellformed_passed"] for row in records),
        "executability_verified": sum(row["executability_verified"] for row in records),
        "property_verified": sum(row["property_verified"] for row in records),
        "pipeline_passed": sum(row["pipeline_passed"] for row in records),
        "backend": {
            "tamarin_version": version,
            "linux_executable_sha256": args.tamarin_executable_sha256,
            "bound": args.bound,
        },
        "records": records,
    }
    summary["result_sha256"] = canonical_hash(summary)
    write_json(output / "TAMARIN-SUMMARY.json", summary)
    hashes = {
        path.relative_to(output).as_posix(): file_hash(path)
        for path in sorted(output.rglob("*"))
        if path.is_file() and path.name != "ARTIFACT-HASHES.json"
    }
    write_json(output / "ARTIFACT-HASHES.json", hashes)
    print(json.dumps({key: summary[key] for key in (
        "scheduled", "generation_succeeded", "parse_passed", "wellformed_passed", "pipeline_passed", "result_sha256"
    )}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
