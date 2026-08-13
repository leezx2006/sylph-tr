#!/usr/bin/env python3
"""Run extracted CrypFormBench SPTHY candidates with a real Tamarin binary."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


PARSE_ERRORS = re.compile(
    r"parse error|error parsing|\bunexpected\b|facts must start with|undefined predicate",
    re.I | re.S,
)
WELLFORMED_ERRORS = re.compile(r"well[- ]?formedness checks? failed|well[- ]?formedness (?:error|warning)", re.I)
PROOF_RESULT = re.compile(
    r"(?m)^\s{2}(?P<lemma>[A-Za-z][A-Za-z0-9_]*)\s+\([^\n)]*\):\s+"
    r"(?P<result>verified|falsified)\b"
)


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def run_one(path: Path, tamarin: str, timeout: float) -> dict[str, Any]:
    command = [tamarin, path.name, "--quit-on-warning", "--prove"]
    started = time.perf_counter()
    try:
        completed = subprocess.run(
            command,
            cwd=path.parent,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
        duration = time.perf_counter() - started
        stdout = completed.stdout or ""
        stderr = completed.stderr or ""
        combined = stderr + "\n" + stdout
        if WELLFORMED_ERRORS.search(combined):
            status = "wellformed_error"
        elif PARSE_ERRORS.search(combined):
            status = "parse_error"
        elif completed.returncode == 0:
            status = "analyzed"
        else:
            status = "tool_error"
        proof_results = [match.groupdict() for match in PROOF_RESULT.finditer(stdout)]
        return {
            "file": path.name,
            "source_sha256": sha256(path),
            "status": status,
            "return_code": completed.returncode,
            "duration_seconds": round(duration, 6),
            "command": command,
            "stdout_tail": "\n".join(stdout.splitlines()[-80:]),
            "stderr_tail": "\n".join(stderr.splitlines()[-80:]),
            "proof_results": proof_results,
            "all_lemmas_verified": bool(proof_results) and all(
                item["result"] == "verified" for item in proof_results
            ),
        }
    except subprocess.TimeoutExpired as exc:
        return {
            "file": path.name,
            "source_sha256": sha256(path),
            "status": "timeout",
            "return_code": None,
            "duration_seconds": round(time.perf_counter() - started, 6),
            "command": command,
            "stdout_tail": (exc.stdout or "")[-20000:] if isinstance(exc.stdout, str) else "",
            "stderr_tail": (exc.stderr or "")[-20000:] if isinstance(exc.stderr, str) else "",
        }
    except OSError as exc:
        return {
            "file": path.name,
            "source_sha256": sha256(path),
            "status": "tool_error",
            "return_code": None,
            "duration_seconds": round(time.perf_counter() - started, 6),
            "command": command,
            "stdout_tail": "",
            "stderr_tail": f"{type(exc).__name__}: {exc}",
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--tamarin", required=True)
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--jobs", type=int, default=2)
    args = parser.parse_args()
    if args.timeout <= 0 or args.jobs <= 0:
        parser.error("--timeout and --jobs must be positive")
    files = sorted(args.input.resolve().glob("*.spthy"))
    if not files:
        parser.error("no .spthy files found")
    version = subprocess.run(
        [args.tamarin, "--version"], capture_output=True, text=True, check=False
    ).stdout.strip().splitlines()[0]
    binary_hash = sha256(Path(args.tamarin).resolve())
    results_by_name: dict[str, dict[str, Any]] = {}
    with ThreadPoolExecutor(max_workers=args.jobs) as executor:
        futures = {executor.submit(run_one, path, args.tamarin, args.timeout): path for path in files}
        for future in as_completed(futures):
            result = future.result()
            results_by_name[result["file"]] = result
            print(json.dumps({"file": result["file"], "status": result["status"], "seconds": result["duration_seconds"]}))
    results = [results_by_name[path.name] for path in files]
    counts = {status: sum(result["status"] == status for result in results) for status in ("analyzed", "parse_error", "wellformed_error", "timeout", "tool_error")}
    parser_accepted_or_timed_out = len(results) - counts["parse_error"] - counts["tool_error"]
    summary = {
        "schema_version": "1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "host": platform.node(),
        "platform": platform.platform(),
        "tamarin_version": version,
        "tamarin_binary": str(Path(args.tamarin).resolve()),
        "tamarin_binary_sha256": binary_hash,
        "timeout_seconds": args.timeout,
        "jobs": args.jobs,
        "total": len(results),
        "counts": counts,
        "strict_completed_without_warning": counts["analyzed"],
        "strict_completed_without_warning_rate": counts["analyzed"] / len(results),
        "all_lemmas_verified": sum(bool(result.get("all_lemmas_verified")) for result in results),
        "all_lemmas_verified_rate": sum(bool(result.get("all_lemmas_verified")) for result in results) / len(results),
        "parser_accepted_or_timed_out": parser_accepted_or_timed_out,
        "parser_accepted_or_timed_out_rate": parser_accepted_or_timed_out / len(results),
        "command_shape": ["tamarin-prover", "candidate.spthy", "--quit-on-warning", "--prove"],
    }
    args.output.mkdir(parents=True, exist_ok=True)
    (args.output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    with (args.output / "per_file.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
        for result in results:
            handle.write(json.dumps(result, ensure_ascii=False) + "\n")
    print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
