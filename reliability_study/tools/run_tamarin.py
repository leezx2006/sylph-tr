"""Run a real Tamarin binary and preserve raw, normalized, and provenance data."""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import time
from pathlib import Path


def normalize(stdout: str, stderr: str, returncode: int, timed_out: bool) -> dict[str, object]:
    combined = stdout + "\n" + stderr
    verified = re.findall(r"(?m)^\s*([A-Za-z0-9_\-]+).*?:\s*verified\b", combined)
    falsified = re.findall(r"(?m)^\s*([A-Za-z0-9_\-]+).*?:\s*falsified\b", combined)
    if timed_out:
        status = "timeout"
    elif returncode != 0:
        status = "error"
    elif falsified:
        status = "falsified"
    elif verified:
        status = "verified"
    else:
        status = "unknown"
    return {"status": status, "verified_lemmas": verified, "falsified_lemmas": falsified}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", nargs="+", type=Path)
    parser.add_argument("--binary", default="tamarin-prover")
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=600)
    args = parser.parse_args()

    binary = shutil.which(args.binary) or (args.binary if Path(args.binary).is_file() else None)
    if not binary:
        raise SystemExit(
            "tamarin-prover not found. Install it or pass --binary PATH. "
            "No placeholder verdict has been produced."
        )
    args.out.mkdir(parents=True, exist_ok=True)
    version = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=30)
    version_text = (version.stdout or version.stderr).strip()

    results = []
    for source in args.inputs:
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        command = [binary, "--prove", str(source)]
        started = time.perf_counter()
        timed_out = False
        try:
            proc = subprocess.run(command, capture_output=True, text=True, timeout=args.timeout)
            stdout, stderr, returncode = proc.stdout, proc.stderr, proc.returncode
        except subprocess.TimeoutExpired as exc:
            timed_out = True
            stdout = exc.stdout or ""
            stderr = exc.stderr or ""
            returncode = -1
        elapsed = time.perf_counter() - started
        normalized = normalize(stdout, stderr, returncode, timed_out)
        stem = source.stem
        (args.out / f"{stem}.stdout.log").write_text(stdout, encoding="utf-8")
        (args.out / f"{stem}.stderr.log").write_text(stderr, encoding="utf-8")
        record = {
            "artifact": str(source.resolve()),
            "sha256": digest,
            "command": command,
            "tool_version": version_text,
            "elapsed_sec": round(elapsed, 4),
            "returncode": returncode,
            **normalized,
        }
        (args.out / f"{stem}.verdict.json").write_text(
            json.dumps(record, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        results.append(record)
    print(json.dumps({"count": len(results), "statuses": [x["status"] for x in results]}, indent=2))


if __name__ == "__main__":
    main()
