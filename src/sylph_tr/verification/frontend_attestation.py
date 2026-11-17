"""Auditable Tamarin front-end checks without Paper-A dependencies."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
from typing import Any


def _kill_tree(process: subprocess.Popen[str]) -> None:
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
    else:
        process.kill()


def _run(command: list[str], *, cwd: Path, timeout_seconds: float) -> dict[str, Any]:
    started = time.perf_counter()
    creationflags = subprocess.CREATE_NEW_PROCESS_GROUP if os.name == "nt" else 0
    process = subprocess.Popen(
        command,
        cwd=cwd,
        text=True,
        encoding="utf-8",
        errors="replace",
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        creationflags=creationflags,
    )
    timed_out = False
    try:
        stdout, stderr = process.communicate(timeout=timeout_seconds)
    except subprocess.TimeoutExpired:
        timed_out = True
        _kill_tree(process)
        stdout, stderr = process.communicate()
    return {
        "outcome": (
            "timeout" if timed_out else "pass" if process.returncode == 0 else "fail"
        ),
        "return_code": process.returncode,
        "timed_out": timed_out,
        "duration_seconds": round(time.perf_counter() - started, 6),
        "command": command,
        "stdout": stdout,
        "stderr": stderr,
        "stdout_sha256": hashlib.sha256(stdout.encode("utf-8")).hexdigest(),
        "stderr_sha256": hashlib.sha256(stderr.encode("utf-8")).hexdigest(),
    }


def _archive_transcript(
    *, output_root: Path, stage_name: str, result: dict[str, Any]
) -> dict[str, Any]:
    output_root.mkdir(parents=True, exist_ok=True)
    target = output_root / f"{stage_name}.txt.gz"
    payload = (
        "COMMAND\n"
        + json.dumps(result["command"], ensure_ascii=False)
        + "\n\nSTDOUT\n"
        + result["stdout"]
        + "\n\nSTDERR\n"
        + result["stderr"]
    ).encode("utf-8")
    with target.open("wb") as raw_handle:
        with gzip.GzipFile(
            filename="", mode="wb", fileobj=raw_handle, mtime=0
        ) as handle:
            handle.write(payload)
    compressed = target.read_bytes()
    return {
        "path": target.name,
        "uncompressed_bytes": len(payload),
        "uncompressed_sha256": hashlib.sha256(payload).hexdigest(),
        "gzip_sha256": hashlib.sha256(compressed).hexdigest(),
    }


def _public_stage(result: dict[str, Any], transcript: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in result.items()
        if key not in {"stdout", "stderr"}
    } | {"transcript": transcript}


def run_tamarin_frontend_checks(
    *,
    tamarin: str,
    source_path: Path,
    transcript_root: Path,
    timeout_seconds: float,
) -> dict[str, Any]:
    """Run the two fail-closed stages required by Paper A.

    Raw stdout/stderr are retained only in deterministic gzip transcripts.  The
    returned stages contain their hashes and are suitable for source-bound
    attestation by the adequacy layer.
    """

    resolved_source = source_path.resolve()
    parse = _run(
        [tamarin, str(resolved_source), "--parse-only"],
        cwd=resolved_source.parent,
        timeout_seconds=timeout_seconds,
    )
    wellformed = _run(
        [
            tamarin,
            str(resolved_source),
            "--precompute-only",
            "--quit-on-warning",
        ],
        cwd=resolved_source.parent,
        timeout_seconds=timeout_seconds,
    )
    return {
        "parse_stage": _public_stage(
            parse,
            _archive_transcript(
                output_root=transcript_root,
                stage_name="parse",
                result=parse,
            ),
        ),
        "wellformed_stage": _public_stage(
            wellformed,
            _archive_transcript(
                output_root=transcript_root,
                stage_name="wellformed",
                result=wellformed,
            ),
        ),
    }


__all__ = ["run_tamarin_frontend_checks"]
