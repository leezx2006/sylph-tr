#!/usr/bin/env python3
"""Copy Phase-2 models to the configured VM and verify them with real Tamarin."""

from __future__ import annotations

from datetime import datetime, timezone
from concurrent.futures import ThreadPoolExecutor
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import uuid


ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "knowledge_base/sources/sylph-tr-phase2-models"
IDENTITY = ROOT / ".vm_tamarin_ed25519"
REMOTE = "leezx@127.0.0.1"
PORT = "2222"
TAMARIN = "/home/leezx/.local/opt/tamarin-1.12.0/tamarin-prover"


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def run(command: list[str], *, timeout: int = 300) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(command, cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output", type=Path, default=ROOT / "artifacts/phase2-tamarin-validation.json"
    )
    args = parser.parse_args()
    task_id = "phase2-tamarin-" + uuid.uuid4().hex[:12]
    remote_dir = f"/home/leezx/.local/state/sylph-tr/{task_id}"
    common = ["-i", str(IDENTITY), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=accept-new"]
    setup = run(["ssh", *common, "-p", PORT, REMOTE, f"mkdir -p {remote_dir} && {TAMARIN} --version | head -n 1"])
    if setup.returncode:
        sys.stderr.buffer.write(setup.stderr)
        return setup.returncode
    files = sorted(SOURCE.glob("*.spthy"))
    copied = run(["scp", *common, "-P", PORT, *[str(path) for path in files], f"{REMOTE}:{remote_dir}/"], timeout=300)
    if copied.returncode:
        sys.stderr.buffer.write(copied.stderr)
        return copied.returncode
    def verify(path: Path) -> dict[str, object]:
        remote_path = f"{remote_dir}/{path.name}"
        completed = run(
            ["ssh", *common, "-p", PORT, REMOTE, f"timeout 60s {TAMARIN} {remote_path} --prove"],
            timeout=75,
        )
        stdout = completed.stdout.decode("utf-8", errors="replace")
        stderr = completed.stderr.decode("utf-8", errors="replace")
        return {
            "file": path.relative_to(ROOT).as_posix(),
            "source_sha256": digest(path.read_bytes()),
            "return_code": completed.returncode,
            "stdout_sha256": digest(completed.stdout),
            "stderr_sha256": digest(completed.stderr),
            "verified_lemmas": len(re.findall(r":\s*verified\b", stdout, re.IGNORECASE)),
            "falsified_lemmas": len(re.findall(r":\s*falsified\b", stdout, re.IGNORECASE)),
            "analysis_summary_present": "summary of summaries" in stdout.lower(),
            "diagnostic_tail": "\n".join((stdout + "\n" + stderr).splitlines()[-12:]),
        }
    with ThreadPoolExecutor(max_workers=4) as executor:
        results = list(executor.map(verify, files))
    report = {
        "schema_version": "1.0",
        "task_id": task_id,
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "environment": "Oracle VirtualBox VM linux",
        "tamarin_version": setup.stdout.decode("utf-8", errors="replace").strip(),
        "tamarin_binary": TAMARIN,
        "remote_artifact_directory": remote_dir,
        "command_shape": ["tamarin-prover", "MODEL", "--prove"],
        "timeout_seconds_per_model": 60,
        "model_count": len(results),
        "passed": sum(
            row["return_code"] == 0 and row["verified_lemmas"] > 0 and row["falsified_lemmas"] == 0
            for row in results
        ),
        "results": results,
    }
    report["content_sha256"] = digest(json.dumps(report, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8"))
    destination = args.output.resolve()
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({
        "artifact": str(destination), "task_id": task_id, "tamarin_version": report["tamarin_version"],
        "passed": report["passed"], "model_count": report["model_count"],
        "content_sha256": report["content_sha256"],
        "return_codes": {row["file"]: row["return_code"] for row in results},
    }, ensure_ascii=False, indent=2))
    return 0 if report["passed"] == report["model_count"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
