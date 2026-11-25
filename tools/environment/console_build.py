"""Build/verify the installed Node console without installing dependencies.

The receipt detects stale sources/assets. It is not an authenticated compiler
attestation, a portable dependency bundle, or protocol acceptance evidence.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
from datetime import datetime, timezone

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
RECEIPT = ".local/console-build.json"


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_files(web):
    paths = set()
    for folder in ("app", "build", "public", "worker"):
        paths.update(p for p in (web / folder).rglob("*") if p.is_file())
    paths.update(p for p in web.iterdir() if p.is_file() and
        (p.suffix in {".ts", ".js", ".mjs", ".json", ".yaml"}) and not p.name.startswith(".env"))
    paths.add(web / ".openai/hosting.json")
    paths.add(web / "../../tools/environment/start_node_console.mjs")
    return {p.relative_to(web).as_posix(): digest(p) for p in sorted(paths) if p.is_file()}


def assets(web):
    # vinext's Node server requires both server and client output.
    if not (web / "dist/server/index.js").is_file() or not (web / "dist/client").is_dir():
        raise ValueError("console.production_build_missing")
    return {p.relative_to(web).as_posix(): digest(p)
        for p in sorted((web / "dist").rglob("*")) if p.is_file()}


def verify(root, node):
    web = root / "apps/benchmark-web"
    path = root / RECEIPT
    if not path.is_file():
        raise ValueError("console.build_receipt_missing: run console_build.py build first")
    row = json.loads(path.read_text(encoding="utf-8"))
    if row.get("schema_version") != "sylph-tr.console-build/1" or row.get("target") != "node":
        raise ValueError("console.build_receipt_invalid")
    if row["sources"] != source_files(web):
        raise ValueError("console.frontend_source_changed: rebuild before production start")
    if row["assets"] != assets(web):
        raise ValueError("console.frontend_assets_changed: rebuild before production start")
    if row["node_sha256"] != digest(node):
        raise ValueError("console.node_changed: rebuild with the selected runtime")
    return {"status": "build_integrity_checked", "target": "node", "accepted": False,
            "source_files": len(row["sources"]), "asset_files": len(row["assets"])}


def build(root, node, timeout):
    web = root / "apps/benchmark-web"
    before = source_files(web)
    logs = root / ".local" / ("console-build-" + datetime.now().strftime("%Y%m%d-%H%M%S-%f"))
    logs.mkdir(parents=True, exist_ok=False)
    environment = {**os.environ, "SYLPH_TR_DEPLOY_TARGET": "node", "HF_HUB_OFFLINE": "1",
                   "TRANSFORMERS_OFFLINE": "1", "NEXT_TELEMETRY_DISABLED": "1"}
    command = [str(node), "node_modules/vinext/dist/cli.js", "build"]
    owner = None
    with (logs / "build.log").open("w", encoding="utf-8") as stream:
        child = subprocess.Popen(command, cwd=web, env=environment, stdout=stream,
            stderr=subprocess.STDOUT, start_new_session=os.name != "nt")
        try:
            if os.name == "nt":
                from sylph_tr.execution.process_owner import _WindowsJob
                owner = _WindowsJob(child)
            code = child.wait(timeout=timeout)
            if code:
                raise RuntimeError(f"console.build_failed:{code}; log={logs / 'build.log'}")
        finally:
            if owner:
                owner.close()
            elif child.poll() is None:
                if os.name != "nt":
                    os.killpg(child.pid, signal.SIGKILL)
                else:
                    child.kill()
            child.wait(timeout=10)
    if source_files(web) != before:
        raise ValueError("console.frontend_changed_during_build")
    row = {"schema_version": "sylph-tr.console-build/1", "target": "node",
        "created_utc": datetime.now(timezone.utc).isoformat(), "sources": before,
        "assets": assets(web), "node_sha256": digest(node), "command": command,
        "logs": str(logs), "accepted": False, "proof_authority": "none"}
    (root / RECEIPT).write_text(json.dumps(row, indent=2) + "\n", encoding="utf-8")
    return verify(root, node)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("build", "verify"))
    parser.add_argument("--node", type=Path, required=True)
    parser.add_argument("--timeout", type=int, default=300)
    args = parser.parse_args()
    if not 1 <= args.timeout <= 600:
        parser.error("timeout must be 1..600 seconds")
    try:
        result = build(ROOT, args.node.resolve(), args.timeout) if args.command == "build" else verify(ROOT, args.node.resolve())
        print(json.dumps(result))
        return 0
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print(json.dumps({"status": "failed", "error": str(error), "accepted": False}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
