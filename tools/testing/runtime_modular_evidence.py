"""Capture only explicit runtime sources; never scan experiment directories."""
from pathlib import Path
import argparse
import hashlib
import json
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.source_layout import migration_source_files
SOURCES = [
    "src/sylph_tr/benchmark/server.py",
    "src/sylph_tr/benchmark/runtime_semantic_execution.py",
    "src/sylph_tr/benchmark/runtime_workflow_lifecycle.py",
    "src/sylph_tr/benchmark/runtime_recovery.py",
    "src/sylph_tr/benchmark/runtime_retrieval.py",
    "src/sylph_tr/benchmark/runtime_proof_control.py",
    "src/sylph_tr/benchmark/runtime_workflow_store.py",
    "src/sylph_tr/benchmark/semantic_action_pipeline.py",
]

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", required=True)
    parser.add_argument("--phase", choices=["before", "after"], required=True)
    args = parser.parse_args()
    destination = Path(args.output).resolve() / args.phase
    destination.mkdir(parents=True, exist_ok=False)
    paths = list(SOURCES)
    if args.phase == "after":
        paths += [str(p.relative_to(ROOT)).replace("\\", "/") for p in
                  (ROOT / "src/sylph_tr/benchmark").glob("semantic_execution_*.py")]
    paths += [path.relative_to(ROOT).as_posix() for path in migration_source_files()]
    paths = sorted(set(paths))
    manifest = {}
    for name in paths:
        source = ROOT / name
        data = source.read_bytes()
        target = destination / "source" / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)
        manifest[name] = hashlib.sha256(data).hexdigest()
    report = {"phase": args.phase, "source_sha256": manifest,
              "git_head": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
              "git_status": subprocess.check_output(["git", "status", "--short"], cwd=ROOT, text=True, encoding="utf-8"),
              "scope": "explicit runtime sources only; HEAD alone is not the source identity"}
    (destination / "manifest.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    print(destination)

if __name__ == "__main__":
    main()
