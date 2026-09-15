#!/usr/bin/env python3
"""Export the intended clean-checkout contents without touching the Git index."""

from __future__ import annotations

import argparse
import importlib.util
from pathlib import Path
import shutil
import subprocess


ROOT = Path(__file__).resolve().parents[2]
AUDIT_SCRIPT = ROOT / "tools" / "reproducibility" / "audit_file_ownership.py"


def _audit_module():
    spec = importlib.util.spec_from_file_location("audit_file_ownership", AUDIT_SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def tracked_paths() -> set[str]:
    completed = subprocess.run(
        ["git", "-c", "core.quotePath=false", "ls-files", "-z"],
        cwd=ROOT,
        check=True,
        capture_output=True,
    )
    return {
        item.decode("utf-8").replace("\\", "/")
        for item in completed.stdout.split(b"\0")
        if item
    }


def is_deleted_status(state: str) -> bool:
    return "D" in state


def export(target: Path) -> dict[str, object]:
    target = target.resolve()
    if target.exists() and any(target.iterdir()):
        raise ValueError("target must be absent or empty")
    target.mkdir(parents=True, exist_ok=True)
    audit = _audit_module().audit()
    extra = {
        str(item["path"])
        for item in audit["records"]
        if item["category"] in {"ordinary_git", "git_lfs"}
    }
    deleted = {
        str(item["path"])
        for item in audit["records"]
        if is_deleted_status(str(item["git_status"]))
    }
    candidates = tracked_paths().union(extra).difference(deleted)
    copied = 0
    total_bytes = 0
    for relative in sorted(candidates):
        source = ROOT / relative
        if not source.is_file():
            continue
        destination = target / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        copied += 1
        total_bytes += source.stat().st_size
    forbidden = [
        ".env",
        "knowledge_base/sources",
        "knowledge_base/vector_store/model_cache",
        "knowledge_base/vector_store/vectors.faiss",
        "knowledge_base/vector_store/metadata.sqlite3",
        "benchmark/upstream",
        "artifacts",
    ]
    leaked = [path for path in forbidden if (target / path).exists()]
    if leaked:
        raise RuntimeError(f"release export contains forbidden local paths: {leaked}")
    return {
        "target": str(target),
        "files": copied,
        "bytes": total_bytes,
        "untracked_release_files": len(extra),
        "forbidden_paths_absent": True,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    print(export(args.target))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
