#!/usr/bin/env python3
"""Classify every changed/untracked path in the working tree for release audit."""

from __future__ import annotations

from collections import Counter
import json
from pathlib import Path
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_support import PUBLIC_REFERENCE_PATHS

DIST = ROOT / "knowledge_base" / "distribution-manifest.json"

LOCAL_PREFIXES = (
    "artifacts/",
    "benchmark/upstream/",
    "benchmark/reproduction/evaluation/autosm_prompt_pilot/",
    "benchmark/reproduction/evaluation/structured_cot_pilot/",
    "benchmark/reproduction/evaluation/structured_cot_pilot_rerun_20260811/",
    "benchmark/reproduction/evaluation/two_stage_smoke/",
    "knowledge_base/sources/",
    "knowledge_base/vector_store/model_cache/",
    "knowledge_base/security_property_templates/validation_raw/",
    "knowledge_base/hybrid_retrieval/live_backend_smoke.json",
    "apps/benchmark-web/node_modules/",
    "apps/benchmark-web/.vinext/",
    "apps/benchmark-web/dist/",
)
DERIVED_PATHS = {
    "knowledge_base/vector_store/vectors.faiss",
    "knowledge_base/vector_store/metadata.sqlite3",
    "knowledge_base/hybrid_retrieval/semantic_vectors.sqlite3",
    "knowledge_base/security_property_templates/property_templates.sqlite3",
    "apps/benchmark-web/tsconfig.tsbuildinfo",
}
PRIVATE_NAMES = {".env", ".vm_tamarin_ed25519", ".vm_tamarin_ed25519.pub"}


def _git(*args: str) -> str:
    completed = subprocess.run(
        ["git", "-c", "core.quotepath=false", *args],
        cwd=ROOT,
        check=True,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="strict",
    )
    return completed.stdout


def _in_git_worktree() -> bool:
    completed = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"], cwd=ROOT,
        check=False, capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    return completed.returncode == 0 and Path(completed.stdout.strip()).resolve() == ROOT.resolve()


def classify(relative: str, lfs_paths: set[str]) -> str:
    path = relative.replace("\\", "/")
    if path in PUBLIC_REFERENCE_PATHS:
        return "ordinary_git"
    if path in PRIVATE_NAMES or (path.startswith(".env.") and path != ".env.example"):
        return "private_or_machine_specific"
    if path in DERIVED_PATHS or path.endswith((".pyc", ".tsbuildinfo")):
        return "derived_build_output"
    if path in lfs_paths:
        return "git_lfs"
    if path.startswith(LOCAL_PREFIXES):
        return "local_cache_or_experiment_output"
    return "ordinary_git"


def audit() -> dict[str, object]:
    dist = json.loads(DIST.read_text(encoding="utf-8"))
    lfs_paths = {item["path"] for item in dist["git_lfs"]["artifacts"]}
    status = (
        _git("status", "--porcelain=v1", "--untracked-files=all").splitlines()
        if _in_git_worktree()
        else []
    )
    records: list[dict[str, object]] = []
    for line in status:
        state, raw = line[:2], line[3:]
        relative = raw.split(" -> ", 1)[-1].strip('"').replace("\\", "/")
        path = ROOT / relative
        records.append(
            {
                "path": relative,
                "git_status": state,
                "category": classify(relative, lfs_paths),
                "bytes": path.stat().st_size if path.is_file() else None,
            }
        )
    counts = Counter(str(item["category"]) for item in records)
    bytes_by_category = Counter()
    for item in records:
        bytes_by_category[str(item["category"])] += int(item["bytes"] or 0)
    special = {
        path: classify(path, lfs_paths)
        for path in (
            "knowledge_base/active/chunks.jsonl",
            "knowledge_base/hybrid_retrieval/semantic_vectors.sqlite3",
            "knowledge_base/security_property_templates/templates.jsonl",
            "knowledge_base/vector_store/vectors.faiss",
            "knowledge_base/vector_store/model_cache/model_optimized.onnx",
            "apps/benchmark-web/pnpm-lock.yaml",
            "tools/testing/run_test_group.py",
            "docs/engineering-baseline.md",
        )
    }
    return {
        "schema_version": "1.0",
        "ok": True,
        "git_worktree": _in_git_worktree(),
        "counts": dict(sorted(counts.items())),
        "bytes_by_category": dict(sorted(bytes_by_category.items())),
        "special_paths": special,
        "records": records,
    }


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    rendered = json.dumps(audit(), ensure_ascii=False, indent=2)
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered + "\n", encoding="utf-8", newline="\n")
    print(rendered)
    return 0


if __name__ == "__main__":
    sys.exit(main())
