#!/usr/bin/env python3
"""Fail closed when the distributed Hybrid RAG snapshot is incomplete or stale."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Any


ROOT = Path(__file__).resolve().parents[2]
MANIFEST = ROOT / "knowledge_base" / "distribution-manifest.json"
LFS_PREFIX = b"version https://git-lfs.github.com/spec/v1"
WINDOWS_ABSOLUTE = re.compile(r"^[A-Za-z]:[\\/]")


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _is_machine_absolute(value: str) -> bool:
    return bool(WINDOWS_ABSOLUTE.match(value)) or value.startswith(("/home/", "/Users/"))


def _walk_strings(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from _walk_strings(item)
    elif isinstance(value, dict):
        for item in value.values():
            yield from _walk_strings(item)


def _git_output(*args: str) -> str:
    completed = subprocess.run(
        ["git", "-c", "core.quotepath=false", *args],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="strict",
    )
    if completed.returncode:
        raise RuntimeError(completed.stderr.strip() or "git command failed")
    return completed.stdout


def _is_tracked(relative: str) -> bool:
    return bool(_git_output("ls-files", "--", relative).strip())


def _in_git_worktree() -> bool:
    completed = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    return completed.returncode == 0 and Path(completed.stdout.strip()).resolve() == ROOT.resolve()


def verify(*, require_tracked: bool, require_model: bool, model_cache: Path | None) -> dict[str, Any]:
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    errors: list[str] = []
    if require_tracked and not _in_git_worktree():
        errors.append("--require-tracked needs a real Git checkout")
    artifacts: list[dict[str, Any]] = []
    for expected in manifest["git_lfs"]["artifacts"]:
        relative = expected["path"]
        path = ROOT / relative
        record: dict[str, Any] = {"path": relative, "exists": path.is_file()}
        if not path.is_file():
            errors.append(f"missing LFS artifact: {relative}")
            artifacts.append(record)
            continue
        size = path.stat().st_size
        with path.open("rb") as stream:
            pointer = stream.read(len(LFS_PREFIX)) == LFS_PREFIX
        digest = sha256_file(path)
        record.update({"bytes": size, "sha256": digest, "lfs_pointer": pointer})
        if pointer:
            errors.append(f"LFS pointer was not materialized: {relative}")
        if size != expected["bytes"]:
            errors.append(f"size mismatch for {relative}: {size} != {expected['bytes']}")
        if digest != expected["sha256"]:
            errors.append(f"SHA-256 mismatch for {relative}")
        if _in_git_worktree():
            attr = _git_output("check-attr", "filter", "--", relative).strip()
            if not attr.endswith(": lfs"):
                errors.append(f"Git attribute is not filter=lfs: {relative}")
            if require_tracked and not _is_tracked(relative):
                errors.append(f"required LFS artifact is not tracked: {relative}")
        artifacts.append(record)

    ordinary_missing: list[str] = []
    for relative in manifest["ordinary_git"]["paths"]:
        path = ROOT / relative
        if not path.exists():
            ordinary_missing.append(relative)
            errors.append(f"missing ordinary Git input: {relative}")
        elif require_tracked and _in_git_worktree() and not _is_tracked(relative):
            errors.append(f"required ordinary input is not tracked: {relative}")

    manifest_paths = [
        ROOT / "knowledge_base" / "distribution-manifest.json",
        ROOT / "knowledge_base" / "active" / "manifest.json",
        ROOT / "knowledge_base" / "hybrid_retrieval" / "manifest.json",
        ROOT / "knowledge_base" / "security_property_templates" / "manifest.json",
        ROOT / "knowledge_base" / "vector_store" / "manifest.json",
    ]
    for path in manifest_paths:
        if not path.is_file():
            continue
        payload = json.loads(path.read_text(encoding="utf-8"))
        for value in _walk_strings(payload):
            if _is_machine_absolute(value):
                errors.append(f"machine-absolute path in {path.relative_to(ROOT).as_posix()}: {value}")

    model = manifest["embedding_model"]
    configured_cache = os.environ.get("SYLPH_TR_VECTOR_MODEL_CACHE")
    cache = model_cache or (Path(configured_cache) if configured_cache else None)
    model_matches: list[Path] = []
    if cache is not None:
        model_matches = sorted(cache.expanduser().resolve().rglob(model["model_file"])) if cache.exists() else []
    good_model = next((path for path in model_matches if sha256_file(path) == model["model_file_sha256"]), None)
    if model_matches and good_model is None:
        errors.append("embedding model cache exists but no model file has the pinned SHA-256")
    if require_model and good_model is None:
        errors.append("pinned embedding model file is required but absent")

    report = {
        "ok": not errors,
        "manifest": MANIFEST.relative_to(ROOT).as_posix(),
        "require_tracked": require_tracked,
        "artifacts": artifacts,
        "ordinary_missing": ordinary_missing,
        "model": {
            "required": require_model,
            "cache": str(cache) if cache is not None else None,
            "verified_file": str(good_model) if good_model else None,
            "sha256": model["model_file_sha256"],
        },
        "errors": errors,
    }
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--allow-untracked", action="store_true")
    parser.add_argument("--require-model", action="store_true")
    parser.add_argument("--model-cache", type=Path)
    args = parser.parse_args()
    try:
        report = verify(
            require_tracked=not args.allow_untracked,
            require_model=args.require_model,
            model_cache=args.model_cache,
        )
    except Exception as exc:
        print(json.dumps({"ok": False, "errors": [str(exc)]}, indent=2))
        return 2
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    sys.exit(main())
