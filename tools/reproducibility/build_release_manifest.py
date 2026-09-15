"""Build a hash-bound runtime release manifest from the current workspace."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess


RUNTIME_PREFIXES = (
    "src/",
    "apps/benchmark-web/",
    "deploy/",
    "configs/",
    "knowledge_base/governance/",
)
RUNTIME_FILES = {
    "pyproject.toml",
    "knowledge_base/active/manifest.json",
    "knowledge_base/hybrid_retrieval/manifest.json",
    "knowledge_base/vector_store/manifest.json",
    "knowledge_base/security_property_templates/manifest.json",
}


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def git_lines(root: Path, *args: str) -> list[str]:
    completed = subprocess.run(
        ["git", *args], cwd=root, capture_output=True, text=True,
        encoding="utf-8", errors="replace", check=True,
    )
    return [line.strip().replace("\\", "/") for line in completed.stdout.splitlines() if line.strip()]


def selected_files(root: Path) -> list[str]:
    candidates = set(git_lines(root, "ls-files"))
    candidates.update(git_lines(root, "ls-files", "--others", "--exclude-standard"))
    return sorted(
        path for path in candidates
        if path in RUNTIME_FILES or any(path.startswith(prefix) for prefix in RUNTIME_PREFIXES)
        if (root / path).is_file() and path != "release-manifest.json"
    )


def build(root: Path) -> dict[str, object]:
    files = [
        {"path": relative, "sha256": digest((root / relative).read_bytes())}
        for relative in selected_files(root)
    ]
    encoded = json.dumps(files, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    tree_hash = digest(encoded)
    commit = git_lines(root, "rev-parse", "HEAD")[0]
    dirty = bool(git_lines(root, "status", "--porcelain", "--untracked-files=all"))
    return {
        "schema_version": "1.0",
        "build_id": f"sylph-{tree_hash[:16]}",
        "git_commit": commit,
        "dirty_source": dirty,
        "source_tree_sha256": tree_hash,
        "file_count": len(files),
        "files": files,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository-root", type=Path, default=Path.cwd())
    parser.add_argument("--output", type=Path, default=Path("release-manifest.json"))
    args = parser.parse_args()
    root = args.repository_root.resolve()
    output = args.output if args.output.is_absolute() else root / args.output
    payload = build(root)
    output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({key: payload[key] for key in ("build_id", "git_commit", "dirty_source", "source_tree_sha256", "file_count")}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
