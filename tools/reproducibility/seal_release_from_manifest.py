"""Seal a deployed source snapshot that intentionally has no Git metadata.

The prior release manifest is the allow-list.  Newly added runtime files must
be named explicitly, preventing unrelated deployment residue from silently
entering the trusted release identity.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--repository-root", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--add", action="append", default=[])
    args = parser.parse_args()
    root = args.repository_root.resolve()
    manifest = args.manifest.resolve()
    prior = json.loads(manifest.read_text(encoding="utf-8"))
    paths = {str(row["path"]) for row in prior.get("files", [])}
    paths.update(str(item).replace("\\", "/") for item in args.add)
    missing = sorted(path for path in paths if not (root / path).is_file())
    if missing:
        raise RuntimeError(f"manifest allow-list contains missing files: {missing[:10]}")
    files = [
        {"path": path, "sha256": digest((root / path).read_bytes())}
        for path in sorted(paths)
    ]
    encoded = json.dumps(files, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    tree_hash = digest(encoded)
    sealed = {
        "schema_version": "1.0",
        "build_id": f"sylph-{tree_hash[:16]}",
        "git_commit": prior.get("git_commit"),
        "dirty_source": True,
        "source_tree_sha256": tree_hash,
        "file_count": len(files),
        "files": files,
    }
    manifest.write_text(json.dumps(sealed, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({key: sealed[key] for key in ("build_id", "git_commit", "dirty_source", "source_tree_sha256", "file_count")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
