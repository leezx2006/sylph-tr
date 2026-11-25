"""Export checked current sources, without Git history or machine-local data."""
from __future__ import annotations
import argparse
import json
from pathlib import Path
import shutil
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
from release_support import confined_file, inspect, sha256_file, verify_snapshot

ROOT = Path(__file__).resolve().parents[2]


def export(target: Path, *, root: Path = ROOT) -> dict:
    root, target = root.resolve(), target.resolve()
    if target == root or root.is_relative_to(target):
        raise ValueError("target must not contain or equal the source repository")
    if target.exists():
        raise ValueError("target must not exist; exports never overwrite prior results")
    report = inspect(root)
    if not report["ok"]:
        raise ValueError("Release preflight failed: " + json.dumps(report["errors"], ensure_ascii=False))
    target.mkdir(parents=True)
    for row in report["files"]:
        source = confined_file(root, row["path"])
        destination = target / row["path"]
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source, destination)
        if destination.stat().st_size != row["bytes"] or sha256_file(destination) != row["sha256"]:
            raise RuntimeError("Source changed during export: " + row["path"])
    (target / "release-snapshot.json").write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    verification = verify_snapshot(target)
    if not verification["ok"]:
        raise RuntimeError("Export integrity failed: " + json.dumps(verification["errors"]))
    return {"target": str(target), "files": report["file_count"], "bytes": report["bytes"],
            "lfs_files": sum(row["lfs"] for row in report["files"]),
            "source_tree_sha256": report["source_tree_sha256"], "forbidden_paths_absent": True,
            "git_index_modified": False, "published": False}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", type=Path)
    args = parser.parse_args()
    try:
        print(json.dumps(export(args.target), ensure_ascii=False))
        return 0
    except (ValueError, OSError, RuntimeError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
