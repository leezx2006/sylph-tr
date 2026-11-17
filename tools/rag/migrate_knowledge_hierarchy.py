#!/usr/bin/env python3
"""Explicitly migrate the pending H0 draft to a new development v1 file."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.knowledge_hierarchy import migrate_development_hierarchy_draft, read_hierarchy_json
from validate_knowledge_hierarchy import add_snapshot_arguments, load_snapshot_args, write_report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--draft", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report", type=Path)
    add_snapshot_arguments(parser)
    args = parser.parse_args()
    try:
        if (args.output.exists() or args.report is not None and args.report.exists()
                or args.report is not None and args.output.resolve() == args.report.resolve()):
            raise ValueError("hierarchy migration requires unused, distinct output/report paths")
        snapshot = load_snapshot_args(args, namespace="development")
        draft = read_hierarchy_json(args.draft)
        migrated = migrate_development_hierarchy_draft(draft, snapshot=snapshot,
            source_ledger=args.source_ledger, repository_root=ROOT)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8", newline="\n") as stream:
            json.dump(migrated, stream, ensure_ascii=False, indent=2, allow_nan=False)
            stream.write("\n")
        write_report(args.report, {"ok": True, "namespace": "development",
            "output": str(args.output), "hierarchy_sha256": canonical_sha256(migrated),
            "draft_sha256": canonical_sha256(draft), "formal_admission": False,
            "scope": "Explicit schema migration; machine proposals remain pending, original inputs unchanged."})
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        print(f"hierarchy migration rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
