#!/usr/bin/env python3
"""Explicitly migrate a draft or a pinned field contract into a new pending file."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.knowledge_hierarchy import (
    migrate_development_hierarchy_draft, migrate_development_hierarchy_fields, read_hierarchy_json,
)
from validate_knowledge_hierarchy import add_snapshot_arguments, load_snapshot_args, write_report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--draft", type=Path)
    source.add_argument("--hierarchy", type=Path)
    parser.add_argument("--expected-hierarchy-sha256")
    parser.add_argument("--target-layer1-structure-version")
    parser.add_argument("--revoked-hierarchy-sha256", action="append", default=[])
    parser.add_argument("--forbidden-source-id", action="append", default=[])
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--report", type=Path)
    add_snapshot_arguments(parser)
    args = parser.parse_args()
    try:
        if (args.output.exists() or args.report is not None and args.report.exists()
                or args.report is not None and args.output.resolve() == args.report.resolve()):
            raise ValueError("hierarchy migration requires unused, distinct output/report paths")
        if args.hierarchy is not None:
            if not args.expected_hierarchy_sha256 or not args.target_layer1_structure_version:
                raise ValueError("field migration requires the host hierarchy pin and explicit target structure version")
        elif (args.expected_hierarchy_sha256 is not None or args.target_layer1_structure_version is not None
                or args.revoked_hierarchy_sha256 or args.forbidden_source_id):
            raise ValueError("field-contract migration options require --hierarchy")
        snapshot = load_snapshot_args(args, namespace="development")
        draft = read_hierarchy_json(args.draft if args.draft is not None else args.hierarchy)
        if args.draft is not None:
            migrated = migrate_development_hierarchy_draft(draft, snapshot=snapshot,
                source_ledger=args.source_ledger, repository_root=ROOT)
        else:
            migrated = migrate_development_hierarchy_fields(draft, snapshot=snapshot,
                source_ledger=args.source_ledger, repository_root=ROOT,
                expected_hierarchy_sha256=args.expected_hierarchy_sha256,
                target_structure_version=args.target_layer1_structure_version,
                forbidden_source_ids=args.forbidden_source_id,
                revoked_hierarchy_sha256=args.revoked_hierarchy_sha256)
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
