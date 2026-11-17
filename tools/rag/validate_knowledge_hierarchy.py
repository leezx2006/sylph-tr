#!/usr/bin/env python3
"""Validate host-pinned K0-K4 classification against source-bound public cards."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.card_index_admission import load_card_snapshot
from sylph_tr.rag.knowledge_hierarchy import load_knowledge_hierarchy, read_hierarchy_json


def add_snapshot_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--catalog", type=Path)
    parser.add_argument("--release", type=Path)
    parser.add_argument("--expected-release-sha256")
    parser.add_argument("--source-ledger", type=Path, required=True)
    parser.add_argument("--expected-source-ledger-sha256")
    parser.add_argument("--revocations", type=Path)


def load_snapshot_args(args, *, namespace: str):
    revoked = ()
    if namespace == "formal" and args.revocations is None:
        raise ValueError("hierarchy formal cards require the host release revocation list")
    if args.revocations is not None:
        value = read_hierarchy_json(args.revocations)
        if (not isinstance(value, dict) or set(value) != {"schema_version", "revoked_release_sha256"}
                or value["schema_version"] != "sylph-tr.rag-revocations/1.0"
                or not isinstance(value["revoked_release_sha256"], list)):
            raise ValueError("hierarchy release revocation schema is invalid")
        revoked = tuple(value["revoked_release_sha256"])
    return load_card_snapshot(namespace=namespace, source_ledger=args.source_ledger,
        repository_root=ROOT, catalog_path=args.catalog, release_path=args.release,
        expected_release_sha256=args.expected_release_sha256,
        expected_source_ledger_sha256=args.expected_source_ledger_sha256,
        revoked_release_sha256=revoked)


def write_report(path: Path | None, report: dict) -> None:
    payload = json.dumps(report, ensure_ascii=False, indent=2, allow_nan=False) + "\n"
    if path is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(payload)
    print(payload, end="")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--namespace", choices=("development", "formal"), required=True)
    parser.add_argument("--hierarchy", type=Path, required=True)
    parser.add_argument("--expected-hierarchy-sha256", required=True)
    parser.add_argument("--revoked-hierarchy-sha256", action="append", default=[])
    parser.add_argument("--forbidden-source-id", action="append", default=[])
    parser.add_argument("--report", type=Path)
    add_snapshot_arguments(parser)
    args = parser.parse_args()
    try:
        snapshot = load_snapshot_args(args, namespace=args.namespace)
        hierarchy = load_knowledge_hierarchy(args.hierarchy, snapshot=snapshot,
            namespace=args.namespace, source_ledger=args.source_ledger, repository_root=ROOT,
            expected_hierarchy_sha256=args.expected_hierarchy_sha256,
            forbidden_source_ids=args.forbidden_source_id,
            revoked_hierarchy_sha256=args.revoked_hierarchy_sha256)
        write_report(args.report, {"ok": True, "namespace": hierarchy.namespace,
            "hierarchy_sha256": hierarchy.hierarchy_sha256, "layer_counts": hierarchy.layer_counts,
            "document_count": len(hierarchy.entries), "source_count": len(hierarchy.source_nodes),
            "relation_count": sum(len(e["relations"]) for e in hierarchy.entries),
            "formal_admission": hierarchy.formal_admission,
            "runtime_routing_verified": False,
            "scope": "Classification admission only; no retrieval, runtime activation or proof authority."})
        return 0
    except (OSError, ValueError, KeyError, TypeError, RuntimeError) as exc:
        print(f"hierarchy validation rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

