#!/usr/bin/env python3
"""Run one offline query against an admitted public-card index."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.hashing import canonical_sha256  # noqa: E402
from sylph_tr.rag.card_query import CardIndexQueryEngine  # noqa: E402
from validate_reviewed_card_index import add_admission_arguments, load_checked  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_admission_arguments(parser)
    parser.add_argument("--task-id", help="Required formal host policy task ID")
    parser.add_argument("--query", required=True)
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--min-score", type=float, default=0.4)
    parser.add_argument("--threads", type=int, default=1)
    parser.add_argument("--report", type=Path)
    args = parser.parse_args()
    try:
        snapshot, index = load_checked(args)
        with index:
            allowed = snapshot.allowed_documents(args.task_id)
            allowed_ids = {row["document_id"] for row in allowed}
            engine = CardIndexQueryEngine(index, model_cache=args.model_cache, threads=args.threads)
            hits = engine.search(args.query, allowed_document_ids=allowed_ids,
                                 limit=args.limit, min_score=args.min_score)
            report = {"status": "matched" if hits else "no_match",
                      "namespace": args.namespace, "query_sha256": canonical_sha256(args.query),
                      "index_manifest_sha256": canonical_sha256(index.manifest),
                      "allowed_document_count": len(allowed_ids),
                      "min_score": args.min_score, "hits": hits}
        payload = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
        if args.report:
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(payload, encoding="utf-8")
        print(payload, end="")
        return 0
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f"card index query rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
