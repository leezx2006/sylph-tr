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
from sylph_tr.rag.card_encoding_view import VIEW_VERSION
from validate_reviewed_card_index import add_admission_arguments, load_checked  # noqa: E402
from card_hierarchy_arguments import load_hierarchy_arguments
from sylph_tr.rag.knowledge_hierarchy_routing import plan_hierarchy_routes


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    add_admission_arguments(parser)
    parser.add_argument("--task-id", help="Required formal host policy task ID")
    parser.add_argument("--query", required=True)
    parser.add_argument("--limit", type=int, default=10)
    parser.add_argument("--min-score", type=float, default=0.4)
    parser.add_argument("--threads", type=int, default=1)
    parser.add_argument("--report", type=Path)
    parser.add_argument("--module-id", action="append", default=[], help="Explicit six-module routing label")
    parser.add_argument("--phase", choices=("initial", "retry", "repair"))
    args = parser.parse_args()
    try:
        snapshot, index = load_checked(args)
        with index:
            allowed = snapshot.allowed_documents(args.task_id)
            allowed_ids = {row["document_id"] for row in allowed}
            hierarchy, routing = load_hierarchy_arguments(args, snapshot=snapshot, repository_root=ROOT)
            route = None
            if hierarchy is not None:
                if not args.module_id or args.phase is None:
                    raise ValueError("hierarchy.query: explicit modules and phase required")
                route = plan_hierarchy_routes(hierarchy=hierarchy, documents=allowed,
                    query_modules={"query": args.module_id}, phase=args.phase, config=routing)
                allowed_ids = set(route["query_allowed_document_ids"]["query"])
            elif args.module_id or args.phase is not None:
                raise ValueError("hierarchy.query: module/phase controls require a host-pinned classification")
            with CardIndexQueryEngine(index, model_cache=args.model_cache, threads=args.threads,
                    **({'encoder_profile': args.encoder_profile} if args.encoder_profile != 'minilm' else {}),
                    **({'encoding_view_version': args.encoding_view_version} if args.encoding_view_version != VIEW_VERSION else {})) as engine:
                hits = engine.search(args.query, allowed_document_ids=allowed_ids,
                                     limit=args.limit, min_score=args.min_score)
            report = {"status": "matched" if hits else "no_match",
                      "namespace": args.namespace, "query_sha256": canonical_sha256(args.query),
                      "index_manifest_sha256": canonical_sha256(index.manifest),
                      "allowed_document_count": len(allowed_ids),
                      "min_score": args.min_score, "hits": hits}
            if route is not None:
                report["hierarchy_route"] = route
                report["scope"] = "Raw dense index diagnostic; not applicability assessment or whole-card model delivery."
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
