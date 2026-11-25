#!/usr/bin/env python3
"""Query the same hybrid retriever used by the backend."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag import HybridTamarinRetriever  # noqa: E402


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query")
    parser.add_argument("--obligation", action="append", default=[])
    parser.add_argument("--property-family", action="append", default=[])
    parser.add_argument("--top-k", type=int, default=8)
    parser.add_argument("--channel-mode", choices=("hybrid", "bm25_only", "vector_only", "chunk_only"), default="hybrid")
    graph = parser.add_mutually_exclusive_group()
    graph.add_argument("--graph", action="store_true", help="Explicitly enable diagnostic graph expansion")
    graph.add_argument("--no-graph", action="store_true")
    parser.add_argument("--context-token-budget", type=int, default=6000)
    parser.add_argument("--max-chunks-per-model", type=int, default=2)
    args = parser.parse_args()
    with HybridTamarinRetriever.from_repository(ROOT) as retriever:
        result = retriever.retrieve(
            query=args.query,
            obligation_ids=args.obligation or ["O_proof"],
            property_families=args.property_family,
            max_total_hits=args.top_k,
            channel_mode=args.channel_mode,
            graph_enabled=True if args.graph else False if args.no_graph else None,
            context_token_budget=args.context_token_budget,
            max_chunks_per_model=args.max_chunks_per_model,
        )
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
