"""Query the local paper-aligned Tamarin RAG index."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.rag.paper_aligned import retrieve  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("query")
    parser.add_argument("--index", type=Path, default=ROOT / "knowledge_base/active/tamarin_rag.sqlite3")
    parser.add_argument(
        "--capability",
        choices=["generation", "completion", "correction", "transformation", "interpretation"],
        default="generation",
    )
    parser.add_argument("--property-family", action="append", default=[])
    parser.add_argument("--attacker", action="append", default=[])
    parser.add_argument("--crypto", action="append", default=[])
    parser.add_argument("--top-k", type=int, default=3)
    args = parser.parse_args()
    hits = retrieve(
        args.index,
        args.query,
        capability=args.capability,
        property_families=args.property_family,
        attacker_models=args.attacker,
        crypto_primitives=args.crypto,
        top_k=args.top_k,
    )
    print(json.dumps({"query": args.query, "hits": hits}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
