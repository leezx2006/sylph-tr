"""Query the model-first Tamarin catalog with hard facet filters."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.rag.model_catalog import retrieve_models  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("query")
    parser.add_argument("--index", type=Path, default=ROOT / "knowledge_base/active/model_catalog.sqlite3")
    parser.add_argument("--capability", action="append", default=[])
    parser.add_argument("--property-family", action="append", default=[])
    parser.add_argument("--property-label", action="append", default=[])
    parser.add_argument("--attacker", action="append", default=[])
    parser.add_argument("--crypto", action="append", default=[])
    parser.add_argument("--protocol", action="append", default=[])
    parser.add_argument("--include-fragments", action="store_true")
    parser.add_argument("--include-negative", action="store_true")
    parser.add_argument("--top-k", type=int, default=12)
    args = parser.parse_args()
    artifact_classes = ["complete_theory", "fragment"] if args.include_fragments else ["complete_theory"]
    hits = retrieve_models(
        args.index, args.query, capabilities=args.capability,
        property_families=args.property_family, property_labels=args.property_label,
        attacker_models=args.attacker, crypto_primitives=args.crypto,
        protocol_archetypes=args.protocol, artifact_classes=artifact_classes,
        trusted_only=not args.include_negative, top_k=args.top_k,
    )
    print(json.dumps({"query": args.query, "hits": hits}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
