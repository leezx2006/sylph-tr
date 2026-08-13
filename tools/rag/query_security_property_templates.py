#!/usr/bin/env python3
"""Query the validated Tamarin security-property template library."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.rag.property_templates import retrieve_property_templates  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("query")
    parser.add_argument(
        "--index",
        type=Path,
        default=ROOT / "knowledge_base" / "security_property_templates" / "property_templates.sqlite3",
    )
    parser.add_argument("--family", action="append", default=[])
    parser.add_argument("--property-type", action="append", default=[])
    parser.add_argument("--include-unverified", action="store_true")
    parser.add_argument("--top-k", type=int, default=5)
    args = parser.parse_args()
    hits = retrieve_property_templates(
        args.index,
        args.query,
        families=args.family,
        property_types=args.property_type,
        verified_only=not args.include_unverified,
        top_k=args.top_k,
    )
    print(json.dumps(hits, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
