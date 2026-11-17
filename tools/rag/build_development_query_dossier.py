#!/usr/bin/env python3
"""Generate a source-bound, non-gold review packet for development queries."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.development_query_dossier import build_development_query_dossier  # noqa: E402
from sylph_tr.rag.source_ledger import (  # noqa: E402
    validate_card_source_bindings, verify_source_ledger,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--queries", type=Path, required=True)
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--source-ledger", type=Path,
                        default=ROOT / "knowledge_base/rag_sources/source_ledger.json")
    parser.add_argument("--repository-root", type=Path, default=ROOT)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.report.exists():
            raise ValueError("development dossier report already exists")
        query_file = json.loads(args.queries.read_text(encoding="utf-8"))
        catalog = json.loads(args.catalog.read_text(encoding="utf-8"))
        ledger = json.loads(args.source_ledger.read_text(encoding="utf-8"))
        if not verify_source_ledger(args.source_ledger, root=args.repository_root)["ok"]:
            raise ValueError("source ledger files or passages failed verification")
        if not validate_card_source_bindings(catalog["documents"], ledger)["ok"]:
            raise ValueError("development cards are not bound to the verified passages")
        report = build_development_query_dossier(query_file, catalog, ledger)
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps({"report": str(args.report), "queries": report["query_count"],
                          "proposed_no_answer": report["proposed_no_answer_count"]},
                         ensure_ascii=False))
        return 0
    except (OSError, ValueError, KeyError, TypeError) as exc:
        print(f"development dossier rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
