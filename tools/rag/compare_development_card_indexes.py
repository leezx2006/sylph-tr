#!/usr/bin/env python3
"""Compare two independently validated development card indexes view by view."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.card_index_admission import load_card_snapshot, open_card_index  # noqa: E402
from sylph_tr.rag.card_vector_index import compare_card_index_vectors  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--source-ledger", type=Path,
                        default=ROOT / "knowledge_base/rag_sources/source_ledger.json")
    parser.add_argument("--left-index", type=Path, required=True)
    parser.add_argument("--right-index", type=Path, required=True)
    parser.add_argument("--model-cache", type=Path,
                        default=ROOT / "knowledge_base/vector_store/model_cache")
    parser.add_argument("--atol", type=float, default=1e-5)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    try:
        if args.report.exists():
            raise ValueError("comparison report already exists")
        snapshot = load_card_snapshot(namespace="development", source_ledger=args.source_ledger,
            repository_root=ROOT, catalog_path=args.catalog)
        with open_card_index(snapshot=snapshot, namespace="development",
                             index_dir=args.left_index, model_cache=args.model_cache) as left:
            with open_card_index(snapshot=snapshot, namespace="development",
                                 index_dir=args.right_index, model_cache=args.model_cache) as right:
                report = compare_card_index_vectors(left, right, atol=args.atol)
        report["left_index"] = str(args.left_index.resolve())
        report["right_index"] = str(args.right_index.resolve())
        args.report.parent.mkdir(parents=True, exist_ok=True)
        args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if report["ok"] else 2
    except (OSError, ValueError, KeyError, RuntimeError) as exc:
        print(f"card index comparison rejected: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
