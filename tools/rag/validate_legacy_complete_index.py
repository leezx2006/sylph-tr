#!/usr/bin/env python3
"""Read-only full validation of the completed isolated legacy view index."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.legacy_view_index import validate_legacy_complete_index  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index-root", type=Path, required=True)
    parser.add_argument("--projection-dir", type=Path, required=True)
    parser.add_argument("--expected-manifest-sha256", required=True)
    parser.add_argument("--model-cache", type=Path,
                        default=ROOT / "knowledge_base/vector_store/model_cache")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.report.exists():
        parser.error("report already exists; refusing to overwrite evidence")
    started = time.perf_counter()
    result = validate_legacy_complete_index(
        root=args.index_root, projection_dir=args.projection_dir,
        model_cache=args.model_cache,
        expected_manifest_sha256=args.expected_manifest_sha256,
    )
    report = {
        "schema_version": "sylph-tr.legacy-complete-index-validation/1.0",
        "validated_at_utc": datetime.now(timezone.utc).isoformat(),
        "index_root": str(args.index_root.resolve()),
        "projection_dir": str(args.projection_dir.resolve()),
        **result,
        "elapsed_seconds": round(time.perf_counter() - started, 3),
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    print(json.dumps({"report": str(args.report), "status": result["status"],
                      "views": result["views"], "parents": result["parents"],
                      "shards": result["shards"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
