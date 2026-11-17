#!/usr/bin/env python3
"""Build resumable, isolated MiniLM shards for all validated legacy views."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
import time


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.legacy_view_index import build_legacy_complete_index  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--projection-dir", type=Path, required=True)
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--checkpoint-root", type=Path, required=True)
    parser.add_argument("--model-cache", type=Path,
                        default=ROOT / "knowledge_base/vector_store/model_cache")
    parser.add_argument("--shard-size", type=int, default=4096)
    parser.add_argument("--batch-size", type=int, default=1)
    parser.add_argument("--checkpoint-every", type=int, default=512)
    parser.add_argument("--max-new-shards", type=int,
                        help="Build at most this many new shards, then exit cleanly for a new process")
    parser.add_argument("--only-shard-number", type=int,
                        help="Build or verify only this zero-based shard; do not publish a root manifest")
    parser.add_argument("--publish-existing-only", action="store_true",
                        help="Validate all existing shards and publish the root only if none is missing")
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args(argv)
    for path in (args.output_root, args.checkpoint_root, args.report):
        if path.resolve().drive.upper() != "D:":
            parser.error("index, checkpoints and reports must remain on D: drive")
    if args.report.exists():
        parser.error("report already exists; refusing to overwrite evidence")
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    started = time.perf_counter()
    result = build_legacy_complete_index(
        projection_dir=args.projection_dir, output_root=args.output_root,
        checkpoint_root=args.checkpoint_root, model_cache=args.model_cache,
        shard_size=args.shard_size, batch_size=args.batch_size,
        checkpoint_every=args.checkpoint_every,
        max_new_shards=args.max_new_shards,
        only_shard_number=args.only_shard_number,
        publish_existing_only=args.publish_existing_only,
    )
    report = {
        "schema_version": "sylph-tr.legacy-sharded-build-run/1.0",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "repository_root": str(ROOT),
        "projection_dir": str(args.projection_dir.resolve()),
        "output_root": str(args.output_root.resolve()),
        "checkpoint_root": str(args.checkpoint_root.resolve()),
        "model_cache": str(args.model_cache.resolve()),
        "shard_size": args.shard_size, "batch_size": args.batch_size,
        "checkpoint_every": args.checkpoint_every,
        "max_new_shards": args.max_new_shards,
        "only_shard_number": args.only_shard_number,
        "publish_existing_only": args.publish_existing_only,
        "result": result,
        "elapsed_seconds": round(time.perf_counter() - started, 3),
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    print(json.dumps({"report": str(args.report), "status": result["status"],
                      "validated_views": result.get("validated_views", result.get("views")),
                      "new_shards": result["new_shards"],
                      "elapsed_seconds": report["elapsed_seconds"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
