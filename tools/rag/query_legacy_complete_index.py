#!/usr/bin/env python3
"""Query a completed isolated legacy index; never grants public-card admission."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sys
import time

import numpy as np


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.legacy_view_index import rank_legacy_complete_index  # noqa: E402
from sylph_tr.rag.neural_vector import (  # noqa: E402
    RUNTIME_MODEL_NAME, VECTOR_DIMENSIONS, _configured_text_embedding,
    _encoder_fingerprint, _verify_cached_model_file,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--index-root", type=Path, required=True)
    parser.add_argument("--expected-manifest-sha256", required=True)
    parser.add_argument("--model-cache", type=Path,
                        default=ROOT / "knowledge_base/vector_store/model_cache")
    parser.add_argument("--query", required=True)
    parser.add_argument("--top-k", type=int, default=10)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args(argv)
    if args.report.exists():
        parser.error("report already exists; refusing to overwrite evidence")
    if (not isinstance(args.expected_manifest_sha256, str)
            or len(args.expected_manifest_sha256) != 64
            or any(char not in "0123456789abcdef" for char in args.expected_manifest_sha256)):
        parser.error("expected manifest SHA-256 must be 64 lowercase hex characters")
    if not args.query.strip():
        parser.error("query must be nonempty")
    root_manifest_path = args.index_root / "manifest.json"
    if not root_manifest_path.is_file():
        raise ValueError("complete isolated legacy index manifest is unavailable")
    actual_root_sha = hashlib.sha256(root_manifest_path.read_bytes()).hexdigest()
    if actual_root_sha != args.expected_manifest_sha256:
        raise ValueError("legacy root manifest hash differs from expected pin")
    root_manifest = json.loads(root_manifest_path.read_text(encoding="utf-8"))
    if (root_manifest.get("status") != "complete_isolated_no_formal_admission"
            or root_manifest.get("namespace") != "legacy-isolated"):
        raise ValueError("legacy index is incomplete or outside the isolated namespace")
    if root_manifest["encoder_fingerprint"] != _encoder_fingerprint(args.model_cache):
        raise ValueError("legacy query encoder differs from index contract")
    os.environ.setdefault("HF_HUB_OFFLINE", "1")
    model_file = _verify_cached_model_file(args.model_cache, required=True)
    assert model_file is not None
    encoder = _configured_text_embedding()(
        model_name=RUNTIME_MODEL_NAME, cache_dir=str(args.model_cache),
        threads=1, lazy_load=True, enable_cpu_mem_arena=False,
        specific_model_path=str(model_file.parent), local_files_only=True,
    )
    started = time.perf_counter()
    query_vector = np.asarray(list(encoder.embed([args.query], batch_size=1)),
                              dtype="float32")
    _verify_cached_model_file(args.model_cache, required=True)
    if query_vector.shape != (1, VECTOR_DIMENSIONS):
        raise ValueError("legacy query encoder returned an invalid vector shape")
    hits = rank_legacy_complete_index(
        root=args.index_root, expected_manifest_sha256=args.expected_manifest_sha256,
        query_vector=query_vector[0], top_k=args.top_k,
    )
    report = {
        "schema_version": "sylph-tr.legacy-complete-query/1.0",
        "status": "isolated_development_query_no_formal_admission",
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "index_root": str(args.index_root.resolve()),
        "index_manifest_sha256": actual_root_sha,
        "encoder_fingerprint": root_manifest["encoder_fingerprint"],
        "query": args.query,
        "top_k": args.top_k,
        "hits": hits,
        "elapsed_seconds": round(time.perf_counter() - started, 3),
    }
    args.report.parent.mkdir(parents=True, exist_ok=True)
    args.report.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
    print(json.dumps({"report": str(args.report), "hits": len(hits),
                      "top_parent": hits[0]["parent_doc_id"] if hits else None,
                      "elapsed_seconds": report["elapsed_seconds"]}, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
