#!/usr/bin/env python3
"""Vectorize every active chunk, model record, and verified property template."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import os
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.neural_vector import build_neural_vector_store  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--batch-size", type=int, default=64)
    parser.add_argument("--threads", type=int, default=8)
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "knowledge_base" / "vector_store",
        help="Destination for the generated index; use a separate directory for migration",
    )
    parser.add_argument(
        "--model-cache",
        type=Path,
        default=Path(os.environ["SYLPH_TR_VECTOR_MODEL_CACHE"])
        if os.environ.get("SYLPH_TR_VECTOR_MODEL_CACHE")
        else ROOT / ".cache" / "fastembed",
    )
    parser.add_argument(
        "--temporary-parent",
        type=Path,
        default=None,
        help="ASCII-only temporary directory for FAISS on Windows Unicode paths",
    )
    parser.add_argument("--checkpoint-dir", type=Path,
                        help="Stable ASCII-only directory for resumable full builds")
    parser.add_argument("--checkpoint-every", type=int, default=1024,
                        help="Save a verified FAISS/SQLite snapshot after this many documents")
    args = parser.parse_args()
    manifest = build_neural_vector_store(
        chunks_jsonl=ROOT / "knowledge_base/active/chunks.jsonl",
        models_jsonl=ROOT / "knowledge_base/active/models.jsonl",
        templates_jsonl=ROOT / "knowledge_base/security_property_templates/templates.jsonl",
        output_dir=args.output_dir,
        model_cache=args.model_cache,
        batch_size=args.batch_size,
        threads=args.threads,
        temporary_parent=args.temporary_parent,
        checkpoint_dir=args.checkpoint_dir,
        checkpoint_every=args.checkpoint_every,
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
