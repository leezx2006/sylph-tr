#!/usr/bin/env python3
"""Download the pinned FastEmbed model into an external cache and verify it."""

from __future__ import annotations

import argparse
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.neural_vector import (  # noqa: E402
    RUNTIME_MODEL_NAME,
    _configured_text_embedding,
    _verify_cached_model_file,
)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--threads", type=int, default=2)
    args = parser.parse_args()
    cache = args.cache.expanduser().resolve()
    cache.mkdir(parents=True, exist_ok=True)
    TextEmbedding = _configured_text_embedding()
    encoder = TextEmbedding(
        model_name=RUNTIME_MODEL_NAME,
        cache_dir=str(cache),
        threads=max(1, args.threads),
        lazy_load=False,
    )
    list(encoder.embed(["Sylph-TR integrity probe"], batch_size=1))
    verified = _verify_cached_model_file(cache, required=True)
    print(f"verified pinned embedding model: {verified}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
