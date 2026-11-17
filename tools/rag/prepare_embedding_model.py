#!/usr/bin/env python3
"""Prepare fixed-revision MiniLM files, verify all bytes, and probe offline."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.embedding_model_preparation import prepare_minilm_cache  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--reuse-cache", type=Path,
                        help="Copy fixed-revision files from an existing cache without downloading")
    parser.add_argument("--threads", type=int, default=1)
    parser.add_argument("--report", type=Path, help="New JSON evidence file outside the model cache")
    args = parser.parse_args()
    cache = args.cache.expanduser().resolve()
    if args.threads < 1:
        parser.error("threads must be positive")
    report = args.report.expanduser().resolve() if args.report else None
    if report is not None and (report.exists() or report == cache or report.is_relative_to(cache)):
        parser.error("report must be new and outside the model cache")
    try:
        if report is not None:
            report.parent.mkdir(parents=True, exist_ok=True)
        result = prepare_minilm_cache(cache, reuse_cache=args.reuse_cache, threads=args.threads)
        if report is not None:
            with report.open("x", encoding="utf-8") as stream:
                json.dump(result, stream, ensure_ascii=False, indent=2)
                stream.write("\n")
        print(json.dumps(result, ensure_ascii=False))
    except (ValueError, RuntimeError, OSError, ImportError) as error:
        print(json.dumps({"status": "error", "cache": str(cache), "error": str(error)}, ensure_ascii=False))
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
