"""Build the persistent CrypFormBench-aligned Tamarin RAG index."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.rag.paper_aligned import build_index  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=ROOT / "knowledge_base/active")
    parser.add_argument("--max-file-mb", type=float, default=1.0)
    args = parser.parse_args()
    manifest = build_index(
        ROOT,
        args.output,
        max_file_bytes=max(1, int(args.max_file_mb * 1024 * 1024)),
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
