#!/usr/bin/env python3
"""Build the governed model-first retrieval index."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.model_level import build_model_level_index  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository-root", type=Path, default=ROOT)
    parser.add_argument("--governance-root", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    manifest = build_model_level_index(
        args.repository_root, args.output, governance_root=args.governance_root
    )
    print(json.dumps(manifest, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
