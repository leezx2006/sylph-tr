"""Validate a candidate template, governance, semantic and neural bundle."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sqlite3
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.template_promotion import validate_template_promotion_bundle  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository-root", type=Path, default=ROOT)
    parser.add_argument("--template-library-root", type=Path, required=True)
    parser.add_argument("--governance-root", type=Path, required=True)
    parser.add_argument("--semantic-root", type=Path, required=True)
    parser.add_argument("--neural-root", type=Path, required=True)
    parser.add_argument("--model-cache", type=Path, required=True)
    args = parser.parse_args()
    os.environ["HF_HUB_OFFLINE"] = "1"
    try:
        report = validate_template_promotion_bundle(
            args.repository_root, args.template_library_root, args.governance_root,
            args.semantic_root, args.neural_root, model_cache=args.model_cache,
        )
    except (OSError, ValueError, KeyError, IndexError, TypeError, sqlite3.DatabaseError) as exc:
        print(json.dumps({"status": "rejected", "reason": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
