"""Build and validate governance, model-level and graph indexes in a new stage."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sqlite3
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.governance_bundle import build_staged_governance_bundle  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository-root", type=Path, default=ROOT)
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--template-library-root", type=Path,
                        help="Candidate template library to bind before a controlled switch")
    args = parser.parse_args()
    try:
        report = build_staged_governance_bundle(
            args.repository_root, args.output_root,
            template_library_root=args.template_library_root,
        )
    except (OSError, ValueError, KeyError, sqlite3.DatabaseError) as exc:
        print(json.dumps({
            "status": "failed",
            "output_root": str(args.output_root.resolve()),
            "reason": str(exc),
        }, ensure_ascii=False))
        return 1
    print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
