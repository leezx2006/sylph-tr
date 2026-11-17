"""Switch a validated governance stage while archiving the prior directory."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sqlite3
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.governance_bundle import activate_staged_governance_bundle  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository-root", type=Path, default=ROOT)
    parser.add_argument("--staging-root", type=Path, required=True)
    parser.add_argument("--archive-root", type=Path, required=True)
    parser.add_argument("--expected-corpus-hash", required=True)
    args = parser.parse_args()
    try:
        report = activate_staged_governance_bundle(
            args.repository_root,
            args.staging_root,
            args.archive_root,
            expected_corpus_hash=args.expected_corpus_hash,
        )
    except (OSError, ValueError, KeyError, RuntimeError, sqlite3.DatabaseError) as exc:
        print(json.dumps({"status": "failed", "reason": str(exc)}, ensure_ascii=False))
        return 1
    print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
