#!/usr/bin/env python3
"""Preflight a saved six-module, three-arm RAG end-to-end evidence bundle."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.actual_end_to_end_acceptance import validate_actual_end_to_end  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--host-config", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if not args.bundle.is_absolute() or not args.host_config.is_absolute() or not args.report.is_absolute():
        parser.error("end-to-end bundle, host config and report paths must be absolute")
    if args.report.exists():
        parser.error("end-to-end report path must be unused")
    try:
        config = json.loads(args.host_config.read_text(encoding="utf-8"))
        result = validate_actual_end_to_end(args.bundle, config)
    except (OSError, UnicodeError, json.JSONDecodeError, TypeError, KeyError, ValueError) as exc:
        parser.error(f"end-to-end evidence rejected: {exc}")
    report = {"schema_version": "sylph-tr.rag-actual-end-to-end-preflight/1.0",
              "status": "native_artifact_and_coverage_checks_passed",
              "human_reviewer_identity_authenticated": False,
              "remote_provider_origin_authenticated": False,
              "result": result}
    args.report.parent.mkdir(parents=True, exist_ok=True)
    with args.report.open("x", encoding="utf-8", newline="\n") as handle:
        json.dump(report, handle, ensure_ascii=False, indent=2)
        handle.write("\n")
    print(json.dumps(report, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
