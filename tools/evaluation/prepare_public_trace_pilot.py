"""Prepare public pilot artifacts; there is deliberately no --execute mode."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.evaluation.public_trace_pilot import prepare_public_trace_pilot, write_preparation


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path, help="New artifact directory; existing paths are rejected")
    args = parser.parse_args()
    report = prepare_public_trace_pilot(ROOT)
    path = write_preparation(report, args.output)
    print(json.dumps({"schema_version": report["schema_version"], "output": str(path),
        "all_offline_expectations_met": report["all_offline_expectations_met"],
        "actual_external_calls": report["actual_external_calls"], "ready": False, "accepted": False,
        "real_execution_implemented": False}, ensure_ascii=False))
    return 0 if report["all_offline_expectations_met"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
