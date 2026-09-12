"""Run and persist the numbered 144-case core regression baseline."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "src"))

from tools.testing.run_test_group import CORE_MODULES  # noqa: E402


def flatten(suite: unittest.TestSuite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from flatten(item)
        else:
            yield item


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    suite = unittest.defaultTestLoader.loadTestsFromNames(CORE_MODULES)
    tests = list(flatten(suite))
    stream = io.StringIO()
    result = unittest.TextTestRunner(stream=stream, verbosity=2).run(
        unittest.TestSuite(tests)
    )
    failed = {test.id(): detail for test, detail in result.failures}
    errors = {test.id(): detail for test, detail in result.errors}
    skipped = {test.id(): reason for test, reason in result.skipped}
    rows = []
    for index, test in enumerate(tests, start=1):
        test_id = test.id()
        status = "failed" if test_id in failed else "error" if test_id in errors else "skipped" if test_id in skipped else "passed"
        rows.append({"baseline_id": f"B{index:03d}", "test_id": test_id, "status": status})
    payload = {
        "schema_version": "sylph-tr.core-baseline/1.0",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "count": len(rows),
        "passed": sum(row["status"] == "passed" for row in rows),
        "failed": sum(row["status"] in {"failed", "error"} for row in rows),
        "skipped": sum(row["status"] == "skipped" for row in rows),
        "cases": rows,
        "runner_output_sha256": hashlib.sha256(stream.getvalue().encode()).hexdigest(),
    }
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: payload[key] for key in ("count", "passed", "failed", "skipped", "runner_output_sha256")}))
    return 0 if result.wasSuccessful() and len(rows) == 144 else 1


if __name__ == "__main__":
    raise SystemExit(main())
