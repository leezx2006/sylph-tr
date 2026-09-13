from __future__ import annotations

import hashlib
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
REPORT = ROOT / "benchmarks/effectiveness/real-results-20260813.json"
CASES = [
    "smoke_executable",
    "shared_key_message",
    "public_key_encryption",
    "signed_identity_binding",
    "signed_dh_binding",
]


class RealEffectivenessReportTests(unittest.TestCase):
    def test_frozen_real_experiment_is_fail_closed_and_hash_bound(self) -> None:
        report = json.loads(REPORT.read_text(encoding="utf-8"))
        self.assertEqual(report["design"]["cases"], CASES)
        self.assertEqual(report["cost_accounting"]["pipeline_requests"], 15)
        self.assertEqual(report["toolchain"]["vector_documents"], 26938)
        for condition in report["conditions"].values():
            self.assertEqual(condition["samples"], 5)
            self.assertEqual(condition["strict_successes"], 0)
        self.assertFalse(report["search_audit"]["verified_success"])
        self.assertEqual(report["search_audit"]["patch_rejections"], 4)
        for item in report["evidence"].values():
            path = ROOT / item["path"]
            self.assertTrue(path.is_file(), item["path"])
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), item["sha256"])


if __name__ == "__main__":
    unittest.main()
