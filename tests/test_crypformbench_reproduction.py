from __future__ import annotations

import importlib.util
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "crypformbench" / "reproduce.py"
SPEC = importlib.util.spec_from_file_location("crypformbench_reproduce", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class CrypFormBenchReproductionTests(unittest.TestCase):
    def test_snapshot_matches_pinned_archive_shape(self) -> None:
        fetch_script = ROOT / "tools" / "crypformbench" / "fetch_snapshot.py"
        fetch_spec = importlib.util.spec_from_file_location("fetch_snapshot", fetch_script)
        assert fetch_spec is not None and fetch_spec.loader is not None
        fetch_module = importlib.util.module_from_spec(fetch_spec)
        fetch_spec.loader.exec_module(fetch_module)
        provenance = MODULE.read_json(ROOT / "benchmark" / "PROVENANCE.json")
        report = fetch_module.verify_snapshot(ROOT / "benchmark" / "upstream", provenance)
        self.assertTrue(report["ok"], report["errors"])
        self.assertEqual(report["snapshot"]["files"], 511)

    def test_snapshot_is_pinned_and_placeholder_harness_is_detected(self) -> None:
        audit = MODULE.audit_snapshot()
        self.assertEqual(audit["commit"], MODULE.UPSTREAM_COMMIT)
        self.assertEqual(audit["snapshot"]["files"], 511)
        self.assertIn("datasets/tasks.yaml", audit["missing_documented_inputs"])
        self.assertTrue(audit["placeholder_evidence"]["placeholder_generation"])
        self.assertTrue(audit["placeholder_evidence"]["placeholder_adapter_version"])

    def test_released_statistics_are_recomputed_without_upstream_code(self) -> None:
        rows = {row["model"]: row for row in MODULE.recompute_scores()}
        self.assertEqual(len(rows), 9)
        claude = rows["Claude-3.5-Sonnet-Coder"]
        self.assertAlmostEqual(claude["generation"], 24.2, places=1)
        self.assertAlmostEqual(claude["interpretation"], 91.7, places=1)
        self.assertGreater(claude["absolute_delta"]["transformation"], 9.0)

    def test_tamarin_extraction_is_complete_and_hash_bound(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "claude_generation"
            result = MODULE.extract_tamarin("claude-3-5-sonnet-coder", "generation", output)
            self.assertEqual(result["count"], 100)
            manifest = MODULE.read_json(output / "manifest.json")
            self.assertEqual(len(manifest["files"]), 100)
            first = manifest["files"][0]
            self.assertEqual(MODULE.sha256(output / first["filename"]), first["sha256"])


if __name__ == "__main__":
    unittest.main()
