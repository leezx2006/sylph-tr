from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.paper_b_experiment import (
    PAPER_B_METHODS,
    build_frozen_experiment,
    evaluate_gold_prefix,
    materialize_gold_state,
    required_actions_for_task,
    stable_certificate_benchmark_cases,
)
from sylph_tr.benchmark.paper_b_security_endpoint import paper_b_property_bundle


class HistoricalPaperBManifestTests(unittest.TestCase):
    def test_v7_manifest_uses_strong_bound_endpoint_without_relabeling_v6(self) -> None:
        manifest = json.loads(
            (
                ROOT
                / "benchmarks"
                / "paper-b"
                / "full-experiment-v7-security-endpoint.json"
            ).read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["status"], "designed_not_executed_security_endpoint_v2")
        self.assertEqual(
            manifest["primary_endpoint"],
            "executability_proved and security_goal_proved and semantic_fidelity_passed",
        )
        authentication = next(
            task
            for task in manifest["tasks"]
            if "authentication" in task["security_properties"]
        )
        signatures = {
            (row["name"], row["arity"]) for row in authentication["required_actions"]
        }
        self.assertIn(("Running", 5), signatures)
        self.assertIn(("Commit", 5), signatures)
        bundle = paper_b_property_bundle(authentication)
        self.assertTrue(bundle["passed"], bundle["violations"])
        self.assertNotIn("property_ast", bundle["public_contract"])

