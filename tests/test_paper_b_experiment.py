from __future__ import annotations

import json
from pathlib import Path
import sys
import unittest


ROOT = Path(__file__).resolve().parents[1]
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


class PaperBExperimentTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = json.loads(
            (ROOT / "benchmarks" / "effectiveness" / "phase5-full-evaluation-v1.json").read_text(
                encoding="utf-8"
            )
        )

    def test_frozen_matrix_has_720_workflows(self) -> None:
        frozen = build_frozen_experiment(self.source)
        self.assertEqual(frozen["task_count"], 40)
        self.assertEqual(frozen["method_count"], 6)
        self.assertEqual(frozen["workflow_count"], 720)
        self.assertEqual(tuple(frozen["methods"]), PAPER_B_METHODS)
        self.assertEqual(len(frozen["experiment_sha256"]), 64)
        self.assertEqual(frozen["primary_endpoint_name"], "bounded_strict_completion")
        self.assertEqual(frozen["runner_protocol_revision"], "paper-b-confirmatory-v4")
        self.assertIn("security_goals", frozen["unsupported_endpoints"])

    def test_contract_is_derived_without_candidate_access(self) -> None:
        task = next(
            row
            for row in self.source["tasks"]
            if row["split"] == "test" and "authentication" in row["security_properties"]
        )
        actions = required_actions_for_task(task)
        self.assertIn(("Running", 2), {(row.name, row.arity) for row in actions})
        self.assertIn(("Commit", 2), {(row.name, row.arity) for row in actions})

    def test_all_held_out_gold_prefixes_survive_local_constraints(self) -> None:
        tasks = [row for row in self.source["tasks"] if row["split"] == "test"]
        results = [evaluate_gold_prefix(row) for row in tasks]
        self.assertEqual([row.failure for row in results if not row.passed], [])
        self.assertTrue(all(row.prefix_count == row.schema_covered_prefixes for row in results))

    def test_gold_state_materialization_completes(self) -> None:
        task = next(row for row in self.source["tasks"] if row["split"] == "test")
        state = materialize_gold_state(task)
        self.assertTrue(state.completed)
        self.assertGreaterEqual(len(state.required_actions), 3)

    def test_certificate_benchmark_covers_all_nine_kinds(self) -> None:
        cases = stable_certificate_benchmark_cases()
        self.assertEqual(len(cases), 9)
        self.assertEqual(len({kind for _, _, kind in cases}), 9)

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


if __name__ == "__main__":
    unittest.main()
