from __future__ import annotations

import importlib.util
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "tools" / "evaluation" / "verify_fixed_effectiveness.py"
SPEC = importlib.util.spec_from_file_location("verify_fixed_effectiveness", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)

RUNNER_SCRIPT = ROOT / "tools" / "generation" / "evaluate_current_small.py"
RUNNER_SPEC = importlib.util.spec_from_file_location("evaluate_current_small", RUNNER_SCRIPT)
assert RUNNER_SPEC is not None and RUNNER_SPEC.loader is not None
RUNNER = importlib.util.module_from_spec(RUNNER_SPEC)
RUNNER_SPEC.loader.exec_module(RUNNER)


class EffectivenessBaselineTests(unittest.TestCase):
    def test_fixed_samples_and_historical_evidence_are_unchanged(self) -> None:
        report = MODULE.verify(require_local_history=False)
        self.assertTrue(report["ok"], report["errors"])
        pair = report["hybrid_rag_51_pair"]
        self.assertEqual(pair["sample_pairs"], 51)
        self.assertAlmostEqual(pair["baseline"]["parser_accepted_or_timed_out"], 7 / 51)
        self.assertAlmostEqual(pair["hybrid_rag"]["parser_accepted_or_timed_out"], 25 / 51)
        self.assertAlmostEqual(pair["baseline"]["strict_analyzed"], 2 / 51)
        self.assertAlmostEqual(pair["hybrid_rag"]["strict_analyzed"], 2 / 51)

    def test_paid_search_experiment_records_real_failure_without_promoting_it(self) -> None:
        report = MODULE.verify(require_local_history=False)
        self.assertEqual(
            report["verifier_guided_pair"]["status"],
            "completed_real_tamarin_no_strict_success",
        )
        self.assertEqual(
            report["verifier_guided_pair"]["observed"],
            {"successes": 0, "total": 5},
        )
        self.assertTrue(report["verifier_guided_pair"]["result"]["real_tamarin"])

    def test_verifier_guided_runner_passes_the_frozen_budget(self) -> None:
        budget = {
            "beam_width": 4, "candidates_per_node": 4, "max_depth": 6,
            "max_model_calls": 40, "max_tamarin_calls": 30,
            "max_wall_seconds": 600, "per_tamarin_timeout": 60,
        }
        calls = []

        def fake_http(_base, path, *, payload=None, timeout=300):
            calls.append((path, payload, timeout))
            if path == "/api/generation-requests":
                return {"request_id": "fixed-request"}
            if path.endswith("/deepseek-run"):
                return {"agent_result": {
                    "model_spthy": "theory Fixed\nbegin\nend\n",
                    "generation_pipeline": {"stages": []},
                }}
            return {"job_id": "fixed-job"}

        completed = {
            "job_id": "fixed-job",
            "summary": {"summary": {name: 0.0 for name in RUNNER.METRICS}},
            "results": [{"overall_outcome": "failed", "stages": []}],
        }
        with tempfile.TemporaryDirectory() as directory, patch.object(
            RUNNER, "http_json", side_effect=fake_http
        ), patch.object(RUNNER, "wait_for_job", return_value=completed):
            output = Path(directory)
            (output / "candidates").mkdir()
            (output / "raw").mkdir()
            RUNNER.evaluate_case(
                "http://127.0.0.1:8788", "smoke_executable",
                model="deepseek-chat", reasoning_mode="verifier_guided_search",
                timeout_seconds=180, output=output, search_budget=budget,
            )
        deepseek_call = next(item for item in calls if item[0].endswith("/deepseek-run"))
        for key, value in budget.items():
            self.assertEqual(deepseek_call[1][key], value)
        self.assertEqual(deepseek_call[2], 720)


if __name__ == "__main__":
    unittest.main()
