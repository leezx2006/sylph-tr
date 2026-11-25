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


class HistoricalEffectivenessInputTests(unittest.TestCase):
    def test_fixed_samples_and_historical_evidence_are_unchanged(self) -> None:
        report = MODULE.verify(require_local_history=False)
        self.assertTrue(report["ok"], report["errors"])
        pair = report["hybrid_rag_51_pair"]
        self.assertEqual(pair["sample_pairs"], 51)
        self.assertAlmostEqual(pair["baseline"]["parser_accepted_or_timed_out"], 7 / 51)
        self.assertAlmostEqual(pair["hybrid_rag"]["parser_accepted_or_timed_out"], 25 / 51)
        self.assertAlmostEqual(pair["baseline"]["strict_analyzed"], 2 / 51)
        self.assertAlmostEqual(pair["hybrid_rag"]["strict_analyzed"], 2 / 51)

