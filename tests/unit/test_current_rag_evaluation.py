from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def load_script(name: str, relative: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


EVALUATOR = load_script("current_rag_evaluator", "tools/crypformbench/evaluate_current_rag.py")
RUNNER = load_script("current_rag_runner", "tools/crypformbench/run_tamarin_replay.py")


class CurrentRagEvaluationTests(unittest.TestCase):
    def test_extract_code_keeps_one_complete_theory(self) -> None:
        response = "preface\n```spthy\ntheory Demo\nbegin\nend\n```\ntrailing"
        self.assertEqual(EVALUATOR.extract_code(response), "theory Demo\nbegin\nend\n")

    def test_extract_code_rejects_incomplete_response(self) -> None:
        with self.assertRaisesRegex(ValueError, "complete Tamarin theory"):
            EVALUATOR.extract_code("theory Truncated\nbuiltins: hashing")

    def test_holdout_context_is_rejected(self) -> None:
        result = {
            "hits": [
                {
                    "source_path": "benchmark/upstream/answers/heldout.spthy",
                    "text": "theory Leaked begin end",
                }
            ]
        }
        with self.assertRaisesRegex(RuntimeError, "leakage"):
            EVALUATOR.compact_context(result)

    def test_exact_mcnemar_probability(self) -> None:
        self.assertAlmostEqual(EVALUATOR.mcnemar_p(22, 4), 0.0005335211753845215)

    def test_runner_recognizes_tamarin_syntax_failures(self) -> None:
        for message in (
            'unexpected "="',
            "facts must start with upper-case letters",
            "undefined predicate Eq/2",
        ):
            self.assertRegex(message, RUNNER.PARSE_ERRORS)


if __name__ == "__main__":
    unittest.main()
