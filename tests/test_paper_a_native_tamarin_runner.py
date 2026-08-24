from __future__ import annotations

import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "paper_a_main_runner",
    ROOT / "tools" / "research" / "run_semantic_feedback_main_experiment.py",
)
assert SPEC is not None and SPEC.loader is not None
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


class PaperANativeTamarinRunnerTests(unittest.TestCase):
    def setUp(self) -> None:
        self.block = {"model": "model-a", "seed": 7}
        self.requirement = {
            "input_packet": {
                "natural_language": "Alice authenticates Bob.",
                "threat_model": "Dolev-Yao",
                "security_goals": ["Alice authenticates Bob."],
                "modeling_notes": "",
            }
        }
        self.budgets = {
            "model_call_budget": 4,
            "initialization_model_call_budget": 8,
            "tamarin_call_budget": 4,
            "max_rounds": 3,
        }
        self.initial = {
            "schema_version": "paired-initial-candidate/1.0",
            "pair_id": "pair-a",
            "experiment_seed": 7,
            "source_sha256": "a" * 64,
        }

    def test_native_path_bypasses_only_pre_tamarin_constraint_routing(self) -> None:
        initialization = RUNNER.initialization_payload(
            self.block,
            self.requirement,
            self.budgets,
            generation_path="native_tamarin",
        )
        self.assertFalse(initialization["obligation_guidance_enabled"])
        self.assertEqual(4, initialization["tamarin_call_budget"])
        self.assertEqual("disabled", initialization["semantic_adequacy_mode"])

        condition = RUNNER.condition_payload(
            self.block,
            self.requirement,
            {"contract_id": "private"},
            None,
            {
                "condition": "adequacy_detect",
                "semantic_adequacy_mode": "detect",
            },
            self.initial,
            self.budgets,
            generation_path="native_tamarin",
        )
        self.assertFalse(condition["obligation_guidance_enabled"])
        self.assertEqual("detect", condition["semantic_adequacy_mode"])
        self.assertEqual(
            {"contract_id": "private"},
            condition["semantic_adequacy_contract"],
        )

    def test_default_path_keeps_production_constraint_routing(self) -> None:
        payload = RUNNER.initialization_payload(
            self.block, self.requirement, self.budgets
        )
        self.assertTrue(payload["obligation_guidance_enabled"])


if __name__ == "__main__":
    unittest.main()
