from __future__ import annotations

import ast
import importlib.util
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools/generation/evaluate_autosm_prompts.py"
SPEC = importlib.util.spec_from_file_location("evaluate_autosm_prompts", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class AutoSMPromptEvaluationTests(unittest.TestCase):
    def test_full_paper_benchmark_is_pinned(self) -> None:
        self.assertEqual(len(MODULE.UPSTREAM_CASES), 18)
        self.assertEqual(len(MODULE.UPSTREAM_COMMIT), 40)
        self.assertEqual(set(MODULE.PILOT_CASES), {"example", "toy", "nspk"})

    def test_autosm_message_order_matches_upstream_implementation(self) -> None:
        prompts = {name: name for name in MODULE.PROMPT_VARIABLES}
        messages = MODULE.autosm_ccg_messages(prompts)
        self.assertEqual(len(messages), 11)
        self.assertEqual(
            messages[0], {"role": "system", "content": "sys_ccg_prompt"}
        )
        self.assertEqual(
            [message["content"] for message in messages[3:7]],
            [
                "second_ccg_question",
                "fourth_ccg_question",
                "fourth_ccg_answer",
                "second_ccg_answer",
            ],
        )

    def test_literal_prompt_loader_does_not_execute_upstream_code(self) -> None:
        assignments = "\n".join(
            f'{name} = "{name}"' for name in MODULE.PROMPT_VARIABLES
        )
        with tempfile.TemporaryDirectory() as directory:
            prompt_file = Path(directory) / "prompt_all.py"
            prompt_file.write_text(
                assignments + "\nraise RuntimeError('must not execute')\n",
                encoding="utf-8",
            )
            loaded = MODULE.load_literal_assignments(prompt_file)
            self.assertEqual(loaded["sys_ccg_prompt"], "sys_ccg_prompt")
            ast.parse(prompt_file.read_text(encoding="utf-8"))

    def test_protocol_family_leakage_filter(self) -> None:
        hit = {
            "source_path": "official/examples/classic/NSPK3.spthy",
            "text": "lemma nonce_secrecy",
        }
        self.assertTrue(
            MODULE.is_contaminated_hit(
                hit, MODULE.PILOT_CASES["nspk"]["deny_terms"]
            )
        )
        unrelated = {"source_path": "examples/hash_chain.spthy", "text": "rule Step"}
        self.assertFalse(
            MODULE.is_contaminated_hit(
                unrelated, MODULE.PILOT_CASES["nspk"]["deny_terms"]
            )
        )

    def test_lambda_extraction_accepts_autosm_comments(self) -> None:
        self.assertEqual(
            MODULE.extract_lambda("prefix /* Gen(Alice, Na) */ suffix"),
            "Gen(Alice, Na)",
        )


if __name__ == "__main__":
    unittest.main()
