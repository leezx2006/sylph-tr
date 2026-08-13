from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "tools" / "rag" / "evaluate_rag_generation_ab.py"
SPEC = importlib.util.spec_from_file_location("rag_ablation", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class RagAblationTests(unittest.TestCase):
    def test_ablation_explicitly_selects_closed_book_and_hybrid(self) -> None:
        calls = []

        def fake_http(_base, path, *, payload=None, timeout=300):
            calls.append((path, payload, timeout))
            if path == "/api/generation-requests":
                return {"request_id": f"request-{len(calls)}"}
            return {"agent_result": {"model_spthy": "theory T\nbegin\nend\n"}}

        with patch.object(MODULE, "_http_json", side_effect=fake_http):
            MODULE.generate_candidate(
                "http://example.invalid", {"natural_language": "test"},
                condition="baseline", rag_hits=[], model="test", temperature=0.0,
            )
            MODULE.generate_candidate(
                "http://example.invalid", {"natural_language": "test"},
                condition="rag", rag_hits=[], model="test", temperature=0.0,
            )
        creates = [payload for path, payload, _ in calls if path == "/api/generation-requests"]
        self.assertEqual(
            [payload["retrieval_mode"] for payload in creates],
            ["closed_book", "hybrid"],
        )
        rag_run = next(
            payload for path, payload, _ in calls
            if path.endswith("request-3/deepseek-run")
        )
        self.assertNotIn("[R1]", rag_run["extra_instruction"])

    def test_retrieval_is_trusted_and_benchmark_is_excluded(self) -> None:
        hits = MODULE.retrieve_trusted_context(
            MODULE.CASE_CONFIG["shared_key_message"]["query"]
        )
        self.assertEqual(len(hits), 3)
        for hit in hits:
            self.assertIn(
                hit["retrieval_tier"],
                {"T1_analyzed_reference", "T2_trusted_unreproduced"},
            )
            self.assertNotEqual(hit["model_source_family"], "sylph_tr_benchmark")
            source_path = hit["source_path"].lower().replace("\\", "/")
            self.assertNotIn("benchmark/upstream", source_path)
            self.assertNotIn("benchmarks/sylph_tr_legacy", source_path)

    def test_summary_uses_paired_differences_and_strict_fcr(self) -> None:
        records = []
        for case_id, baseline, rag in (("a", 0.0, 1.0), ("b", 1.0, 1.0)):
            for condition, value in (("baseline", baseline), ("rag", rag)):
                metrics = {metric: value for metric in MODULE.METRICS}
                records.append(
                    {
                        "case_id": case_id,
                        "repetition": 1,
                        "condition": condition,
                        "metrics": metrics,
                        "stages": [],
                    }
                )
        summary = MODULE.summarize(records)
        effect = summary["paired_effects"]["pipeline_pass_rate"]
        self.assertEqual(effect["n_pairs"], 2)
        self.assertEqual(effect["mean_difference"], 0.5)
        self.assertEqual(
            summary["paired_effects"]["pipeline_mcnemar"]["rag_only_successes"],
            1,
        )


if __name__ == "__main__":
    unittest.main()
