from __future__ import annotations

from pathlib import Path
import unittest

from sylph_tr.rag import ObligationAwareRetriever, retrieval_query_from_workflow


ROOT = Path(__file__).resolve().parents[1]


class ObligationAwareRagTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.retriever = ObligationAwareRetriever.from_repository(ROOT)

    def test_corpus_is_chunked_and_known_buggy_models_are_excluded(self) -> None:
        stats = self.retriever.stats()
        self.assertGreaterEqual(stats["source_count"], 40)
        self.assertGreaterEqual(stats["chunk_count"], 70)
        self.assertNotIn("benchmark_reference", stats["source_tiers"])
        self.assertIn("teaching_example", stats["source_tiers"])
        self.assertIn("trace_witness_templates", stats["categories"])
        self.assertIn("rule_templates", stats["categories"])
        self.assertEqual(len(stats["corpus_hash"]), 64)
        paths = {chunk.source_path for chunk in self.retriever.chunks}
        self.assertTrue(any(path.endswith(".spthy") for path in paths))
        self.assertTrue(any(path.startswith("third_party/tamarin-book/") for path in paths))
        self.assertFalse(any("buggy_" in path for path in paths))
        self.assertFalse(any(path.startswith("benchmark/upstream/") for path in paths))
        self.assertFalse(any(path.startswith("benchmarks/sylph_tr_legacy/") for path in paths))

    def test_vost_proof_state_drives_failure_specific_retrieval(self) -> None:
        query, obligations = retrieval_query_from_workflow(
            {
                "input_packet": {"natural_language": "signed challenge"},
                "proof_state": {
                    "phase": "skeleton",
                    "failure_codes": ["source.rule_variable_binding"],
                    "open_obligations": ["Tamarin_check"],
                },
            }
        )
        self.assertIn("vost_phase skeleton", query)
        self.assertIn("source.rule_variable_binding", query)
        self.assertEqual(obligations, ["Tamarin_check"])

    def test_reachability_obligation_prefers_exists_trace_chunks_with_provenance(self) -> None:
        result = self.retriever.retrieve(
            query="fresh nonce complete honest execution trace",
            obligation_ids=["O_live_theta"],
            top_k_per_obligation=3,
        )
        self.assertEqual(result["obligation_ids"], ["O_live_theta"])
        self.assertTrue(result["hits"])
        self.assertEqual(result["hits"][0]["kind"], "lemma")
        self.assertIn("exists_trace", result["hits"][0]["tags"])
        self.assertIn("trace_witness_templates", result["hits"][0]["categories"])
        self.assertIn(
            "trace_witness_templates",
            result["hits"][0]["routing_evidence"]["category_matches"],
        )
        for hit in result["hits"]:
            self.assertEqual(len(hit["source_sha256"]), 64)
            self.assertIn(
                hit["source_tier"],
                {"teaching_example", "official_example"},
            )
            self.assertNotIn("buggy_", hit["source_path"])

    def test_category_filter_constrains_routed_results(self) -> None:
        result = self.retriever.retrieve(
            query="fresh nonce complete honest execution trace",
            obligation_ids=["O_live_theta", "O_sim"],
            categories=["trace_witness_templates"],
            top_k_per_obligation=3,
        )
        self.assertEqual(result["category_filter"], ["trace_witness_templates"])
        self.assertTrue(result["hits"])
        for hit in result["hits"]:
            self.assertIn("trace_witness_templates", hit["categories"])

    def test_feedback_routes_retrieval_to_failed_obligations(self) -> None:
        query, obligations = retrieval_query_from_workflow(
            {
                "input_packet": {
                    "natural_language": "Alice authenticates to Bob",
                    "security_goals": ["Bob acceptance implies Alice sent"],
                },
                "required_obligations": [{"id": "O_sim"}, {"id": "O_proof"}],
                "feedback": [
                    {
                        "obligation_id": "O_pres_snd",
                        "facts": {"missing_goals": ["authentication"]},
                    },
                    {
                        "obligation_id": "Tamarin_check",
                        "facts": {"stderr": "lemma falsified"},
                    },
                ],
            }
        )
        self.assertEqual(obligations, ["O_pres_snd", "Tamarin_check"])
        self.assertIn("lemma falsified", query)


if __name__ == "__main__":
    unittest.main()
