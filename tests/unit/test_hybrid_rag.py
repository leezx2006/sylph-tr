from __future__ import annotations

from pathlib import Path
import unittest

from sylph_tr.rag import HybridTamarinRetriever


ROOT = Path(__file__).resolve().parents[2]


class HybridRagTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.retriever = HybridTamarinRetriever.from_repository(ROOT)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.retriever.close()

    def assert_bound_template_scope(self, result) -> None:
        templates = [hit for hit in result["hits"] if hit["context_type"] == "property_template"]
        self.assertTrue(templates)
        for hit in templates:
            self.assertEqual(hit["governance"]["verification_status"], "fixture_pair_verified")
            self.assertIn("no target-protocol", hit["governance"]["verification_scope"])
            self.assertEqual(hit["verification_scope"], "fixed_template_fixture_pair_only")

    def test_bound_template_enters_vector_context_with_limited_proof_scope(self) -> None:
        result = self.retriever.retrieve(
            query="event reachability exists trace target event",
            obligation_ids=[],
            max_total_hits=5,
            channel_mode="vector_only",
        )
        self.assert_bound_template_scope(result)

    def test_stats_prove_all_persisted_channels_are_live(self) -> None:
        stats = self.retriever.stats()
        self.assertEqual(stats["retriever"], "hybrid-tamarin-rag-v3-model-first")
        self.assertEqual(stats["governance"]["benchmark_generation_leakage_count"], 0)
        self.assertEqual(set(stats["channels"]), {
            "model_first", "property_template_bm25", "semantic_vector", "neural_vector", "structural_chunk_bm25",
            "model_catalog_bm25", "obligation_bm25",
        })
        self.assertEqual(
            stats["channels"]["semantic_vector"]["documents"],
            stats["governance"]["document_count"],
        )
        self.assertEqual(
            stats["channels"]["neural_vector"]["documents"],
            stats["chunk_count"] + stats["model_count"] + stats["property_template_count"],
        )
        self.assertEqual(stats["channels"]["neural_vector"]["dimensions"], 384)
        self.assertEqual(stats["property_template_count"], 10)
        self.assertEqual(stats["channels"]["model_catalog_bm25"]["models"], stats["model_count"])
        self.assertEqual(stats["channels"]["structural_chunk_bm25"]["chunks"], stats["chunk_count"])
        self.assertEqual(len(stats["corpus_hash"]), 64)

    def test_hybrid_keeps_code_context_when_bound_templates_are_available(self) -> None:
        result = self.retriever.retrieve(
            query="会话结束后长期私钥被偷也不能恢复旧会话密钥",
            obligation_ids=["O_pres_snd", "O_proof"],
            max_total_hits=8,
        )
        self.assertEqual(result["retriever"], "hybrid-tamarin-rag-v3-model-first")
        self.assert_bound_template_scope(result)
        self.assertEqual(result["channels"]["property_template_bm25"], 0)
        self.assertTrue(any(hit["context_type"] == "code_example" for hit in result["hits"]))
        self.assertTrue(all(hit["fusion"]["channels"] for hit in result["hits"]))
        self.assertGreater(result["channels"]["semantic_vector"], 0)
        self.assertGreater(result["channels"]["neural_vector"], 0)
        self.assertGreater(result["channels"]["structural_chunk_bm25"], 0)
        self.assertTrue(all(hit["governance"]["license_verified"] for hit in result["hits"]))

    def test_replay_paraphrase_keeps_family_filter_with_bound_template(self) -> None:
        result = self.retriever.retrieve(
            query="同一个令牌只能被服务器接受一次，重复报文不得再次成功",
            obligation_ids=["O_pres_snd"],
            property_families=["B"],
            max_total_hits=6,
        )
        self.assertTrue(result["hits"])
        self.assert_bound_template_scope(result)
        self.assertTrue(all(
            hit["property_family"] == "B" for hit in result["hits"]
            if hit["context_type"] == "property_template"
        ))
        self.assertEqual(result["property_family_filter"], ["B"])

    def test_english_post_session_compromise_uses_bound_template_only(self) -> None:
        result = self.retriever.retrieve(
            query="long-term key compromise after session completion must not expose old session keys",
            obligation_ids=["O_pres_snd", "O_proof"],
            property_families=["C"],
            max_total_hits=6,
        )
        self.assertTrue(result["hits"])
        self.assert_bound_template_scope(result)

    def test_cross_protocol_graph_changes_a_fixed_retrieval_result(self) -> None:
        request = {
            "query": "Generate a WireGuard authenticated key exchange model with forward secrecy and replay protection",
            "obligation_ids": ["O_syn", "O_live", "O_pres_auth"],
            "max_total_hits": 8,
        }
        disabled = self.retriever.retrieve(**request, graph_enabled=False)
        enabled = self.retriever.retrieve(**request, graph_rerank=True)
        disabled_order = [row["chunk_id"] for row in disabled["hits"]]
        enabled_order = [row["chunk_id"] for row in enabled["hits"]]

        self.assertNotEqual(disabled_order, enabled_order)
        self.assertFalse(disabled["graph"]["enabled"])
        self.assertEqual(disabled["graph"]["path_count"], 0)
        self.assertGreater(enabled["graph"]["path_count"], 0)
        self.assertGreater(enabled["graph"]["cross_protocol_related_documents"], 0)
        self.assertTrue(
            any(float(row.get("graph_rerank_contribution", 0)) > 0 for row in enabled["hits"])
        )
        self.assertEqual(enabled["knowledge_graph_hash"], enabled["graph"]["graph_hash"])
        self.assertEqual(enabled["graph"]["authority"], "retrieval_ranking_and_context_expansion_only")

    def test_phase5_channel_ablations_change_live_candidates(self) -> None:
        request = {
            "query": "mutual authentication with a reachable honest trace and forward secrecy",
            "obligation_ids": ["O_live_theta", "O_pres_snd"],
            "max_total_hits": 6,
            "graph_enabled": False,
        }
        bm25 = self.retriever.retrieve(**request, channel_mode="bm25_only")
        vector = self.retriever.retrieve(**request, channel_mode="vector_only")
        chunk = self.retriever.retrieve(
            **request, channel_mode="chunk_only", model_first_enabled=False
        )
        self.assertEqual(bm25["enabled_channels"], [
            "model_catalog_bm25", "obligation_bm25",
            "property_template_bm25", "structural_chunk_bm25",
        ])
        self.assertEqual(vector["enabled_channels"], ["neural_vector", "semantic_vector"])
        self.assertNotIn("model_first", chunk["enabled_channels"])
        self.assertNotEqual(
            [row["chunk_id"] for row in bm25["hits"]],
            [row["chunk_id"] for row in vector["hits"]],
        )


if __name__ == "__main__":
    unittest.main()
