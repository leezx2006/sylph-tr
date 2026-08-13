from __future__ import annotations

from pathlib import Path
import unittest

from sylph_tr.rag import HybridTamarinRetriever


ROOT = Path(__file__).resolve().parents[1]


class HybridRagTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.retriever = HybridTamarinRetriever.from_repository(ROOT)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.retriever.close()

    def test_stats_prove_all_persisted_channels_are_live(self) -> None:
        stats = self.retriever.stats()
        self.assertEqual(stats["retriever"], "hybrid-tamarin-rag-v1")
        self.assertEqual(set(stats["channels"]), {
            "property_template_bm25", "semantic_vector", "neural_vector", "structural_chunk_bm25",
            "model_catalog_bm25", "obligation_bm25",
        })
        self.assertEqual(stats["channels"]["semantic_vector"]["documents"], 1675)
        self.assertEqual(stats["channels"]["neural_vector"]["documents"], 26938)
        self.assertEqual(stats["channels"]["neural_vector"]["dimensions"], 384)
        self.assertEqual(stats["property_template_count"], 10)
        self.assertEqual(stats["model_count"], 1665)
        self.assertEqual(stats["chunk_count"], 25263)
        self.assertEqual(len(stats["corpus_hash"]), 64)

    def test_hybrid_returns_verified_property_and_code_context(self) -> None:
        result = self.retriever.retrieve(
            query="会话结束后长期私钥被偷也不能恢复旧会话密钥",
            obligation_ids=["O_pres_snd", "O_proof"],
            max_total_hits=8,
        )
        self.assertEqual(result["retriever"], "hybrid-tamarin-rag-v1")
        self.assertEqual(result["hits"][0]["template_id"], "C_FORWARD_SECRECY")
        self.assertEqual(result["hits"][0]["validation_status"], "verified_pair")
        self.assertTrue(any(hit["context_type"] == "code_example" for hit in result["hits"]))
        self.assertTrue(all(hit["fusion"]["channels"] for hit in result["hits"]))
        self.assertGreater(result["channels"]["semantic_vector"], 0)
        self.assertGreater(result["channels"]["neural_vector"], 0)
        self.assertGreater(result["channels"]["structural_chunk_bm25"], 0)

    def test_replay_paraphrase_routes_to_replay_template(self) -> None:
        result = self.retriever.retrieve(
            query="同一个令牌只能被服务器接受一次，重复报文不得再次成功",
            obligation_ids=["O_pres_snd"],
            property_families=["B"],
            max_total_hits=6,
        )
        self.assertEqual(result["hits"][0]["template_id"], "B_REPLAY_RESISTANCE")
        self.assertEqual(result["property_family_filter"], ["B"])

    def test_english_post_session_compromise_is_not_misrouted_to_kci(self) -> None:
        result = self.retriever.retrieve(
            query="long-term key compromise after session completion must not expose old session keys",
            obligation_ids=["O_pres_snd", "O_proof"],
            property_families=["C"],
            max_total_hits=6,
        )
        self.assertEqual(result["hits"][0]["template_id"], "C_FORWARD_SECRECY")


if __name__ == "__main__":
    unittest.main()
