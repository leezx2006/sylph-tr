from __future__ import annotations

from collections import Counter
from pathlib import Path
import tempfile
import unittest

from sylph_tr.rag.governance import KnowledgeGovernanceIndex, build_governance
from sylph_tr.rag.model_level import ModelLevelIndex, build_model_level_index, logical_index_sha256


ROOT = Path(__file__).resolve().parents[2]


class ModelLevelRagTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.index = ModelLevelIndex(ROOT)

    def test_model_first_retrieves_before_opening_chunks(self) -> None:
        result = self.index.retrieve(
            "OpenID4VCI holder binding fixed cross session confusion",
            top_models=8,
        )
        self.assertTrue(result["enabled"])
        first = result["model_candidates"][0]
        self.assertEqual(
            first["source_repository"],
            "https://github.com/congenial-max/"
            "OpenID4VCI_v1-1_IAE_cross-session-holder-binding-confusion_"
            "FormalSecurityAnalysis",
        )
        self.assertEqual(first["variant_type"], "fixed")
        self.assertIn("openid4vci", first["source_path"].lower())
        self.assertTrue(result["hits"])
        self.assertTrue(all("model_fingerprints" in hit for hit in result["hits"]))
        self.assertTrue(all(hit["governance"]["license_verified"] for hit in result["hits"]))

    def test_source_diversity_is_a_real_ranking_constraint(self) -> None:
        query = "Tamarin authentication secrecy protocol proof model"
        enabled = self.index.retrieve(query, top_models=12, source_diversity=True)
        disabled = self.index.retrieve(query, top_models=12, source_diversity=False)
        enabled_sources = Counter(row["source_repository"] for row in enabled["model_candidates"])
        disabled_sources = Counter(row["source_repository"] for row in disabled["model_candidates"])
        self.assertLess(max(enabled_sources.values()), max(disabled_sources.values()))

    def test_chunk_cap_prevents_one_model_from_flooding_context(self) -> None:
        query = "Signal Double Ratchet state compromise recovery"
        enabled = self.index.retrieve(query, max_total_hits=20, max_chunks_per_model=2)
        disabled = self.index.retrieve(query, max_total_hits=20, max_chunks_per_model=20)
        enabled_counts = Counter(hit["model_id"] for hit in enabled["hits"])
        disabled_counts = Counter(hit["model_id"] for hit in disabled["hits"])
        self.assertLessEqual(max(enabled_counts.values()), 2)
        self.assertGreater(max(disabled_counts.values()), 2)

    def test_unauthorized_error_model_is_absent_from_candidates(self) -> None:
        result = self.index.retrieve("FirstTimeUser Error1 parse error", top_models=50)
        self.assertNotIn(
            "tm_d776b7b34d4fd728df202471",
            [row["model_id"] for row in result["model_candidates"]],
        )

    def test_governance_and_model_index_rebuild_are_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            governance = build_governance(ROOT, root / "governance")
            second = build_governance(ROOT, root / "second-governance")
            self.assertEqual(governance, second)
            for name in ("manifest.json", "documents.jsonl", "duplicate_clusters.json"):
                self.assertEqual((root / "governance" / name).read_bytes(), (root / "second-governance" / name).read_bytes())
            self.assertEqual(governance["schema_version"], "3.0")
            self.assertTrue(governance["source_normalization"]["diagnostics"])
            checked = KnowledgeGovernanceIndex(root / "governance", repository_root=ROOT)
            self.assertEqual(checked.corpus_hash, governance["corpus_hash"])
            # Historical v2 bytes are evidence, not the expected result of v3.
            self.assertNotEqual(governance["corpus_hash"], self.index.governance.corpus_hash)
            rebuilt = build_model_level_index(ROOT, root / "model_level.sqlite3")
            second_index = build_model_level_index(ROOT, root / "second-model-level.sqlite3")
            self.assertEqual(rebuilt["index_sha256"], second_index["index_sha256"])
            # SQLite binary bytes need not match across runtime releases. Every
            # table/column/record must still match the immutable distributed DB.
            self.assertEqual(rebuilt["logical_content_sha256"], logical_index_sha256(ROOT / "knowledge_base/governance/model_level.sqlite3"))


if __name__ == "__main__":
    unittest.main()
