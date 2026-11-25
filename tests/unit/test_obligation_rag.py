from __future__ import annotations

from pathlib import Path
import json
import shutil
import tempfile
import unittest

from sylph_tr.rag import ObligationAwareRetriever, retrieval_query_from_workflow


ROOT = Path(__file__).resolve().parents[2]


class ObligationAwareRagTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        # Book entries in the released governance snapshot authorize teaching
        # interpretation, not production generation. Keep that policy intact.
        cls.retriever = ObligationAwareRetriever.from_repository(ROOT, capability="interpretation")

    def test_corpus_is_chunked_and_known_buggy_models_are_excluded(self) -> None:
        stats = self.retriever.stats()
        self.assertEqual(stats["requested_capability"], "interpretation")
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

    def test_generation_does_not_promote_interpretation_only_book_entries(self):
        generation = ObligationAwareRetriever.from_repository(ROOT)
        self.assertEqual(generation.stats()["requested_capability"], "generation")
        self.assertFalse(any(chunk.source_family == "tamarin_book" for chunk in generation.chunks))
        self.assertGreater(self.retriever.stats()["distributed_book_chunks"], 0)

    def test_raw_book_checkout_and_manifest_cannot_grant_capabilities(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            book = root / "third_party/tamarin-book"
            book.mkdir(parents=True)
            source = book / "unregistered.spthy"
            source.write_text("theory Unregistered begin rule Injected: [] --> [] end", encoding="utf-8")
            kb = root / "knowledge_base"
            kb.mkdir()
            (kb / "manifest.json").write_text(json.dumps({"sources": [{
                "local_path": "third_party/tamarin-book/unregistered.spthy",
                "family": "tamarin_book", "tier": "teaching_example",
            }]}), encoding="utf-8")
            for capability in ("generation", "interpretation", "completion"):
                with self.subTest(capability=capability):
                    retriever = ObligationAwareRetriever.from_repository(root, capability=capability)
                    self.assertEqual(retriever.chunks, ())

    def test_raw_checkout_does_not_replace_governed_release_projection(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "knowledge_base/active").mkdir(parents=True)
            for relative in ("active/chunks.jsonl", "distribution-manifest.json"):
                shutil.copyfile(ROOT / "knowledge_base" / relative, root / "knowledge_base" / relative)
            for relative in (
                "knowledge_base/active/models.jsonl",
                "knowledge_base/security_property_templates/templates.jsonl",
                "knowledge_base/source_registry.json",
                "benchmarks/effectiveness/verifier-search-repair-v1.json",
            ):
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(ROOT / relative, target)
            shutil.copytree(ROOT / "knowledge_base/governance", root / "knowledge_base/governance")
            book = root / "third_party/tamarin-book"
            book.mkdir(parents=True)
            (book / "unregistered.spthy").write_text("unregistered acquisition bytes", encoding="utf-8")
            actual = ObligationAwareRetriever.from_repository(root, capability="interpretation")
            expected = {chunk.chunk_id for chunk in self.retriever.chunks if chunk.source_family == "tamarin_book"}
            self.assertEqual({chunk.chunk_id for chunk in actual.chunks}, expected)
            self.assertGreater(actual.stats()["distributed_book_chunks"], 0)
            generation = ObligationAwareRetriever.from_repository(root, capability="generation")
            self.assertFalse(any(chunk.source_family == "tamarin_book" for chunk in generation.chunks))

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
