from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from sylph_tr.rag.model_catalog import SourceModel, build_model_catalog, classify_model, retrieve_models
from sylph_tr.rag.paper_aligned import SourceSpec


MODEL = """theory MiniAKE begin
builtins: diffie-hellman, hashing

rule Init_A:
  [ Fr(~x) ] --[ Running($A, $B, 'key') ]-> [ St_A($A, $B, ~x), Out('hello') ]

rule Finish_B:
  [ In('hello'), St_A($A, $B, x) ] --[ Commit($B, $A, 'key') ]-> [ Done($B) ]

rule Reveal_LTK:
  [ Ltk($A, key) ] --[ Reveal($A) ]-> [ Out(key) ]

rule (modulo E) PublicLookup:
  [ Ltk($A, key) ] --> [ Out(key) ]

lemma executable:
  exists-trace "Ex A B #i. Commit(B,A,'key')@i"

lemma agreement:
  "All A B #i. Commit(B,A,'key')@i ==> Ex #j. Running(A,B,'key')@j"
end
"""


class ModelCatalogTests(unittest.TestCase):
    def _spec(self, path: Path) -> SourceSpec:
        return SourceSpec(path, "official_verified", "fixture", "https://example.test", "MIT", "verified_reference")

    def test_classifies_structure_security_and_dependencies(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "mini_ake.spthy"
            path.write_text(MODEL, encoding="utf-8")
            source = SourceModel(path, "sources/mini_ake.spthy", self._spec(path.parent), MODEL, "a" * 64, ())
            model, edges = classify_model(source, ["chunk-1"])
            self.assertEqual(model["structure"]["rule_count"], 4)
            self.assertIn("PublicLookup", [rule["name"] for rule in model["structure"]["rules"]])
            self.assertEqual(model["structure"]["lemma_count"], 2)
            self.assertIn("diffie_hellman", model["cryptography"]["primitives"])
            self.assertIn("dolev_yao", model["threat_model"]["models"])
            self.assertIn("long_term_key_reveal", model["threat_model"]["reveal_capabilities"])
            self.assertTrue(any(edge["relation"] == "supports_lemma" and edge["symbol"] == "Commit" for edge in edges))
            self.assertEqual(model["validation"]["local_tamarin_level"], "not_run")
            self.assertTrue(model["validation"]["static_checks_are_not_tamarin_parse_results"])
            self.assertEqual(model["variant"]["group_id"], "fixture_miniake")

    def test_builds_and_hard_filters_model_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = root / "sources"
            sources.mkdir()
            (sources / "mini_ake.spthy").write_text(MODEL, encoding="utf-8")
            (sources / "duplicate.spthy").write_text(MODEL, encoding="utf-8")
            negative = MODEL.replace("theory MiniAKE", "theory Broken").replace("end\n", "")
            (sources / "buggy_invalid.spthy").write_text(negative, encoding="utf-8")
            output = root / "active"
            summary = build_model_catalog(root, output, source_specs=[self._spec(sources)])
            self.assertEqual(summary["counts"]["models"], 2)
            self.assertEqual(summary["counts"]["skipped"]["duplicate_file"], 1)
            self.assertTrue((output / "model_catalog.sqlite3").is_file())
            hits = retrieve_models(
                output / "model_catalog.sqlite3", "MiniAKE diffie hellman agreement",
                crypto_primitives=["diffie_hellman"], trusted_only=True,
            )
            self.assertEqual(len(hits), 1)
            self.assertEqual(hits[0]["theory_name"], "MiniAKE")
            records = [json.loads(line) for line in (output / "models.jsonl").read_text(encoding="utf-8").splitlines()]
            broken = next(item for item in records if item["theory_name"] == "Broken")
            self.assertFalse(broken["retrieval"]["trusted_for_generation"])

    def test_include_test_spthy_without_wrapper_is_a_fragment(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "include" / "part.spthy"
            path.parent.mkdir()
            text = "functions: helper/1\n"
            path.write_text(text, encoding="utf-8")
            source = SourceModel(path, "fixtures/include/part.spthy", self._spec(path.parent), text, "b" * 64, ())
            model, _ = classify_model(source)
            self.assertEqual(model["structure"]["artifact_class"], "fragment")
            self.assertEqual(model["validation"]["static_status"], "pass")

    def test_packaged_parts_and_profiles_are_fragments(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            for folder in ("parts", "common", "profiles/PiDY"):
                path = Path(directory) / folder / "delivery.spthy"
                path.parent.mkdir(parents=True, exist_ok=True)
                text = "rule Deliver: [ In(x) ] --> [ Out(x) ]\n"
                path.write_text(text, encoding="utf-8")
                source = SourceModel(
                    path, f"fixtures/{folder}/delivery.spthy", self._spec(Path(directory)),
                    text, "c" * 64, (),
                )
                model, _ = classify_model(source)
                self.assertEqual(model["structure"]["artifact_class"], "fragment")
                self.assertNotEqual(model["validation"]["static_status"], "fail")

    def test_upstream_falsified_model_is_isolated_from_generation(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "protocol.spthy"
            text = MODEL + "\nsummary of summaries:\n  agreement: falsified - found trace\n"
            path.write_text(text, encoding="utf-8")
            source = SourceModel(path, "sources/protocol.spthy", self._spec(path.parent), text, "d" * 64, ())
            model, _ = classify_model(source)
            self.assertEqual(model["validation"]["upstream_outcome"], "falsified_or_attack_found")
            self.assertEqual(model["retrieval"]["tier"], "T4_negative_or_invalid")
            self.assertFalse(model["retrieval"]["trusted_for_generation"])
            self.assertIn("correction", model["retrieval"]["capabilities"])

    def test_unverified_and_multi_configuration_models_are_not_default_generation_sources(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "configurable.spthy"
            text = MODEL.replace("theory MiniAKE begin", "theory MiniAKE begin\n#ifdef VULNERABLE")
            path.write_text(text, encoding="utf-8")
            unverified = SourceSpec(
                path.parent, "research_tool_generated", "fixture", "https://example.test", "MIT",
                "experimental_generated_reference",
            )
            source = SourceModel(path, "sources/configurable.spthy", unverified, text, "e" * 64, ())
            model, _ = classify_model(source)
            self.assertEqual(model["variant"]["type"], "multi_configuration")
            self.assertEqual(model["retrieval"]["tier"], "T3_teaching_or_unverified")
            self.assertFalse(model["retrieval"]["trusted_for_generation"])
            self.assertNotIn("generation", model["retrieval"]["capabilities"])
            self.assertIn("transformation", model["retrieval"]["capabilities"])

    def test_dependency_graph_uses_matching_upstream_log(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Protocol_FIXED_DependencyGraph.spthy"
            path.write_text(MODEL, encoding="utf-8")
            path.with_name("Protocol_FIXED_log.txt").write_text(
                "summary of summaries:\n  agreement: verified (3 steps)\n", encoding="utf-8"
            )
            source = SourceModel(path, "sources/Protocol_FIXED_DependencyGraph.spthy", self._spec(path.parent), MODEL, "f" * 64, ())
            model, _ = classify_model(source)
            self.assertEqual(model["validation"]["upstream_evidence_level"], "V4_upstream_analyzed")
            self.assertEqual(model["validation"]["upstream_outcome"], "verified")
            self.assertEqual(model["retrieval"]["tier"], "T1_analyzed_reference")

    def test_correction_retrieval_keeps_attack_and_fixed_variants_from_same_group(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = root / "sources"
            sources.mkdir()
            (sources / "protocol_VULNERABLE.spthy").write_text(MODEL + "// vulnerable variant\n", encoding="utf-8")
            (sources / "protocol_FIXED.spthy").write_text(MODEL + "// fixed variant\n", encoding="utf-8")
            output = root / "active"
            build_model_catalog(root, output, source_specs=[self._spec(sources)])
            hits = retrieve_models(
                output / "model_catalog.sqlite3", "MiniAKE protocol",
                capabilities=["correction"], trusted_only=False, top_k=3,
            )
            self.assertEqual({hit["variant"]["type"] for hit in hits}, {"attack", "fixed"})
            self.assertEqual(len({hit["variant"]["group_id"] for hit in hits}), 1)
            fixed = next(hit for hit in hits if hit["variant"]["type"] == "fixed")
            self.assertIn("transformation", fixed["retrieval"]["capabilities"])


if __name__ == "__main__":
    unittest.main()
