from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest

from sylph_tr.rag.governance import (
    KnowledgeGovernanceIndex,
    build_governance,
    SourceRegistry,
    governed_model,
    split_isolation_violations,
    structural_fingerprint,
    validate_document,
)


def model(*, names=("StateA", "StateB", "Sent"), variant="reference", outcome="verified"):
    left, right, action = names
    return {
        "model_id": "tm_demo", "source_path": "knowledge_base/sources/demo/main.spthy",
        "source_sha256": "a" * 64,
        "source": {"url": "https://github.com/example/demo", "license": "MIT", "family": "demo"},
        "retrieval": {"tier": "T1_analyzed_reference", "trusted_for_generation": True,
                      "capabilities": ["generation", "interpretation"]},
        "structure": {"rules": [{"name": "RuleA", "subtype": "state_transition_rule",
                                     "premise_facts": [left], "conclusion_facts": [right],
                                     "action_facts": [action]}],
                      "lemmas": [{"name": "LemmaA", "formula_shape": "universal_trace_implication",
                                  "trace_quantifier": "all-traces", "property_families": ["A"],
                                  "action_fact_references": [action], "attributes": ["reuse"]}]},
        "security_properties": {"families": ["A"], "labels": ["authentication"],
                                "formula_shapes": ["universal_trace_implication"]},
        "cryptography": {"primitives": ["hashing"], "builtins": ["hashing"]},
        "threat_model": {"models": ["dolev_yao"]}, "protocol": {"archetype": "challenge_response"},
        "variant": {"type": variant},
        "validation": {"upstream_outcome": outcome, "proof_artifact": None},
    }


class GovernanceTests(unittest.TestCase):
    def _project(self, root):
        registry = root / "knowledge_base/source_registry.json"
        registry.parent.mkdir(parents=True)
        registry.write_text(json.dumps({"captured_at": "2026-10-16", "sources": []}), encoding="utf-8")
        active = root / "knowledge_base/active"
        active.mkdir()
        (active / "models.jsonl").write_text(json.dumps(model()) + "\n", encoding="utf-8")
        templates = root / "knowledge_base/security_property_templates"
        templates.mkdir()
        (templates / "templates.jsonl").write_text("", encoding="utf-8")

    def test_projection_build_does_not_depend_on_unavailable_raw_source_or_ambient_logs(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._project(root)
            first = build_governance(root, root / "first")
            raw = root / model()["source_path"]
            raw.parent.mkdir(parents=True)
            raw.write_text("arbitrary unbound local source", encoding="utf-8")
            (root / "knowledge_base/security_property_templates/validation_results.jsonl").write_text(
                '{"status":"verified"}', encoding="utf-8")
            second = build_governance(root, root / "second")
            self.assertEqual(first, second)
            document = json.loads((root / "first/documents.jsonl").read_text(encoding="utf-8"))
            self.assertIsNone(document["normalized_ast_sha256"])
            self.assertFalse(document["raw_source_verified"])
            self.assertEqual(first["source_normalization"]["projection_only_document_count"], 1)
            self.assertTrue(first["source_normalization"]["diagnostics"])

    def test_raw_build_requires_exact_source_and_never_rewrites_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self._project(root)
            with self.assertRaisesRegex(FileNotFoundError, "raw governance source is missing"):
                build_governance(root, root / "new", build_profile="raw_source_v1")
            raw = root / model()["source_path"]
            raw.parent.mkdir(parents=True)
            raw.write_text("not the catalog's pinned bytes", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "source hash mismatch"):
                build_governance(root, root / "new", build_profile="raw_source_v1")
            frozen = root / "knowledge_base/governance"
            frozen.mkdir()
            marker = frozen / "manifest.json"
            marker.write_bytes(b"historical evidence")
            with self.assertRaisesRegex(ValueError, "refusing to overwrite"):
                build_governance(root)
            self.assertEqual(marker.read_bytes(), b"historical evidence")

    def test_variable_rule_fact_and_lemma_renaming_is_semantic_duplicate(self):
        first = model()
        second = model(names=("CellX", "CellY", "Observed"))
        second["structure"]["rules"][0]["name"] = "CompletelyDifferent"
        second["structure"]["lemmas"][0]["name"] = "OtherLemma"
        self.assertEqual(structural_fingerprint(first), structural_fingerprint(second))

    def test_attack_and_fix_are_not_collapsed(self):
        attack = model(variant="attack", outcome="falsified_or_attack_found")
        fixed = model(variant="fixed", outcome="verified")
        self.assertNotEqual(structural_fingerprint(attack), structural_fingerprint(fixed))

    def test_semantic_cluster_cannot_cross_dataset_split(self):
        clusters = [{"cluster_id": "semantic:x", "document_ids": ["model:a", "model:b"]}]
        self.assertEqual(
            split_isolation_violations({"model:a": "train", "model:b": "test"}, clusters)[0]["splits"],
            ["test", "train"],
        )
        self.assertEqual(
            split_isolation_violations({"model:a": "train", "model:b": "train"}, clusters), []
        )

    def test_benchmark_and_unlicensed_documents_cannot_generate(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "knowledge_base/sources/demo").mkdir(parents=True)
            (root / "knowledge_base/sources/demo/main.spthy").write_text("theory D begin end", encoding="utf-8")
            registry_path = root / "knowledge_base/source_registry.json"
            registry_path.write_text(json.dumps({"captured_at": "2026-08-15", "sources": [{
                "url": "https://github.com/example/demo", "local_path": "knowledge_base/sources/demo",
                "revision": "abc", "license": "MIT",
            }]}), encoding="utf-8")
            registry = SourceRegistry(registry_path)
            safe = governed_model(model(), root, registry)
            self.assertIn("generation", safe["allowed_capabilities"])
            benchmark = copy.deepcopy(model())
            benchmark["source_path"] = "benchmarks/sylph_tr_legacy/demo.spthy"
            governed = governed_model(benchmark, root, registry)
            self.assertNotIn("generation", governed["allowed_capabilities"])
            self.assertEqual(validate_document(governed), [])

    def test_benchmark_hash_quarantines_phase2_source_outside_benchmark_path(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "knowledge_base/sources/demo").mkdir(parents=True)
            (root / "knowledge_base/sources/demo/main.spthy").write_text(
                "theory D begin\nrule R: [ Fr(~x) ] --> [ Out(~x) ]\nend\n",
                encoding="utf-8",
            )
            registry_path = root / "knowledge_base/source_registry.json"
            registry_path.write_text(json.dumps({"captured_at": "2026-08-20", "sources": [{
                "url": "https://github.com/example/demo", "local_path": "knowledge_base/sources/demo",
                "revision": "abc", "license": "MIT",
            }]}), encoding="utf-8")
            governed = governed_model(
                model(), root, SourceRegistry(registry_path),
                benchmark_exact_hashes={"a" * 64},
            )
            self.assertTrue(governed["benchmark_or_oracle"])
            self.assertNotIn("generation", governed["allowed_capabilities"])
            self.assertIn("benchmark_or_oracle_excluded", governed["governance_reasons"])

    def test_pinned_protocol_census_provenance_is_loaded_into_canonical_registry(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            registry_path = root / "knowledge_base/source_registry.json"
            registry_path.parent.mkdir(parents=True)
            registry_path.write_text(
                json.dumps({"captured_at": "2026-08-10", "sources": []}),
                encoding="utf-8",
            )
            census_dir = root / "knowledge_base/protocol_census"
            census_dir.mkdir(parents=True)
            (census_dir / "source_manifest.json").write_text(json.dumps({
                "audited_at": "2026-08-28",
                "sources": [{
                    "source_id": "ikev2-models",
                    "repository": "https://github.com/mnm-team/tamarin-ikev2",
                    "revision": "8e50f50da64e6b472a316d03af172c9c12107f7b",
                    "branch": "master",
                    "license": "ISC",
                    "destination": "tamarin-ikev2",
                    "ingestion_status": "accepted_pinned",
                }],
            }), encoding="utf-8")
            registry = SourceRegistry(registry_path)
            provenance = registry.provenance(
                "knowledge_base/protocol_census/sources/tamarin-ikev2/ikev2.spthy",
                "https://github.com/mnm-team/tamarin-ikev2",
                "ISC",
            )
            self.assertTrue(provenance["license_verified"])
            self.assertEqual(
                provenance["source_revision"],
                "8e50f50da64e6b472a316d03af172c9c12107f7b",
            )
            self.assertEqual(provenance["retrieved_at"], "2026-08-28")

    def test_runtime_index_fails_closed_and_binds_metadata(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            document = {
                "document_id": "model:tm_demo", "source_path": "source/demo.spthy",
                "semantic_fingerprint": "b" * 64, "source_revision": "abc", "license": "MIT",
                "license_verified": True, "protocol_family": "demo", "trust_tier": "T1",
                "verification_status": "upstream_analyzed_not_locally_reverified",
                "verification_report_sha256": None, "allowed_capabilities": ["generation"],
            }
            content = json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n"
            (root / "documents.jsonl").write_text(content, encoding="utf-8")
            import hashlib
            (root / "manifest.json").write_text(json.dumps({
                "documents_sha256": hashlib.sha256((root / "documents.jsonl").read_bytes()).hexdigest(),
                "corpus_hash": "c" * 64,
            }), encoding="utf-8")
            index = KnowledgeGovernanceIndex(root)
            self.assertIsNone(index.govern_hit({"source_path": "unknown"}))
            governed = index.govern_hit({"source_path": "source/demo.spthy", "chunk_id": "x"})
            self.assertEqual(governed["governance"]["source_revision"], "abc")


if __name__ == "__main__":
    unittest.main()
