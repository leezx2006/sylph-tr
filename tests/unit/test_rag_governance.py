from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest

from sylph_tr.rag.governance import (
    KnowledgeGovernanceIndex,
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

    def test_specific_registry_license_keeps_census_acquisition_date(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            kb = root / "knowledge_base"
            kb.mkdir()
            registry_path = kb / "source_registry.json"
            registry_path.write_text(json.dumps({
                "captured_at": "2026-08-10",
                "sources": [{
                    "name": "manual", "url": "https://example.test/manual",
                    "local_path": "knowledge_base/protocol_census/sources/official/manual",
                    "license": "CC BY-NC-SA 4.0",
                }],
            }), encoding="utf-8")
            census_dir = kb / "protocol_census"
            census_dir.mkdir()
            (census_dir / "source_manifest.json").write_text(json.dumps({
                "audited_at": "2026-08-27",
                "sources": [{
                    "source_id": "official", "repository": "https://example.test/repo",
                    "revision": "abc123", "license": "GPL-3.0",
                    "destination": "official", "ingestion_status": "accepted_pinned",
                }],
            }), encoding="utf-8")

            registry = SourceRegistry(registry_path)
            provenance = registry.provenance(
                "knowledge_base/protocol_census/sources/official/manual/code/example.spthy",
                "https://example.test/repo", "GPL-3.0",
            )

            self.assertEqual(provenance["license"], "CC BY-NC-SA 4.0")
            self.assertFalse(provenance["license_verified"])
            self.assertEqual(provenance["retrieved_at"], "2026-08-27")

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
