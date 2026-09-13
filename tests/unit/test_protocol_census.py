import json
from pathlib import Path
import tempfile
import unittest

from sylph_tr.rag.protocol_census import build_protocol_census, summarize_model


class ProtocolCensusTests(unittest.TestCase):
    def _model(self, source_path: str) -> dict:
        return {
            "model_id": "m1",
            "theory_name": "Example",
            "source_path": source_path,
            "source_sha256": "a" * 64,
            "source": {"family": "official", "url": "https://example.test", "license": "MIT"},
            "retrieval": {"trusted_for_generation": True},
            "structure": {
                "artifact_class": "complete_theory",
                "rule_count": 2,
                "lemma_count": 2,
                "restriction_count": 0,
                "lemmas": [
                    {"name": "executable", "formula_shape": "existential_reachability", "property_labels": ["exists trace"]},
                    {"name": "message_secrecy", "formula_shape": "universal_trace_implication", "property_labels": ["secrecy"]},
                ],
            },
            "security_properties": {"families": ["A", "D"], "labels": ["secrecy", "exists trace"]},
            "protocol": {"archetype": "challenge_response", "topology": "two_party", "roles": ["A", "B"], "stateful": False},
            "cryptography": {"primitives": ["hashing"]},
            "threat_model": {"models": ["dolev_yao"]},
            "variant": {"group_id": "Example_fixed"},
            "validation": {
                "static_status": "pass",
                "upstream_evidence_level": "V4_upstream_analyzed",
                "upstream_outcome": "verified",
                "local_tamarin_level": "not_run",
                "local_tamarin_outcome": "unknown",
            },
        }

    def test_summary_does_not_upgrade_upstream_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "model.spthy"
            source.write_text("theory Example begin end", encoding="utf-8")
            row = summarize_model(self._model("model.spthy"), root)
            self.assertTrue(row["source"]["present"])
            self.assertEqual(row["evidence"]["local_tamarin_level"], "not_run")
            self.assertEqual(row["evidence"]["upstream_level"], "V4_upstream_analyzed")
            self.assertEqual(row["properties"]["exact"], ["executability", "secrecy"])
            self.assertTrue(row["sketch_promotion"]["automated_nomination_passed"])
            self.assertFalse(row["sketch_promotion"]["promoted"])

    def test_missing_source_blocks_sketch_nomination_and_build_emits_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            catalog = root / "models.jsonl"
            catalog.write_text(json.dumps(self._model("missing.spthy")) + "\n", encoding="utf-8")
            output = root / "out"
            summary = build_protocol_census(root, catalog, output)
            self.assertEqual(summary["counts"]["models"], 1)
            self.assertEqual(summary["counts"]["source_present"], 0)
            self.assertEqual(summary["counts"]["sketch_nominations"], 0)
            self.assertTrue((output / "property_matrix.csv").is_file())
            row = json.loads((output / "protocol_models.jsonl").read_text(encoding="utf-8"))
            self.assertIn("source_not_present_in_repository", row["sketch_promotion"]["blocking_reasons"])


if __name__ == "__main__":
    unittest.main()
