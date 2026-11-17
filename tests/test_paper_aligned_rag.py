from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from sylph_tr.rag.paper_aligned import SourceSpec, build_index, chunk_spthy, retrieve


MODEL = """theory Demo
begin
builtins: hashing

rule Send:
  let payload = h(~n)
  in
  [ Fr(~n) ] --[ Sent(~n) ]-> [ Out(payload) ]

lemma executable:
  exists-trace
  \"Ex n #i. Sent(n)@i\"

lemma secrecy:
  \"All n #i. Sent(n)@i ==> not (Ex #j. K(n)@j)\"
end
"""


class PaperAlignedRagTests(unittest.TestCase):
    def test_structural_chunker_keeps_rule_let_block_atomic(self) -> None:
        chunks = chunk_spthy(MODEL)
        rules = [text for kind, _, text in chunks if kind == "rule"]
        self.assertEqual(len(rules), 1)
        self.assertIn("let payload", rules[0])
        self.assertIn("Out(payload)", rules[0])

    def test_builds_persistent_index_deduplicates_and_retrieves(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sources = root / "sources"
            sources.mkdir()
            (sources / "demo.spthy").write_text(MODEL, encoding="utf-8")
            (sources / "duplicate.spthy").write_text(MODEL, encoding="utf-8")
            output = root / "active"
            manifest = build_index(
                root,
                output,
                source_specs=[
                    SourceSpec(
                        sources,
                        "test",
                        "fixture",
                        "https://example.test/source",
                        "MIT",
                        "verified_reference",
                    )
                ],
                include_crypformbench=False,
            )
            self.assertEqual(manifest["counts"]["source_files"], 1)
            self.assertEqual(manifest["counts"]["skipped"]["duplicate_file"], 1)
            self.assertTrue((output / "tamarin_rag.sqlite3").is_file())
            self.assertTrue((output / "chunks.jsonl").is_file())
            hits = retrieve(
                output / "tamarin_rag.sqlite3",
                "hashing secrecy executable trace",
                capability="generation",
                property_families=["A", "D"],
                top_k=3,
            )
            self.assertTrue(hits)
            self.assertEqual(hits[0]["language"], "spthy")
            self.assertIn("source_sha256", hits[0])
            taxonomy = json.loads((output / "taxonomy.json").read_text(encoding="utf-8"))
            self.assertEqual(taxonomy["capabilities"][0], "generation")


if __name__ == "__main__":
    unittest.main()
