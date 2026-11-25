from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
import unittest

from sylph_tr.rag.neural_vector import NeuralVectorStore


ROOT = Path(__file__).resolve().parents[2]
STORE = (ROOT / Path(os.environ.get("SYLPH_TR_VECTOR_STORE_ROOT", "knowledge_base/vector_store"))).resolve()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


class NeuralVectorStoreTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.store = NeuralVectorStore(STORE)
        cls.manifest = json.loads((STORE / "manifest.json").read_text(encoding="utf-8"))

    @classmethod
    def tearDownClass(cls) -> None:
        cls.store.close()

    def test_artifacts_and_source_snapshot_are_integral(self) -> None:
        self.assertEqual(self.manifest["fastembed_version"], "0.8.0")
        self.assertEqual(self.manifest["pooling"], "MEAN")
        self.assertEqual(len(self.manifest["model_file_sha256"]), 64)
        self.assertEqual(self.store.index.ntotal, self.manifest.get("vector_count", self.manifest["document_count"]))
        self.assertEqual(
            sum(self.manifest["document_types"].values()),
            self.manifest["document_count"],
        )
        with sqlite3.connect(STORE / "metadata.sqlite3") as connection:
            self.assertEqual(connection.execute("PRAGMA integrity_check").fetchone()[0], "ok")
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM documents").fetchone()[0],
                self.manifest["document_count"],
            )
            self.assertEqual(
                connection.execute("SELECT COUNT(*) FROM documents WHERE trusted = 1").fetchone()[0],
                self.manifest["access_policy"]["trusted"],
            )
        for artifact, expected in self.manifest["artifacts_sha256"].items():
            self.assertEqual(sha256_file(STORE / artifact), expected)
        sources = {
            "chunks_jsonl": ROOT / "knowledge_base" / "active" / "chunks.jsonl",
            "models_jsonl": ROOT / "knowledge_base" / "active" / "models.jsonl",
            "templates_jsonl": ROOT / "knowledge_base" / "security_property_templates" / "templates.jsonl",
        }
        for name, source in sources.items():
            self.assertEqual(sha256_file(source), self.manifest["source_sha256"][name])

    def test_exact_vector_search_respects_type_family_and_trust_filters(self) -> None:
        query = "forward secrecy PFS compromise timing key reveal old session key"
        templates = self.store.search(
            query, document_types=["property_template"], property_families=["C"], top_k=3,
        )
        models = self.store.search(
            query, document_types=["model"], property_families=["C"],
            capabilities=["generation"], top_k=5,
        )
        chunks = self.store.search(
            query, document_types=["chunk"], property_families=["C"],
            capabilities=["generation"], top_k=5,
        )
        self.assertEqual(templates[0]["doc_id"], "template:C_FORWARD_SECRECY")
        self.assertTrue(any("PFS" in item["title"] for item in models[:3]))
        for group, expected_type in ((templates, "property_template"), (models, "model"), (chunks, "chunk")):
            self.assertTrue(group)
            self.assertTrue(all(item["document_type"] == expected_type for item in group))
            self.assertTrue(all(item["trusted"] for item in group))
            self.assertTrue(all("C" in item["property_families"] for item in group))

    def test_multilingual_query_retrieves_signed_dh_examples(self) -> None:
        hits = self.store.search(
            "需要签名绑定身份的 Diffie-Hellman 密钥交换协议",
            document_types=["model"], capabilities=["generation"], top_k=10,
        )
        joined = " ".join(f"{item['title']} {item['source_path']}" for item in hits)
        self.assertTrue("Signed_DH_Binding" in joined or "SignedDH" in joined)


if __name__ == "__main__":
    unittest.main()
