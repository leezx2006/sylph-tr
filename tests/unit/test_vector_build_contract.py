from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
STORE = (ROOT / Path(os.environ.get("SYLPH_TR_VECTOR_STORE_ROOT", "knowledge_base/vector_store"))).resolve()


class VectorBuildContractTests(unittest.TestCase):
    def test_manifest_binds_runtime_and_every_semantic_input(self) -> None:
        manifest = json.loads(
            (STORE / "manifest.json").read_text(encoding="utf-8")
        )
        self.assertEqual(manifest["fastembed_version"], "0.8.0")
        self.assertEqual(manifest["pooling"], "MEAN")
        self.assertEqual(manifest["dimensions"], 384)
        expected = {
            "chunks_jsonl": ROOT / "knowledge_base/active/chunks.jsonl",
            "models_jsonl": ROOT / "knowledge_base/active/models.jsonl",
            "templates_jsonl": ROOT / "knowledge_base/security_property_templates/templates.jsonl",
        }
        for name, path in expected.items():
            self.assertEqual(
                manifest["source_sha256"][name],
                hashlib.sha256(path.read_bytes()).hexdigest(),
            )
        self.assertEqual(
            manifest["artifacts_sha256"]["vectors.faiss"],
            hashlib.sha256((STORE / "vectors.faiss").read_bytes()).hexdigest(),
        )
        self.assertEqual(
            manifest["artifacts_sha256"]["metadata.sqlite3"],
            hashlib.sha256(
                (STORE / "metadata.sqlite3").read_bytes()
            ).hexdigest(),
        )

    def test_pinned_encoder_has_a_stable_probe_vector(self) -> None:
        import numpy as np
        from sylph_tr.rag.neural_vector import RUNTIME_MODEL_NAME, _configured_text_embedding

        cache = os.environ.get("SYLPH_TR_VECTOR_MODEL_CACHE")
        self.assertTrue(cache, "vector tests require an explicit external model cache")
        embedding = _configured_text_embedding()(
            model_name=RUNTIME_MODEL_NAME,
            cache_dir=cache,
            threads=1,
            lazy_load=True,
        )
        vector = np.asarray(
            list(embedding.embed(["signed Diffie-Hellman identity binding"], batch_size=1)),
            dtype="float32",
        )
        self.assertEqual(
            hashlib.sha256(vector.tobytes()).hexdigest(),
            "f9b6119334f90598a2232cc02fe0d6e460c9ecb231542d1d916fecf96730c015",
        )


if __name__ == "__main__":
    unittest.main()
