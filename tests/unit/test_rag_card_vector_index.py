from __future__ import annotations

import hashlib
from pathlib import Path

import numpy as np
import pytest

from sylph_tr.rag.card_vector_index import (CardVectorIndex, build_card_vector_index,
                                             compare_card_index_vectors, persist_card_vector_index)
from sylph_tr.hashing import canonical_sha256


def _vector(axis: int) -> np.ndarray:
    vector = np.zeros(384, dtype="float32")
    vector[axis] = 1
    return vector


def _rows():
    return [
        {"document_id": "a", "view_id": "v000", "text_sha256": "a" * 64,
         "token_count": 10, "card_sha256": "1" * 64},
        {"document_id": "a", "view_id": "v001", "text_sha256": "b" * 64,
         "token_count": 12, "card_sha256": "1" * 64},
        {"document_id": "b", "view_id": "v000", "text_sha256": "c" * 64,
         "token_count": 11, "card_sha256": "2" * 64},
    ]


def _binding():
    return {"namespace": "development", "catalog_sha256": "d" * 64,
            "release_sha256": None, "source_ledger_sha256": "e" * 64,
            "encoder_fingerprint": {"model": "fixture", "dimension": 384,
                                    "view_version": "test/1.0", "max_input_tokens": 128}}


def test_card_index_deduplicates_views_and_limits_candidates_before_scoring(tmp_path: Path) -> None:
    root = tmp_path / "index"
    manifest = persist_card_vector_index(
        output_dir=root, rows=_rows(), vectors=np.stack([_vector(0), _vector(1), _vector(1)]),
        binding=_binding(), temporary_parent=tmp_path,
    )
    assert manifest["vector_count"] == 3
    assert manifest["document_count"] == 2
    with CardVectorIndex(root, expected_catalog_sha256="d" * 64,
                         expected_encoder_fingerprint=_binding()["encoder_fingerprint"]) as index:
        hits = index.search_vector(_vector(0), allowed_document_ids={"b"}, limit=5)
        assert [hit["document_id"] for hit in hits] == ["b"]
        assert index.search_vector(_vector(0), allowed_document_ids=set(), limit=5) == []
        both = index.search_vector(_vector(1), allowed_document_ids={"a", "b"}, limit=5)
        assert len(both) == 2
        assert {hit["document_id"] for hit in both} == {"a", "b"}


def test_card_index_rejects_tampered_sqlite_and_development_formal_load(tmp_path: Path) -> None:
    root = tmp_path / "index"
    persist_card_vector_index(output_dir=root, rows=_rows(),
                              vectors=np.stack([_vector(0), _vector(1), _vector(1)]),
                              binding=_binding(), temporary_parent=tmp_path)
    with pytest.raises(ValueError, match="formal"):
        CardVectorIndex(root, expected_catalog_sha256="d" * 64,
                        expected_encoder_fingerprint=_binding()["encoder_fingerprint"],
                        require_formal=True)
    with (root / "metadata.sqlite3").open("ab") as stream:
        stream.write(b"tamper")
    with pytest.raises(ValueError, match="hash"):
        CardVectorIndex(root, expected_catalog_sha256="d" * 64,
                        expected_encoder_fingerprint=_binding()["encoder_fingerprint"])


def test_formal_card_index_requires_independent_release_and_manifest_pins(tmp_path: Path) -> None:
    root = tmp_path / "formal"
    binding = {**_binding(), "namespace": "formal", "release_sha256": "f" * 64}
    manifest = persist_card_vector_index(output_dir=root, rows=_rows(),
        vectors=np.stack([_vector(0), _vector(1), _vector(1)]),
        binding=binding, temporary_parent=tmp_path)
    common = {"expected_catalog_sha256": "d" * 64,
              "expected_encoder_fingerprint": binding["encoder_fingerprint"],
              "require_formal": True}
    with pytest.raises(ValueError, match="release pin"):
        CardVectorIndex(root, **common)
    with pytest.raises(ValueError, match="release pin"):
        CardVectorIndex(root, **common, expected_release_sha256="0" * 64)
    with pytest.raises(ValueError, match="manifest pin"):
        CardVectorIndex(root, **common, expected_release_sha256="f" * 64,
                        expected_manifest_sha256="0" * 64)
    with CardVectorIndex(root, **common, expected_release_sha256="f" * 64,
                         expected_manifest_sha256=canonical_sha256(manifest),
                         expected_source_ledger_sha256="e" * 64) as index:
        assert index.search_vector(_vector(0), allowed_document_ids={"a"})[0]["document_id"] == "a"


def test_card_index_rejects_nonunit_vector_even_with_rehashed_artifact(tmp_path: Path) -> None:
    root = tmp_path / "index"
    persist_card_vector_index(output_dir=root, rows=_rows(),
        vectors=np.stack([_vector(0), _vector(1), _vector(1)]),
        binding=_binding(), temporary_parent=tmp_path)
    import faiss
    import hashlib
    import json
    index = faiss.IndexFlatIP(384)
    index.add(np.stack([_vector(0) * 2, _vector(1), _vector(1)]))
    artifact = root / "vectors.faiss"
    artifact.write_bytes(faiss.serialize_index(index).tobytes())
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["artifacts_sha256"]["vectors.faiss"] = hashlib.sha256(artifact.read_bytes()).hexdigest()
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ValueError, match="norm"):
        CardVectorIndex(root, expected_catalog_sha256="d" * 64,
                        expected_encoder_fingerprint=_binding()["encoder_fingerprint"])


def test_card_index_rejects_unscaled_vector_marked_as_prenormalized(tmp_path: Path) -> None:
    values = np.stack([_vector(0) * 2, _vector(1), _vector(1)])
    with pytest.raises(ValueError, match="normalized"):
        persist_card_vector_index(output_dir=tmp_path / "index", rows=_rows(),
            vectors=values, binding=_binding(), temporary_parent=tmp_path,
            vectors_pre_normalized=True)


def test_card_builder_reuses_only_matching_text_and_card_contract(tmp_path: Path) -> None:
    card = {"document_id": "unit-a", "semantic_intent": "Verify signed request",
            "knowledge": {"preconditions": ["Known public key"],
                          "negative_conditions": ["Do not infer signer identity"],
                          "abstractions": [], "inputs": ["request"], "outputs": [],
                          "state_effects": [], "reference_fragment": "Primary source.",
                          "usage_notes": "Advisory only."}}
    catalog = {"documents": [card]}
    calls = []

    class Encoder:
        def embed(self, texts, batch_size=8):
            for text in texts:
                calls.append(text)
                yield _vector(0)

    root = tmp_path / "pilot"
    first = build_card_vector_index(
        catalog=catalog, namespace="development", output_dir=root,
        model_cache=tmp_path / "unused-cache", source_ledger_sha256="e" * 64,
        encoder=Encoder(), token_count=lambda text: len(text.split()),
        encoder_contract={"model": "fixture", "dimension": 384, "max_input_tokens": 128},
        temporary_parent=tmp_path,
    )
    assert first["build_stats"]["embedded_vectors"] == first["vector_count"]
    assert first["build_stats"]["reused_vectors"] == 0
    calls.clear()
    second = build_card_vector_index(
        catalog=catalog, namespace="development", output_dir=root,
        model_cache=tmp_path / "unused-cache", source_ledger_sha256="e" * 64,
        encoder=Encoder(), token_count=lambda text: len(text.split()),
        encoder_contract={"model": "fixture", "dimension": 384, "max_input_tokens": 128},
        temporary_parent=tmp_path,
    )
    assert second["build_stats"]["reused_vectors"] == second["vector_count"]
    assert calls == []
    card["knowledge"]["negative_conditions"][0] = "Do not infer any signer identity"
    changed = build_card_vector_index(
        catalog=catalog, namespace="development", output_dir=root,
        model_cache=tmp_path / "unused-cache", source_ledger_sha256="e" * 64,
        encoder=Encoder(), token_count=lambda text: len(text.split()),
        encoder_contract={"model": "fixture", "dimension": 384, "max_input_tokens": 128},
        temporary_parent=tmp_path,
    )
    assert changed["build_stats"]["reused_vectors"] == 0
    assert len(calls) == changed["vector_count"]


def test_card_builder_noop_reuse_preserves_vector_file_bytes(tmp_path: Path) -> None:
    card = {"document_id": "unit-a", "semantic_intent": "Check nonce freshness",
            "knowledge": {"preconditions": ["A nonce was received"],
                          "negative_conditions": ["Do not accept a reused nonce"],
                          "abstractions": [], "inputs": ["nonce"], "outputs": [],
                          "state_effects": [], "reference_fragment": "Primary source.",
                          "usage_notes": "Advisory only."}}
    vector = np.random.default_rng(0).normal(size=384).astype("float32")

    class Encoder:
        def embed(self, texts, batch_size=8):
            for _ in texts:
                yield vector

    root = tmp_path / "pilot"
    kwargs = {"catalog": {"documents": [card]}, "namespace": "development",
              "output_dir": root, "model_cache": tmp_path / "unused-cache",
              "source_ledger_sha256": "e" * 64, "encoder": Encoder(),
              "token_count": lambda text: len(text.split()),
              "encoder_contract": {"model": "fixture", "dimension": 384,
                                   "max_input_tokens": 128},
              "temporary_parent": tmp_path}
    first = build_card_vector_index(**kwargs)
    first_sha = hashlib.sha256((root / "vectors.faiss").read_bytes()).hexdigest()

    second = build_card_vector_index(**kwargs)

    assert second["build_stats"] == {"embedded_vectors": 0,
                                     "reused_vectors": first["vector_count"]}
    assert hashlib.sha256((root / "vectors.faiss").read_bytes()).hexdigest() == first_sha


def test_card_index_numeric_comparison_detects_changed_vectors_and_view_mapping(tmp_path: Path) -> None:
    left_root, right_root = tmp_path / "incremental", tmp_path / "fresh"
    values = np.stack([_vector(0), _vector(1), _vector(1)])
    for root in (left_root, right_root):
        persist_card_vector_index(output_dir=root, rows=_rows(), vectors=values,
                                  binding=_binding(), temporary_parent=tmp_path)
    kwargs = {"expected_catalog_sha256": "d" * 64,
              "expected_encoder_fingerprint": _binding()["encoder_fingerprint"]}
    with CardVectorIndex(left_root, **kwargs) as left, CardVectorIndex(right_root, **kwargs) as right:
        report = compare_card_index_vectors(left, right, atol=1e-6)
    assert report["ok"] is True
    assert report["vector_count"] == 3
    assert report["max_absolute_difference"] == 0

    changed = values.copy()
    changed[0] = (_vector(0) + _vector(1)) / np.sqrt(2)
    persist_card_vector_index(output_dir=right_root, rows=_rows(), vectors=changed,
                              binding=_binding(), temporary_parent=tmp_path)
    with CardVectorIndex(left_root, **kwargs) as left, CardVectorIndex(right_root, **kwargs) as right:
        report = compare_card_index_vectors(left, right, atol=1e-6)
    assert report["ok"] is False
    assert report["mismatched_vectors"] == 1
    assert report["max_absolute_difference"] > 0.2

    reversed_rows = list(reversed(_rows()))
    persist_card_vector_index(output_dir=right_root, rows=reversed_rows, vectors=values,
                              binding=_binding(), temporary_parent=tmp_path)
    with CardVectorIndex(left_root, **kwargs) as left, CardVectorIndex(right_root, **kwargs) as right:
        with pytest.raises(ValueError, match="view mapping"):
            compare_card_index_vectors(left, right)
