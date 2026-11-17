"""Real MiniLM consumers must use verified files without Hub cache metadata."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import shutil

import numpy as np
import pytest

from sylph_tr.rag import card_vector_index, neural_vector
from sylph_tr.rag.card_query import CardIndexQueryEngine
from sylph_tr.hashing import canonical_sha256


ROOT = Path(__file__).resolve().parents[2]
CACHE = ROOT / "knowledge_base/vector_store/model_cache"
CARD_ID = "knowledge-dpop-jti-uniqueness"


@pytest.fixture(scope="module")
def real_materials(tmp_path_factory):
    pytest.importorskip("fastembed")
    pytest.importorskip("onnxruntime")
    try:
        source_model = neural_vector._verify_cached_model_file(CACHE, required=True)
    except RuntimeError as error:
        pytest.skip(f"pinned local MiniLM is unavailable: {error}")
    assert source_model is not None
    names = ("model_optimized.onnx", *neural_vector.TOKENIZER_FILES)
    source_hashes = {name: hashlib.sha256((source_model.parent / name).read_bytes()).hexdigest()
                     for name in names}
    root = tmp_path_factory.mktemp("真实本地模型")
    cache = root / "仅核验文件"
    cache.mkdir()
    for name in names:
        shutil.copyfile(source_model.parent / name, cache / name)
    assert not (cache / "refs").exists()
    catalog = json.loads((ROOT / "knowledge_base/rag_cards/development/candidate-53.json")
                         .read_text(encoding="utf-8"))
    catalog["documents"] = [card for card in catalog["documents"] if card["document_id"] == CARD_ID]
    assert len(catalog["documents"]) == 1
    card_index = root / "card-baseline"
    card_vector_index.build_card_vector_index(
        catalog=catalog, namespace="development", output_dir=card_index, model_cache=CACHE,
        source_ledger_sha256=catalog["source_ledger_sha256"], threads=1, batch_size=8)
    inputs = {}
    chunk = {"chunk_id": "local-probe", "model_id": "fixture", "source_path": "fixture.spthy",
             "source_sha256": "a" * 64, "title": "Replay counter", "kind": "rule",
             "text": "Check a replay counter before accepting a message.",
             "capabilities": ["generation"], "property_families": []}
    for name, value in (("chunks", json.dumps(chunk) + "\n"), ("models", ""), ("templates", "")):
        inputs[name] = root / f"{name}.jsonl"
        inputs[name].write_text(value, encoding="utf-8")
    neural_index = root / "neural-baseline"
    neural_vector.build_neural_vector_store(
        chunks_jsonl=inputs["chunks"], models_jsonl=inputs["models"],
        templates_jsonl=inputs["templates"], output_dir=neural_index,
        model_cache=CACHE, threads=1, batch_size=1, temporary_parent=root.parent)
    yield cache, catalog, card_index, neural_index, inputs
    assert source_hashes == {name: hashlib.sha256((source_model.parent / name).read_bytes()).hexdigest()
                             for name in names}
    assert source_hashes == {name: hashlib.sha256((cache / name).read_bytes()).hexdigest()
                             for name in names}


@pytest.fixture
def forbid_model_acquisition(monkeypatch):
    from fastembed.common.model_management import ModelManagement

    def forbidden(*args, **kwargs):
        raise AssertionError("model acquisition is forbidden during encoding or query")

    # Guard only the external acquisition boundary; ONNX and tokenizer stay real.
    monkeypatch.setattr(ModelManagement, "download_files_from_huggingface", forbidden)
    monkeypatch.setattr(ModelManagement, "retrieve_model_gcs", forbidden)


@pytest.mark.parametrize("offline", ["0", "1"])
def test_card_build_uses_verified_local_files_without_model_acquisition(
        tmp_path, real_materials, forbid_model_acquisition, monkeypatch, offline):
    """Delegating cache selection back to Hub must fail this real build."""
    monkeypatch.setenv("HF_HUB_OFFLINE", offline)
    cache, catalog, _card_index, _neural_index, _inputs = real_materials
    target = tmp_path / "built-cards"
    manifest = card_vector_index.build_card_vector_index(
        catalog=catalog, namespace="development", output_dir=target, model_cache=cache,
        source_ledger_sha256=catalog["source_ledger_sha256"], threads=1, batch_size=8)
    with card_vector_index.CardVectorIndex(target,
            expected_catalog_sha256=canonical_sha256(catalog),
            expected_encoder_fingerprint=manifest["binding"]["encoder_fingerprint"]) as index:
        vectors = np.stack([index.index.reconstruct(i) for i in range(index.index.ntotal)])
        assert len(vectors) > 0 and np.isfinite(vectors).all()
        np.testing.assert_allclose(np.linalg.norm(vectors, axis=1), 1.0, atol=1e-6)


@pytest.mark.parametrize("offline", ["0", "1"])
def test_card_query_uses_verified_local_files_without_model_acquisition(
        real_materials, forbid_model_acquisition, monkeypatch, offline):
    """A valid index must remain queryable without any Hub refs or metadata."""
    monkeypatch.setenv("HF_HUB_OFFLINE", offline)
    cache, catalog, card_index, _neural_index, _inputs = real_materials
    with card_vector_index.CardVectorIndex(card_index,
            expected_catalog_sha256=canonical_sha256(catalog),
            expected_encoder_fingerprint=card_vector_index.card_encoder_fingerprint(cache)) as index:
        engine = CardIndexQueryEngine(index, model_cache=cache, threads=1)
        hits = engine.search("DPoP replay jti uniqueness", allowed_document_ids={CARD_ID},
                             limit=1, min_score=-1.0)
        assert [hit["document_id"] for hit in hits] == [CARD_ID]
        assert np.isfinite(hits[0]["score"])


@pytest.mark.parametrize("offline", ["0", "1"])
def test_neural_build_uses_verified_local_files_without_model_acquisition(
        tmp_path, real_materials, forbid_model_acquisition, monkeypatch, offline):
    """Legacy migration must encode the same locally verified contract."""
    monkeypatch.setenv("HF_HUB_OFFLINE", offline)
    cache, _catalog, _card_index, _neural_index, inputs = real_materials
    target = tmp_path / "built-neural"
    result = neural_vector.build_neural_vector_store(
        chunks_jsonl=inputs["chunks"], models_jsonl=inputs["models"],
        templates_jsonl=inputs["templates"], output_dir=target,
        model_cache=cache, threads=1, batch_size=1, temporary_parent=tmp_path)
    assert result["document_count"] == 1
    with neural_vector.NeuralVectorStore(target, model_cache=cache, threads=1) as store:
        hits = store.search("replay counter", trusted_only=False, top_k=1)
        assert [hit["doc_id"] for hit in hits] == ["chunk:local-probe"]


@pytest.mark.parametrize("offline", ["0", "1"])
def test_neural_query_uses_verified_local_files_without_model_acquisition(
        real_materials, forbid_model_acquisition, monkeypatch, offline):
    """Loading a verified index must not require the mutable Hub cache branch."""
    monkeypatch.setenv("HF_HUB_OFFLINE", offline)
    cache, _catalog, _card_index, neural_index, _inputs = real_materials
    with neural_vector.NeuralVectorStore(neural_index, model_cache=cache, threads=1) as store:
        hits = store.search("replay counter", trusted_only=False, top_k=1)
        assert [hit["doc_id"] for hit in hits] == ["chunk:local-probe"]
        assert np.isfinite(hits[0]["vector_score"])
