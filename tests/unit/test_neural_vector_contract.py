"""Incremental vector contracts and runtime integrity, using real FAISS/SQLite."""
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
import hashlib
import json
import sqlite3
import subprocess
import sys

import faiss
import numpy as np
import pytest

import sylph_tr.rag.neural_vector as nv


def test_encoder_fingerprint_uses_effective_fastembed_token_limit(tmp_path, monkeypatch):
    model = tmp_path / "model_optimized.onnx"
    model.write_bytes(b"fixture")
    for name in nv.TOKENIZER_FILES:
        (tmp_path / name).write_text(
            '{"max_length":128,"model_max_length":512}' if name == "tokenizer_config.json" else "{}",
            encoding="utf-8",
        )
    monkeypatch.setattr(nv, "_verify_cached_model_file", lambda *args, **kwargs: model)
    contract = nv._encoder_fingerprint(tmp_path)
    assert contract["max_input_tokens"] == 128


class Encoder:
    axis = 0
    calls = []
    last_kwargs = {}

    def __init__(self, **kwargs):
        type(self).last_kwargs = kwargs

    def embed(self, texts, batch_size=1):
        for value in texts:
            self.calls.append(value)
            vector = np.zeros(nv.VECTOR_DIMENSIONS, dtype="float32")
            vector[1 if self.axis or value.startswith("NEW-PROJECTION\n") else 0] = 1
            yield vector


def _read_index(path):
    return faiss.deserialize_index(np.frombuffer(Path(path).read_bytes(), dtype="uint8").copy())


def _write_index(index, path):
    Path(path).write_bytes(faiss.serialize_index(index).tobytes())


@pytest.fixture
def vector_runtime(monkeypatch):
    Encoder.axis = 0
    Encoder.calls = []
    native = SimpleNamespace(IndexFlatIP=faiss.IndexFlatIP, normalize_L2=faiss.normalize_L2,
                             read_index=_read_index, write_index=_write_index)
    monkeypatch.setattr(nv, "_imports", lambda: (native, np, Encoder))
    monkeypatch.setattr(nv, "_configured_text_embedding", lambda: Encoder)
    monkeypatch.setattr(nv, "_verify_cached_model_file", lambda *args, **kwargs: Path("fixture.onnx"))
    monkeypatch.setattr(nv, "_tokenizer_asset_hashes", lambda path: {
        name: "a" * 64 for name in ("tokenizer.json", "tokenizer_config.json",
                                    "special_tokens_map.json", "config.json")})
    monkeypatch.setattr(nv, "_effective_max_input_tokens", lambda path: 128)
    return native


def _inputs(root):
    root.mkdir(parents=True)
    model = {"model_id": "one", "theory_name": "Fixture", "source_path": "fixture.spthy",
             "source_sha256": "a" * 64,
             "retrieval": {"trusted_for_generation": False, "capabilities": ["generation"]},
             "security_properties": {"families": []}}
    chunk = {"chunk_id": "one", "source_path": "fixture.spthy", "source_sha256": "a" * 64,
             "title": "fixture rule", "kind": "rule", "text": "ORIGINAL_FIXTURE_TEXT",
             "capabilities": ["generation"], "property_families": []}
    result = {name: root / f"{name}.jsonl" for name in ("chunks", "models", "templates")}
    result["chunks"].write_text(json.dumps(chunk) + "\n", encoding="utf8")
    result["models"].write_text(json.dumps(model) + "\n", encoding="utf8")
    result["templates"].write_text("", encoding="utf8")
    return result


def _build(inputs, root):
    return nv.build_neural_vector_store(
        chunks_jsonl=inputs["chunks"], models_jsonl=inputs["models"],
        templates_jsonl=inputs["templates"], output_dir=root,
        model_cache=root.parent / "fake-cache", batch_size=4, threads=1,
        temporary_parent=root.parent)


def _vectors(root):
    index = _read_index(root / "vectors.faiss")
    return np.stack([index.reconstruct(i) for i in range(index.ntotal)])


def test_interrupted_checkpoint_resumes_from_last_complete_snapshot(tmp_path, vector_runtime, monkeypatch):
    source = _inputs(tmp_path / "input")
    first = json.loads(source["chunks"].read_text(encoding="utf8"))
    source["chunks"].write_text("\n".join(json.dumps({**first, "chunk_id": str(i),
        "text": f"DOCUMENT-{i}"}) for i in range(5)) + "\n", encoding="utf8")
    checkpoint = tmp_path / "checkpoint"
    original = Encoder.embed
    calls = 0

    def interrupt(self, texts, batch_size=1):
        nonlocal calls
        for vector in original(self, texts, batch_size=batch_size):
            calls += 1
            if calls == 4:
                raise MemoryError("simulated interruption")
            yield vector

    monkeypatch.setattr(Encoder, "embed", interrupt)
    with pytest.raises(MemoryError, match="interruption"):
        nv.build_neural_vector_store(chunks_jsonl=source["chunks"],
            models_jsonl=source["models"], templates_jsonl=source["templates"],
            output_dir=tmp_path / "resumed", model_cache=tmp_path / "cache",
            batch_size=1, threads=1, checkpoint_dir=checkpoint,
            checkpoint_every=2)
    assert (checkpoint / "checkpoint.json").is_file()
    monkeypatch.setattr(Encoder, "embed", original)
    Encoder.calls = []
    resumed = nv.build_neural_vector_store(chunks_jsonl=source["chunks"],
        models_jsonl=source["models"], templates_jsonl=source["templates"],
        output_dir=tmp_path / "resumed", model_cache=tmp_path / "cache",
        batch_size=1, threads=1, checkpoint_dir=checkpoint, checkpoint_every=2)
    assert resumed["document_count"] == 6
    assert resumed["incremental_build"]["resumed_vectors"] == 2
    assert len(Encoder.calls) == 4
    nv.build_neural_vector_store(chunks_jsonl=source["chunks"],
        models_jsonl=source["models"], templates_jsonl=source["templates"],
        output_dir=tmp_path / "fresh", model_cache=tmp_path / "cache",
        batch_size=1, threads=1)
    np.testing.assert_array_equal(_vectors(tmp_path / "resumed"), _vectors(tmp_path / "fresh"))


def test_frozen_legacy_view_rows_stay_restricted_and_checkpoint_bound(tmp_path, vector_runtime):
    source = _inputs(tmp_path / "input")
    rows = [
        {"doc_id": f"legacy-view:chunk:one:v{i:06d}", "document_type": "legacy_view",
         "source_path": "fixture.spthy", "source_sha256": "a" * 64,
         "title": "legacy view", "kind": "isolated_source_span", "trusted": False,
         "capabilities": [], "property_families": [],
         "text_for_embedding": text,
         "metadata": {"parent_doc_id": "chunk:one", "view_id": f"v{i:06d}",
                      "source_start": i * 11, "source_end": (i + 1) * 11,
                      "text": text}}
        for i, text in enumerate(("MUST NOT GO", "REPLAY NONC"))
    ]
    kwargs = dict(chunks_jsonl=source["chunks"], models_jsonl=source["models"],
                  templates_jsonl=source["templates"], output_dir=tmp_path / "isolated",
                  model_cache=tmp_path / "cache", batch_size=1, threads=1,
                  checkpoint_dir=tmp_path / "checkpoint", checkpoint_every=1,
                  document_rows=rows,
                  extra_source_hashes={"legacy_view_projection_sha256": "f" * 64})
    manifest = nv.build_neural_vector_store(**kwargs)
    assert manifest["document_count"] == 2
    assert manifest["source_sha256"]["legacy_view_projection_sha256"] == "f" * 64
    assert manifest["access_policy"] == {"restricted": 2}
    with nv.NeuralVectorStore(tmp_path / "isolated", model_cache=tmp_path / "cache") as store:
        assert store.search("nonce", top_k=2) == []
        assert len(store.search("nonce", trusted_only=False, top_k=2)) == 2
    with pytest.raises(ValueError, match="checkpoint identity"):
        nv.build_neural_vector_store(
            **{**kwargs, "extra_source_hashes": {"legacy_view_projection_sha256": "e" * 64}})


def test_unchanged_encoder_and_text_reuse_identical_vectors(tmp_path, vector_runtime):
    source = _inputs(tmp_path / "input")
    first = _build(source, tmp_path / "store")
    assert Encoder.last_kwargs["enable_cpu_mem_arena"] is False
    before = _vectors(tmp_path / "store")
    Encoder.calls = []
    second = _build(source, tmp_path / "store")
    assert first["incremental_build"]["embedded_vectors"] == 2
    assert second["incremental_build"]["reused_vectors"] == 2
    assert second["incremental_build"]["embedded_vectors"] == 0
    assert Encoder.calls == []
    np.testing.assert_array_equal(before, _vectors(tmp_path / "store"))
    validator = Path(__file__).resolve().parents[2] / "tools/rag/validate_vector_store.py"
    checked = subprocess.run([sys.executable, str(validator), "--root", str(tmp_path / "store")],
                             capture_output=True, text=True)
    assert checked.returncode == 0
    assert json.loads(checked.stdout)["sqlite"]["id_mapping_valid"] is True


def test_noop_incremental_rebuild_preserves_vector_artifact_bytes(
    tmp_path, vector_runtime, monkeypatch,
):
    source = _inputs(tmp_path / "input")

    def nontrivial_vectors(self, texts, batch_size=1):
        for _ in texts:
            vector = np.zeros(nv.VECTOR_DIMENSIONS, dtype="float32")
            vector[:3] = 1
            yield vector

    monkeypatch.setattr(Encoder, "embed", nontrivial_vectors)
    first = _build(source, tmp_path / "store")
    second = _build(source, tmp_path / "store")

    assert second["incremental_build"]["reused_vectors"] == 2
    assert second["incremental_build"]["embedded_vectors"] == 0
    assert second["artifacts_sha256"]["vectors.faiss"] == first["artifacts_sha256"]["vectors.faiss"]


def test_changed_encoder_contract_matches_fresh_build(tmp_path, vector_runtime, monkeypatch):
    source = _inputs(tmp_path / "input")
    _build(source, tmp_path / "store")
    Encoder.axis = 1
    Encoder.calls = []
    monkeypatch.setattr(nv, "MODEL_FILE_SHA256", "1" * 64)
    updated = _build(source, tmp_path / "store")
    changed_calls = list(Encoder.calls)
    _build(source, tmp_path / "fresh")
    assert updated["incremental_build"]["reused_vectors"] == 0
    assert updated["incremental_build"]["embedded_vectors"] == 2
    assert len(changed_calls) == 2
    np.testing.assert_array_equal(_vectors(tmp_path / "store"), _vectors(tmp_path / "fresh"))


def test_changed_projection_matches_fresh_build(tmp_path, vector_runtime, monkeypatch):
    source = _inputs(tmp_path / "input")
    _build(source, tmp_path / "store")
    old_chunk, old_model = nv._chunk_text, nv._model_text
    monkeypatch.setattr(nv, "_chunk_text", lambda row: "NEW-PROJECTION\n" + old_chunk(row))
    monkeypatch.setattr(nv, "_model_text", lambda row: "NEW-PROJECTION\n" + old_model(row))
    Encoder.calls = []
    updated = _build(source, tmp_path / "store")
    changed_calls = list(Encoder.calls)
    _build(source, tmp_path / "fresh")
    assert updated["incremental_build"]["reused_vectors"] == 0
    assert updated["incremental_build"]["embedded_vectors"] == 2
    assert len(changed_calls) == 2
    np.testing.assert_array_equal(_vectors(tmp_path / "store"), _vectors(tmp_path / "fresh"))


def test_changed_source_text_reembeds_only_affected_document(tmp_path, vector_runtime):
    source = _inputs(tmp_path / "input")
    _build(source, tmp_path / "store")
    chunk = json.loads(source["chunks"].read_text(encoding="utf8"))
    chunk["text"] = "CHANGED_SOURCE_TEXT"
    source["chunks"].write_text(json.dumps(chunk) + "\n", encoding="utf8")
    Encoder.calls = []
    updated = _build(source, tmp_path / "store")
    assert updated["incremental_build"]["reused_vectors"] == 1
    assert updated["incremental_build"]["embedded_vectors"] == 1
    assert len(Encoder.calls) == 1 and "CHANGED_SOURCE_TEXT" in Encoder.calls[0]


def test_vector_build_rejects_source_drift_before_publishing(tmp_path, vector_runtime, monkeypatch):
    source = _inputs(tmp_path / "input")
    output = tmp_path / "store"
    _build(source, output)
    before = {name: (output / name).read_bytes() for name in (
        "manifest.json", "vectors.faiss", "metadata.sqlite3",
    )}
    chunk = json.loads(source["chunks"].read_text(encoding="utf-8"))
    chunk["text"] = "NEW DOCUMENT TO EMBED"
    source["chunks"].write_text(json.dumps(chunk) + "\n", encoding="utf-8")
    original = Encoder.embed

    def drift(self, texts, batch_size=1):
        for vector in original(self, texts, batch_size=batch_size):
            source["chunks"].write_bytes(source["chunks"].read_bytes() + b"\n")
            yield vector

    monkeypatch.setattr(Encoder, "embed", drift)
    with pytest.raises(ValueError, match="vector source changed during build: chunks_jsonl"):
        _build(source, output)
    assert all((output / name).read_bytes() == contents for name, contents in before.items())


def test_vector_build_rejects_encoder_drift_before_publishing(tmp_path, vector_runtime, monkeypatch):
    source = _inputs(tmp_path / "input")
    output = tmp_path / "store"
    _build(source, output)
    before = {name: (output / name).read_bytes() for name in (
        "manifest.json", "vectors.faiss", "metadata.sqlite3",
    )}
    calls = 0

    def changing_assets(_path):
        nonlocal calls
        calls += 1
        digest = "a" * 64 if calls == 1 else "b" * 64
        return {name: digest for name in nv.TOKENIZER_FILES}

    monkeypatch.setattr(nv, "_tokenizer_asset_hashes", changing_assets)
    with pytest.raises(ValueError, match="vector encoder contract changed during build"):
        _build(source, output)
    assert all((output / name).read_bytes() == contents for name, contents in before.items())


def test_unknown_legacy_encoder_contract_forces_rebuild(tmp_path, vector_runtime):
    source = _inputs(tmp_path / "input")
    _build(source, tmp_path / "store")
    manifest_path = tmp_path / "store" / "manifest.json"
    legacy = json.loads(manifest_path.read_text(encoding="utf8"))
    legacy["schema_version"] = "1.0"
    legacy.pop("encoder_fingerprint")
    manifest_path.write_text(json.dumps(legacy), encoding="utf8")
    with nv.NeuralVectorStore(tmp_path / "store", model_cache=tmp_path / "fake-cache") as old_store:
        assert old_store.legacy_unverified_encoder_contract is True
    Encoder.calls = []
    updated = _build(source, tmp_path / "store")
    assert updated["incremental_build"]["reused_vectors"] == 0
    assert updated["incremental_build"]["embedded_vectors"] == 2
    assert len(Encoder.calls) == 2


def test_changed_tokenizer_assets_invalidate_reuse(tmp_path, vector_runtime, monkeypatch):
    source = _inputs(tmp_path / "input")
    _build(source, tmp_path / "store")
    monkeypatch.setattr(nv, "_tokenizer_asset_hashes", lambda path: {
        name: "b" * 64 for name in nv.TOKENIZER_FILES})
    Encoder.axis = 1
    Encoder.calls = []
    updated = _build(source, tmp_path / "store")
    changed_calls = list(Encoder.calls)
    _build(source, tmp_path / "fresh")
    assert updated["incremental_build"]["reused_vectors"] == 0
    assert len(changed_calls) == 2
    np.testing.assert_array_equal(_vectors(tmp_path / "store"), _vectors(tmp_path / "fresh"))


def test_document_reorder_and_deletion_preserve_vector_id_mapping(tmp_path, vector_runtime):
    source = _inputs(tmp_path / "input")
    chunks = [json.loads(source["chunks"].read_text(encoding="utf8"))]
    second = {**chunks[0], "chunk_id": "two", "text": "SECOND_DOCUMENT"}
    chunks.append(second)
    source["chunks"].write_text("\n".join(json.dumps(row) for row in chunks) + "\n", encoding="utf8")
    _build(source, tmp_path / "store")
    source["chunks"].write_text(json.dumps(second) + "\n", encoding="utf8")
    Encoder.calls = []
    updated = _build(source, tmp_path / "store")
    _build(source, tmp_path / "fresh")
    assert updated["document_count"] == 2
    assert updated["incremental_build"]["reused_vectors"] == 2
    np.testing.assert_array_equal(_vectors(tmp_path / "store"), _vectors(tmp_path / "fresh"))
    with nv.NeuralVectorStore(tmp_path / "store", model_cache=tmp_path / "fake-cache") as store:
        assert Encoder.last_kwargs["enable_cpu_mem_arena"] is False
        assert {row["doc_id"] for row in store.search("fixture", trusted_only=False, top_k=2)} == {
            "chunk:two", "model:one"}


def test_document_addition_and_reorder_match_fresh_build(tmp_path, vector_runtime):
    source = _inputs(tmp_path / "input")
    _build(source, tmp_path / "store")
    first = json.loads(source["chunks"].read_text(encoding="utf8"))
    added = {**first, "chunk_id": "added", "text": "ADDED_DOCUMENT"}
    source["chunks"].write_text("\n".join(json.dumps(row) for row in (added, first)) + "\n", encoding="utf8")
    Encoder.calls = []
    updated = _build(source, tmp_path / "store")
    assert updated["incremental_build"]["reused_vectors"] == 2
    assert updated["incremental_build"]["embedded_vectors"] == 1
    assert len(Encoder.calls) == 1
    _build(source, tmp_path / "fresh")
    np.testing.assert_array_equal(_vectors(tmp_path / "store"), _vectors(tmp_path / "fresh"))
    with nv.NeuralVectorStore(tmp_path / "store", model_cache=tmp_path / "fake-cache") as store:
        assert {row["doc_id"] for row in store.search("fixture", trusted_only=False, top_k=3)} == {
            "chunk:added", "chunk:one", "model:one"}


def test_runtime_rejects_swapped_ids_even_if_sqlite_hash_is_updated(tmp_path, vector_runtime):
    source = _inputs(tmp_path / "input")
    _build(source, tmp_path / "store")
    metadata = tmp_path / "store" / "metadata.sqlite3"
    with sqlite3.connect(metadata) as db:
        db.execute("UPDATE documents SET vector_id=99 WHERE vector_id=0")
        db.execute("UPDATE documents SET vector_id=0 WHERE vector_id=1")
        db.execute("UPDATE documents SET vector_id=1 WHERE vector_id=99")
        db.commit()
    manifest_path = tmp_path / "store" / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf8"))
    manifest["artifacts_sha256"]["metadata.sqlite3"] = hashlib.sha256(metadata.read_bytes()).hexdigest()
    manifest_path.write_text(json.dumps(manifest), encoding="utf8")
    validator = Path(__file__).resolve().parents[2] / "tools/rag/validate_vector_store.py"
    checked = subprocess.run([sys.executable, str(validator), "--root", str(tmp_path / "store")],
                             capture_output=True, text=True)
    assert checked.returncode == 2
    assert json.loads(checked.stdout)["sqlite"]["id_mapping_valid"] is False
    with pytest.raises(ValueError, match="mapping"):
        nv.NeuralVectorStore(tmp_path / "store", model_cache=tmp_path / "fake-cache")


@pytest.mark.parametrize("change", ["text", "trusted", "vector_id"])
def test_runtime_rejects_changed_or_misindexed_metadata(tmp_path, vector_runtime, change):
    source = _inputs(tmp_path / "input")
    _build(source, tmp_path / "store")
    metadata = tmp_path / "store" / "metadata.sqlite3"
    with sqlite3.connect(metadata) as db:
        if change == "text":
            row = json.loads(db.execute("SELECT metadata_json FROM documents WHERE doc_id='chunk:one'").fetchone()[0])
            row["text"] = "ALTERED"
            db.execute("UPDATE documents SET metadata_json=? WHERE doc_id='chunk:one'", (json.dumps(row),))
        elif change == "trusted":
            db.execute("UPDATE documents SET trusted=1 WHERE doc_id='chunk:one'")
        else:
            db.execute("UPDATE documents SET vector_id=99 WHERE doc_id='chunk:one'")
        db.commit()
        assert db.execute("PRAGMA quick_check").fetchone()[0] == "ok"
    if change == "vector_id":
        manifest_path = tmp_path / "store" / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf8"))
        manifest["artifacts_sha256"]["metadata.sqlite3"] = hashlib.sha256(metadata.read_bytes()).hexdigest()
        manifest_path.write_text(json.dumps(manifest), encoding="utf8")
    with pytest.raises(ValueError, match="metadata|vector.id|mapping"):
        nv.NeuralVectorStore(tmp_path / "store", model_cache=tmp_path / "fake-cache")


def test_runtime_rejects_corrupted_faiss_bytes(tmp_path, vector_runtime):
    source = _inputs(tmp_path / "input")
    _build(source, tmp_path / "store")
    index = tmp_path / "store" / "vectors.faiss"
    index.write_bytes(index.read_bytes() + b"CORRUPTED")
    with pytest.raises(ValueError, match="FAISS index hash"):
        nv.NeuralVectorStore(tmp_path / "store", model_cache=tmp_path / "fake-cache")
