"""Actual pinned tokenizer/encoder tests. Missing vector resources fail."""
import json
import os
from pathlib import Path

import numpy as np
import pytest

from sylph_tr.rag.encoding_windows import encoding_contract, text_windows
from sylph_tr.rag.neural_vector import _configured_text_embedding, RUNTIME_MODEL_NAME

ROOT = Path(__file__).resolve().parents[2]
CACHE = Path(os.environ.get("SYLPH_TR_VECTOR_MODEL_CACHE", ROOT / "knowledge_base/vector_store/model_cache"))


def test_every_window_is_bounded_and_original_tail_is_covered():
    contract, tokenizer = encoding_contract(CACHE)
    material = "rule Commit:\n" + " [ State(challenge, transcript) ]\n" * 120 + "--[ SecretMustRemainPrivate(nonce) ]-> [ Done(nonce) ]"
    windows = text_windows(material, tokenizer, contract)
    assert len(windows) > 1
    assert all(w["token_count"] <= contract["effective_max_tokens"] for w in windows)
    assert all(w["text"] == material[w["start_char"]:w["end_char"]] for w in windows)
    assert all(a["end_char"] >= b["start_char"] for a, b in zip(windows, windows[1:]))
    assert "SecretMustRemainPrivate" in windows[-1]["text"]


@pytest.mark.parametrize("text", ["身份绑定🙂与消息转录\n" * 90, "", "long_identifier_" * 200])
def test_unicode_empty_and_long_identifiers_do_not_overflow_or_lose_tail(text):
    contract, tokenizer = encoding_contract(CACHE)
    windows = text_windows(text, tokenizer, contract)
    assert windows[0]["start_char"] == 0 and windows[-1]["end_char"] == len(text)
    assert all(len(tokenizer.encode(w["text"]).ids) <= contract["effective_max_tokens"] for w in windows)


def test_real_encoder_distinguishes_security_condition_at_long_parent_tail():
    contract, tokenizer = encoding_contract(CACHE)
    prefix = "public nonce message identity state " * 100
    private = text_windows(prefix + "Secret remains private; never reveal the signing key.", tokenizer, contract)
    revealed = text_windows(prefix + "Reveal the signing key to the attacker at any time.", tokenizer, contract)
    assert private[-1]["text"] != revealed[-1]["text"]
    encoder = _configured_text_embedding()(model_name=RUNTIME_MODEL_NAME, cache_dir=str(CACHE), threads=2, lazy_load=True)
    vectors = np.asarray(list(encoder.embed([private[-1]["text"], revealed[-1]["text"]])), dtype="float32")
    assert np.isfinite(vectors).all()
    assert not np.allclose(vectors[0], vectors[1], atol=1e-6)


def test_real_windowed_store_shares_exact_vectors_without_sharing_source_permissions(tmp_path):
    from sylph_tr.rag.neural_vector import NeuralVectorStore
    from sylph_tr.rag.store_contract import validate_metadata_sources
    from sylph_tr.rag.windowed_vector import build_windowed_store, validate_windows
    import sqlite3

    active = tmp_path / "knowledge_base/active"
    active.mkdir(parents=True)
    templates = tmp_path / "knowledge_base/security_property_templates"
    templates.mkdir()
    material = "rule Commit:\n" + "[ State(transcript, nonce) ]\n" * 35 + "--[ SecretMustRemainPrivate(nonce) ]-> [ Done(nonce) ]"
    chunks, models = [], []
    for name, trusted in (("public", True), ("restricted", False)):
        source = f"{name}.spthy"
        chunks.append({"chunk_id": name, "source_path": source, "source_sha256": "a" * 64,
                       "title": "Commit", "kind": "rule", "capabilities": ["generation"],
                       "property_families": ["A"], "text": material})
        models.append({"model_id": name, "source_path": source, "source_sha256": "a" * 64,
                       "theory_name": "Commit", "retrieval": {"trusted_for_generation": trusted,
                       "capabilities": ["generation"]}, "security_properties": {"families": ["A"]}})
    for filename, rows in ((active / "chunks.jsonl", chunks), (active / "models.jsonl", models),
                           (templates / "templates.jsonl", [])):
        filename.write_text("\n".join(json.dumps(row) for row in rows), encoding="utf-8")
    output = tmp_path / "vectors"
    manifest = build_windowed_store(repository=tmp_path, output=output, model_cache=CACHE,
                                    batch_size=8, threads=2, workers=2)
    assert manifest["window_count"] > manifest["vector_count"]
    assert validate_metadata_sources(tmp_path, output / "metadata.sqlite3")["document_count"] == 4
    assert validate_windows(output, CACHE)["silently_truncated_windows"] == 0
    with NeuralVectorStore(output, model_cache=CACHE, threads=2) as store:
        filtered = store.search("SecretMustRemainPrivate", document_types=["chunk"], trusted_only=True)
        unfiltered = store.search("SecretMustRemainPrivate", document_types=["chunk"], trusted_only=False)
        assert [hit["doc_id"] for hit in filtered] == ["chunk:public"]
        assert {hit["doc_id"] for hit in unfiltered} == {"chunk:public", "chunk:restricted"}
        assert len({hit["vector_id"] for hit in unfiltered}) == 1
        assert len({hit["matched_window"]["parent_doc_id"] for hit in unfiltered}) == 2
    # A newly hashed but structurally invalid artifact must fail before an
    # encoder query, even when all advertised counts remain unchanged.
    import hashlib
    import shutil
    import faiss
    for mutation, reason in (("distance", "IndexFlatIP"), ("row_ids", "FAISS row IDs"),
                             ("parent_ids", "missing parent"), ("zero", "unit L2")):
        broken = tmp_path / mutation
        shutil.copytree(output, broken)
        if mutation in {"distance", "zero"}:
            index = faiss.read_index(str(broken / "vectors.faiss"))
            vectors = index.reconstruct_n(0, index.ntotal)
            altered = faiss.IndexFlatL2(index.d) if mutation == "distance" else faiss.IndexFlatIP(index.d)
            if mutation == "zero":
                vectors[0] = 0
            altered.add(vectors)
            faiss.write_index(altered, str(broken / "vectors.faiss"))
        else:
            with sqlite3.connect(broken / "metadata.sqlite3") as c:
                c.execute("UPDATE windows SET " + ("vector_id=vector_id+1000" if mutation == "row_ids" else "parent_id=parent_id+1000"))
        tampered = json.loads((broken / "manifest.json").read_text())
        tampered["artifacts_sha256"] = {name: hashlib.sha256((broken / name).read_bytes()).hexdigest()
                                      for name in tampered["artifacts_sha256"]}
        (broken / "manifest.json").write_text(json.dumps(tampered), encoding="utf-8")
        with pytest.raises(ValueError, match=reason):
            NeuralVectorStore(broken, model_cache=CACHE, threads=2)
    legacy = tmp_path / "legacy-distance"
    shutil.copytree(output, legacy)
    index = faiss.read_index(str(legacy / "vectors.faiss"))
    altered = faiss.IndexFlatL2(index.d)
    altered.add(index.reconstruct_n(0, manifest["document_count"]))
    faiss.write_index(altered, str(legacy / "vectors.faiss"))
    old = json.loads((legacy / "manifest.json").read_text())
    old.update(schema_version="1.0", vector_count=old["document_count"])
    old["artifacts_sha256"] = {name: hashlib.sha256((legacy / name).read_bytes()).hexdigest()
                              for name in old["artifacts_sha256"]}
    (legacy / "manifest.json").write_text(json.dumps(old), encoding="utf-8")
    with pytest.raises(ValueError, match="IndexFlatIP"):
        NeuralVectorStore(legacy, model_cache=CACHE, threads=2)
    with sqlite3.connect(output / "metadata.sqlite3") as connection:
        connection.execute("UPDATE windows SET end_char=end_char-1 WHERE window_id=0")
    with pytest.raises(ValueError, match="source window mismatch"):
        validate_windows(output, CACHE)


def test_source_change_during_build_and_partial_destination_never_publish(tmp_path, monkeypatch):
    from sylph_tr.rag import windowed_vector as module
    from unittest.mock import Mock
    active = tmp_path / "knowledge_base/active"
    active.mkdir(parents=True)
    templates = tmp_path / "knowledge_base/security_property_templates"
    templates.mkdir()
    for path in (active / "chunks.jsonl", active / "models.jsonl", templates / "templates.jsonl"):
        path.write_text("", encoding="utf-8")
    original = module._document_rows
    def rows(**sources):
        yield from original(**sources)
        (active / "chunks.jsonl").write_text("\n", encoding="utf-8")
    monkeypatch.setattr(module, "_document_rows", rows)
    output = tmp_path / "failed"
    with pytest.raises(ValueError, match="source inputs changed"):
        module.build_windowed_store(repository=tmp_path, output=output, model_cache=CACHE)
    assert not output.exists()
    assert not list(tmp_path.glob("window-build-*"))
    output.mkdir()
    (output / "metadata.sqlite3").write_bytes(b"interrupted build sentinel")
    imports = Mock(side_effect=AssertionError("must reject destination before opening encoder"))
    monkeypatch.setattr(module, "_imports", imports)
    with pytest.raises(ValueError, match="new output directory"):
        module.build_windowed_store(repository=tmp_path, output=output, model_cache=CACHE)
    assert (output / "metadata.sqlite3").read_bytes() == b"interrupted build sentinel"
    assert not (output / "manifest.json").exists()
