"""Isolated legacy views must be encoded exactly and remain non-public."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import sqlite3
from types import SimpleNamespace

import faiss
import numpy as np
import pytest

import sylph_tr.rag.neural_vector as nv


def _source_files(root: Path) -> dict[str, Path]:
    root.mkdir()
    files = {name: root / name for name in ("chunks_jsonl", "models_jsonl", "templates_jsonl")}
    for path in files.values():
        path.write_text("", encoding="utf-8")
    return files


def _view(text: str = "MUST NOT replay") -> dict:
    return {
        "namespace": "legacy-isolated", "schema_version": "sylph-tr.legacy-complete-encoding-view/1.0",
        "doc_id": "chunk:one", "parent_doc_id": "chunk:one", "view_id": "v000000",
        "document_type": "chunk", "source_path": "fixture.spthy",
        "source_sha256": "a" * 64, "source_text_sha256": "b" * 64,
        "source_start": 0, "source_end": len(text), "text": text,
        "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest(),
        "token_count": 5, "boundary_kind": "document_end",
    }


class _Encoder:
    calls: list[str] = []

    def __init__(self, **_kwargs):
        pass

    def embed(self, texts, batch_size=1):
        for _text in texts:
            type(self).calls.append(_text)
            result = np.zeros(384, dtype="float32")
            result[1 if _text.startswith("Audit") else 0] = 1
            yield result


@pytest.fixture
def runtime(monkeypatch):
    _Encoder.calls = []
    native = SimpleNamespace(IndexFlatIP=faiss.IndexFlatIP,
        normalize_L2=faiss.normalize_L2,
        read_index=lambda path: faiss.deserialize_index(np.frombuffer(Path(path).read_bytes(), dtype="uint8").copy()),
        write_index=lambda index, path: Path(path).write_bytes(faiss.serialize_index(index).tobytes()))
    monkeypatch.setattr(nv, "_imports", lambda: (native, np, _Encoder))
    monkeypatch.setattr(nv, "_configured_text_embedding", lambda: _Encoder)
    monkeypatch.setattr(nv, "_verify_cached_model_file", lambda *args, **kwargs: Path("fixture.onnx"))
    monkeypatch.setattr(nv, "_tokenizer_asset_hashes", lambda _: {name: "c" * 64 for name in nv.TOKENIZER_FILES})
    monkeypatch.setattr(nv, "_effective_max_input_tokens", lambda _: 128)


def test_legacy_shard_binds_projection_and_restricts_exact_encoded_text(tmp_path, runtime):
    from sylph_tr.rag import legacy_view_index

    sources = _source_files(tmp_path / "source")
    view = _view()
    manifest = legacy_view_index.build_legacy_view_shard(
        views=[view], projection_views_sha256="f" * 64,
        expected_encoder_fingerprint=nv._encoder_fingerprint(tmp_path / "cache"),
        chunks_jsonl=sources["chunks_jsonl"], models_jsonl=sources["models_jsonl"],
        templates_jsonl=sources["templates_jsonl"], output_dir=tmp_path / "shard",
        checkpoint_dir=tmp_path / "checkpoint", model_cache=tmp_path / "cache",
        batch_size=1, checkpoint_every=1,
    )
    assert manifest["document_count"] == 1
    assert manifest["source_sha256"]["legacy_view_projection_sha256"] == "f" * 64
    assert manifest["access_policy"] == {"restricted": 1}
    with sqlite3.connect(tmp_path / "shard" / "metadata.sqlite3") as connection:
        row = connection.execute("SELECT doc_id, trusted, embedding_text_sha256, metadata_json FROM documents").fetchone()
    assert row[0] == "legacy-view:chunk:one:v000000"
    assert row[1] == 0
    assert row[2] == hashlib.sha256(b"MUST NOT replay").hexdigest()
    metadata = json.loads(row[3])
    assert metadata["parent_doc_id"] == "chunk:one"
    assert metadata["source_start"] == 0
    assert metadata["text"] == "MUST NOT replay"


def test_legacy_shard_rejects_modified_text_hash_before_encoding(tmp_path, runtime):
    from sylph_tr.rag import legacy_view_index

    sources = _source_files(tmp_path / "source")
    view = {**_view(), "text_sha256": "0" * 64}
    with pytest.raises(ValueError, match="text hash"):
        legacy_view_index.build_legacy_view_shard(
            views=[view], projection_views_sha256="f" * 64,
            expected_encoder_fingerprint=nv._encoder_fingerprint(tmp_path / "cache"),
            chunks_jsonl=sources["chunks_jsonl"], models_jsonl=sources["models_jsonl"],
            templates_jsonl=sources["templates_jsonl"], output_dir=tmp_path / "shard",
            checkpoint_dir=tmp_path / "checkpoint", model_cache=tmp_path / "cache",
            batch_size=1, checkpoint_every=1,
        )


def test_legacy_complete_index_resumes_valid_shards_without_reencoding(tmp_path, runtime, monkeypatch):
    from sylph_tr.rag import legacy_view_index

    sources = _source_files(tmp_path / "source")
    view_rows = [{**_view(text), "view_id": f"v{i:06d}",
                  "source_start": sum(len(t) for t in ("MUST NOT replay", "Reject nonce")[:i]),
                  "source_end": sum(len(t) for t in ("MUST NOT replay", "Reject nonce", "Audit trace")[:i + 1]),
                  "text_sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()}
                 for i, text in enumerate(("MUST NOT replay", "Reject nonce", "Audit trace"))]
    projection = tmp_path / "projection"
    projection.mkdir()
    views_path = projection / "views.jsonl"
    views_path.write_text("".join(json.dumps(view) + "\n" for view in view_rows), encoding="utf-8")
    projection_manifest = {
        "namespace": "legacy-isolated", "status": "views_only_no_embeddings_or_formal_admission",
        "views_file": "views.jsonl", "views_sha256": hashlib.sha256(views_path.read_bytes()).hexdigest(),
        "views": 3, "documents": 1, "max_input_tokens": 128,
        "source_paths": {key: str(path) for key, path in sources.items()},
        "source_sha256": {key: hashlib.sha256(path.read_bytes()).hexdigest()
                          for key, path in sources.items()},
        "encoder_fingerprint": nv._encoder_fingerprint(tmp_path / "cache"),
    }
    (projection / "manifest.json").write_text(json.dumps(projection_manifest), encoding="utf-8")
    kwargs = dict(projection_dir=projection, output_root=tmp_path / "output",
                  checkpoint_root=tmp_path / "checkpoints",
                  model_cache=tmp_path / "cache", shard_size=2,
                  batch_size=1, checkpoint_every=1)
    partial = legacy_view_index.build_legacy_complete_index(**kwargs, max_new_shards=1)
    assert partial["status"] == "partial"
    assert partial["validated_views"] == 2
    assert not (tmp_path / "output" / "manifest.json").exists()
    assert _Encoder.calls == ["MUST NOT replay", "Reject nonce"]
    with pytest.raises(ValueError, match="missing shard"):
        legacy_view_index.build_legacy_complete_index(
            **kwargs, publish_existing_only=True)
    assert _Encoder.calls == ["MUST NOT replay", "Reject nonce"]
    assert not (tmp_path / "output" / "manifest.json").exists()
    validate = legacy_view_index.validate_legacy_view_shard
    validated_names: list[str] = []

    def observe_target_validation(**kwargs):
        validated_names.append(kwargs["index_dir"].name)
        return validate(**kwargs)

    monkeypatch.setattr(legacy_view_index, "validate_legacy_view_shard",
                        observe_target_validation)
    targeted = legacy_view_index.build_legacy_complete_index(
        **kwargs, only_shard_number=1)
    assert targeted["status"] == "target_shard_validated_no_root_publication"
    assert targeted["shard"] == "shard-00001"
    assert targeted["validated_views"] == 1
    assert targeted["new_shards"] == 1
    assert validated_names == ["shard-00001"]
    assert _Encoder.calls == ["MUST NOT replay", "Reject nonce", "Audit trace"]
    assert not (tmp_path / "output" / "manifest.json").exists()
    monkeypatch.setattr(legacy_view_index, "validate_legacy_view_shard", validate)
    complete = legacy_view_index.build_legacy_complete_index(
        **kwargs, publish_existing_only=True)
    assert complete["status"] == "complete_isolated_no_formal_admission"
    assert complete["views"] == 3
    assert len(complete["shards"]) == 2
    assert _Encoder.calls == ["MUST NOT replay", "Reject nonce", "Audit trace"]
    assert (tmp_path / "output" / "manifest.json").is_file()
    repeated = legacy_view_index.build_legacy_complete_index(**kwargs)
    assert repeated["status"] == "complete_isolated_no_formal_admission"
    assert len(_Encoder.calls) == 3


def test_legacy_complete_index_rejects_changed_projection_after_checkpoint(tmp_path, runtime):
    from sylph_tr.rag import legacy_view_index

    sources = _source_files(tmp_path / "source")
    view = _view()
    projection = tmp_path / "projection"
    projection.mkdir()
    views_path = projection / "views.jsonl"
    views_path.write_text(json.dumps(view) + "\n", encoding="utf-8")
    manifest = {"namespace": "legacy-isolated",
                "status": "views_only_no_embeddings_or_formal_admission",
                "views_file": "views.jsonl", "views_sha256": hashlib.sha256(views_path.read_bytes()).hexdigest(),
                "views": 1, "documents": 1, "max_input_tokens": 128,
                "source_paths": {key: str(path) for key, path in sources.items()},
                "source_sha256": {key: hashlib.sha256(path.read_bytes()).hexdigest()
                                  for key, path in sources.items()},
                "encoder_fingerprint": nv._encoder_fingerprint(tmp_path / "cache")}
    (projection / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    kwargs = dict(projection_dir=projection, output_root=tmp_path / "output",
                  checkpoint_root=tmp_path / "checkpoints", model_cache=tmp_path / "cache",
                  shard_size=2, batch_size=1, checkpoint_every=1)
    assert legacy_view_index.build_legacy_complete_index(**kwargs)["status"] == "complete_isolated_no_formal_admission"
    changed = {**view, "text": "MUST accept replay"}
    views_path.write_text(json.dumps(changed) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="projection.*hash"):
        legacy_view_index.build_legacy_complete_index(**kwargs)


@pytest.mark.parametrize("targeted", [False, True])
@pytest.mark.parametrize(("changed_input", "expected_error"), [
    ("source", "source file hash differs"),
    ("views", "view file hash differs"),
    ("manifest", "manifest hash differs"),
    ("encoder", "encoder differs"),
])
def test_legacy_complete_index_rejects_changed_input_before_root_publication(
        tmp_path, runtime, monkeypatch, changed_input, expected_error, targeted):
    from sylph_tr.rag import legacy_view_index

    sources = _source_files(tmp_path / "source")
    projection = tmp_path / "projection"
    projection.mkdir()
    views_path = projection / "views.jsonl"
    views_path.write_text(json.dumps(_view()) + "\n", encoding="utf-8")
    manifest = {
        "namespace": "legacy-isolated", "status": "views_only_no_embeddings_or_formal_admission",
        "views_file": "views.jsonl", "views_sha256": hashlib.sha256(views_path.read_bytes()).hexdigest(),
        "views": 1, "documents": 1, "max_input_tokens": 128,
        "source_paths": {key: str(path) for key, path in sources.items()},
        "source_sha256": {key: hashlib.sha256(path.read_bytes()).hexdigest()
                          for key, path in sources.items()},
        "encoder_fingerprint": nv._encoder_fingerprint(tmp_path / "cache"),
    }
    (projection / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    validate = legacy_view_index.validate_legacy_view_shard

    def change_input_after_validation(**kwargs):
        result = validate(**kwargs)
        if changed_input == "source":
            sources["chunks_jsonl"].write_text("changed", encoding="utf-8")
        elif changed_input == "views":
            views_path.write_text(views_path.read_text(encoding="utf-8") + "\n",
                                  encoding="utf-8")
        elif changed_input == "manifest":
            (projection / "manifest.json").write_text(json.dumps(manifest, indent=2),
                                                       encoding="utf-8")
        else:
            fingerprint = nv._encoder_fingerprint(tmp_path / "cache")
            monkeypatch.setattr(legacy_view_index, "_encoder_fingerprint",
                                lambda _: {**fingerprint, "max_input_tokens": 127})
        return result

    monkeypatch.setattr(legacy_view_index, "validate_legacy_view_shard",
                        change_input_after_validation)
    output = tmp_path / "output"
    with pytest.raises(ValueError, match=expected_error):
        legacy_view_index.build_legacy_complete_index(
            projection_dir=projection, output_root=output,
            checkpoint_root=tmp_path / "checkpoints", model_cache=tmp_path / "cache",
            shard_size=2, batch_size=1, checkpoint_every=1,
            **({"only_shard_number": 0} if targeted else {}))
    assert not (output / "manifest.json").exists()


def test_isolated_query_ranks_all_shards_then_deduplicates_parent(tmp_path, runtime):
    from sylph_tr.rag import legacy_view_index

    sources = _source_files(tmp_path / "source")
    first = _view("MUST NOT replay")
    second = {**_view("Reject nonce"), "view_id": "v000001",
              "source_start": len(first["text"]),
              "source_end": len(first["text"]) + len("Reject nonce")}
    second["text_sha256"] = hashlib.sha256(second["text"].encode("utf-8")).hexdigest()
    third = {**_view("Audit trace"), "doc_id": "chunk:two",
             "parent_doc_id": "chunk:two"}
    third["text_sha256"] = hashlib.sha256(third["text"].encode("utf-8")).hexdigest()
    projection = tmp_path / "projection"
    projection.mkdir()
    views_file = projection / "views.jsonl"
    views_file.write_text("".join(json.dumps(view) + "\n" for view in (first, second, third)),
                          encoding="utf-8")
    (projection / "manifest.json").write_text(json.dumps({
        "namespace": "legacy-isolated", "status": "views_only_no_embeddings_or_formal_admission",
        "views_file": "views.jsonl", "views_sha256": hashlib.sha256(views_file.read_bytes()).hexdigest(),
        "views": 3, "documents": 2, "max_input_tokens": 128,
        "source_paths": {key: str(path) for key, path in sources.items()},
        "source_sha256": {key: hashlib.sha256(path.read_bytes()).hexdigest()
                          for key, path in sources.items()},
        "encoder_fingerprint": nv._encoder_fingerprint(tmp_path / "cache")},), encoding="utf-8")
    root = tmp_path / "output"
    complete = legacy_view_index.build_legacy_complete_index(
        projection_dir=projection, output_root=root, checkpoint_root=tmp_path / "checkpoint",
        model_cache=tmp_path / "cache", shard_size=2, batch_size=1, checkpoint_every=1)
    assert complete["views"] == 3
    root_sha = hashlib.sha256((root / "manifest.json").read_bytes()).hexdigest()
    query = np.zeros(384, dtype="float32")
    query[0] = 1
    results = legacy_view_index.rank_legacy_complete_index(
        root=root, expected_manifest_sha256=root_sha, query_vector=query, top_k=2)
    assert [item["parent_doc_id"] for item in results] == ["chunk:one", "chunk:two"]
    assert results[0]["score"] == 1.0
    assert results[0]["namespace"] == "legacy-isolated"
    validation = legacy_view_index.validate_legacy_complete_index(
        root=root, projection_dir=projection, model_cache=tmp_path / "cache",
        expected_manifest_sha256=root_sha)
    assert validation["views"] == 3
    assert validation["parents"] == 2
    assert validation["shards"] == 2
    with pytest.raises(ValueError, match="manifest hash"):
        legacy_view_index.rank_legacy_complete_index(
            root=root, expected_manifest_sha256="0" * 64, query_vector=query, top_k=2)
