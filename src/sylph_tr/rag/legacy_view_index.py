"""Isolated vector shards for verified complete-corpus encoding views.

Legacy views are never reviewed public cards. Every row is restricted even
if its parent record was marked trusted by the old retrieval system.
"""

from __future__ import annotations

import hashlib
from itertools import zip_longest
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Iterator, Mapping, Sequence

import faiss
import numpy as np

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.legacy_encoding_view import LEGACY_VIEW_VERSION
from sylph_tr.rag.neural_vector import (
    VECTOR_DIMENSIONS, _encoder_fingerprint, _vector_id_mapping_hash,
    build_neural_vector_store,
)


def _view_document(view: Mapping[str, Any], *, max_input_tokens: int) -> dict[str, Any]:
    text = view.get("text")
    parent = view.get("parent_doc_id")
    view_id = view.get("view_id")
    if (view.get("namespace") != "legacy-isolated"
            or view.get("schema_version") != LEGACY_VIEW_VERSION
            or not isinstance(parent, str) or not parent
            or view.get("doc_id") != parent
            or not isinstance(view_id, str) or not view_id
            or not isinstance(text, str) or not text
            or type(view.get("source_start")) is not int
            or type(view.get("source_end")) is not int
            or view["source_end"] - view["source_start"] != len(text)
            or type(view.get("token_count")) is not int
            or not 1 <= view["token_count"] <= max_input_tokens
            or "trusted" in view):
        raise ValueError("legacy view identity, span or token budget is invalid")
    text_sha = hashlib.sha256(text.encode("utf-8")).hexdigest()
    if view.get("text_sha256") != text_sha:
        raise ValueError("legacy view text hash differs from frozen projection")
    for key in ("source_path", "source_sha256", "source_text_sha256"):
        if not isinstance(view.get(key), str) or not view[key]:
            raise ValueError(f"legacy view is missing {key}")
    return {
        "doc_id": f"legacy-view:{parent}:{view_id}",
        "document_type": "legacy_view",
        "source_path": view["source_path"],
        "source_sha256": view["source_sha256"],
        "title": parent,
        "kind": "isolated_source_span",
        "trusted": False,
        "capabilities": [],
        "property_families": [],
        "text_for_embedding": text,
        "metadata": dict(view),
    }


def build_legacy_view_shard(
    *,
    views: Sequence[Mapping[str, Any]],
    projection_views_sha256: str,
    expected_encoder_fingerprint: Mapping[str, Any],
    chunks_jsonl: Path,
    models_jsonl: Path,
    templates_jsonl: Path,
    output_dir: Path,
    checkpoint_dir: Path,
    model_cache: Path,
    batch_size: int = 1,
    checkpoint_every: int = 512,
) -> dict[str, Any]:
    """Build one bounded shard with the existing resumable vector engine."""
    if not views:
        raise ValueError("legacy view shard cannot be empty")
    if _encoder_fingerprint(model_cache) != expected_encoder_fingerprint:
        raise ValueError("legacy view encoder differs from frozen projection")
    max_tokens = expected_encoder_fingerprint["max_input_tokens"]
    documents = [_view_document(view, max_input_tokens=max_tokens) for view in views]
    if len({row["doc_id"] for row in documents}) != len(documents):
        raise ValueError("duplicate legacy view identity")
    return build_neural_vector_store(
        chunks_jsonl=chunks_jsonl, models_jsonl=models_jsonl,
        templates_jsonl=templates_jsonl, output_dir=output_dir,
        model_cache=model_cache, batch_size=batch_size, threads=1,
        checkpoint_dir=checkpoint_dir, checkpoint_every=checkpoint_every,
        document_rows=documents,
        extra_source_hashes={
            "legacy_view_projection_sha256": projection_views_sha256,
            "legacy_view_shard_sha256": canonical_sha256(views),
        },
    )


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _view_batches(path: Path, size: int) -> Iterator[list[dict[str, Any]]]:
    with path.open("r", encoding="utf-8") as source:
        batch: list[dict[str, Any]] = []
        for line in source:
            if line.strip():
                batch.append(json.loads(line))
                if len(batch) == size:
                    yield batch
                    batch = []
        if batch:
            yield batch


def validate_legacy_view_shard(
    *,
    index_dir: Path,
    views: Sequence[Mapping[str, Any]],
    projection_views_sha256: str,
    expected_encoder_fingerprint: Mapping[str, Any],
) -> dict[str, Any]:
    """Check every vector and mapping against the frozen source views."""
    root = Path(index_dir)
    manifest_path = root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    expected_sources = {
        "legacy_view_projection_sha256": projection_views_sha256,
        "legacy_view_shard_sha256": canonical_sha256(views),
    }
    if (manifest.get("schema_version") != "1.1"
            or manifest.get("encoder_fingerprint") != expected_encoder_fingerprint
            or any(manifest.get("source_sha256", {}).get(key) != value
                   for key, value in expected_sources.items())
            or manifest.get("document_count") != len(views)
            or manifest.get("dimensions") != VECTOR_DIMENSIONS
            or manifest.get("access_policy") != {"restricted": len(views)}):
        raise ValueError("legacy shard manifest identity or isolation differs")
    artifacts = manifest.get("artifacts_sha256", {})
    if (set(artifacts) != {"vectors.faiss", "metadata.sqlite3"}
            or any(_file_sha256(root / name) != value for name, value in artifacts.items())):
        raise ValueError("legacy shard artifact hash differs")
    with sqlite3.connect(root / "metadata.sqlite3") as connection:
        if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise ValueError("legacy shard SQLite integrity failed")
        rows = list(connection.execute(
            "SELECT vector_id,doc_id,document_type,source_path,source_sha256,"
            "trusted,metadata_json,embedding_text_sha256 FROM documents ORDER BY vector_id"))
    if len(rows) != len(views):
        raise ValueError("legacy shard row count differs")
    for ordinal, (row, view) in enumerate(zip(rows, views)):
        document = _view_document(view, max_input_tokens=expected_encoder_fingerprint["max_input_tokens"])
        if (row[0] != ordinal or row[1] != document["doc_id"]
                or row[2] != "legacy_view" or row[3] != view["source_path"]
                or row[4] != view["source_sha256"] or row[5] != 0
                or json.loads(row[6]) != view or row[7] != view["text_sha256"]):
            raise ValueError("legacy shard source view or vector ID mapping differs")
    if manifest.get("vector_id_doc_id_sha256") != _vector_id_mapping_hash(
            (row[0], row[1]) for row in rows):
        raise ValueError("legacy shard mapping hash differs")
    index = faiss.deserialize_index(np.frombuffer(
        (root / "vectors.faiss").read_bytes(), dtype="uint8").copy())
    if index.d != VECTOR_DIMENSIONS or index.ntotal != len(views):
        raise ValueError("legacy shard FAISS dimensions or count differs")
    for ordinal in range(index.ntotal):
        vector = index.reconstruct(ordinal)
        norm = float(np.linalg.norm(vector))
        if not np.isfinite(vector).all() or not 0.999 <= norm <= 1.001:
            raise ValueError("legacy shard vector is nonfinite, zero or not normalized")
    return {"views": len(views), "manifest_sha256": _file_sha256(manifest_path),
            "vectors_sha256": artifacts["vectors.faiss"],
            "metadata_sha256": artifacts["metadata.sqlite3"]}


def build_legacy_complete_index(
    *,
    projection_dir: Path,
    output_root: Path,
    checkpoint_root: Path,
    model_cache: Path,
    shard_size: int = 4096,
    batch_size: int = 1,
    checkpoint_every: int = 512,
    max_new_shards: int | None = None,
    only_shard_number: int | None = None,
    publish_existing_only: bool = False,
) -> dict[str, Any]:
    """Build resumable shards, then publish one complete isolated root manifest."""
    if (type(shard_size) is not int or shard_size < 1
            or type(batch_size) is not int or batch_size < 1
            or type(checkpoint_every) is not int or checkpoint_every < 1
            or max_new_shards is not None
            and (type(max_new_shards) is not int or max_new_shards < 1)
            or only_shard_number is not None
            and (type(only_shard_number) is not int or only_shard_number < 0)
            or max_new_shards is not None and only_shard_number is not None
            or type(publish_existing_only) is not bool
            or publish_existing_only and (max_new_shards is not None
                                          or only_shard_number is not None)):
        raise ValueError("legacy shard, batch or checkpoint size is invalid")
    projection_dir = Path(projection_dir).resolve()
    output_root = Path(output_root).resolve()
    checkpoint_root = Path(checkpoint_root).resolve()
    if output_root == checkpoint_root or projection_dir in (output_root, checkpoint_root):
        raise ValueError("legacy projection, index and checkpoint roots must differ")
    projection_manifest_path = projection_dir / "manifest.json"
    projection_manifest_bytes = projection_manifest_path.read_bytes()
    projection_manifest_sha256 = hashlib.sha256(projection_manifest_bytes).hexdigest()
    projection = json.loads(projection_manifest_bytes.decode("utf-8"))
    if (projection.get("namespace") != "legacy-isolated"
            or projection.get("status") != "views_only_no_embeddings_or_formal_admission"):
        raise ValueError("legacy projection has no isolated complete-view contract")
    views_path = projection_dir / projection["views_file"]
    if _file_sha256(views_path) != projection["views_sha256"]:
        raise ValueError("legacy projection view file hash differs")
    sources = {key: Path(value) for key, value in projection["source_paths"].items()}
    if ({key: _file_sha256(path) for key, path in sources.items()}
            != projection["source_sha256"]):
        raise ValueError("legacy projection source file hash differs")
    fingerprint = _encoder_fingerprint(model_cache)
    if fingerprint != projection["encoder_fingerprint"]:
        raise ValueError("legacy projection encoder contract differs")

    def assert_projection_unchanged() -> None:
        if _file_sha256(projection_manifest_path) != projection_manifest_sha256:
            raise ValueError("legacy projection manifest hash differs before root publication")
        if _file_sha256(views_path) != projection["views_sha256"]:
            raise ValueError("legacy projection view file hash differs before root publication")
        if ({key: _file_sha256(path) for key, path in sources.items()}
                != projection["source_sha256"]):
            raise ValueError("legacy projection source file hash differs before root publication")
        if _encoder_fingerprint(model_cache) != fingerprint:
            raise ValueError("legacy projection encoder differs before root publication")

    output_root.mkdir(parents=True, exist_ok=True)
    checkpoint_root.mkdir(parents=True, exist_ok=True)
    known_root = output_root / "manifest.json"
    if known_root.is_file():
        prior = json.loads(known_root.read_text(encoding="utf-8"))
        if (prior.get("views_sha256") != projection["views_sha256"]
                or prior.get("projection_manifest_sha256") != projection_manifest_sha256
                or prior.get("encoder_fingerprint") != fingerprint
                or prior.get("shard_size") != shard_size):
            raise ValueError("existing complete legacy index has a different binding")
    if only_shard_number is not None:
        if known_root.is_file():
            raise ValueError("target shard mode cannot modify a published legacy root")
        for shard_number, views in enumerate(_view_batches(views_path, shard_size)):
            if shard_number != only_shard_number:
                continue
            name = f"shard-{shard_number:05d}"
            shard_dir = output_root / name
            new_shards = 0
            if not (shard_dir / "manifest.json").is_file():
                build_legacy_view_shard(
                    views=views, projection_views_sha256=projection["views_sha256"],
                    expected_encoder_fingerprint=fingerprint,
                    chunks_jsonl=sources["chunks_jsonl"], models_jsonl=sources["models_jsonl"],
                    templates_jsonl=sources["templates_jsonl"], output_dir=shard_dir,
                    checkpoint_dir=checkpoint_root / name, model_cache=model_cache,
                    batch_size=batch_size, checkpoint_every=checkpoint_every,
                )
                new_shards = 1
            checked = validate_legacy_view_shard(
                index_dir=shard_dir, views=views,
                projection_views_sha256=projection["views_sha256"],
                expected_encoder_fingerprint=fingerprint,
            )
            assert_projection_unchanged()
            return {
                "status": "target_shard_validated_no_root_publication",
                "shard": name, "view_start_ordinal": shard_number * shard_size,
                "validated_views": len(views), "expected_views": projection["views"],
                "new_shards": new_shards, **checked,
            }
        raise ValueError("target shard is outside projection")
    shard_summaries: list[dict[str, Any]] = []
    parent_ids: set[str] = set()
    validated_views = new_shards = 0
    for shard_number, views in enumerate(_view_batches(views_path, shard_size)):
        name = f"shard-{shard_number:05d}"
        shard_dir = output_root / name
        if not (shard_dir / "manifest.json").is_file():
            if publish_existing_only:
                raise ValueError(f"missing shard {name}; refusing to encode during root publication")
            if max_new_shards is not None and new_shards >= max_new_shards:
                return {"status": "partial", "validated_views": validated_views,
                        "expected_views": projection["views"], "validated_shards": len(shard_summaries),
                        "new_shards": new_shards, "next_shard": name}
            build_legacy_view_shard(
                views=views, projection_views_sha256=projection["views_sha256"],
                expected_encoder_fingerprint=fingerprint,
                chunks_jsonl=sources["chunks_jsonl"], models_jsonl=sources["models_jsonl"],
                templates_jsonl=sources["templates_jsonl"], output_dir=shard_dir,
                checkpoint_dir=checkpoint_root / name, model_cache=model_cache,
                batch_size=batch_size, checkpoint_every=checkpoint_every,
            )
            new_shards += 1
        checked = validate_legacy_view_shard(
            index_dir=shard_dir, views=views,
            projection_views_sha256=projection["views_sha256"],
            expected_encoder_fingerprint=fingerprint,
        )
        shard_summaries.append({"name": name, "start_view_ordinal": validated_views,
                                "view_count": len(views), **checked})
        validated_views += len(views)
        parent_ids.update(view["parent_doc_id"] for view in views)
        print(json.dumps({"shard": name, "validated_views": validated_views,
                          "expected_views": projection["views"]}), flush=True)
    if validated_views != projection["views"] or len(parent_ids) != projection["documents"]:
        raise ValueError("legacy shard totals differ from validated projection")
    assert_projection_unchanged()
    complete = {
        "schema_version": "sylph-tr.legacy-sharded-vector-index/1.0",
        "status": "complete_isolated_no_formal_admission",
        "namespace": "legacy-isolated",
        "projection_manifest_sha256": projection_manifest_sha256,
        "views_sha256": projection["views_sha256"],
        "source_sha256": projection["source_sha256"],
        "encoder_fingerprint": fingerprint,
        "shard_size": shard_size,
        "views": validated_views,
        "parents": len(parent_ids),
        "shards": shard_summaries,
    }
    if known_root.is_file():
        if json.loads(known_root.read_text(encoding="utf-8")) != complete:
            raise ValueError("existing complete legacy index manifest differs")
    else:
        pending = output_root / "manifest.json.next"
        pending.write_text(json.dumps(complete, ensure_ascii=False, indent=2) + "\n",
                           encoding="utf-8")
        os.replace(pending, known_root)
    return {**complete, "new_shards": new_shards}


def rank_legacy_complete_index(
    *,
    root: Path,
    expected_manifest_sha256: str,
    query_vector: np.ndarray,
    top_k: int = 20,
) -> list[dict[str, Any]]:
    """Exact view search, then one best hit per legacy parent record.

    This is a standalone isolated development query and never supplies the
    reviewed public-card adapter or grants an old trusted flag any authority.
    """
    root = Path(root)
    manifest_path = root / "manifest.json"
    if _file_sha256(manifest_path) != expected_manifest_sha256:
        raise ValueError("legacy root manifest hash differs from expected pin")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if (manifest.get("schema_version") != "sylph-tr.legacy-sharded-vector-index/1.0"
            or manifest.get("status") != "complete_isolated_no_formal_admission"
            or manifest.get("namespace") != "legacy-isolated"):
        raise ValueError("legacy root index is incomplete or not isolated")
    if type(top_k) is not int or not 1 <= top_k <= 100:
        raise ValueError("legacy query top_k must be between 1 and 100")
    query = np.asarray(query_vector, dtype="float32")
    if (query.shape != (VECTOR_DIMENSIONS,) or not np.isfinite(query).all()
            or float(np.linalg.norm(query)) == 0):
        raise ValueError("legacy query vector must be finite nonzero 384-d")
    query = query.reshape(1, VECTOR_DIMENSIONS).copy()
    faiss.normalize_L2(query)
    best_by_parent: dict[str, dict[str, Any]] = {}
    checked_views = 0
    for shard in manifest["shards"]:
        path = root / shard["name"]
        shard_manifest_path = path / "manifest.json"
        if _file_sha256(shard_manifest_path) != shard["manifest_sha256"]:
            raise ValueError("legacy shard manifest hash differs from root pin")
        shard_manifest = json.loads(shard_manifest_path.read_text(encoding="utf-8"))
        if (shard_manifest.get("access_policy") != {"restricted": shard["view_count"]}
                or shard_manifest.get("document_count") != shard["view_count"]
                or shard_manifest.get("encoder_fingerprint") != manifest["encoder_fingerprint"]
                or shard_manifest.get("source_sha256", {}).get("legacy_view_projection_sha256")
                   != manifest["views_sha256"]):
            raise ValueError("legacy shard admission or encoder binding differs")
        artifacts = shard_manifest.get("artifacts_sha256", {})
        if (artifacts.get("vectors.faiss") != shard["vectors_sha256"]
                or artifacts.get("metadata.sqlite3") != shard["metadata_sha256"]
                or _file_sha256(path / "vectors.faiss") != shard["vectors_sha256"]
                or _file_sha256(path / "metadata.sqlite3") != shard["metadata_sha256"]):
            raise ValueError("legacy shard artifact hash differs from root pin")
        index = faiss.deserialize_index(np.frombuffer(
            (path / "vectors.faiss").read_bytes(), dtype="uint8").copy())
        if index.d != VECTOR_DIMENSIONS or index.ntotal != shard["view_count"]:
            raise ValueError("legacy shard FAISS shape differs")
        with sqlite3.connect(path / "metadata.sqlite3") as connection:
            if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                raise ValueError("legacy shard metadata integrity failed")
            rows = list(connection.execute(
                "SELECT vector_id,doc_id,trusted,metadata_json,embedding_text_sha256 "
                "FROM documents ORDER BY vector_id"))
        if (len(rows) != index.ntotal
                or any(row[0] != ordinal or row[2] != 0
                       for ordinal, row in enumerate(rows))
                or shard_manifest.get("vector_id_doc_id_sha256")
                   != _vector_id_mapping_hash((row[0], row[1]) for row in rows)):
            raise ValueError("legacy shard vector mapping or trust flag differs")
        scores, ids = index.search(query, index.ntotal)
        for score, vector_id in zip(scores[0], ids[0]):
            if vector_id < 0:
                continue
            row = rows[int(vector_id)]
            view = json.loads(row[3])
            parent = view.get("parent_doc_id")
            if (view.get("namespace") != "legacy-isolated"
                    or row[4] != view.get("text_sha256")
                    or not isinstance(parent, str) or not parent):
                raise ValueError("legacy query view lineage differs")
            result = {
                "namespace": "legacy-isolated",
                "parent_doc_id": parent,
                "doc_id": row[1],
                "view_id": view["view_id"],
                "score": round(float(score), 6),
                "source_path": view["source_path"],
                "source_sha256": view["source_sha256"],
                "source_start": view["source_start"],
                "source_end": view["source_end"],
                "text_sha256": view["text_sha256"],
                "text": view["text"],
            }
            current = best_by_parent.get(parent)
            if (current is None or result["score"] > current["score"]
                    or result["score"] == current["score"]
                    and result["doc_id"] < current["doc_id"]):
                best_by_parent[parent] = result
        checked_views += index.ntotal
    if checked_views != manifest["views"]:
        raise ValueError("legacy root view total differs")
    return sorted(best_by_parent.values(),
                  key=lambda row: (-row["score"], row["parent_doc_id"], row["doc_id"]))[:top_k]


def validate_legacy_complete_index(
    *,
    root: Path,
    projection_dir: Path,
    model_cache: Path,
    expected_manifest_sha256: str,
) -> dict[str, Any]:
    """Read-only full replay of shard, source, vector and parent bindings."""
    root = Path(root).resolve()
    projection_dir = Path(projection_dir).resolve()
    root_path = root / "manifest.json"
    if _file_sha256(root_path) != expected_manifest_sha256:
        raise ValueError("legacy root manifest hash differs from expected pin")
    manifest = json.loads(root_path.read_text(encoding="utf-8"))
    if (manifest.get("schema_version") != "sylph-tr.legacy-sharded-vector-index/1.0"
            or manifest.get("status") != "complete_isolated_no_formal_admission"
            or manifest.get("namespace") != "legacy-isolated"):
        raise ValueError("legacy index is incomplete or outside the isolated namespace")
    projection_path = projection_dir / "manifest.json"
    if _file_sha256(projection_path) != manifest.get("projection_manifest_sha256"):
        raise ValueError("legacy projection manifest hash differs from index")
    projection = json.loads(projection_path.read_text(encoding="utf-8"))
    views_path = projection_dir / projection["views_file"]
    if (projection.get("views_sha256") != manifest.get("views_sha256")
            or _file_sha256(views_path) != manifest["views_sha256"]
            or projection.get("source_sha256") != manifest.get("source_sha256")
            or projection.get("encoder_fingerprint") != manifest.get("encoder_fingerprint")
            or _encoder_fingerprint(model_cache) != manifest["encoder_fingerprint"]):
        raise ValueError("legacy projection, sources or encoder binding differs")
    if ({key: _file_sha256(Path(path))
         for key, path in projection["source_paths"].items()} != projection["source_sha256"]):
        raise ValueError("legacy source bytes differ from frozen projection")
    shard_size = manifest.get("shard_size")
    if type(shard_size) is not int or shard_size < 1:
        raise ValueError("legacy index shard size is invalid")
    total_views = 0
    parent_ids: set[str] = set()
    shard_count = 0
    for ordinal, pair in enumerate(zip_longest(
            manifest["shards"], _view_batches(views_path, shard_size))):
        shard, views = pair
        if shard is None or views is None or shard.get("name") != f"shard-{ordinal:05d}":
            raise ValueError("legacy index shard list differs from projected views")
        if (shard.get("start_view_ordinal") != total_views
                or shard.get("view_count") != len(views)):
            raise ValueError("legacy index shard range differs")
        checked = validate_legacy_view_shard(
            index_dir=root / shard["name"], views=views,
            projection_views_sha256=manifest["views_sha256"],
            expected_encoder_fingerprint=manifest["encoder_fingerprint"],
        )
        if any(shard.get(key) != value for key, value in checked.items()):
            raise ValueError("legacy shard file or vector validation differs from root")
        total_views += len(views)
        parent_ids.update(view["parent_doc_id"] for view in views)
        shard_count += 1
    if (total_views != manifest["views"] or total_views != projection["views"]
            or len(parent_ids) != manifest["parents"]
            or len(parent_ids) != projection["documents"]):
        raise ValueError("legacy index complete view or parent count differs")
    return {"status": "valid_isolated_complete_no_formal_admission",
            "views": total_views, "parents": len(parent_ids), "shards": shard_count,
            "manifest_sha256": expected_manifest_sha256,
            "projection_views_sha256": manifest["views_sha256"]}
