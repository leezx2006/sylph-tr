"""Persisted neural vector store for the complete Tamarin knowledge base."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import errno
import hashlib
import importlib.metadata
import gc
import json
import os
from pathlib import Path
import shutil
import sqlite3
from contextlib import nullcontext
import tempfile
import threading
import time
from typing import Any, Iterable, Mapping, Sequence


MODEL_NAME = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
MODEL_SOURCE = "qdrant/paraphrase-multilingual-MiniLM-L12-v2-onnx-Q"
MODEL_LICENSE = "Apache-2.0"
VECTOR_DIMENSIONS = 384
SCHEMA_VERSION = "1.1"
FASTEMBED_VERSION = "0.8.0"
RUNTIME_MODEL_NAME = "sylph-tr/paraphrase-multilingual-MiniLM-L12-v2-mean-v1"
POOLING = "MEAN"
MODEL_FILE_SHA256 = "634d0f66c29dc934c8fa72b8a4fe91dd4d420a22f1d82a241058d4316e659a99"
TEXT_PROJECTION_VERSION = "sylph-tr.complete-corpus-embedding-text/1.0"
TOKENIZER_FILES = ("tokenizer.json", "tokenizer_config.json", "special_tokens_map.json", "config.json")


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _default_ascii_cache_root(source: Path, *, temporary_root: Path | None = None) -> Path:
    """Keep FAISS's ASCII mirror on the source volume by default."""
    temp = Path(temporary_root or tempfile.gettempdir()).resolve()
    if temp.anchor.lower() == source.anchor.lower() and str(temp).isascii():
        return temp / "sylph-tr-faiss-cache"
    for parent in source.parents:
        if str(parent).isascii():
            return parent / ".sylph-tr-faiss-cache"
    raise ValueError("set SYLPH_TR_FAISS_PATH_CACHE to an ASCII path on the index volume")


def faiss_readable_index_path(
    index_path: Path,
    *,
    expected_sha256: str | None = None,
    cache_root: Path | None = None,
) -> Path:
    """Return an integrity-bound ASCII path for FAISS on Windows."""

    source = index_path.resolve()
    actual_sha256 = _sha256_file(source)
    if expected_sha256 and actual_sha256 != expected_sha256:
        raise ValueError("FAISS index hash does not match manifest")
    try:
        str(source).encode("ascii")
        return source
    except UnicodeEncodeError:
        if os.name != "nt":
            return source
    configured_root = os.environ.get("SYLPH_TR_FAISS_PATH_CACHE")
    mirror_root = Path(
        cache_root
        or configured_root
        or _default_ascii_cache_root(source)
    ).resolve()
    try:
        str(mirror_root).encode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError("FAISS path cache must use an ASCII-only path") from exc
    mirror_dir = mirror_root / actual_sha256
    mirror_dir.mkdir(parents=True, exist_ok=True)
    mirror = mirror_dir / "vectors.faiss"
    if not mirror.is_file() or _sha256_file(mirror) != actual_sha256:
        temporary = mirror_dir / f"vectors-{os.getpid()}-{threading.get_ident()}.tmp"
        shutil.copyfile(source, temporary)
        if _sha256_file(temporary) != actual_sha256:
            temporary.unlink(missing_ok=True)
            raise ValueError("FAISS ASCII mirror failed its integrity check")
        os.replace(temporary, mirror)
    return mirror


def _canonical_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _chunk_text(item: Mapping[str, Any]) -> str:
    metadata = " ".join(
        [
            str(item.get("title", "")), str(item.get("kind", "")),
            " ".join(item.get("capabilities", [])),
            " ".join(item.get("property_families", [])),
            " ".join(item.get("property_labels", [])),
            " ".join(item.get("attacker_models", [])),
            " ".join(item.get("crypto_primitives", [])),
            str(item.get("protocol_family", "")),
            " ".join(item.get("tags", [])),
        ]
    )
    return f"{metadata}\n{item.get('text', '')}"


def _model_text(item: Mapping[str, Any]) -> str:
    return "\n".join(
        [
            str(item.get("theory_name", "")), str(item.get("source_path", "")),
            " ".join(item.get("security_properties", {}).get("labels", [])),
            " ".join(item.get("security_properties", {}).get("formula_shapes", [])),
            " ".join(item.get("security_properties", {}).get("families", [])),
            str(item.get("protocol", {}).get("archetype", "")),
            " ".join(item.get("cryptography", {}).get("primitives", [])),
            " ".join(item.get("threat_model", {}).get("models", [])),
            " ".join(item.get("threat_model", {}).get("reveal_capabilities", [])),
            " ".join(item.get("dependencies", {}).get("action_facts", [])),
            _canonical_json(item.get("structure", {}).get("lemmas", [])),
        ]
    )


def _template_text(item: Mapping[str, Any]) -> str:
    return "\n".join(
        [
            str(item.get("name_zh", "")), str(item.get("name_en", "")),
            str(item.get("property_type", "")), str(item.get("intent", "")),
            " ".join(item.get("applicability", [])),
            " ".join(item.get("retrieval_tags", [])),
            str(item.get("formula_shape", "")),
            " ".join(item.get("anti_patterns", [])),
        ]
    )


def _embedding_text(document_type: str, metadata: Mapping[str, Any]) -> str:
    if document_type == "chunk":
        return _chunk_text(metadata)
    if document_type == "model":
        return _model_text(metadata)
    if document_type == "property_template":
        return _template_text(metadata)
    raise ValueError(f"unsupported vector document type: {document_type}")


def _document_rows(
    chunks_jsonl: Path,
    models_jsonl: Path,
    templates_jsonl: Path,
) -> Iterable[dict[str, Any]]:
    models: dict[str, dict[str, Any]] = {}
    for line in models_jsonl.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        models[item["source_path"]] = item
    for line in chunks_jsonl.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        model = models.get(item["source_path"])
        trusted = bool(
            model
            and model["retrieval"]["trusted_for_generation"]
            and "generation" in item.get("capabilities", [])
        )
        yield {
            "doc_id": f"chunk:{item['chunk_id']}", "document_type": "chunk",
            "source_path": item["source_path"], "source_sha256": item["source_sha256"],
            "title": item["title"], "kind": item["kind"], "trusted": trusted,
            "capabilities": item.get("capabilities", []),
            "property_families": item.get("property_families", []),
            "text_for_embedding": _chunk_text(item), "metadata": item,
        }
    for item in models.values():
        yield {
            "doc_id": f"model:{item['model_id']}", "document_type": "model",
            "source_path": item["source_path"], "source_sha256": item["source_sha256"],
            "title": item["theory_name"], "kind": "model_metadata",
            "trusted": bool(item["retrieval"]["trusted_for_generation"]),
            "capabilities": item["retrieval"]["capabilities"],
            "property_families": item["security_properties"]["families"],
            "text_for_embedding": _model_text(item), "metadata": item,
        }
    for line in templates_jsonl.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        yield {
            "doc_id": f"template:{item['template_id']}",
            "document_type": "property_template",
            "source_path": item["fixtures"]["positive"]["path"],
            "source_sha256": hashlib.sha256(_canonical_json(item).encode("utf-8")).hexdigest(),
            "title": item["name_en"], "kind": "property_template",
            "trusted": item.get("validation", {}).get("status") == "verified_pair",
            "capabilities": ["generation"], "property_families": [item["family"]],
            "text_for_embedding": _template_text(item), "metadata": item,
        }


def _imports() -> tuple[Any, Any, Any]:
    try:
        import faiss  # type: ignore
        import numpy as np  # type: ignore
        from fastembed import TextEmbedding  # type: ignore
    except ImportError as exc:  # pragma: no cover - exercised by deployment checks
        raise RuntimeError(
            "neural vector dependencies are missing; install sylph-tr[vector]"
        ) from exc
    return faiss, np, TextEmbedding


def _configured_text_embedding() -> Any:
    """Return a pinned encoder class with an explicit pooling contract.

    FastEmbed's built-in registration for this model changed from CLS to mean
    pooling.  Registering a Sylph-TR-specific alias makes the intended pooling
    part of our code instead of an implicit library default, and avoids the
    compatibility warning emitted for the ambiguous upstream model name.
    """

    _faiss, _np, TextEmbedding = _imports()
    installed = importlib.metadata.version("fastembed")
    if installed != FASTEMBED_VERSION:
        raise RuntimeError(
            f"unsupported fastembed {installed}; install sylph-tr[vector] "
            f"(requires fastembed=={FASTEMBED_VERSION})"
        )
    if not any(
        item.get("model", "").lower() == RUNTIME_MODEL_NAME.lower()
        for item in TextEmbedding.list_supported_models()
    ):
        from fastembed.common.model_description import (  # type: ignore
            ModelSource,
            PoolingType,
        )

        TextEmbedding.add_custom_model(
            model=RUNTIME_MODEL_NAME,
            pooling=PoolingType.MEAN,
            normalization=False,
            sources=ModelSource(hf=MODEL_SOURCE),
            dim=VECTOR_DIMENSIONS,
            model_file="model_optimized.onnx",
            description="Sylph-TR pinned multilingual MiniLM mean-pooling encoder",
            license=MODEL_LICENSE,
            size_in_gb=0.22,
        )
    return TextEmbedding


def _verify_cached_model_file(model_cache: Path, *, required: bool = False) -> Path | None:
    matches = sorted(model_cache.rglob("model_optimized.onnx"))
    if not matches:
        if required:
            raise RuntimeError("pinned embedding model file is absent from the cache")
        return None
    verified = next((path for path in matches if _sha256_file(path) == MODEL_FILE_SHA256), None)
    if verified is None:
        raise RuntimeError("cached embedding model hash does not match the pinned model file")
    return verified


def _tokenizer_asset_hashes(model_file: Path) -> dict[str, str]:
    """Bind the exact tokenizer/config files beside the verified ONNX model."""
    assets = {}
    for name in TOKENIZER_FILES:
        path = model_file.parent / name
        if not path.is_file():
            raise RuntimeError(f"pinned embedding tokenizer asset is absent: {name}")
        assets[name] = _sha256_file(path)
    return assets


def _effective_max_input_tokens(model_file: Path) -> int:
    """Match FastEmbed 0.8.0's min(model_max_length, max_length) truncation."""
    config = json.loads((model_file.parent / "tokenizer_config.json").read_text(encoding="utf-8"))
    values = [config[key] for key in ("model_max_length", "max_length") if key in config]
    if not values or any(type(value) is not int or value < 1 for value in values):
        raise ValueError("cached tokenizer has no valid effective input-token limit")
    return min(values)


def _encoder_fingerprint(model_cache: Path) -> dict[str, Any]:
    model_file = _verify_cached_model_file(model_cache, required=True)
    assert model_file is not None
    return {
        "schema_version": "sylph-tr.vector-encoder-contract/1.0",
        "model": MODEL_NAME,
        "runtime_model": RUNTIME_MODEL_NAME,
        "model_source": MODEL_SOURCE,
        "model_file_sha256": MODEL_FILE_SHA256,
        "tokenizer_assets_sha256": _tokenizer_asset_hashes(model_file),
        "fastembed_version": FASTEMBED_VERSION,
        "pooling": POOLING,
        "encoder_normalization": False,
        "index_normalization_l2": True,
        "dimensions": VECTOR_DIMENSIONS,
        "max_input_tokens": _effective_max_input_tokens(model_file),
        "document_prefix": "",
        "query_prefix": "",
        "text_projection_version": TEXT_PROJECTION_VERSION,
    }


def _vector_id_mapping_hash(rows: Iterable[tuple[int, str]]) -> str:
    ordered = sorted((int(vector_id), str(doc_id)) for vector_id, doc_id in rows)
    return hashlib.sha256(_canonical_json(ordered).encode("utf-8")).hexdigest()


def build_neural_vector_store(
    *,
    chunks_jsonl: Path,
    models_jsonl: Path,
    templates_jsonl: Path,
    output_dir: Path,
    model_cache: Path,
    batch_size: int = 64,
    threads: int = 8,
    temporary_parent: Path | None = None,
    checkpoint_dir: Path | None = None,
    checkpoint_every: int = 1024,
    document_rows: Iterable[dict[str, Any]] | None = None,
    extra_source_hashes: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    faiss, np, _TextEmbedding = _imports()
    TextEmbedding = _configured_text_embedding()
    started = time.perf_counter()
    output_dir.mkdir(parents=True, exist_ok=True)
    build_parent = (temporary_parent or output_dir.parent).resolve()
    build_parent.mkdir(parents=True, exist_ok=True)
    model_cache.mkdir(parents=True, exist_ok=True)
    model_file = _verify_cached_model_file(model_cache, required=True)
    assert model_file is not None
    encoder_fingerprint = _encoder_fingerprint(model_cache)
    encoder = TextEmbedding(
        model_name=RUNTIME_MODEL_NAME,
        cache_dir=str(model_cache),
        threads=max(1, threads),
        lazy_load=True,
        enable_cpu_mem_arena=False,
        specific_model_path=str(model_file.parent),
        local_files_only=True,
    )
    source_hashes = {
        "chunks_jsonl": _sha256_file(chunks_jsonl),
        "models_jsonl": _sha256_file(models_jsonl),
        "templates_jsonl": _sha256_file(templates_jsonl),
    }
    if document_rows is not None and not extra_source_hashes:
        raise ValueError("injected vector rows require a frozen source binding")
    if extra_source_hashes is not None:
        for key, value in extra_source_hashes.items():
            if (key in source_hashes or not isinstance(key, str) or not key
                    or not isinstance(value, str) or len(value) != 64
                    or any(character not in "0123456789abcdef" for character in value)):
                raise ValueError("extra vector source binding is invalid")
            source_hashes[key] = value
    if (type(checkpoint_every) is not int or checkpoint_every < 1
            or checkpoint_dir is not None and Path(checkpoint_dir).resolve() == output_dir.resolve()):
        raise ValueError("checkpoint interval must be positive and its directory separate from output")
    documents = (document_rows if document_rows is not None else
                 _document_rows(chunks_jsonl, models_jsonl, templates_jsonl))
    counts: Counter[str] = Counter()
    quality_counts: Counter[str] = Counter()
    total = 0
    reused_total = 0
    embedded_total = 0
    model_verified_after_load = False
    reusable: dict[str, tuple[str, Any]] = {}
    previous_index_path = output_dir / "vectors.faiss"
    previous_metadata_path = output_dir / "metadata.sqlite3"
    previous_manifest_path = output_dir / "manifest.json"
    if (previous_index_path.is_file() and previous_metadata_path.is_file()
            and previous_manifest_path.is_file()):
        previous_manifest = json.loads(previous_manifest_path.read_text(encoding="utf-8"))
        artifacts = previous_manifest.get("artifacts_sha256", {})
        if (previous_manifest.get("schema_version") == SCHEMA_VERSION
                and previous_manifest.get("encoder_fingerprint") == encoder_fingerprint
                and artifacts.get("vectors.faiss") == _sha256_file(previous_index_path)
                and artifacts.get("metadata.sqlite3") == _sha256_file(previous_metadata_path)):
            previous_index = faiss.read_index(str(faiss_readable_index_path(
                previous_index_path, expected_sha256=artifacts["vectors.faiss"])))
            with sqlite3.connect(previous_metadata_path) as previous_connection:
                previous_connection.row_factory = sqlite3.Row
                previous_rows = list(previous_connection.execute(
                    "SELECT vector_id,doc_id,embedding_text_sha256 FROM documents"))
            if (previous_index.d == VECTOR_DIMENSIONS
                    and previous_index.ntotal == len(previous_rows)
                    and {int(row["vector_id"]) for row in previous_rows} == set(range(previous_index.ntotal))
                    and previous_manifest.get("vector_id_doc_id_sha256") == _vector_id_mapping_hash(
                        (row["vector_id"], row["doc_id"]) for row in previous_rows)):
                reusable = {
                    str(row["doc_id"]): (
                        str(row["embedding_text_sha256"]),
                        previous_index.reconstruct(int(row["vector_id"])).copy(),
                    )
                    for row in previous_rows
                }
            del previous_index
            gc.collect()
    # FAISS 1.15 on Windows opens paths through a narrow-character API.  A
    # caller can therefore place only the temporary FAISS file under an ASCII
    # path and still atomically publish the finished artifacts to a Unicode
    # repository path with Python's Unicode-aware filesystem operations.
    if checkpoint_dir is not None:
        checkpoint_root = Path(checkpoint_dir).resolve()
        checkpoint_root.mkdir(parents=True, exist_ok=True)
        build_context = nullcontext(str(checkpoint_root))
    else:
        build_context = tempfile.TemporaryDirectory(prefix="vector-build-", dir=build_parent)
    with build_context as temp_name:
        temp = Path(temp_name)
        metadata_path = temp / "metadata.sqlite3"
        index_path = temp / "vectors.faiss"
        checkpoint_path = temp / "checkpoint.json"
        restored_rows: list[tuple[str, str]] = []
        resumed_vectors = 0
        if checkpoint_path.is_file():
            state = json.loads(checkpoint_path.read_text(encoding="utf-8"))
            completed = state.get("completed_documents")
            snapshots = {f"vectors.checkpoint.{completed}.faiss":
                         temp / f"vectors.checkpoint.{completed}.faiss",
                         f"metadata.checkpoint.{completed}.sqlite3":
                         temp / f"metadata.checkpoint.{completed}.sqlite3"}
            if (state.get("schema_version") != "sylph-tr.vector-build-checkpoint/1.0"
                    or state.get("source_sha256") != source_hashes
                    or state.get("encoder_fingerprint") != encoder_fingerprint
                    or type(completed) is not int or completed < 1
                    or any(not path.is_file() for path in snapshots.values())
                    or state.get("artifacts_sha256") != {name: _sha256_file(path)
                                                          for name, path in snapshots.items()}):
                raise ValueError("vector build checkpoint identity or artifacts differ; use a new checkpoint directory")
            shutil.copyfile(snapshots[f"metadata.checkpoint.{completed}.sqlite3"], metadata_path)
            index = faiss.read_index(str(snapshots[f"vectors.checkpoint.{completed}.faiss"]))
            connection = sqlite3.connect(metadata_path)
            connection.row_factory = sqlite3.Row
            if connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                connection.close()
                raise ValueError("vector build checkpoint SQLite integrity failed")
            restored = list(connection.execute(
                "SELECT vector_id,doc_id,embedding_text_sha256,document_type,trusted FROM documents ORDER BY vector_id"))
            if (index.d != VECTOR_DIMENSIONS or index.ntotal != state["completed_documents"]
                    or len(restored) != index.ntotal
                    or [row["vector_id"] for row in restored] != list(range(index.ntotal))
                    or _vector_id_mapping_hash((row["vector_id"], row["doc_id"]) for row in restored)
                       != state.get("vector_id_doc_id_sha256")):
                connection.close()
                raise ValueError("vector build checkpoint mapping differs")
            restored_rows = [(row["doc_id"], row["embedding_text_sha256"]) for row in restored]
            vector_id_mapping = [(row["vector_id"], row["doc_id"]) for row in restored]
            counts.update(row["document_type"] for row in restored)
            quality_counts.update("trusted" if row["trusted"] else "restricted" for row in restored)
            total = resumed_vectors = index.ntotal
            reused_total = state["reused_vectors"]
            embedded_total = state["embedded_vectors"]
            last_checkpoint_total = total
        else:
            if checkpoint_dir is not None and any(temp.iterdir()):
                raise ValueError("checkpoint directory contains incomplete artifacts; choose a new directory")
            connection = sqlite3.connect(metadata_path)
            connection.executescript(
                """
            CREATE TABLE documents (
              vector_id INTEGER PRIMARY KEY, doc_id TEXT UNIQUE NOT NULL,
              document_type TEXT NOT NULL, source_path TEXT NOT NULL,
              source_sha256 TEXT NOT NULL, title TEXT NOT NULL, kind TEXT NOT NULL,
              trusted INTEGER NOT NULL, capabilities_json TEXT NOT NULL,
              property_families_json TEXT NOT NULL, metadata_json TEXT NOT NULL,
              embedding_text_sha256 TEXT NOT NULL
            );
            CREATE INDEX documents_filters ON documents(document_type, trusted, kind);
            CREATE INDEX documents_source ON documents(source_path);
            """
            )
            index = faiss.IndexFlatIP(VECTOR_DIMENSIONS)
            vector_id_mapping: list[tuple[int, str]] = []
            last_checkpoint_total = 0
        batch_docs: list[dict[str, Any]] = []

        def save_checkpoint() -> None:
            nonlocal last_checkpoint_total
            if checkpoint_dir is None or not total or total == last_checkpoint_total:
                return
            connection.commit()
            vector_name = f"vectors.checkpoint.{total}.faiss"
            metadata_name = f"metadata.checkpoint.{total}.sqlite3"
            vector_snapshot = temp / vector_name
            metadata_snapshot = temp / metadata_name
            faiss.write_index(index, str(vector_snapshot))
            with sqlite3.connect(metadata_snapshot) as destination:
                connection.backup(destination)
            state = {"schema_version": "sylph-tr.vector-build-checkpoint/1.0",
                     "source_sha256": source_hashes,
                     "encoder_fingerprint": encoder_fingerprint,
                     "completed_documents": total,
                     "reused_vectors": reused_total,
                     "embedded_vectors": embedded_total,
                     "vector_id_doc_id_sha256": _vector_id_mapping_hash(vector_id_mapping),
                     "artifacts_sha256": {vector_name: _sha256_file(vector_snapshot),
                                           metadata_name: _sha256_file(metadata_snapshot)}}
            pending = temp / "checkpoint.json.next"
            pending.write_text(json.dumps(state, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            os.replace(pending, checkpoint_path)
            last_checkpoint_total = total

        def flush() -> None:
            nonlocal model_verified_after_load, total, reused_total, embedded_total
            if not batch_docs:
                return
            vectors = np.empty((len(batch_docs), VECTOR_DIMENSIONS), dtype="float32")
            missing_positions: list[int] = []
            missing_texts: list[str] = []
            for position, doc in enumerate(batch_docs):
                text_hash = hashlib.sha256(doc["text_for_embedding"].encode("utf-8")).hexdigest()
                previous = reusable.get(str(doc["doc_id"]))
                if previous is not None and previous[0] == text_hash:
                    vectors[position] = previous[1]
                    reused_total += 1
                else:
                    missing_positions.append(position)
                    missing_texts.append(doc["text_for_embedding"])
            if missing_texts:
                fresh = np.asarray(
                    list(encoder.embed(missing_texts, batch_size=min(batch_size, len(missing_texts)))),
                    dtype="float32",
                )
                faiss.normalize_L2(fresh)
                if not model_verified_after_load:
                    _verify_cached_model_file(model_cache, required=True)
                    model_verified_after_load = True
                for position, vector in zip(missing_positions, fresh):
                    vectors[position] = vector
                embedded_total += len(missing_positions)
            index.add(vectors)
            for offset, doc in enumerate(batch_docs):
                vector_id = total + offset
                connection.execute(
                    "INSERT INTO documents VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        vector_id, doc["doc_id"], doc["document_type"], doc["source_path"],
                        doc["source_sha256"], doc["title"], doc["kind"], int(doc["trusted"]),
                        json.dumps(doc["capabilities"]), json.dumps(doc["property_families"]),
                        json.dumps(doc["metadata"], ensure_ascii=False),
                        hashlib.sha256(doc["text_for_embedding"].encode("utf-8")).hexdigest(),
                    ),
                )
                vector_id_mapping.append((vector_id, str(doc["doc_id"])))
                counts[doc["document_type"]] += 1
                quality_counts["trusted" if doc["trusted"] else "restricted"] += 1
            total += len(batch_docs)
            connection.commit()
            batch_docs.clear()

        try:
            for ordinal, document in enumerate(documents):
                if ordinal < resumed_vectors:
                    identity = (str(document["doc_id"]), hashlib.sha256(
                        document["text_for_embedding"].encode("utf-8")).hexdigest())
                    if identity != restored_rows[ordinal]:
                        raise ValueError("vector build checkpoint source order or projection changed")
                    continue
                batch_docs.append(document)
                if len(batch_docs) >= batch_size:
                    flush()
                    if total % checkpoint_every == 0:
                        save_checkpoint()
                    if total % 2048 == 0:
                        print(f"embedded={total}", flush=True)
            flush()
            save_checkpoint()
        except BaseException:
            connection.close()
            raise
        faiss.write_index(index, str(index_path))
        connection.close()
        del connection
        gc.collect()
        for name, path in (
            ("chunks_jsonl", chunks_jsonl),
            ("models_jsonl", models_jsonl),
            ("templates_jsonl", templates_jsonl),
        ):
            if _sha256_file(path) != source_hashes[name]:
                raise ValueError(f"vector source changed during build: {name}")
        if _encoder_fingerprint(model_cache) != encoder_fingerprint:
            raise ValueError("vector encoder contract changed during build")
        elapsed = time.perf_counter() - started
        manifest = {
            "schema_version": SCHEMA_VERSION,
            "built_at": datetime.now(timezone.utc).isoformat(),
            "engine": "faiss.IndexFlatIP exact cosine search",
            "embedding_model": MODEL_NAME,
            "embedding_runtime_model": RUNTIME_MODEL_NAME,
            "embedding_model_source": MODEL_SOURCE,
            "embedding_model_license": MODEL_LICENSE,
            "fastembed_version": FASTEMBED_VERSION,
            "pooling": POOLING,
            "model_file_sha256": MODEL_FILE_SHA256,
            "encoder_fingerprint": encoder_fingerprint,
            "build_onnx_cpu_mem_arena": False,
            "dimensions": VECTOR_DIMENSIONS,
            "normalized_l2": True,
            "document_count": total,
            "vector_id_doc_id_sha256": _vector_id_mapping_hash(vector_id_mapping),
            "document_types": dict(sorted(counts.items())),
            "access_policy": dict(sorted(quality_counts.items())),
            "source_sha256": source_hashes,
            "build_seconds": round(elapsed, 3),
            "documents_per_second": round(total / elapsed, 3) if elapsed else None,
            "incremental_build": {
                "reused_vectors": reused_total,
                "embedded_vectors": embedded_total,
                "resumed_vectors": resumed_vectors,
                "reuse_requires_identical_doc_id_and_embedding_text_sha256": True,
            },
        }
        manifest_path = temp / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        manifest["artifacts_sha256"] = {
            "vectors.faiss": _sha256_file(index_path),
            "metadata.sqlite3": _sha256_file(metadata_path),
        }
        manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
            newline="\n",
        )
        # Publish the manifest last.  On some Windows hosts SQLite files can be
        # opened with delete-sharing disabled by security software; in that
        # case rename/replace is denied although an exclusive overwrite is
        # permitted.  Generated indexes may use the checked copy fallback.
        for name in ("metadata.sqlite3", "vectors.faiss", "manifest.json"):
            source = temp / name
            destination = output_dir / name
            for attempt in range(5):
                try:
                    os.replace(source, destination)
                    break
                except OSError as exc:
                    # ``temporary_parent`` may deliberately be on an ASCII
                    # path on another Windows volume.  Cross-volume replace
                    # is impossible, so publish a byte-identical generated
                    # artifact and remove the temporary source.
                    if exc.errno == errno.EXDEV or getattr(exc, "winerror", None) == 17:
                        shutil.copyfile(source, destination)
                        source.unlink()
                        break
                    if not isinstance(exc, PermissionError):
                        raise
                    if attempt == 4:
                        shutil.copyfile(source, destination)
                        source.unlink()
                        break
                    gc.collect()
                    time.sleep(0.25 * (attempt + 1))
    return manifest


class NeuralVectorStore:
    def __init__(self, root: Path, *, model_cache: Path | None = None, threads: int = 4) -> None:
        self.root = root.resolve()
        self.index_path = self.root / "vectors.faiss"
        self.metadata_path = self.root / "metadata.sqlite3"
        self.manifest = json.loads((self.root / "manifest.json").read_text(encoding="utf-8"))
        schema_version = self.manifest.get("schema_version")
        if schema_version not in {"1.0", SCHEMA_VERSION}:
            raise ValueError("vector manifest schema is unsupported; rebuild the index")
        self.legacy_unverified_encoder_contract = schema_version == "1.0"
        if self.manifest.get("fastembed_version") != FASTEMBED_VERSION:
            raise ValueError(
                "vector manifest fastembed version does not match the pinned runtime"
            )
        if self.manifest.get("pooling") != POOLING:
            raise ValueError("vector manifest pooling does not match the pinned runtime")
        if self.manifest.get("model_file_sha256") != MODEL_FILE_SHA256:
            raise ValueError("vector manifest model hash does not match the pinned runtime")
        if int(self.manifest.get("dimensions", 0)) != VECTOR_DIMENSIONS:
            raise ValueError("vector manifest dimensions do not match the encoder contract")
        configured_cache = os.environ.get("SYLPH_TR_VECTOR_MODEL_CACHE")
        cache = Path(model_cache or configured_cache or self.root / "model_cache")
        if (not self.legacy_unverified_encoder_contract
                and self.manifest.get("encoder_fingerprint") != _encoder_fingerprint(cache)):
            raise ValueError("vector encoder contract differs from cached model or tokenizer; rebuild the index")
        artifacts = self.manifest.get("artifacts_sha256", {})
        expected_metadata_hash = artifacts.get("metadata.sqlite3") if isinstance(artifacts, dict) else None
        if (not isinstance(expected_metadata_hash, str) or len(expected_metadata_hash) != 64
                or _sha256_file(self.metadata_path) != expected_metadata_hash):
            raise ValueError("vector metadata hash does not match manifest; rebuild the index")
        faiss, np, _TextEmbedding = _imports()
        TextEmbedding = _configured_text_embedding()
        self._faiss = faiss
        self._np = np
        expected_index_hash = artifacts.get("vectors.faiss") if isinstance(artifacts, dict) else None
        if not isinstance(expected_index_hash, str) or len(expected_index_hash) != 64:
            raise ValueError("vector FAISS index hash is missing; rebuild the index")
        self.faiss_load_path = faiss_readable_index_path(
            self.index_path,
            expected_sha256=expected_index_hash,
        )
        self.index = faiss.read_index(str(self.faiss_load_path))
        if self.index.ntotal != self.manifest["document_count"]:
            raise ValueError("FAISS vector count does not match manifest")
        if self.index.d != VECTOR_DIMENSIONS:
            raise ValueError("FAISS vector dimensions do not match encoder contract")
        with sqlite3.connect(self.metadata_path) as connection:
            connection.row_factory = sqlite3.Row
            integrity = connection.execute("PRAGMA quick_check").fetchone()[0]
            if integrity != "ok":
                raise ValueError(f"vector metadata integrity check failed: {integrity}")
            self._documents = {
                int(row["vector_id"]): row
                for row in connection.execute("SELECT * FROM documents")
            }
        if len(self._documents) != self.index.ntotal:
            raise ValueError("vector metadata count does not match FAISS index")
        if set(self._documents) != set(range(self.index.ntotal)):
            raise ValueError("vector metadata ID mapping does not match FAISS positions")
        if (not self.legacy_unverified_encoder_contract
                and self.manifest.get("vector_id_doc_id_sha256") != _vector_id_mapping_hash(
                    (vector_id, row["doc_id"]) for vector_id, row in self._documents.items())):
            raise ValueError("vector metadata ID mapping hash does not match manifest; rebuild the index")
        self._model_cache = cache
        model_file = _verify_cached_model_file(cache, required=True)
        assert model_file is not None
        self.encoder = TextEmbedding(
            model_name=RUNTIME_MODEL_NAME,
            cache_dir=str(cache),
            threads=max(1, threads),
            lazy_load=True,
            enable_cpu_mem_arena=False,
            specific_model_path=str(model_file.parent),
            local_files_only=True,
        )
        self._model_verified_after_load = False
        self._encode_lock = threading.Lock()
        self._ranking_lock = threading.Lock()
        self._ranking_cache_key: tuple[str, int] | None = None
        self._ranking_cache: tuple[tuple[int, float], ...] = ()
        self._closed = False

    def _query_vector(self, query: str) -> Any:
        if self._closed:
            raise RuntimeError("neural vector store is closed")
        with self._encode_lock:
            vector = self._np.asarray(list(self.encoder.embed([query], batch_size=1)), dtype="float32")
            if not self._model_verified_after_load:
                _verify_cached_model_file(self._model_cache, required=True)
                self._model_verified_after_load = True
        self._faiss.normalize_L2(vector)
        return vector

    def _rank(self, query: str, candidate_count: int) -> tuple[tuple[int, float], ...]:
        """Encode and rank once when several filtered channels share a query."""
        cache_key = (query, candidate_count)
        with self._ranking_lock:
            if cache_key == self._ranking_cache_key:
                return self._ranking_cache
            scores, ids = self.index.search(self._query_vector(query), candidate_count)
            ranked = tuple(
                (int(vector_id), float(score))
                for vector_id, score in zip(ids[0], scores[0])
                if vector_id >= 0
            )
            self._ranking_cache_key = cache_key
            self._ranking_cache = ranked
            return ranked

    def search(
        self,
        query: str,
        *,
        document_types: Sequence[str] = (),
        property_families: Sequence[str] = (),
        capabilities: Sequence[str] = (),
        trusted_only: bool = True,
        top_k: int = 20,
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(top_k), 100))
        has_filters = bool(document_types or property_families or capabilities or trusted_only)
        candidate_count = int(self.index.ntotal) if has_filters else min(
            int(self.index.ntotal), max(256, limit * 20)
        )
        ordered = self._rank(query, candidate_count)
        if not ordered:
            return []
        wanted_types = set(document_types)
        wanted_families = {item.upper() for item in property_families}
        wanted_capabilities = set(capabilities)
        results: list[dict[str, Any]] = []
        for rank, (vector_id, score) in enumerate(ordered, start=1):
            row = self._documents[vector_id]
            if trusted_only and not row["trusted"]:
                continue
            if wanted_types and row["document_type"] not in wanted_types:
                continue
            families = set(json.loads(row["property_families_json"]))
            row_capabilities = set(json.loads(row["capabilities_json"]))
            if wanted_families and not wanted_families.intersection(families):
                continue
            if wanted_capabilities and not wanted_capabilities.issubset(row_capabilities):
                continue
            results.append(
                {
                    "vector_id": vector_id, "doc_id": row["doc_id"],
                    "document_type": row["document_type"], "source_path": row["source_path"],
                    "source_sha256": row["source_sha256"], "title": row["title"],
                    "kind": row["kind"], "trusted": bool(row["trusted"]),
                    "property_families": sorted(families),
                    "vector_score": round(score, 6), "vector_rank": rank,
                    "metadata": json.loads(row["metadata_json"]),
                }
            )
            if len(results) >= limit:
                break
        return results

    def close(self) -> None:
        """Release native FAISS/ONNX objects at an explicit lifecycle boundary."""

        if self._closed:
            return
        with self._ranking_lock:
            self._ranking_cache_key = None
            self._ranking_cache = ()
        with self._encode_lock:
            self.encoder = None
            self.index = None
        self._documents.clear()
        self._closed = True

    def __enter__(self) -> "NeuralVectorStore":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


__all__ = [
    "MODEL_NAME", "NeuralVectorStore", "VECTOR_DIMENSIONS", "build_neural_vector_store",
    "faiss_readable_index_path",
]
