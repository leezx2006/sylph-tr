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
import tempfile
import threading
import time
from typing import Any, Iterable, Mapping, Sequence


MODEL_NAME = "sentence-transformers/paraphrase-multilingual-MiniLM-L12-v2"
MODEL_SOURCE = "qdrant/paraphrase-multilingual-MiniLM-L12-v2-onnx-Q"
MODEL_LICENSE = "MIT"
VECTOR_DIMENSIONS = 384
SCHEMA_VERSION = "1.0"
FASTEMBED_VERSION = "0.8.0"
RUNTIME_MODEL_NAME = "sylph-tr/paraphrase-multilingual-MiniLM-L12-v2-mean-v1"
POOLING = "MEAN"
MODEL_FILE_SHA256 = "634d0f66c29dc934c8fa72b8a4fe91dd4d420a22f1d82a241058d4316e659a99"


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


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
        or Path(tempfile.gettempdir()) / "sylph-tr-faiss-cache"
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


def require_neural_dependencies() -> None:
    """Check the enabled neural channel before reading/initializing its model."""
    import importlib.util
    missing = [name for name in ("faiss", "numpy", "fastembed", "onnxruntime")
               if importlib.util.find_spec(name) is None]
    if missing:
        raise RuntimeError("neural vector dependencies are missing; install sylph-tr[vector]")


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
) -> dict[str, Any]:
    faiss, np, _TextEmbedding = _imports()
    TextEmbedding = _configured_text_embedding()
    started = time.perf_counter()
    output_dir.mkdir(parents=True, exist_ok=True)
    build_parent = (temporary_parent or output_dir.parent).resolve()
    build_parent.mkdir(parents=True, exist_ok=True)
    model_cache.mkdir(parents=True, exist_ok=True)
    _verify_cached_model_file(model_cache)
    encoder = TextEmbedding(
        model_name=RUNTIME_MODEL_NAME,
        cache_dir=str(model_cache),
        threads=max(1, threads),
        lazy_load=True,
    )
    source_hashes = {
        "chunks_jsonl": _sha256_file(chunks_jsonl),
        "models_jsonl": _sha256_file(models_jsonl),
        "templates_jsonl": _sha256_file(templates_jsonl),
    }
    documents = _document_rows(chunks_jsonl, models_jsonl, templates_jsonl)
    counts: Counter[str] = Counter()
    quality_counts: Counter[str] = Counter()
    total = 0
    reused_total = 0
    embedded_total = 0
    model_verified_after_load = False
    reusable: dict[str, tuple[str, Any]] = {}
    previous_index_path = output_dir / "vectors.faiss"
    previous_metadata_path = output_dir / "metadata.sqlite3"
    if previous_index_path.is_file() and previous_metadata_path.is_file():
        previous_index = faiss.read_index(
            str(faiss_readable_index_path(previous_index_path))
        )
        with sqlite3.connect(previous_metadata_path) as previous_connection:
            previous_connection.row_factory = sqlite3.Row
            previous_rows = list(previous_connection.execute(
                "SELECT vector_id,doc_id,document_type,metadata_json FROM documents"
            ))
        if previous_index.ntotal == len(previous_rows):
            for row in previous_rows:
                    metadata = json.loads(row["metadata_json"])
                    text_hash = hashlib.sha256(
                        _embedding_text(str(row["document_type"]), metadata).encode("utf-8")
                    ).hexdigest()
                    reusable[str(row["doc_id"])] = (
                        text_hash, previous_index.reconstruct(int(row["vector_id"])).copy()
                    )
        del previous_index
        gc.collect()
    # FAISS 1.15 on Windows opens paths through a narrow-character API.  A
    # caller can therefore place only the temporary FAISS file under an ASCII
    # path and still atomically publish the finished artifacts to a Unicode
    # repository path with Python's Unicode-aware filesystem operations.
    with tempfile.TemporaryDirectory(prefix="vector-build-", dir=build_parent) as temp_name:
        temp = Path(temp_name)
        metadata_path = temp / "metadata.sqlite3"
        index_path = temp / "vectors.faiss"
        connection = sqlite3.connect(metadata_path)
        connection.executescript(
            """
            CREATE TABLE documents (
              vector_id INTEGER PRIMARY KEY, doc_id TEXT UNIQUE NOT NULL,
              document_type TEXT NOT NULL, source_path TEXT NOT NULL,
              source_sha256 TEXT NOT NULL, title TEXT NOT NULL, kind TEXT NOT NULL,
              trusted INTEGER NOT NULL, capabilities_json TEXT NOT NULL,
              property_families_json TEXT NOT NULL, metadata_json TEXT NOT NULL
            );
            CREATE INDEX documents_filters ON documents(document_type, trusted, kind);
            CREATE INDEX documents_source ON documents(source_path);
            """
        )
        index = faiss.IndexFlatIP(VECTOR_DIMENSIONS)
        batch_docs: list[dict[str, Any]] = []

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
                if not model_verified_after_load:
                    _verify_cached_model_file(model_cache, required=True)
                    model_verified_after_load = True
                for position, vector in zip(missing_positions, fresh):
                    vectors[position] = vector
                embedded_total += len(missing_positions)
            faiss.normalize_L2(vectors)
            index.add(vectors)
            for offset, doc in enumerate(batch_docs):
                vector_id = total + offset
                connection.execute(
                    "INSERT INTO documents VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        vector_id, doc["doc_id"], doc["document_type"], doc["source_path"],
                        doc["source_sha256"], doc["title"], doc["kind"], int(doc["trusted"]),
                        json.dumps(doc["capabilities"]), json.dumps(doc["property_families"]),
                        json.dumps(doc["metadata"], ensure_ascii=False),
                    ),
                )
                counts[doc["document_type"]] += 1
                quality_counts["trusted" if doc["trusted"] else "restricted"] += 1
            total += len(batch_docs)
            connection.commit()
            batch_docs.clear()

        for document in documents:
            batch_docs.append(document)
            if len(batch_docs) >= batch_size:
                flush()
                if total % 2048 == 0:
                    print(f"embedded={total}", flush=True)
        flush()
        faiss.write_index(index, str(index_path))
        connection.close()
        del connection
        gc.collect()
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
            "dimensions": VECTOR_DIMENSIONS,
            "normalized_l2": True,
            "document_count": total,
            "document_types": dict(sorted(counts.items())),
            "access_policy": dict(sorted(quality_counts.items())),
            "source_sha256": source_hashes,
            "build_seconds": round(elapsed, 3),
            "documents_per_second": round(total / elapsed, 3) if elapsed else None,
            "incremental_build": {
                "reused_vectors": reused_total,
                "embedded_vectors": embedded_total,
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
    def __new__(cls, root: Path, *, model_cache: Path | None = None, threads: int = 4):
        manifest_path = Path(root) / "manifest.json"
        if cls is NeuralVectorStore and manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if manifest.get("schema_version") == "2.0":
                from .windowed_vector import WindowedNeuralVectorStore
                return WindowedNeuralVectorStore(root, model_cache=model_cache, threads=threads)
        return super().__new__(cls)

    def __init__(self, root: Path, *, model_cache: Path | None = None, threads: int = 4) -> None:
        self.root = root.resolve()
        self.index_path = self.root / "vectors.faiss"
        self.metadata_path = self.root / "metadata.sqlite3"
        self.manifest = json.loads((self.root / "manifest.json").read_text(encoding="utf-8"))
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
        faiss, np, _TextEmbedding = _imports()
        TextEmbedding = _configured_text_embedding()
        self._faiss = faiss
        self._np = np
        expected_index_hash = str(
            self.manifest.get("artifacts_sha256", {}).get("vectors.faiss", "")
        )
        self.faiss_load_path = faiss_readable_index_path(
            self.index_path,
            expected_sha256=expected_index_hash or None,
        )
        self.index = faiss.read_index(str(self.faiss_load_path))
        if self.index.ntotal != self.manifest["document_count"]:
            raise ValueError("FAISS vector count does not match manifest")
        if _sha256_file(self.metadata_path) != self.manifest.get("artifacts_sha256", {}).get("metadata.sqlite3"):
            raise ValueError("vector metadata hash does not match manifest")
        from .index_integrity import validate_index_integrity
        self.integrity = validate_index_integrity(self.root, self.manifest, self.index, np)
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
        configured_cache = os.environ.get("SYLPH_TR_VECTOR_MODEL_CACHE")
        cache = Path(model_cache or configured_cache or self.root / "model_cache")
        self._model_cache = cache
        _verify_cached_model_file(cache)
        self.encoder = TextEmbedding(
            model_name=RUNTIME_MODEL_NAME,
            cache_dir=str(cache),
            threads=max(1, threads),
            lazy_load=True,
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
