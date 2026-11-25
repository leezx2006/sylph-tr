"""Source-bound multi-vector parents with complete bounded-window coverage."""
from __future__ import annotations

from collections import Counter, OrderedDict, defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import threading
import time
from typing import Any, Sequence

from sylph_tr.hashing import canonical_sha256
from .encoding_compatibility import encoding_contract_matches
from .encoding_windows import encoding_contract, text_windows, projected_text
from .neural_vector import (_configured_text_embedding, _document_rows, _embedding_text, _imports,
                            _sha256_file, faiss_readable_index_path, MODEL_NAME, MODEL_SOURCE,
                            MODEL_LICENSE, FASTEMBED_VERSION, POOLING, MODEL_FILE_SHA256,
                            RUNTIME_MODEL_NAME, VECTOR_DIMENSIONS, _verify_cached_model_file)


def build_windowed_store(*, repository: Path, output: Path, model_cache: Path,
                         batch_size: int = 128, threads: int = 4, workers: int = 3) -> dict[str, Any]:
    """Never overwrite a frozen/legacy store; publish a self-contained new version."""
    if batch_size < 1 or threads < 1 or not 1 <= workers <= 8:
        raise ValueError("batch size/threads must be positive; workers must be 1..8")
    if output.exists():
        raise ValueError("choose a new output directory for a windowed release")
    start = time.perf_counter()
    faiss, np, _ = _imports()
    contract, tokenizer = encoding_contract(model_cache)
    model_directory = _verify_cached_model_file(model_cache, required=True).parent
    encoder_class, worker_local = _configured_text_embedding(), threading.local()
    def encode(texts):
        if not hasattr(worker_local, "encoder"):
            worker_local.encoder = encoder_class(model_name=RUNTIME_MODEL_NAME, cache_dir=str(model_cache),
                specific_model_path=str(model_directory), threads=threads, lazy_load=True)
        return np.asarray(list(worker_local.encoder.embed(texts, batch_size=batch_size)), dtype="float32")
    sources = {"chunks_jsonl": repository / "knowledge_base/active/chunks.jsonl",
               "models_jsonl": repository / "knowledge_base/active/models.jsonl",
               "templates_jsonl": repository / "knowledge_base/security_property_templates/templates.jsonl"}
    source_hashes = {key: _sha256_file(path) for key, path in sources.items()}
    output.parent.mkdir(parents=True, exist_ok=True)
    counts, access, original_over, original_counts = Counter(), Counter(), Counter(), Counter()
    vector_count, parent_count, window_count, max_tokens = 0, 0, 0, 0
    unique_texts = {}
    with tempfile.TemporaryDirectory(prefix="window-build-", dir=output.parent) as temp_name:
        temp = Path(temp_name)
        connection = sqlite3.connect(temp / "metadata.sqlite3")
        connection.executescript("""
            CREATE TABLE documents (vector_id INTEGER PRIMARY KEY,doc_id TEXT UNIQUE NOT NULL,
              document_type TEXT NOT NULL,source_path TEXT NOT NULL,source_sha256 TEXT NOT NULL,
              title TEXT NOT NULL,kind TEXT NOT NULL,trusted INTEGER NOT NULL,
              capabilities_json TEXT NOT NULL,property_families_json TEXT NOT NULL,metadata_json TEXT NOT NULL);
            CREATE TABLE windows (window_id INTEGER PRIMARY KEY,vector_id INTEGER NOT NULL,parent_id INTEGER NOT NULL,
              ordinal INTEGER NOT NULL,start_char INTEGER NOT NULL,end_char INTEGER NOT NULL,
              token_count INTEGER NOT NULL,text_sha256 TEXT NOT NULL,
              FOREIGN KEY(parent_id) REFERENCES documents(vector_id));
            CREATE INDEX windows_parent ON windows(parent_id);
            CREATE INDEX documents_filters ON documents(document_type,trusted,kind);
        """)
        index = faiss.IndexFlatIP(VECTOR_DIMENSIONS)
        batch: list[str] = []
        pending = deque()
        pool = ThreadPoolExecutor(max_workers=workers)

        def drain():
            nonlocal vector_count
            future, size = pending.popleft()
            vectors = future.result()
            if vectors.shape != (size, VECTOR_DIMENSIONS) or not np.isfinite(vectors).all():
                raise ValueError("invalid encoded windows")
            faiss.normalize_L2(vectors)
            index.add(vectors)
            vector_count += size
            if vector_count % (batch_size * 32) == 0:
                print(f"encoded_unique_vectors={vector_count} parent_windows={window_count} parents={parent_count}", flush=True)

        def flush() -> None:
            if not batch:
                return
            pending.append((pool.submit(encode, list(batch)), len(batch)))
            batch.clear()
            if len(pending) >= workers * 2:
                drain()

        try:
            for doc in _document_rows(**sources):
                connection.execute("INSERT INTO documents VALUES (?,?,?,?,?,?,?,?,?,?,?)", (
                    parent_count, doc["doc_id"], doc["document_type"], doc["source_path"], doc["source_sha256"],
                    doc["title"], doc["kind"], int(doc["trusted"]), json.dumps(doc["capabilities"]),
                    json.dumps(doc["property_families"]), json.dumps(doc["metadata"], ensure_ascii=False)))
                material = projected_text(doc["document_type"], doc["metadata"], contract)
                original_counts[doc["document_type"]] += 1
                original_over[doc["document_type"]] += len(tokenizer.encode(material).ids) > contract["effective_max_tokens"]
                for window in text_windows(material, tokenizer, contract):
                    fingerprint = window["text_sha256"]
                    if fingerprint not in unique_texts:
                        unique_texts[fingerprint] = len(unique_texts)
                        batch.append(window["text"])
                        if len(batch) >= batch_size:
                            flush()
                    connection.execute("INSERT INTO windows VALUES (?,?,?,?,?,?,?,?)", (
                        window_count, unique_texts[fingerprint], parent_count, window["ordinal"],
                        window["start_char"], window["end_char"], window["token_count"], fingerprint))
                    window_count += 1
                    max_tokens = max(max_tokens, window["token_count"])
                counts[doc["document_type"]] += 1
                access["trusted" if doc["trusted"] else "restricted"] += 1
                parent_count += 1
            flush()
            while pending:
                drain()
            connection.commit()
        finally:
            pool.shutdown(wait=True, cancel_futures=True)
            connection.close()
        current_contract, _ = encoding_contract(model_cache)
        if current_contract != contract:
            raise ValueError("encoder changed during build")
        if source_hashes != {key: _sha256_file(path) for key, path in sources.items()}:
            raise ValueError("source inputs changed during build; no release published")
        faiss.write_index(index, str(temp / "vectors.faiss"))
        manifest = {"schema_version": "2.0", "built_at": datetime.now(timezone.utc).isoformat(),
                    "engine": "faiss.IndexFlatIP exact cosine; best window per source parent",
                    "embedding_model": MODEL_NAME, "embedding_runtime_model": RUNTIME_MODEL_NAME,
                    "embedding_model_source": MODEL_SOURCE, "embedding_model_license": MODEL_LICENSE,
                    "fastembed_version": FASTEMBED_VERSION, "pooling": POOLING, "model_file_sha256": MODEL_FILE_SHA256,
                    "dimensions": VECTOR_DIMENSIONS, "normalized_l2": True, "document_count": parent_count,
                    "document_types": dict(counts), "vector_count": vector_count, "access_policy": dict(access),
                    "window_count": window_count, "window_storage": "shared-exact-input-text/1.0",
                    "encoding_contract": contract,
                    "encoding_audit": {"parent_counts": dict(original_counts), "parents_over_encoder_limit": dict(original_over),
                                       "silently_truncated_windows": 0, "max_window_tokens": max_tokens,
                                       "coverage": "all supplied parent text tokens; overlapping original character slices"},
                    "source_sha256": source_hashes,
                    "artifacts_sha256": {name: _sha256_file(temp / name) for name in ("vectors.faiss", "metadata.sqlite3")},
                    "incremental_build": {"reused_vectors": window_count - vector_count,
                        "reuse_policy": "exact window text within the identical encoding contract; no cross-release reuse"},
                    "build_runtime": {"workers": workers, "threads_per_worker": threads, "batch_size": batch_size},
                    "build_seconds": round(time.perf_counter() - start, 3)}
        (temp / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        output.mkdir(parents=True, exist_ok=False)
        for name in ("metadata.sqlite3", "vectors.faiss", "manifest.json"):
            os.replace(temp / name, output / name)
    return manifest


def validate_windows(root: Path, model_cache: Path) -> dict[str, Any]:
    """Reconstruct every window from source-bound parent metadata and tokenizer."""
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    contract, tokenizer = encoding_contract(model_cache, version=manifest["encoding_contract"]["schema_version"])
    if not encoding_contract_matches(manifest.get("encoding_contract"), contract):
        raise ValueError("neural store encoding contract differs from actual tokenizer/runtime")
    total, maximum, unique = 0, 0, {}
    with closing(sqlite3.connect((root / "metadata.sqlite3").resolve().as_uri() + "?mode=ro", uri=True)) as connection:
        cursor = connection.execute("SELECT window_id,vector_id,parent_id,ordinal,start_char,end_char,token_count,text_sha256 FROM windows ORDER BY window_id")
        for parent, kind, metadata in connection.execute("SELECT vector_id,document_type,metadata_json FROM documents ORDER BY vector_id"):
            for window in text_windows(projected_text(kind, json.loads(metadata), contract), tokenizer, contract):
                vector_id = unique.setdefault(window["text_sha256"], len(unique))
                expected = (total, vector_id, parent, window["ordinal"], window["start_char"], window["end_char"], window["token_count"], window["text_sha256"])
                if cursor.fetchone() != expected:
                    raise ValueError(f"source window mismatch at vector {total}")
                total += 1
                maximum = max(maximum, window["token_count"])
        if cursor.fetchone() is not None or total != manifest["window_count"] or len(unique) != manifest["vector_count"]:
            raise ValueError("unexpected or missing neural windows")
    return {"windows_source_bound": True, "vectors": len(unique), "parent_windows": total, "max_window_tokens": maximum,
            "effective_max_tokens": contract["effective_max_tokens"], "silently_truncated_windows": 0,
            "vector_embedding_attested": False}


class WindowedNeuralVectorStore:
    """Same public search interface as v1; return unique source parents."""
    def __init__(self, root: Path, *, model_cache: Path | None = None, threads: int = 4) -> None:
        self.root = root.resolve()
        self.manifest = _checked_manifest(root)
        self._model_cache = Path(model_cache or os.environ.get("SYLPH_TR_VECTOR_MODEL_CACHE", root / "model_cache"))
        self.contract, self.tokenizer = encoding_contract(self._model_cache, version=self.manifest["encoding_contract"]["schema_version"])
        if not encoding_contract_matches(self.manifest.get("encoding_contract"), self.contract):
            raise ValueError("query encoder contract differs from indexed windows")
        self.contract = self.manifest["encoding_contract"]
        self._faiss, self._np, _ = _imports()
        self.index = self._faiss.read_index(str(faiss_readable_index_path(root / "vectors.faiss",
            expected_sha256=self.manifest["artifacts_sha256"]["vectors.faiss"])))
        from .index_integrity import validate_index_integrity
        self.integrity = validate_index_integrity(root, self.manifest, self.index, self._np)
        with closing(sqlite3.connect(root / "metadata.sqlite3")) as connection:
            connection.row_factory = sqlite3.Row
            self._documents = {int(row["vector_id"]): dict(row) for row in connection.execute("SELECT * FROM documents")}
            self._windows = defaultdict(list)
            for row in connection.execute("SELECT * FROM windows ORDER BY window_id"):
                self._windows[int(row["vector_id"])].append(dict(row))
        if (self.index.d != VECTOR_DIMENSIONS or self.manifest["dimensions"] != VECTOR_DIMENSIONS
                or self.index.ntotal != self.manifest["vector_count"] or self.index.ntotal != len(self._windows)
                or len(self._documents) != self.manifest["document_count"]
                or sum(len(rows) for rows in self._windows.values()) != self.manifest["window_count"]):
            raise ValueError("window/parent/index cardinality mismatch")
        model_directory = _verify_cached_model_file(self._model_cache, required=True).parent
        self.encoder = _configured_text_embedding()(model_name=RUNTIME_MODEL_NAME, cache_dir=str(self._model_cache),
            specific_model_path=str(model_directory), threads=threads, lazy_load=True)
        self._lock = threading.RLock()
        self._cache: OrderedDict[str, tuple[Any, Any]] = OrderedDict()
        self._closed = False

    def _rank(self, query: str):
        with self._lock:
            if self._closed:
                raise RuntimeError("neural vector store is closed")
            key = canonical_sha256({"query": query, "contract": self.contract["contract_sha256"]})
            if key in self._cache:
                self._cache.move_to_end(key)
                return self._cache[key]
            windows = text_windows(query, self.tokenizer, self.contract)
            vectors = self._np.asarray(list(self.encoder.embed([w["text"] for w in windows], batch_size=64)), dtype="float32")
            if vectors.shape != (len(windows), VECTOR_DIMENSIONS) or not self._np.isfinite(vectors).all():
                raise ValueError("query encoder returned invalid vectors")
            vector = vectors.mean(axis=0, keepdims=True)
            if float(self._np.linalg.norm(vector)) <= 1e-12:
                raise ValueError("query aggregation has no finite direction")
            self._faiss.normalize_L2(vector)
            scores, ids = self.index.search(vector, self.index.ntotal)
            ordered = (ids[0].copy(), scores[0].copy())
            for array in ordered:
                array.flags.writeable = False
            self._cache[key] = ordered
            while len(self._cache) > 8:
                self._cache.popitem(last=False)
            return ordered

    def search(self, query: str, *, document_types: Sequence[str] = (), property_families: Sequence[str] = (),
               capabilities: Sequence[str] = (), trusted_only: bool = True, top_k: int = 20) -> list[dict[str, Any]]:
        if not isinstance(query, str) or not query.strip() or len(query) > 16384:
            raise ValueError("query must be nonempty and at most 16384 characters")
        # Keep parent/window state alive until materialization completes. Close
        # cannot invalidate mappings after ranking releases its nested RLock.
        with self._lock:
            if self._closed:
                raise RuntimeError("neural vector store is closed")
            return self._search(query, document_types=document_types, property_families=property_families,
                                capabilities=capabilities, trusted_only=trusted_only, top_k=top_k)

    def _search(self, query, *, document_types, property_families, capabilities, trusted_only, top_k):
        results, seen = [], set()
        ids, scores = self._rank(query)
        candidates = ((rank, vector_id, score, window)
                      for rank, (vector_id, score) in enumerate(zip(ids, scores), 1) if vector_id >= 0
                      for window in self._windows[vector_id])
        for rank, vector_id, score, window in candidates:
            parent = window["parent_id"]
            if parent in seen:
                continue
            row = self._documents[parent]
            families, uses = json.loads(row["property_families_json"]), json.loads(row["capabilities_json"])
            if (trusted_only and not row["trusted"] or document_types and row["document_type"] not in document_types
                    or property_families and not set(x.upper() for x in property_families).intersection(families)
                    or capabilities and not set(capabilities).issubset(uses)):
                continue
            seen.add(parent)
            metadata = json.loads(row["metadata_json"])
            results.append({"vector_id": int(vector_id), "doc_id": row["doc_id"], "document_type": row["document_type"],
                            "source_path": row["source_path"], "source_sha256": row["source_sha256"],
                            "title": row["title"], "kind": row["kind"], "trusted": bool(row["trusted"]),
                            "property_families": families, "vector_score": round(float(score), 6), "vector_rank": rank,
                            "metadata": metadata, "matched_window": {**window, "parent_doc_id": row["doc_id"],
                                "position_base": "encoded_parent_text_projection; not original source file offsets",
                                "encoding_contract_sha256": self.contract["contract_sha256"]}})
            if len(results) >= max(1, min(int(top_k), 100)):
                break
        return results

    def close(self) -> None:
        with self._lock:
            self._cache.clear()
            self._documents.clear()
            self._windows.clear()
            self.encoder = self.index = None
            self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


def _checked_manifest(root):
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    if _sha256_file(root / "metadata.sqlite3") != manifest["artifacts_sha256"]["metadata.sqlite3"]:
        raise ValueError("neural metadata hash does not match manifest")
    return manifest
