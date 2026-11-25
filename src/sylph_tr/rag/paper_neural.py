"""Immutable, source-bound neural windows for explanatory paper references.

Uses the project's pinned encoder and window splitter. A parent gets one vote
per channel, regardless of window count. No adoption or proof authority.
"""
from contextlib import closing
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import threading
import time

from sylph_tr.hashing import canonical_sha256
from .paper_collection import _documents, digest, json_bytes, validate_collection
from .encoding_windows import encoding_contract, text_windows
from .neural_vector import (_configured_text_embedding, _verify_cached_model_file,
    _imports, _sha256_file, faiss_readable_index_path, RUNTIME_MODEL_NAME, VECTOR_DIMENSIONS)

SCHEMA = "sylph-tr.paper-neural/1"


def paper_contract(cache):
    contract, tokenizer = encoding_contract(cache)
    body = {"encoder": contract, "projection": "complete-unchanged-source-text/1",
        "window_positions": "unicode-character-offsets-in-parent-source",
        "document_aggregation": "maximum-window-cosine; one parent per channel",
        "query_aggregation": contract["query_aggregation"],
        "implementation_sha256": _sha256_file(Path(__file__))}
    return {**body, "sha256": canonical_sha256(body)}, tokenizer


def checked_documents(root, collection):
    manifest = validate_collection(root, collection)
    expected = {r["document_id"]: r for r in _documents(json.loads((collection / "sources.json").read_bytes()), root)}
    with closing(sqlite3.connect((collection / "papers.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
        actual = {key: json.loads(raw) for key, raw in db.execute("SELECT id,body FROM documents")}
    if actual != expected:
        raise ValueError("paper indexed documents differ from licensed source bytes/provenance")
    return manifest, sorted(expected.values(), key=lambda row: row["document_id"])


def _encoder(cache, threads):
    directory = _verify_cached_model_file(cache, required=True).parent
    return _configured_text_embedding()(model_name=RUNTIME_MODEL_NAME, cache_dir=str(cache),
        specific_model_path=str(directory), threads=threads, lazy_load=True)


def build_paper_neural(*, root, collection, output, model_cache, batch_size=64, threads=2,
                       document_limit=None, resume=False, plan_only=False):
    """Checkpoint exact input/contract batches; publish by directory rename last."""
    root, collection, output, model_cache = (Path(p).resolve() for p in (root, collection, output, model_cache))
    if type(batch_size) is not int or not 1 <= batch_size <= 512 or type(threads) is not int or not 1 <= threads <= 8:
        raise ValueError("batch size must be 1..512 and threads 1..8")
    if document_limit is not None and (type(document_limit) is not int or document_limit < 1):
        raise ValueError("document limit must be positive")
    start = time.perf_counter()
    manifest, documents = checked_documents(root, collection)
    contract, tokenizer = paper_contract(model_cache)
    if document_limit is not None:
        documents = documents[:document_limit]
    spec = {"schema_version": SCHEMA, "authority": "explanation_only", "dimensions": VECTOR_DIMENSIONS,
        "metric": "cosine:unit-L2-inner-product", "collection_sha256": _sha256_file(collection / "manifest.json"),
        "source_manifest_sha256": manifest["source_manifest_sha256"], "contract": contract,
        "document_ids": [d["document_id"] for d in documents],
        "scope": "complete_licensed_collection" if document_limit is None else "explicit_development_subset"}
    windows = [(doc["document_id"], window) for doc in documents
               for window in text_windows(doc["text"], tokenizer, contract["encoder"])]
    unique = {}
    for _, window in windows:
        unique.setdefault(window["text_sha256"], window["text"])
    plan = {"documents": len(documents), "windows": len(windows), "unique_vectors": len(unique),
        "vector_bytes": len(unique) * VECTOR_DIMENSIONS * 4, "max_window_tokens": max(w["token_count"] for _, w in windows),
        "effective_max_tokens": contract["encoder"]["effective_max_tokens"], "silently_truncated_windows": 0}
    if plan_only:
        return {"spec": spec, "plan": plan, "elapsed_seconds": time.perf_counter() - start}
    if output.exists():
        raise ValueError("published neural directory is immutable; choose a new output")
    work = output.with_name(output.name + ".building")
    output.parent.mkdir(parents=True, exist_ok=True)
    if work.exists():
        if not resume or json.loads((work / "build.json").read_bytes()) != spec:
            raise ValueError("resume requires identical collection, inputs and complete encoding contract")
    else:
        work.mkdir()
        (work / "build.json").write_bytes(json_bytes(spec))
    faiss, np, _ = _imports()
    try:
        with closing(sqlite3.connect(work / "metadata.sqlite3")) as db:
            db.executescript("""
                CREATE TABLE IF NOT EXISTS vectors (id INTEGER PRIMARY KEY, sha TEXT UNIQUE, text TEXT NOT NULL, value BLOB NOT NULL);
                CREATE TABLE IF NOT EXISTS windows (parent TEXT, ordinal INTEGER, vector_id INTEGER,
                    start_char INTEGER, end_char INTEGER, token_count INTEGER, sha TEXT, PRIMARY KEY(parent,ordinal));
            """)
            existing = list(db.execute("SELECT id,sha,text,value FROM vectors ORDER BY id"))
            items = list(unique.items())
            for i, (vid, sha, text, blob) in enumerate(existing):
                v = np.frombuffer(blob, dtype="float32")
                if (vid != i or (sha, text) != items[i] or v.shape != (VECTOR_DIMENSIONS,)
                        or not np.isfinite(v).all() or abs(float(np.linalg.norm(v)) - 1) > 1e-4):
                    raise ValueError("resume checkpoint vector/input mismatch")
            encoder = _encoder(model_cache, threads)
            resumed = len(existing)
            for begin in range(resumed, len(items), batch_size):
                batch = items[begin:begin + batch_size]
                values = np.asarray(list(encoder.embed([text for _, text in batch], batch_size=batch_size)), dtype="float32")
                if values.shape != (len(batch), VECTOR_DIMENSIONS) or not np.isfinite(values).all() or (np.linalg.norm(values, axis=1) <= 1e-12).any():
                    raise ValueError("encoder returned invalid paper vectors")
                faiss.normalize_L2(values)
                db.executemany("INSERT INTO vectors VALUES (?,?,?,?)", ((begin+i, sha, text, values[i].tobytes()) for i, (sha, text) in enumerate(batch)))
                db.commit()
                if begin % (batch_size * 16) == 0:
                    print(f"encoded={begin+len(batch)}/{len(items)}", flush=True)
            ids = {sha: i for i, (sha, _) in enumerate(items)}
            db.execute("DELETE FROM windows")
            db.executemany("INSERT INTO windows VALUES (?,?,?,?,?,?,?)", (
                (parent, w["ordinal"], ids[w["text_sha256"]], w["start_char"], w["end_char"], w["token_count"], w["text_sha256"])
                for parent, w in windows))
            db.commit()
            if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("paper neural checkpoint integrity failed")
            index = faiss.IndexFlatIP(VECTOR_DIMENSIONS)
            for _, blob in db.execute("SELECT id,value FROM vectors ORDER BY id"):
                index.add(np.frombuffer(blob, dtype="float32").reshape(1, -1))
        faiss.write_index(index, str(work / "vectors.faiss"))
        if paper_contract(model_cache)[0] != contract:
            raise ValueError("encoding implementation changed during build")
        current_manifest, current_documents = checked_documents(root, collection)
        if current_manifest != manifest or [d for d in current_documents if d["document_id"] in spec["document_ids"]] != documents:
            raise ValueError("paper source group changed during build")
        result = {**spec, "plan": plan, "built_at": datetime.now(timezone.utc).isoformat(),
            "elapsed_seconds": time.perf_counter()-start, "resumed_vectors": resumed,
            "artifacts": {name: _sha256_file(work / name) for name in ("metadata.sqlite3", "vectors.faiss", "build.json")},
            "vector_embedding_attested": "computed locally by pinned encoder; not independently attested",
            "adoption_allowed": False, "proof_authority": "none"}
        (work / "manifest.json").write_bytes(json_bytes(result))
        work.rename(output)
        return result
    except BaseException as error:
        (work / "manifest.json").unlink(missing_ok=True)
        (work / "failure.json").write_bytes(json_bytes({"type": type(error).__name__, "error": str(error), "published": False}))
        raise


class PaperNeuralStore:
    def __init__(self, *, root, collection, directory, model_cache, manifest_sha256, threads=2):
        self.directory, self.cache = Path(directory).resolve(), Path(model_cache).resolve()
        path = self.directory / "manifest.json"
        if _sha256_file(path) != manifest_sha256:
            raise ValueError("paper neural manifest mismatch")
        self.manifest = json.loads(path.read_bytes())
        m = self.manifest
        if (m.get("schema_version") != SCHEMA or m.get("authority") != "explanation_only"
                or m.get("adoption_allowed") is not False or m.get("proof_authority") != "none"
                or m.get("dimensions") != VECTOR_DIMENSIONS or m.get("metric") != "cosine:unit-L2-inner-product"
                or set(m.get("artifacts", {})) != {"metadata.sqlite3", "vectors.faiss", "build.json"}):
            raise ValueError("invalid paper neural authority/metric/contract")
        collection = Path(collection).resolve()
        if _sha256_file(collection / "manifest.json") != m["collection_sha256"]:
            raise ValueError("paper neural collection mismatch")
        for name, sha in m["artifacts"].items():
            if _sha256_file(self.directory / name) != sha:
                raise ValueError(f"paper neural artifact mismatch: {name}")
        self.contract, self.tokenizer = paper_contract(self.cache)
        if self.contract != m["contract"]:
            raise ValueError("paper query encoding contract mismatch")
        manifest, documents = checked_documents(Path(root).resolve(), collection)
        selected = [d for d in documents if d["document_id"] in set(m["document_ids"])]
        if (m["source_manifest_sha256"] != manifest["source_manifest_sha256"]
                or [d["document_id"] for d in selected] != m["document_ids"]
                or m["plan"]["documents"] != len(selected)
                or (m["scope"] == "complete_licensed_collection" and len(selected) != len(documents))):
            raise ValueError("paper neural parent scope mismatch")
        self.faiss, self.np, _ = _imports()
        self.index = self.faiss.read_index(str(faiss_readable_index_path(self.directory / "vectors.faiss", expected_sha256=m["artifacts"]["vectors.faiss"])))
        self.windows = []
        unique = {}
        with closing(sqlite3.connect((self.directory / "metadata.sqlite3").as_uri() + "?mode=ro", uri=True)) as db:
            actual = iter(db.execute("SELECT parent,ordinal,vector_id,start_char,end_char,token_count,sha FROM windows ORDER BY parent,ordinal"))
            for doc in selected:
                for w in text_windows(doc["text"], self.tokenizer, self.contract["encoder"]):
                    vid = unique.setdefault(w["text_sha256"], len(unique))
                    expected = (doc["document_id"], w["ordinal"], vid, w["start_char"], w["end_char"], w["token_count"], w["text_sha256"])
                    if next(actual, None) != expected:
                        raise ValueError("paper neural window/source mapping mismatch")
                    self.windows.append(expected)
            if next(actual, None) is not None:
                raise ValueError("extra paper neural windows")
            vectors = list(db.execute("SELECT id,sha,text,value FROM vectors ORDER BY id"))
            if len(vectors) != len(unique):
                raise ValueError("paper neural vector count mismatch")
            for i, (vid, sha, text, blob) in enumerate(vectors):
                v = self.np.frombuffer(blob, dtype="float32")
                if (vid != i or unique.get(sha) != i or digest(text.encode()) != sha
                        or v.shape != (VECTOR_DIMENSIONS,) or not self.np.isfinite(v).all()
                        or abs(float(self.np.linalg.norm(v))-1) > 1e-4
                        or not self.np.array_equal(v, self.index.reconstruct(i))):
                    raise ValueError("paper neural vector/ID/normalization mismatch")
        if (self.index.d != VECTOR_DIMENSIONS or self.index.metric_type != self.faiss.METRIC_INNER_PRODUCT
                or self.index.ntotal != len(unique) or len(unique) != m["plan"]["unique_vectors"]
                or len(self.windows) != m["plan"]["windows"]):
            raise ValueError("paper neural index cardinality/metric mismatch")
        from .encoding_windows import TOKENIZER_FILES
        model = _verify_cached_model_file(self.cache, required=True)
        self.paths = ([self.directory / name for name in ("manifest.json", *m["artifacts"])] +
            [model, *(model.parent / name for name in TOKENIZER_FILES)])
        self.identity = self._stamps()
        self.encoder = _encoder(self.cache, threads)
        self.lock, self.closed = threading.RLock(), False

    def _stamps(self):
        return tuple((p.stat().st_size, p.stat().st_mtime_ns, p.stat().st_ctime_ns) for p in self.paths)

    def assert_unchanged(self):
        if self._stamps() != self.identity:
            raise ValueError("paper neural release changed; revalidate and restart")

    def search(self, query, allowed, *, top_k=40):
        if not isinstance(query, str) or not query.strip() or len(query) > 16384:
            raise ValueError("paper neural query must contain 1..16384 characters")
        if type(top_k) is not int or not 1 <= top_k <= 200:
            raise ValueError("paper neural top_k must be 1..200")
        with self.lock:
            if self.closed:
                raise RuntimeError("paper neural store is closed")
            self.assert_unchanged()
            eligible = [w for w in self.windows if w[0] in allowed]
            if not eligible:
                return []
            windows = text_windows(query, self.tokenizer, self.contract["encoder"])
            v = self.np.asarray(list(self.encoder.embed([w["text"] for w in windows], batch_size=64)), dtype="float32")
            if v.shape != (len(windows), VECTOR_DIMENSIONS) or not self.np.isfinite(v).all():
                raise ValueError("paper query encoder returned invalid vectors")
            v = v.mean(axis=0, keepdims=True)
            if float(self.np.linalg.norm(v)) <= 1e-12:
                raise ValueError("paper query has no finite direction")
            self.faiss.normalize_L2(v)
            # Build a transient eligible-only FAISS view BEFORE scoring. No
            # global top-k followed by filtering and no cross-policy cache.
            ids = sorted({w[2] for w in eligible})
            view = self.faiss.IndexFlatIP(VECTOR_DIMENSIONS)
            view.add(self.index.reconstruct_batch(self.np.asarray(ids, dtype="int64")))
            scores, positions = view.search(v, len(ids))
            score_by_id = {ids[int(pos)]: float(score) for pos, score in zip(positions[0], scores[0])}
            parents = {}
            for parent, ordinal, vid, begin, end, _, _ in eligible:
                hit = {"document_id": parent, "score": score_by_id[vid], "best_window": {
                    "ordinal": ordinal, "start_char": begin, "end_char": end, "vector_id": vid}}
                if parent not in parents or hit["score"] > parents[parent]["score"]:
                    parents[parent] = hit
            self.assert_unchanged()
            return sorted(parents.values(), key=lambda row: (-row["score"], row["document_id"]))[:top_k]

    def close(self):
        with self.lock:
            self.closed = True
            self.index = self.encoder = None
