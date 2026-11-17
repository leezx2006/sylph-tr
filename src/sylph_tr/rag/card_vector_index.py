"""Dedicated exact vector index for source-reviewed public knowledge cards."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import sqlite3
import tempfile
from typing import Any, Mapping, Sequence

import faiss
import numpy as np

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.card_encoding_view import VIEW_VERSION, project_card_encoding_views


INDEX_SCHEMA = "sylph-tr.public-card-vector-index/1.0"
DIMENSIONS = 384


def card_encoder_fingerprint(model_cache: Path) -> dict[str, Any]:
    """Exact document/query encoder identity for the dedicated card index."""
    from sylph_tr.rag.neural_vector import _encoder_fingerprint

    return {**_encoder_fingerprint(Path(model_cache)), "view_version": VIEW_VERSION,
            "document_prefix": "", "query_prefix": "", "vector_dtype": "float32",
            "index_normalization_l2": True}


def build_card_vector_index(*, catalog, namespace, output_dir, model_cache,
                            source_ledger_sha256, encoder=None, token_count=None,
                            encoder_contract=None, temporary_parent=None,
                            batch_size=8, threads=1, release_sha256=None):
    """Encode a card catalog with the pinned local model and persist exact views."""
    if namespace not in {"development", "formal"} or not isinstance(catalog, Mapping):
        raise ValueError("card vector build needs a public card catalog and namespace")
    cards = catalog.get("documents")
    if not isinstance(cards, list) or not cards:
        raise ValueError("card vector build requires nonempty documents")
    if namespace == "formal" and not release_sha256:
        raise ValueError("formal card vector build requires reviewed release SHA-256")
    if (catalog.get("source_ledger_sha256") is not None
            and catalog["source_ledger_sha256"] != source_ledger_sha256):
        raise ValueError("card catalog differs from pinned source ledger")
    injected = [encoder is not None, token_count is not None, encoder_contract is not None]
    if any(injected) and not all(injected):
        raise ValueError("card vector test encoder requires a complete contract")
    model_cache = Path(model_cache)
    if not any(injected):
        from fastembed.common.preprocessor_utils import load_tokenizer
        from sylph_tr.rag.neural_vector import (
            RUNTIME_MODEL_NAME, _configured_text_embedding,
            _verify_cached_model_file,
        )

        model_file = _verify_cached_model_file(model_cache, required=True)
        assert model_file is not None
        encoder_contract = card_encoder_fingerprint(model_cache)
        tokenizer, _special = load_tokenizer(model_file.parent)
        tokenizer.no_truncation()
        tokenizer.no_padding()
        token_count = lambda text: len(tokenizer.encode(text).ids)
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
        encoder = _configured_text_embedding()(
            model_name=RUNTIME_MODEL_NAME, cache_dir=str(model_cache),
            threads=max(1, threads), lazy_load=True, enable_cpu_mem_arena=False,
        )
    assert encoder is not None and token_count is not None and encoder_contract is not None
    max_tokens = encoder_contract.get("max_input_tokens")
    if type(max_tokens) is not int or max_tokens < 1:
        raise ValueError("card vector encoder contract has no effective token limit")
    fingerprint = {**dict(encoder_contract), "view_version": VIEW_VERSION,
                   "document_prefix": "", "query_prefix": "", "vector_dtype": "float32",
                   "index_normalization_l2": True}
    binding = {"namespace": namespace, "catalog_sha256": canonical_sha256(catalog),
               "release_sha256": release_sha256, "source_ledger_sha256": source_ledger_sha256,
               "encoder_fingerprint": fingerprint}
    rows = []
    texts = []
    identities = set()
    for card in cards:
        document_id = card.get("document_id")
        if not isinstance(document_id, str) or not document_id or document_id in identities:
            raise ValueError("card vector build requires unique document IDs")
        identities.add(document_id)
        card_sha = canonical_sha256(card)
        for view in project_card_encoding_views(card, token_count=token_count, max_tokens=max_tokens):
            rows.append({"document_id": document_id, "view_id": view["view_id"],
                         "text_sha256": view["text_sha256"],
                         "token_count": view["token_count"], "card_sha256": card_sha})
            texts.append(view["text"])
    previous = {}
    output_dir = Path(output_dir)
    prior_manifest_path = output_dir / "manifest.json"
    if namespace == "development" and prior_manifest_path.is_file():
        prior_manifest = json.loads(prior_manifest_path.read_text(encoding="utf-8"))
        prior_binding = prior_manifest.get("binding", {})
        if (prior_binding.get("namespace") == "development"
                and prior_binding.get("source_ledger_sha256") == source_ledger_sha256
                and prior_binding.get("encoder_fingerprint") == fingerprint):
            with CardVectorIndex(output_dir,
                                 expected_catalog_sha256=prior_binding["catalog_sha256"],
                                 expected_encoder_fingerprint=fingerprint) as prior:
                previous = {(row["document_id"], row["view_id"], row["text_sha256"], row["card_sha256"]):
                            prior.index.reconstruct(row["vector_id"]).copy()
                            for row in prior.rows}
    vectors = np.zeros((len(rows), DIMENSIONS), dtype="float32")
    missing = []
    for ordinal, row in enumerate(rows):
        key = (row["document_id"], row["view_id"], row["text_sha256"], row["card_sha256"])
        if key in previous:
            vectors[ordinal] = previous[key]
        else:
            missing.append(ordinal)
    for start in range(0, len(missing), max(1, batch_size)):
        positions = missing[start:start + max(1, batch_size)]
        fresh = np.asarray(list(encoder.embed([texts[position] for position in positions],
                                             batch_size=len(positions))), dtype="float32")
        if fresh.shape != (len(positions), DIMENSIONS):
            raise ValueError("card encoder returned the wrong number or dimension of vectors")
        for position, vector in zip(positions, fresh):
            vectors[position] = vector
    if not any(injected) and missing:
        from sylph_tr.rag.neural_vector import _verify_cached_model_file

        _verify_cached_model_file(model_cache, required=True)
    return persist_card_vector_index(
        output_dir=output_dir, rows=rows, vectors=vectors, binding=binding,
        temporary_parent=temporary_parent,
        build_stats={"embedded_vectors": len(missing), "reused_vectors": len(rows) - len(missing)},
    )


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _mapping_hash(rows: Sequence[Mapping[str, Any]]) -> str:
    return canonical_sha256([[index, row["document_id"], row["view_id"]]
                             for index, row in enumerate(rows)])


def persist_card_vector_index(*, output_dir: Path, rows: Sequence[Mapping[str, Any]],
                              vectors: np.ndarray, binding: Mapping[str, Any],
                              temporary_parent: Path | None = None,
                              build_stats: Mapping[str, int] | None = None) -> dict[str, Any]:
    """Publish validated FAISS/SQLite artifacts, with manifest written last."""
    if not isinstance(binding, Mapping) or binding.get("namespace") not in {"development", "formal"}:
        raise ValueError("card index needs a development or formal namespace")
    if binding["namespace"] == "formal" and not binding.get("release_sha256"):
        raise ValueError("formal card index requires a reviewed release binding")
    if not rows or len({(row["document_id"], row["view_id"]) for row in rows}) != len(rows):
        raise ValueError("card index requires unique document/view identities")
    values = np.asarray(vectors, dtype="float32")
    if (values.shape != (len(rows), DIMENSIONS) or not np.isfinite(values).all()
            or np.any(np.linalg.norm(values, axis=1) == 0)):
        raise ValueError("card index vectors must be finite nonzero 384-dimensional rows")
    values = values.copy()
    faiss.normalize_L2(values)
    output_dir = Path(output_dir).resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    if binding["namespace"] == "formal" and any((output_dir / name).exists()
                                                for name in ("manifest.json", "vectors.faiss", "metadata.sqlite3")):
        raise ValueError("formal card index destination must be immutable and unused")
    parent = Path(temporary_parent or output_dir.parent).resolve()
    parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="card-index-", dir=parent) as name:
        temp = Path(name)
        index = faiss.IndexFlatIP(DIMENSIONS)
        index.add(values)
        (temp / "vectors.faiss").write_bytes(faiss.serialize_index(index).tobytes())
        connection = sqlite3.connect(temp / "metadata.sqlite3")
        try:
            connection.execute("CREATE TABLE views (vector_id INTEGER PRIMARY KEY, document_id TEXT NOT NULL, view_id TEXT NOT NULL, text_sha256 TEXT NOT NULL, token_count INTEGER NOT NULL, card_sha256 TEXT NOT NULL, UNIQUE(document_id,view_id))")
            for vector_id, row in enumerate(rows):
                if (not all(isinstance(row.get(key), str) and row[key] for key in
                            ("document_id", "view_id", "text_sha256", "card_sha256"))
                        or type(row.get("token_count")) is not int or row["token_count"] < 1):
                    raise ValueError("card index view metadata is incomplete")
                connection.execute("INSERT INTO views VALUES (?,?,?,?,?,?)",
                    (vector_id, row["document_id"], row["view_id"], row["text_sha256"],
                     row["token_count"], row["card_sha256"]))
            connection.commit()
        finally:
            connection.close()
        manifest = {"schema_version": INDEX_SCHEMA, "binding": dict(binding),
                    "document_count": len({row["document_id"] for row in rows}),
                    "vector_count": len(rows), "dimensions": DIMENSIONS,
                    "vector_id_mapping_sha256": _mapping_hash(rows),
                    "artifacts_sha256": {file: _sha256(temp / file)
                                         for file in ("vectors.faiss", "metadata.sqlite3")}}
        if build_stats is not None:
            manifest["build_stats"] = dict(build_stats)
        (temp / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        for file in ("vectors.faiss", "metadata.sqlite3", "manifest.json"):
            source, target = temp / file, output_dir / file
            try:
                os.replace(source, target)
            except OSError:
                # Distinct volumes cannot rename atomically. The manifest is
                # still copied last; validation is mandatory before loading.
                shutil.copyfile(source, target)
                source.unlink()
    return manifest


class CardVectorIndex:
    def __init__(self, root: Path, *, expected_catalog_sha256: str,
                 expected_encoder_fingerprint: Mapping[str, Any],
                 require_formal: bool = False,
                 expected_release_sha256: str | None = None,
                 expected_manifest_sha256: str | None = None,
                 expected_source_ledger_sha256: str | None = None) -> None:
        self.root = Path(root).resolve()
        self.manifest = json.loads((self.root / "manifest.json").read_text(encoding="utf-8"))
        binding = self.manifest.get("binding", {})
        if self.manifest.get("schema_version") != INDEX_SCHEMA:
            raise ValueError("card index schema is unsupported")
        if require_formal and binding.get("namespace") != "formal":
            raise ValueError("formal retrieval cannot load a development index")
        if require_formal and (not expected_release_sha256
                               or binding.get("release_sha256") != expected_release_sha256):
            raise ValueError("formal card index release pin is missing or mismatched")
        if (expected_release_sha256 is not None
                and binding.get("release_sha256") != expected_release_sha256):
            raise ValueError("card index release pin mismatch")
        if (require_formal and not expected_manifest_sha256
                or expected_manifest_sha256 is not None
                and canonical_sha256(self.manifest) != expected_manifest_sha256):
            raise ValueError("formal card index manifest pin is missing or mismatched")
        if (expected_source_ledger_sha256 is not None
                and binding.get("source_ledger_sha256") != expected_source_ledger_sha256):
            raise ValueError("card index source ledger pin mismatch")
        if (binding.get("catalog_sha256") != expected_catalog_sha256
                or binding.get("encoder_fingerprint") != dict(expected_encoder_fingerprint)):
            raise ValueError("card index catalog or encoder fingerprint mismatch")
        for file, expected in self.manifest.get("artifacts_sha256", {}).items():
            if _sha256(self.root / file) != expected:
                raise ValueError("card index artifact hash mismatch")
        if set(self.manifest.get("artifacts_sha256", {})) != {"vectors.faiss", "metadata.sqlite3"}:
            raise ValueError("card index artifact manifest is incomplete")
        self.index = faiss.deserialize_index(np.frombuffer((self.root / "vectors.faiss").read_bytes(),
                                                           dtype="uint8").copy())
        self.connection = sqlite3.connect(self.root / "metadata.sqlite3")
        try:
            if self.connection.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                raise ValueError("card index SQLite integrity check failed")
            self.rows = [{"vector_id": vector_id, "document_id": document_id,
                          "view_id": view_id, "text_sha256": text_sha256,
                          "token_count": token_count, "card_sha256": card_sha256}
                         for vector_id, document_id, view_id, text_sha256, token_count, card_sha256
                         in self.connection.execute("SELECT vector_id,document_id,view_id,text_sha256,token_count,card_sha256 FROM views ORDER BY vector_id")]
            if (self.index.d != DIMENSIONS or self.index.ntotal != len(self.rows)
                    or self.index.ntotal != self.manifest.get("vector_count")
                    or len({row["document_id"] for row in self.rows}) != self.manifest.get("document_count")
                    or [row["vector_id"] for row in self.rows] != list(range(len(self.rows)))
                    or _mapping_hash(self.rows) != self.manifest.get("vector_id_mapping_sha256")):
                raise ValueError("card index vector mapping or counts mismatch")
            if len({(row["document_id"], row["view_id"]) for row in self.rows}) != len(self.rows):
                raise ValueError("card index view identity duplicates")
            for row in self.rows:
                vector = np.asarray(self.index.reconstruct(row["vector_id"]), dtype="float32")
                norm = float(np.linalg.norm(vector))
                if (vector.shape != (DIMENSIONS,) or not np.isfinite(vector).all()
                        or abs(norm - 1.0) > 1e-4):
                    raise ValueError("card index vector norm, dimension or finiteness is invalid")
        except BaseException:
            self.connection.close()
            raise

    def search_vector(self, query_vector: np.ndarray, *, allowed_document_ids: set[str],
                      limit: int = 10) -> list[dict[str, Any]]:
        if type(limit) is not int or limit < 1 or not isinstance(allowed_document_ids, set):
            raise ValueError("card index search requires an allowed set and positive limit")
        if not allowed_document_ids:
            return []
        query = np.asarray(query_vector, dtype="float32")
        if query.shape != (DIMENSIONS,) or not np.isfinite(query).all():
            raise ValueError("card index query vector is invalid")
        norm = float(np.linalg.norm(query))
        if norm == 0:
            raise ValueError("card index query vector is zero")
        query = query / norm
        best: dict[str, dict[str, Any]] = {}
        for row in self.rows:
            document_id = row["document_id"]
            if document_id not in allowed_document_ids:
                continue
            vector = self.index.reconstruct(row["vector_id"])
            score = float(np.dot(query, vector))
            if document_id not in best or score > best[document_id]["score"]:
                best[document_id] = {"document_id": document_id, "view_id": row["view_id"],
                                     "score": score, "vector_id": row["vector_id"]}
        return sorted(best.values(), key=lambda row: (-row["score"], row["document_id"]))[:limit]

    def close(self) -> None:
        self.connection.close()

    def __enter__(self) -> "CardVectorIndex":
        return self

    def __exit__(self, *_args: object) -> None:
        self.close()


def compare_card_index_vectors(left: CardVectorIndex, right: CardVectorIndex,
                               *, atol: float = 1e-5) -> dict[str, Any]:
    """Check exact view identity and numerical agreement of two validated builds."""
    if type(atol) not in (int, float) or not np.isfinite(atol) or atol < 0 or atol > 1:
        raise ValueError("card index comparison needs a finite nonnegative tolerance")
    if left.manifest.get("binding") != right.manifest.get("binding"):
        raise ValueError("card index comparison binding differs")
    if left.rows != right.rows:
        raise ValueError("card index comparison view mapping differs")
    largest = 0.0
    mismatched = 0
    for row in left.rows:
        vector_id = row["vector_id"]
        difference = float(np.max(np.abs(
            np.asarray(left.index.reconstruct(vector_id), dtype="float32") -
            np.asarray(right.index.reconstruct(vector_id), dtype="float32"))))
        largest = max(largest, difference)
        mismatched += difference > atol
    return {"schema_version": "sylph-tr.rag-card-index-numeric-comparison/1.0",
            "ok": mismatched == 0, "vector_count": len(left.rows),
            "atol": float(atol), "mismatched_vectors": mismatched,
            "max_absolute_difference": largest,
            "left_manifest_sha256": canonical_sha256(left.manifest),
            "right_manifest_sha256": canonical_sha256(right.manifest)}
