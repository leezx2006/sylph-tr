"""Dedicated exact vector index for source-reviewed public knowledge cards."""

from __future__ import annotations

from contextlib import contextmanager, nullcontext
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import sqlite3
import tempfile
from typing import Any, Mapping, Sequence
from uuid import uuid4

import faiss
import numpy as np

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.card_encoding_checkpoint import CardEncodingCheckpoint
from sylph_tr.rag.card_encoding_view import VIEW_VERSION, project_card_encoding_views, validate_encoding_view_version
from sylph_tr.rag.card_hierarchy_binding import (make_index_hierarchy_binding,
    validate_index_hierarchy_binding, index_hierarchy_reader_pins)


INDEX_SCHEMA = "sylph-tr.public-card-vector-index/1.0"
HIERARCHICAL_INDEX_SCHEMA = "sylph-tr.public-card-vector-index/1.1"
DIMENSIONS = 384
CARD_ENCODER_PROFILES = ('minilm', 'e5-small')

def validate_card_encoder_profile(value: str) -> str:
    if not isinstance(value, str) or value not in CARD_ENCODER_PROFILES:
        raise ValueError('card encoder profile is unsupported')
    return value


def card_encoder_fingerprint(model_cache: Path, *, encoder_profile: str = 'minilm',
                             encoding_view_version: str = VIEW_VERSION) -> dict[str, Any]:
    """Exact document/query encoder identity for the dedicated card index."""
    validate_card_encoder_profile(encoder_profile)
    validate_encoding_view_version(encoding_view_version)
    if encoder_profile == 'e5-small':
        from sylph_tr.rag.e5_encoder import e5_encoder_fingerprint
        return e5_encoder_fingerprint(model_cache,encoding_view_version=encoding_view_version)
    if encoder_profile != 'minilm':
        raise ValueError('card encoder profile is unsupported')
    from sylph_tr.rag.embedding_model_preparation import MODEL_FILES, MODEL_REVISION
    from sylph_tr.rag.neural_vector import _encoder_fingerprint

    core = _encoder_fingerprint(Path(model_cache))
    official_assets = all(core["tokenizer_assets_sha256"][name] == digest
                          for name, (_size, digest) in MODEL_FILES.items()
                          if name != "model_optimized.onnx")
    dependencies = {name: importlib.metadata.version(name) for name in (
        "fastembed", "onnxruntime", "tokenizers", "numpy", "faiss-cpu", "huggingface-hub")}
    dependencies["python"] = platform.python_version()
    return {**core, "schema_version": "sylph-tr.public-card-encoder-contract/2.0",
            "model_revision": MODEL_REVISION if official_assets else None,
            "weight_revision": MODEL_REVISION,
            "tokenizer_revision": MODEL_REVISION if official_assets else None,
            "execution_lock": {"schema_version": "sylph-tr.card-encoder-execution/1.0",
                "dependencies": dependencies, "providers": ["CPUExecutionProvider"],
                "enable_cpu_mem_arena": False, "output_dtype": "float32",
                "quantization": "upstream ONNX quantized weights"},
            "text_projection_version": encoding_view_version, "view_version": encoding_view_version,
            "document_prefix": "", "query_prefix": "", "vector_dtype": "float32",
            "index_normalization_l2": True}


def build_card_vector_index(*, catalog, namespace, output_dir, model_cache,
                            source_ledger_sha256, encoder=None, token_count=None,
                            encoder_contract=None, temporary_parent=None,
                            batch_size=8, threads=1, release_sha256=None,
                            checkpoint_dir=None, knowledge_hierarchy=None, hierarchy_routing=None,
                            encoder_profile='minilm', encoding_view_version=VIEW_VERSION):
    """Encode a card catalog with the pinned local model and persist exact views."""
    validate_card_encoder_profile(encoder_profile)
    validate_encoding_view_version(encoding_view_version)
    view_options = {'encoding_view_version': encoding_view_version} if encoding_view_version != VIEW_VERSION else {}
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
    hierarchy_binding = make_index_hierarchy_binding(knowledge_hierarchy=knowledge_hierarchy,
        hierarchy_routing=hierarchy_routing, catalog=catalog, namespace=namespace,
        release_sha256=release_sha256, source_ledger_sha256=source_ledger_sha256)
    injected = [encoder is not None, token_count is not None, encoder_contract is not None]
    if any(injected) and not all(injected):
        raise ValueError("card vector test encoder requires a complete contract")
    model_cache = Path(model_cache)
    if not any(injected) and encoder_profile == 'e5-small':
        from sylph_tr.rag.e5_encoder import E5CardEncoder
        encoder = E5CardEncoder(model_cache, mode='document', threads=threads, **view_options)
        encoder_contract = encoder.fingerprint
        token_count = encoder.count_tokens
    elif not any(injected):
        from fastembed.common.preprocessor_utils import load_tokenizer
        from sylph_tr.rag.neural_vector import (
            RUNTIME_MODEL_NAME, _configured_text_embedding,
            _verify_cached_model_file,
        )

        model_file = _verify_cached_model_file(model_cache, required=True)
        assert model_file is not None
        encoder_contract = card_encoder_fingerprint(model_cache, **view_options)
        tokenizer, _special = load_tokenizer(model_file.parent)
        tokenizer.no_truncation()
        tokenizer.no_padding()
        token_count = lambda text: len(tokenizer.encode(text).ids)
        os.environ.setdefault("HF_HUB_OFFLINE", "1")
        encoder = _configured_text_embedding()(
            model_name=RUNTIME_MODEL_NAME, cache_dir=str(model_cache),
            threads=max(1, threads), lazy_load=True, enable_cpu_mem_arena=False,
            specific_model_path=str(model_file.parent), local_files_only=True,
            providers=["CPUExecutionProvider"],
        )
    assert encoder is not None and token_count is not None and encoder_contract is not None
    max_tokens = encoder_contract.get("max_input_tokens")
    if type(max_tokens) is not int or max_tokens < 1:
        raise ValueError("card vector encoder contract has no effective token limit")
    if encoding_view_version != VIEW_VERSION and encoder_contract.get('view_version') != encoding_view_version:
        raise ValueError('card encoder contract differs from selected encoding view version')
    fingerprint = {**dict(encoder_contract), "view_version": encoding_view_version,
                   "document_prefix": encoder_contract.get('document_prefix', ''),
                   "query_prefix": encoder_contract.get('query_prefix', ''), "vector_dtype": "float32",
                   "index_normalization_l2": True}
    binding = {"namespace": namespace, "catalog_sha256": canonical_sha256(catalog),
               "release_sha256": release_sha256, "source_ledger_sha256": source_ledger_sha256,
               "encoder_fingerprint": fingerprint}
    if hierarchy_binding is not None:
        binding["knowledge_hierarchy"] = hierarchy_binding
    rows = []
    texts = []
    identities = set()
    for card in cards:
        document_id = card.get("document_id")
        if not isinstance(document_id, str) or not document_id or document_id in identities:
            raise ValueError("card vector build requires unique document IDs")
        identities.add(document_id)
        card_sha = canonical_sha256(card)
        for view in project_card_encoding_views(card, token_count=token_count, max_tokens=max_tokens, **view_options):
            rows.append({"document_id": document_id, "view_id": view["view_id"],
                         "text_sha256": view["text_sha256"],
                         "token_count": view["token_count"], "card_sha256": card_sha})
            texts.append(view["text"])
    previous = {}
    output_dir = Path(output_dir)
    if checkpoint_dir is not None:
        checkpoint_dir = Path(checkpoint_dir).resolve()
        resolved_output = output_dir.resolve()
        if (checkpoint_dir == resolved_output or checkpoint_dir.is_relative_to(resolved_output)
                or resolved_output.is_relative_to(checkpoint_dir)):
            raise ValueError("card checkpoint directory must be separate from the index directory")
    prior_manifest_path = output_dir / "manifest.json"
    if namespace == "development" and prior_manifest_path.is_file():
        prior_manifest = json.loads(prior_manifest_path.read_text(encoding="utf-8"))
        prior_binding = prior_manifest.get("binding", {})
        if (prior_binding.get("namespace") == "development"
                and prior_binding.get("source_ledger_sha256") == source_ledger_sha256
                and prior_binding.get("encoder_fingerprint") == fingerprint):
            with CardVectorIndex(output_dir,
                                 expected_catalog_sha256=prior_binding["catalog_sha256"],
                                 expected_encoder_fingerprint=fingerprint,
                                 **index_hierarchy_reader_pins(prior_binding)) as prior:
                previous = {(row["document_id"], row["view_id"], row["text_sha256"], row["card_sha256"]):
                            prior.index.reconstruct(row["vector_id"]).copy()
                            for row in prior.rows}
    checkpoint_context = (CardEncodingCheckpoint(checkpoint_dir, binding=binding, rows=rows)
                          if checkpoint_dir is not None else nullcontext())
    with checkpoint_context as checkpoint:
        vectors = np.zeros((len(rows), DIMENSIONS), dtype="float32")
        missing = []
        resumed = 0
        reused = 0
        for ordinal, row in enumerate(rows):
            key = (row["document_id"], row["view_id"], row["text_sha256"], row["card_sha256"])
            if checkpoint is not None and ordinal in checkpoint.vectors:
                vectors[ordinal] = checkpoint.vectors[ordinal]
                resumed += 1
            elif key in previous:
                vectors[ordinal] = previous[key]
                reused += 1
            else:
                missing.append(ordinal)
        for start in range(0, len(missing), max(1, batch_size)):
            positions = missing[start:start + max(1, batch_size)]
            fresh = np.asarray(list(encoder.embed([texts[position] for position in positions],
                                                 batch_size=len(positions))), dtype="float32")
            if fresh.shape != (len(positions), DIMENSIONS):
                raise ValueError("card encoder returned the wrong number or dimension of vectors")
            if not np.isfinite(fresh).all() or np.any(np.linalg.norm(fresh, axis=1) == 0):
                raise ValueError("card encoder returned nonfinite or zero vectors")
            if not any(injected) and card_encoder_fingerprint(model_cache,
                    **({'encoder_profile': encoder_profile} if encoder_profile != 'minilm' else {}), **view_options) != fingerprint:
                raise ValueError("card encoder contract changed during encoding")
            faiss.normalize_L2(fresh)
            if checkpoint is not None:
                checkpoint.store(positions, fresh)
            for position, vector in zip(positions, fresh):
                vectors[position] = vector
        if not any(injected) and card_encoder_fingerprint(model_cache,
                **({'encoder_profile': encoder_profile} if encoder_profile != 'minilm' else {}), **view_options) != fingerprint:
            raise ValueError("card encoder contract changed before index publication")
        stats = {"embedded_vectors": len(missing), "reused_vectors": reused}
        if checkpoint is not None:
            stats["resumed_vectors"] = resumed
        return persist_card_vector_index(
            output_dir=output_dir, rows=rows, vectors=vectors, binding=binding,
            temporary_parent=temporary_parent, vectors_pre_normalized=True,
            build_stats=stats,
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


@contextmanager
def _card_publication_lock(output_dir: Path):
    """Use an OS-backed SQLite lock, released even when the publisher exits."""
    connection = None
    try:
        connection = sqlite3.connect(
            output_dir.parent / f".{output_dir.name}.publication.sqlite3", timeout=0)
        connection.execute("PRAGMA locking_mode=EXCLUSIVE")
        connection.execute("BEGIN EXCLUSIVE")
        connection.execute("CREATE TABLE IF NOT EXISTS publication_lock (id INTEGER PRIMARY KEY)")
        connection.commit()
    except sqlite3.Error as exc:
        if connection is not None:
            connection.close()
        raise ValueError(f"card index publication is locked or invalid: {exc}") from exc
    try:
        yield
    finally:
        connection.close()


def persist_card_vector_index(*, output_dir: Path, rows: Sequence[Mapping[str, Any]],
                              vectors: np.ndarray, binding: Mapping[str, Any],
                              temporary_parent: Path | None = None,
                              vectors_pre_normalized: bool = False,
                              build_stats: Mapping[str, int] | None = None) -> dict[str, Any]:
    """Validate a same-volume stage, then publish or restore whole directories.

    Formal destinations are immutable. Development replacements retain the
    previous directory and require readers to be stopped during the two renames.
    """
    if not isinstance(binding, Mapping) or binding.get("namespace") not in {"development", "formal"}:
        raise ValueError("card index needs a development or formal namespace")
    if binding["namespace"] == "formal" and not binding.get("release_sha256"):
        raise ValueError("formal card index requires a reviewed release binding")
    if "knowledge_hierarchy" in binding:
        validate_index_hierarchy_binding(binding["knowledge_hierarchy"], rows=rows)
    if not rows or len({(row["document_id"], row["view_id"]) for row in rows}) != len(rows):
        raise ValueError("card index requires unique document/view identities")
    values = np.asarray(vectors, dtype="float32")
    if (values.shape != (len(rows), DIMENSIONS) or not np.isfinite(values).all()
            or np.any(np.linalg.norm(values, axis=1) == 0)):
        raise ValueError("card index vectors must be finite nonzero 384-dimensional rows")
    values = values.copy()
    if vectors_pre_normalized:
        if not np.all(np.abs(np.linalg.norm(values, axis=1) - 1.0) <= 1e-4):
            raise ValueError("card index pre-normalized vectors have invalid norms")
    else:
        faiss.normalize_L2(values)
    output_dir = Path(output_dir).resolve()
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    parent = Path(temporary_parent or output_dir.parent).resolve()
    if parent == output_dir or parent.is_relative_to(output_dir):
        raise ValueError("card index staging parent must be outside the destination")
    parent.mkdir(parents=True, exist_ok=True)
    if (parent.anchor.lower() != output_dir.anchor.lower()
            or parent.stat().st_dev != output_dir.parent.stat().st_dev):
        raise ValueError("card index staging and destination must be on the same volume")
    with _card_publication_lock(output_dir):
        if output_dir.exists():
            if not output_dir.is_dir():
                raise ValueError("card index destination must be an unused or existing index directory")
            if any(output_dir.iterdir()):
                if binding["namespace"] == "formal":
                    raise ValueError("formal card index destination must be immutable and unused")
                try:
                    previous_manifest = json.loads((output_dir / "manifest.json").read_text(encoding="utf-8"))
                    previous_binding = previous_manifest["binding"]
                    if previous_binding.get("namespace") != "development":
                        raise ValueError("development publisher cannot replace a formal or foreign-namespace index")
                    with CardVectorIndex(output_dir,
                            expected_catalog_sha256=previous_binding["catalog_sha256"],
                            expected_encoder_fingerprint=previous_binding["encoder_fingerprint"],
                            expected_manifest_sha256=canonical_sha256(previous_manifest),
                            **index_hierarchy_reader_pins(previous_binding)):
                        pass
                except (OSError, KeyError, TypeError, ValueError, RuntimeError) as exc:
                    raise ValueError(f"existing card index destination is not a replaceable development index: {exc}") from exc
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
            manifest = {"schema_version": HIERARCHICAL_INDEX_SCHEMA if "knowledge_hierarchy" in binding else INDEX_SCHEMA, "binding": dict(binding),
                        "document_count": len({row["document_id"] for row in rows}),
                        "vector_count": len(rows), "dimensions": DIMENSIONS,
                        "vector_id_mapping_sha256": _mapping_hash(rows),
                        "artifacts_sha256": {file: _sha256(temp / file)
                                             for file in ("vectors.faiss", "metadata.sqlite3")}}
            if build_stats is not None:
                manifest["build_stats"] = dict(build_stats)
            (temp / "manifest.json").write_text(json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

            def validate_directory(root: Path) -> dict[str, Any]:
                with CardVectorIndex(root,
                        expected_catalog_sha256=binding["catalog_sha256"],
                        expected_encoder_fingerprint=binding["encoder_fingerprint"],
                        require_formal=binding["namespace"] == "formal",
                        expected_release_sha256=binding.get("release_sha256"),
                        expected_source_ledger_sha256=binding["source_ledger_sha256"],
                        expected_manifest_sha256=canonical_sha256(manifest),
                        **index_hierarchy_reader_pins(binding)):
                    return manifest

            validate_directory(temp)
            if output_dir.exists():
                from sylph_tr.rag.template_promotion import switch_stage_directories

                archive = output_dir.parent / f".{output_dir.name}.previous-{uuid4().hex}"
                switch_stage_directories([(output_dir, temp, archive)],
                    after_switch=lambda: validate_directory(output_dir))
            else:
                promoted = False
                try:
                    temp.rename(output_dir)
                    promoted = True
                    validate_directory(output_dir)
                except BaseException as exc:
                    if promoted:
                        try:
                            output_dir.rename(temp)
                        except OSError as error:
                            raise RuntimeError(f"card publication failed: {exc}; cannot restore stage {temp}: {error}") from exc
                    raise
    return manifest


class CardVectorIndex:
    def __init__(self, root: Path, *, expected_catalog_sha256: str,
                 expected_encoder_fingerprint: Mapping[str, Any],
                 require_formal: bool = False,
                 expected_release_sha256: str | None = None,
                 expected_manifest_sha256: str | None = None,
                 expected_source_ledger_sha256: str | None = None,
                 expected_knowledge_hierarchy_sha256: str | None = None,
                 expected_hierarchy_routing_sha256: str | None = None) -> None:
        self.root = Path(root).resolve()
        self.manifest = json.loads((self.root / "manifest.json").read_text(encoding="utf-8"))
        binding = self.manifest.get("binding", {})
        schema = self.manifest.get("schema_version")
        if schema not in {INDEX_SCHEMA, HIERARCHICAL_INDEX_SCHEMA}:
            raise ValueError("card index schema is unsupported")
        if schema == HIERARCHICAL_INDEX_SCHEMA:
            from sylph_tr.rag.knowledge_hierarchy import read_hierarchy_json
            self.manifest = read_hierarchy_json(self.root / "manifest.json")
            binding = self.manifest["binding"]
            fields = {"schema_version", "binding", "document_count", "vector_count", "dimensions",
                      "vector_id_mapping_sha256", "artifacts_sha256"}
            if (set(self.manifest) - {"build_stats"} != fields or not isinstance(binding, dict)
                    or set(binding) != {"namespace", "catalog_sha256", "release_sha256",
                        "source_ledger_sha256", "encoder_fingerprint", "knowledge_hierarchy"}):
                raise ValueError("hierarchy.index: closed manifest and binding schema required")
            metadata = validate_index_hierarchy_binding(binding["knowledge_hierarchy"])
            if (expected_knowledge_hierarchy_sha256 is None or expected_hierarchy_routing_sha256 is None
                    or metadata["hierarchy_sha256"] != expected_knowledge_hierarchy_sha256
                    or metadata["routing_sha256"] != expected_hierarchy_routing_sha256):
                raise ValueError("hierarchy.index: classification and routing host pins are missing or mismatched")
        elif ("knowledge_hierarchy" in binding or expected_knowledge_hierarchy_sha256 is not None
                or expected_hierarchy_routing_sha256 is not None):
            raise ValueError("hierarchy.index: hierarchical host cannot use the legacy flat index schema")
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
            if schema == HIERARCHICAL_INDEX_SCHEMA:
                validate_index_hierarchy_binding(binding["knowledge_hierarchy"], rows=self.rows)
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
