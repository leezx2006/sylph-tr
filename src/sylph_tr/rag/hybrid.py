"""Production hybrid retrieval across templates, models, vectors, and code chunks."""

from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
from functools import wraps
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import threading
from typing import Any, Iterable, Mapping, Sequence

from .model_catalog import retrieve_models
from .neural_vector import NeuralVectorStore
from .paper_aligned import retrieve as retrieve_chunks
from .property_templates import retrieve_property_templates
from .retriever import ObligationAwareRetriever, _tokens
from .semantic_vector import ENCODER_NAME, SemanticVectorIndex
from .cross_protocol_graph import CrossProtocolGraphRag
from .governance import KnowledgeGovernanceIndex
from .model_level import ModelLevelIndex
from .ranking import reciprocal_rank_contribution
from sylph_tr.hashing import canonical_sha256


RRF_K = 60
CHANNEL_WEIGHTS = {
    "model_first": 2.25,
    "property_template_bm25": 1.2,
    "semantic_vector": 1.8,
    "neural_vector": 1.6,
    "structural_chunk_bm25": 1.15,
    "model_catalog_bm25": 1.0,
    "obligation_bm25": 0.9,
}


def _live_operation(method):
    @wraps(method)
    def run(self, *args, **kwargs):
        with self._live_resources():
            result = method(self, *args, **kwargs)
            from .deployment import assert_release_unchanged
            assert_release_unchanged(getattr(self, "root", Path.cwd()), getattr(self, "_deployment", None))
            return result
    return run


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _validate_local_neural_store(repository: Path, store: Path, *, model_cache: Path | None = None) -> None:
    """Bind a rebuilt store to the frozen inputs without rewriting history."""
    reference = json.loads((repository / "knowledge_base/vector_store/manifest.json").read_text(encoding="utf-8"))
    local = json.loads((store / "manifest.json").read_text(encoding="utf-8"))
    if local.get("schema_version") != "2.0" and local.get("schema_version") != reference.get("schema_version"):
        raise ValueError("local neural store contract mismatch: schema_version")
    for field in ("embedding_model", "embedding_runtime_model", "embedding_model_source",
                  "fastembed_version", "pooling", "model_file_sha256", "dimensions", "normalized_l2",
                  "document_count", "document_types", "access_policy", "source_sha256"):
        if field not in local or canonical_sha256(local[field]) != canonical_sha256(reference.get(field)):
            raise ValueError(f"local neural store contract mismatch: {field}")
    sources = {
        "chunks_jsonl": repository / "knowledge_base/active/chunks.jsonl",
        "models_jsonl": repository / "knowledge_base/active/models.jsonl",
        "templates_jsonl": repository / "knowledge_base/security_property_templates/templates.jsonl",
    }
    for field, path in sources.items():
        if _file_sha256(path) != local["source_sha256"].get(field):
            raise ValueError(f"local neural store source hash mismatch: {field}")
    artifacts = local.get("artifacts_sha256")
    if not isinstance(artifacts, dict):
        raise ValueError("local neural store artifact hashes are missing")
    for name in ("vectors.faiss", "metadata.sqlite3"):
        expected = artifacts.get(name)
        if not isinstance(expected, str) or len(expected) != 64 or _file_sha256(store / name) != expected:
            raise ValueError(f"local neural store artifact hash mismatch: {name}")
    from .store_contract import validate_metadata_sources
    metadata = validate_metadata_sources(repository, store / "metadata.sqlite3")
    if (metadata["document_count"] != local["document_count"]
            or metadata["document_types"] != local["document_types"]):
        raise ValueError("local neural store source document counts do not match manifest")
    if local.get("schema_version") == "2.0":
        from .windowed_vector import validate_windows
        cache = model_cache or Path(os.environ.get("SYLPH_TR_VECTOR_MODEL_CACHE", repository / "knowledge_base/vector_store/model_cache"))
        validate_windows(store, cache)


def _template_context(item: Mapping[str, Any]) -> dict[str, Any]:
    text = "\n".join(
        [
            f"PROPERTY TEMPLATE {item['template_id']}: {item['name_en']} / {item['name_zh']}",
            f"Intent: {item['intent']}",
            f"Formula:\n{item['formula_shape']}",
            "Required actions: " + json.dumps(item["required_actions"], ensure_ascii=False),
            f"Parameter contract: {item['parameter_contract']}",
            "Generation checklist: " + " | ".join(item["generation_checklist"]),
            "Anti-patterns: " + " | ".join(item["anti_patterns"]),
        ]
    )
    return {
        "chunk_id": f"template:{item['template_id']}",
        "context_type": "property_template",
        "template_id": item["template_id"],
        "property_family": item["family"],
        "property_type": item["property_type"],
        "source_path": f"knowledge_base/security_property_templates/{item['fixtures']['positive']['path']}",
        "source_sha256": _sha256(json.dumps(item, ensure_ascii=False, sort_keys=True)),
        "source_tier": "locally_verified_template",
        "kind": "property_template",
        "title": item["name_en"],
        "validation_status": item["validation"]["status"],
        "text": text,
    }


def _chunk_context(item: Mapping[str, Any], *, context_type: str = "code_example") -> dict[str, Any]:
    return {
        "chunk_id": str(item["chunk_id"]),
        "context_type": context_type,
        "source_path": str(item["source_path"]),
        "source_sha256": str(item["source_sha256"]),
        "source_tier": str(item.get("source_tier", "knowledge_base")),
        "source_family": str(item.get("source_family", "knowledge_base")),
        "kind": str(item.get("kind", "document")),
        "title": str(item.get("title", Path(str(item["source_path"])).stem)),
        "quality": item.get("quality"),
        "property_families": list(item.get("property_families", [])),
        "text": str(item.get("text", "")),
    }


class HybridTamarinRetriever:
    @property
    def channel_weights(self):
        return ((getattr(self, "_deployment", None) or {}).get("retrieval_defaults", {}).get("channel_weights") or CHANNEL_WEIGHTS)
    """Fuses seven retrieval channels and returns governed advisory context."""

    @property
    def default_graph_enabled(self) -> bool:
        release = getattr(self, "_deployment", None) or {}
        return release.get("retrieval_defaults", {}).get("graph_enabled", True)

    def __init__(self, repository_root: Path, obligation: ObligationAwareRetriever) -> None:
        self.root = repository_root.resolve()
        from .deployment import load_release
        self._deployment = load_release(self.root)
        self.data_root = self._deployment["paths"].get("data_root", self.root) if self._deployment else self.root
        self.obligation = obligation
        self.active = self.data_root / "knowledge_base" / "active"
        self.templates = self.data_root / "knowledge_base" / "security_property_templates"
        self.vector_path = self.data_root / "knowledge_base" / "hybrid_retrieval" / "semantic_vectors.sqlite3"
        configured_neural_root = os.environ.get("SYLPH_TR_VECTOR_STORE_ROOT")
        if self._deployment is not None:
            configured_neural_root = str(self._deployment["paths"]["vector_store"])
        self.neural_root = (
            (self.root / Path(configured_neural_root).expanduser()).resolve()
            if configured_neural_root else self.root / "knowledge_base" / "vector_store"
        )
        self.governance_root = self.data_root / "knowledge_base" / "governance"
        required = [
            self.active / "tamarin_rag.sqlite3",
            self.active / "model_catalog.sqlite3",
            self.templates / "property_templates.sqlite3",
            self.governance_root / "manifest.json",
            self.governance_root / "documents.jsonl",
            self.governance_root / "model_level.sqlite3",
            self.governance_root / "model_level_manifest.json",
            self.governance_root / "cross_protocol_graph.sqlite3",
            self.governance_root / "cross_protocol_graph_manifest.json",
        ]
        missing = [str(path) for path in required if not path.is_file()]
        if missing:
            raise FileNotFoundError("hybrid RAG indexes are missing: " + ", ".join(missing))
        # Channel ablations apply to resource loading as well as scoring. In
        # particular BM25-only must run without FAISS, an encoder, or vectors.
        self.vector: SemanticVectorIndex | None = None
        self.neural: NeuralVectorStore | None = None
        self._initialize_resource_lifecycle()
        self.governance = KnowledgeGovernanceIndex(self.governance_root)
        self.model_level = ModelLevelIndex(self.data_root)
        self.graph = CrossProtocolGraphRag(
            self.governance_root / "cross_protocol_graph.sqlite3",
            self.governance_root / "cross_protocol_graph_manifest.json",
            self.active / "tamarin_rag.sqlite3",
            self.governance,
        )
        self._context_packager = None
        with sqlite3.connect(self.active / "tamarin_rag.sqlite3") as connection:
            self.structural_chunk_count = int(connection.execute("SELECT COUNT(*) FROM chunks").fetchone()[0])
            self.structural_source_count = int(connection.execute("SELECT COUNT(DISTINCT source_path) FROM chunks").fetchone()[0])
        with sqlite3.connect(self.active / "model_catalog.sqlite3") as connection:
            self.model_count = int(connection.execute("SELECT COUNT(*) FROM models").fetchone()[0])
        with sqlite3.connect(self.templates / "property_templates.sqlite3") as connection:
            self.property_template_count = int(connection.execute("SELECT COUNT(*) FROM templates").fetchone()[0])
        self.corpus_hash = _sha256(
            "\0".join(
                [
                    obligation.corpus_hash,
                    # Include optional persisted artifacts without opening
                    # disabled engines. A missing artifact is explicit and
                    # will fail closed if its channel is requested later.
                    *(hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else "missing"
                      for path in (self.vector_path, self.neural_root / "manifest.json")),
                    self.governance.corpus_hash,
                    json.dumps(self.channel_weights, sort_keys=True),
                    *(hashlib.sha256(path.read_bytes()).hexdigest() for path in required[:3]),
                ]
            )
        )

    def _paper_references(self, query=None, *, enabled=True, token_budget=6000, max_hits=5):
        from .paper_reference_runtime import paper_index_for_host
        if not enabled:
            return {"enabled": False, "reason": "channel_disabled", "hits": []}
        if query is None and not hasattr(self, "_paper_reference_index"):
            # Stats must not cold-load or hash the complete paper source tree.
            # Presence is configuration evidence, not retrieval readiness.
            from .paper_reference_runtime import CONFIG
            root = getattr(self, "root", None)
            configured = bool(root and Path(os.environ.get("SYLPH_TR_PAPER_RAG_CONFIG") or root / CONFIG).is_file())
            return {"configured": configured, "enabled": configured and os.environ.get("SYLPH_TR_PAPER_RAG_ENABLED", "1") == "1",
                    "loaded": False, "retrieval_readiness_attested": False,
                    "actual_model_delivery_attested": False, "authority": "explanation_only"}
        index = paper_index_for_host(self)
        if index is None:
            return {"enabled": False, "reason": "not_configured_or_disabled", "hits": []}
        if query is None:
            return {"enabled": True, "collection_sha256": index.identity,
                    "loaded": True, "documents": len(index.documents), "authority": "explanation_only",
                    "retrieval_mode": index.mode, "neural_configured": bool(index.neural_config),
                    "neural_loaded": index._neural is not None, "actual_model_delivery_attested": False,
                    "context_unit": index.context_unit,
                    "mechanism_anchors": len(index.mechanisms.mechanisms) if index.mechanisms else None,
                    "mechanism_semantic_completeness": "unverified"}
        return index.diagnostic(query, token_budget=token_budget, max_hits=max_hits)

    def _vector_index(self) -> SemanticVectorIndex:
        if self.vector is None:
            with self._resource_lock:
                if self.vector is None:
                    if not self.vector_path.is_file():
                        raise FileNotFoundError(f"semantic_vector channel index is missing: {self.vector_path}")
                    self.vector = SemanticVectorIndex(self.vector_path)
        return self.vector

    def _neural_index(self) -> NeuralVectorStore:
        if self.neural is None:
            with self._resource_lock:
                if self.neural is None:
                    required = [self.neural_root / name for name in ("vectors.faiss", "metadata.sqlite3", "manifest.json")]
                    missing = [str(path) for path in required if not path.is_file()]
                    if missing:
                        raise FileNotFoundError("neural_vector channel indexes are missing: " + ", ".join(missing))
                    from .neural_vector import require_neural_dependencies
                    require_neural_dependencies()
                    release = getattr(self, "_deployment", None)
                    cache = (release["paths"]["model_cache"] if release else
                        Path(os.environ["SYLPH_TR_VECTOR_MODEL_CACHE"]) if os.environ.get("SYLPH_TR_VECTOR_MODEL_CACHE") else None)
                    if release:
                        from .deployment import validation_identity
                        receipt = release.get("offline_validation", {})
                        if (receipt.get("passed") is not True or receipt.get("validator_sha256") != validation_identity()
                                or receipt.get("vector_manifest_sha256") != _file_sha256(self.neural_root / "manifest.json")):
                            _validate_local_neural_store(self.data_root, self.neural_root, model_cache=cache)
                    else:
                        _validate_local_neural_store(self.root, self.neural_root)
                    self.neural = NeuralVectorStore(
                        self.neural_root,
                        model_cache=cache,
                    )
        return self.neural

    @classmethod
    def from_repository(cls, repository_root: Path) -> "HybridTamarinRetriever":
        from .deployment import load_release
        release = load_release(repository_root)
        data = release["paths"].get("data_root", repository_root) if release else repository_root
        obligation = (ObligationAwareRetriever.from_repository(repository_root) if data == repository_root else
                      ObligationAwareRetriever.from_repository(repository_root, data_root=data))
        return cls(repository_root, obligation)

    def _initialize_resource_lifecycle(self):
        self._resource_lock = threading.RLock()
        self._resource_condition = threading.Condition(self._resource_lock)
        self._active_operations = 0
        self._closed = False

    @contextmanager
    def _live_resources(self):
        with self._resource_condition:
            if self._closed:
                raise RuntimeError("hybrid retriever is closed")
            self._active_operations += 1
        try:
            yield
        finally:
            with self._resource_condition:
                self._active_operations -= 1
                self._resource_condition.notify_all()

    @_live_operation
    def stats(self) -> dict[str, Any]:
        base = self.obligation.stats()
        semantic_manifest = self._vector_index().manifest if self.vector_path.is_file() else {}
        neural_manifest_path = self.neural_root / "manifest.json"
        neural_manifest = (json.loads(neural_manifest_path.read_text(encoding="utf-8"))
                           if neural_manifest_path.is_file() else {})
        neural_available = all((self.neural_root / name).is_file()
                               for name in ("manifest.json", "vectors.faiss", "metadata.sqlite3"))
        return {
            **base,
            "schema_version": "3.0",
            "retriever": "hybrid-tamarin-rag-v3-model-first",
            "corpus_hash": self.corpus_hash,
            "hybrid": True,
            "paper_references": self._paper_references(),
            "chunk_count": self.structural_chunk_count,
            "source_count": self.structural_source_count,
            "model_count": self.model_count,
            "fusion": {"method": "weighted_reciprocal_rank_fusion", "rrf_k": RRF_K, "weights": self.channel_weights},
            "channels": {
                "model_first": {
                    "engine": "governed model FTS plus structural/semantic reranking",
                    "models": self.model_level.manifest["model_count"],
                    "model_chunk_links": self.model_level.manifest["model_chunk_link_count"],
                },
                "property_template_bm25": {"engine": "SQLite FTS5/BM25", "verified_only": True},
                "semantic_vector": {
                    "engine": "dense cosine", "encoder": ENCODER_NAME,
                    "available": bool(semantic_manifest),
                    "dimensions": semantic_manifest.get("dimensions"),
                    "documents": semantic_manifest.get("document_count"),
                },
                "neural_vector": {
                    "available": neural_available,
                    "loaded": self.neural is not None,
                    "engine": neural_manifest.get("engine"),
                    "model": neural_manifest.get("embedding_model"),
                    "dimensions": neural_manifest.get("dimensions"),
                    "documents": neural_manifest.get("document_count"),
                    "vectors": neural_manifest.get("vector_count", neural_manifest.get("document_count")),
                    "encoding_contract": neural_manifest.get("encoding_contract"),
                    "encoding_audit": neural_manifest.get("encoding_audit"),
                    "document_types": neural_manifest.get("document_types"),
                    "normalized_l2": neural_manifest.get("normalized_l2"),
                },
                "structural_chunk_bm25": {"engine": "SQLite FTS5/BM25", "chunks": self.structural_chunk_count},
                "model_catalog_bm25": {"engine": "SQLite FTS5/BM25", "models": self.model_count, "trusted_only": True},
                "obligation_bm25": {"engine": "in-memory BM25", "chunks": base["chunk_count"]},
            },
            "graphrag": self.graph.stats(),
            "governance": {
                "schema_version": self.governance.manifest["schema_version"],
                "corpus_hash": self.governance.corpus_hash,
                "document_count": self.governance.manifest["document_count"],
                "generation_document_count": self.governance.manifest["generation_document_count"],
                "benchmark_generation_leakage_count": self.governance.manifest["benchmark_generation_leakage_count"],
                "duplicate_cluster_counts": self.governance.manifest["duplicate_cluster_counts"],
                "policy": "fail_closed_source_level_generation_authority",
            },
            "property_template_count": self.property_template_count,
            "default_policy": "verified templates and trusted T1/T2 model sources only",
        }

    def _model_chunks(self, model_hits: Sequence[Mapping[str, Any]], query: str) -> list[dict[str, Any]]:
        wanted: dict[str, str] = {}
        for hit in model_hits[:12]:
            model = hit["metadata"] if "metadata" in hit else hit
            for chunk_id in model.get("retrieval", {}).get("chunk_ids", []):
                wanted[str(chunk_id)] = str(model["model_id"])
        if not wanted:
            return []
        placeholders = ",".join("?" for _ in wanted)
        with sqlite3.connect(self.active / "tamarin_rag.sqlite3") as connection:
            connection.row_factory = sqlite3.Row
            rows = connection.execute(
                f"SELECT metadata_json FROM chunks WHERE chunk_id IN ({placeholders})",
                tuple(wanted),
            ).fetchall()
        query_tokens = set(_tokens(query))
        per_model: dict[str, tuple[float, dict[str, Any]]] = {}
        kind_bonus = {"generation_pair": 8.0, "complete_model": 6.0, "lemma": 5.0, "rule": 4.0}
        for row in rows:
            item = json.loads(row["metadata_json"])
            model_id = wanted[item["chunk_id"]]
            overlap = len(query_tokens.intersection(_tokens(
                f"{item['title']} {' '.join(item.get('property_labels', []))} {item['text']}"
            )))
            score = float(overlap) + kind_bonus.get(item.get("kind", ""), 0.0)
            current = per_model.get(model_id)
            if current is None or score > current[0]:
                per_model[model_id] = (score, item)
        return [_chunk_context(item) for _, item in sorted(per_model.values(), key=lambda pair: -pair[0])]

    @_live_operation
    def retrieve(
        self,
        *,
        query: str,
        template_policy: str | None = None,
        context_selection: str | None = None,
        include_selection_trace: bool = False,
        obligation_ids: Sequence[str],
        categories: Sequence[str] | None = None,
        property_families: Sequence[str] = (),
        top_k_per_obligation: int = 3,
        max_total_hits: int = 12,
        graph_enabled: bool | None = None,
        graph_rerank: bool = True,
        graph_ablation: str = "none",
        removed_relation_types: Iterable[str] = (),
        model_first_enabled: bool = True,
        source_diversity: bool = True,
        max_chunks_per_model: int = 2,
        context_token_budget: int = 6_000,
        channel_mode: str = "hybrid",
        paper_references_enabled: bool = True,
    ) -> dict[str, Any]:
        if not isinstance(query, str) or not query.strip() or len(query) > 16384:
            raise ValueError("query must be nonempty and at most 16384 characters")
        if type(paper_references_enabled) is not bool:
            raise ValueError("paper_references_enabled must be a boolean")
        from .deployment import assert_release_unchanged
        assert_release_unchanged(getattr(self, "root", Path.cwd()), getattr(self, "_deployment", None))
        if graph_enabled is None:
            graph_enabled = self.default_graph_enabled
        template_policy = template_policy or ((getattr(self, "_deployment", None) or {}).get("retrieval_defaults", {}).get("template_policy", "legacy_guardrail"))
        if template_policy not in {"legacy_guardrail", "independent_hypotheses", "raw_only"}:
            raise ValueError("unknown template policy")
        from .context_selection import POLICIES
        context_selection = context_selection or ((getattr(self, "_deployment", None) or {}).get("retrieval_defaults", {}).get("context_selection", "legacy"))
        if context_selection not in POLICIES or type(include_selection_trace) is not bool:
            raise ValueError("unknown context selection policy or trace flag")
        channel_sets = {
            "hybrid": set(CHANNEL_WEIGHTS),
            "bm25_only": {
                "property_template_bm25", "structural_chunk_bm25",
                "model_catalog_bm25", "obligation_bm25",
            },
            "vector_only": {"semantic_vector", "neural_vector"},
            "chunk_only": set(CHANNEL_WEIGHTS) - {"model_first"},
        }
        if channel_mode not in channel_sets:
            raise ValueError("channel_mode must be hybrid, bm25_only, vector_only, or chunk_only")
        enabled_channels = set(channel_sets[channel_mode])
        if not model_first_enabled:
            enabled_channels.discard("model_first")
        for channel in enabled_channels:
            reciprocal_rank_contribution(rank=1, weight=self.channel_weights[channel], rrf_k=RRF_K)
        vector = self._vector_index() if "semantic_vector" in enabled_channels else None
        neural = self._neural_index() if "neural_vector" in enabled_channels else None
        vector_templates = vector.search(
            query, document_types=["property_template"], top_k=10
        ) if vector is not None else []
        vector_templates = [
            item for item in vector_templates
            if self.governance.govern_hit(_template_context(item["metadata"])) is not None
        ]
        if property_families:
            wanted_families = {item.upper() for item in property_families}
            vector_templates = [
                hit for hit in vector_templates
                if hit["metadata"]["family"].upper() in wanted_families
            ]
        vector_models = vector.search(query, document_types=["model"], top_k=18) if vector is not None else []
        vector_models = [
            item for item in vector_models
            if self.governance.govern_hit({
                "chunk_id": f"model:{item['metadata']['model_id']}",
                "source_path": item["metadata"]["source_path"],
            }) is not None
        ]
        vector_hits = [*vector_templates, *vector_models]
        template_lexical = retrieve_property_templates(
            self.templates / "property_templates.sqlite3", query,
            families=property_families, verified_only=True, top_k=6,
        ) if "property_template_bm25" in enabled_channels else []
        template_lexical = [
            item for item in template_lexical
            if self.governance.govern_hit(_template_context(item)) is not None
        ]
        template_seed_scores: dict[str, float] = {}
        template_seed_data: dict[str, Mapping[str, Any]] = {}
        for rank, item in enumerate(template_lexical, 1):
            template_id = str(item["template_id"])
            template_seed_data[template_id] = item
            template_seed_scores[template_id] = template_seed_scores.get(template_id, 0.0) + (
                reciprocal_rank_contribution(rank=rank, weight=self.channel_weights["property_template_bm25"], rrf_k=RRF_K)
            )
        for rank, item in enumerate(vector_templates, 1):
            template = item["metadata"]
            template_id = str(template["template_id"])
            template_seed_data[template_id] = template
            template_seed_scores[template_id] = template_seed_scores.get(template_id, 0.0) + (
                reciprocal_rank_contribution(rank=rank, weight=self.channel_weights["semantic_vector"], rrf_k=RRF_K)
            )
        expansion_ids = sorted(template_seed_scores, key=lambda key: (-template_seed_scores[key], key))[:2]
        expansion = " ".join(" ".join([template_seed_data[key]["name_en"],
            template_seed_data[key]["property_type"], *template_seed_data[key]["retrieval_tags"]]) for key in expansion_ids)
        expanded_query = f"{query}\n{expansion}".strip()
        hypotheses = [(key, f"{query}\n" + " ".join([template_seed_data[key]["name_en"],
                       template_seed_data[key]["property_type"], *template_seed_data[key]["retrieval_tags"]])) for key in expansion_ids]

        model_first = self.model_level.retrieve(
            query,
            top_models=max(12, max_total_hits),
            max_total_hits=max(12, max_total_hits),
            max_chunks_per_model=max_chunks_per_model,
            context_token_budget=context_token_budget,
            source_diversity=source_diversity,
            model_level_enabled=model_first_enabled,
        ) if "model_first" in enabled_channels else {"enabled": False, "hits": [], "model_candidates": [], "context_tokens": 0}

        neural_templates = neural.search(
            query, document_types=["property_template"],
            property_families=property_families, trusted_only=True, top_k=6,
        ) if neural is not None else []
        neural_models = neural.search(
            query, document_types=["model"],
            property_families=property_families, capabilities=["generation"],
            trusted_only=True, top_k=18,
        ) if neural is not None else []
        neural_chunks = neural.search(
            query, document_types=["chunk"],
            property_families=property_families, capabilities=["generation"],
            trusted_only=True, top_k=18,
        ) if neural is not None else []

        structural = retrieve_chunks(
            self.active / "tamarin_rag.sqlite3", query,
            capability="generation", property_families=property_families, top_k=12,
        ) if "structural_chunk_bm25" in enabled_channels else []
        catalog = retrieve_models(
            self.active / "model_catalog.sqlite3", query,
            capabilities=["generation"], property_families=property_families,
            trusted_only=True, top_k=12,
        ) if "model_catalog_bm25" in enabled_channels else []
        obligation = self.obligation.retrieve(
            query=query, obligation_ids=obligation_ids,
            categories=categories, top_k_per_obligation=top_k_per_obligation,
            max_total_hits=max_total_hits,
        ) if "obligation_bm25" in enabled_channels else {"hits": [], "routed": []}

        def merge_variants(original, supplementary, identity):
            # Each engine contributes once per candidate, independent of how
            # many template hypotheses happen to retrieve it.
            merged = {}
            for variant, rows in enumerate((original, supplementary)):
                for rank, row in enumerate(rows, 1):
                    key = str(row[identity])
                    if key not in merged or (rank, variant) < merged[key][:2]:
                        merged[key] = (rank, variant, row)
            return [row for _rank, _variant, row in sorted(merged.values(), key=lambda x: (x[0], x[1], str(x[2][identity])))]

        supplementary_queries = ([expanded_query] if template_policy == "legacy_guardrail" else
                                 [text for _, text in hypotheses] if template_policy == "independent_hypotheses" else [])
        structural_variants, catalog_variants = [], []
        for supplementary_query in supplementary_queries if expansion else []:
            if "structural_chunk_bm25" in enabled_channels:
                supplementary = retrieve_chunks(self.active / "tamarin_rag.sqlite3", supplementary_query,
                    capability="generation", property_families=property_families, top_k=12)
                structural_variants.append(supplementary)
            if "model_catalog_bm25" in enabled_channels:
                supplementary = retrieve_models(self.active / "model_catalog.sqlite3", supplementary_query,
                    capabilities=["generation"], property_families=property_families, trusted_only=True, top_k=12)
                catalog_variants.append(supplementary)
        # Rank variants independently and fuse once per underlying engine.
        # Do not repeatedly merge already-renumbered lists across hypotheses.
        def merge_all(original, variants, identity):
            best = {}
            for variant, rows in enumerate([original, *variants]):
                for rank, row in enumerate(rows, 1):
                    key = str(row[identity])
                    if key not in best or (rank, variant) < best[key][:2]:
                        best[key] = (rank, variant, row)
            return [x[2] for x in sorted(best.values(), key=lambda x: (x[0], x[1], str(x[2][identity])))]
        if structural_variants:
            structural = merge_all(structural, structural_variants, "chunk_id")
        if catalog_variants:
            catalog = merge_all(catalog, catalog_variants, "model_id")

        candidates: dict[str, dict[str, Any]] = {}
        governance_rejections: Counter[str] = Counter()

        def add(channel: str, rank: int, key: str, hit: dict[str, Any]) -> None:
            if channel not in enabled_channels:
                return
            governed = self.governance.govern_hit(hit)
            if governed is None:
                governance_rejections[channel] += 1
                return
            candidate = candidates.setdefault(key, {"hit": governed, "channels": {}})
            previous = candidate["channels"].get(channel)
            # Model expansion and direct chunk retrieval share the same
            # channel. Keep its best rank once; repeated appearances are not
            # independent evidence and must not inflate RRF.
            if previous is None or rank < previous["rank"]:
                contribution = reciprocal_rank_contribution(rank=rank, weight=self.channel_weights[channel], rrf_k=RRF_K)
                candidate["channels"][channel] = {"rank": rank, "contribution": round(contribution, 8)}
            if len(governed.get("text", "")) > len(candidate["hit"].get("text", "")):
                candidate["hit"] = governed

        for rank, hit in enumerate(model_first["hits"], 1):
            add("model_first", rank, f"chunk:{hit['chunk_id']}", hit)

        for rank, item in enumerate(template_lexical, 1):
            add("property_template_bm25", rank, f"template:{item['template_id']}", _template_context(item))
        for rank, item in enumerate(vector_templates, 1):
            hit = _template_context(item["metadata"])
            key = item["doc_id"]
            add("semantic_vector", rank, key, hit)
        for rank, item in enumerate(neural_templates, 1):
            hit = _template_context(item["metadata"])
            hit["vector_score"] = item["vector_score"]
            add("neural_vector", rank, item["doc_id"], hit)
        for rank, item in enumerate(structural, 1):
            hit = _chunk_context(item)
            add("structural_chunk_bm25", rank, f"chunk:{hit['chunk_id']}", hit)
        for rank, item in enumerate(catalog, 1):
            hit = {
                "chunk_id": f"model:{item['model_id']}", "context_type": "model_metadata",
                "source_path": item["source_path"], "source_sha256": item["source_sha256"],
                "source_tier": item["retrieval"]["tier"], "kind": "model_metadata",
                "title": item["theory_name"], "text": json.dumps({
                    "properties": item["security_properties"], "threat_model": item["threat_model"],
                    "cryptography": item["cryptography"], "protocol": item["protocol"],
                    "actions": item["dependencies"]["action_facts"],
                }, ensure_ascii=False),
            }
            add("model_catalog_bm25", rank, f"source:{item['source_path']}", hit)
        vector_code = self._model_chunks(vector_models, query) if vector_models else []
        for rank, hit in enumerate(vector_code, 1):
            add("semantic_vector", rank, f"chunk:{hit['chunk_id']}", hit)
        neural_model_code = self._model_chunks(neural_models, query) if neural_models else []
        for rank, hit in enumerate(neural_model_code, 1):
            add("neural_vector", rank, f"chunk:{hit['chunk_id']}", hit)
        for rank, item in enumerate(neural_chunks, 1):
            hit = _chunk_context(item["metadata"])
            hit["vector_score"] = item["vector_score"]
            if "matched_window" in item:
                hit["matched_window"] = item["matched_window"]
            add("neural_vector", rank, f"chunk:{hit['chunk_id']}", hit)
        for rank, item in enumerate(obligation["hits"], 1):
            hit = dict(item)
            hit["context_type"] = "obligation_reference"
            add("obligation_bm25", rank, f"obligation:{item['chunk_id']}", hit)

        ranked: list[dict[str, Any]] = []
        for candidate in candidates.values():
            hit = dict(candidate["hit"])
            hit["score"] = round(sum(row["contribution"] for row in candidate["channels"].values()), 8)
            hit["fusion"] = {"method": "weighted_rrf", "channels": candidate["channels"]}
            ranked.append(hit)
        ranked.sort(key=lambda hit: (-hit["score"], hit["chunk_id"]))
        fusion_trace = [{"chunk_id": h.get("chunk_id"),
            "document_id": h.get("governance", {}).get("document_id"), "score": h.get("score"),
            "channels": h.get("fusion", {}).get("channels", {})} for h in ranked] if include_selection_trace else []
        if expansion_ids and template_policy == "legacy_guardrail":
            for hit in ranked:
                if hit.get("template_id") == expansion_ids[0]:
                    hit["selection_role"] = "property_routing_guardrail"
        # Graph expansion/reranking is part of candidate generation. Only the
        # resulting pool may be subjected to the final context policy; doing
        # this before expansion lets graph replacements bypass every limit.
        graph_expansion = self.graph.expand(
            query=query,
            obligation_ids=obligation_ids,
            hits=ranked,
            graph_rerank=graph_rerank,
            enabled=graph_enabled,
            graph_ablation=graph_ablation,
            removed_relation_types=removed_relation_types,
            **({"pin_seeds": False} if template_policy != "legacy_guardrail" else {}),
        )
        ranked = graph_expansion["hits"]
        guardrail_id = expansion_ids[0] if expansion_ids and template_policy == "legacy_guardrail" else None
        guardrail = next((row for row in ranked if row.get("template_id") == guardrail_id), None) if guardrail_id else None
        if guardrail is not None:
            # Property routing has its own sparse/concept evidence. Keep that
            # guardrail visible without rewriting fusion scores or using it to
            # control the original-query model/neural candidate channels.
            guardrail = {**guardrail, "selection_role": "property_routing_guardrail"}
            ranked = [guardrail, *[row for row in ranked if row.get("template_id") != guardrail_id]]
        limit = max(0, min(int(max_total_hits), 30))
        token_budget = max(0, int(context_token_budget))
        model_chunk_cap = max(0, int(max_chunks_per_model))
        selected: list[dict[str, Any]] = []
        selected_fingerprints: set[str] = set()
        selected_content_hashes: set[str] = set()
        selected_ids: set[str] = set()
        selected_chunks_per_model: Counter[str] = Counter()
        selected_per_source: Counter[str] = Counter()
        selected_tokens = 0
        context_rejections: Counter[str] = Counter()
        selection_decisions = []

        def reject_context(hit, reason):
            context_rejections[reason] += 1
            if include_selection_trace:
                selection_decisions.append({"chunk_id": hit.get("chunk_id"),
                    "document_id": hit.get("governance", {}).get("document_id"),
                    "decision": "rejected", "reason": reason})

        def select(hit: dict[str, Any]) -> bool:
            nonlocal selected_tokens
            if len(selected) >= limit:
                reject_context(hit, "hit_limit")
                return False
            governed = self.governance.govern_hit(hit)
            if governed is None:
                reject_context(hit, "source_governance")
                return False
            hit = governed
            chunk_id = str(hit.get("chunk_id", ""))
            content_hash = _sha256(" ".join(str(hit.get("text", "")).split()))
            fingerprint = str(
                hit.get("normalized_sha256")
                or (hit.get("governance", {}).get("semantic_fingerprint") if hit.get("context_type") == "property_template" else "")
                or _sha256(str(hit.get("text", "")))
            )
            if (chunk_id in selected_ids or content_hash in selected_content_hashes
                    or fingerprint and fingerprint in selected_fingerprints):
                reject_context(hit, "semantic_duplicate")
                return False
            is_template = hit.get("context_type") == "property_template"
            document_id = str(hit.get("governance", {}).get("document_id") or "")
            model_id = str(hit.get("model_id") or document_id.removeprefix("model:"))
            if not is_template and model_id and selected_chunks_per_model[model_id] >= model_chunk_cap:
                reject_context(hit, "model_chunk_cap")
                return False
            source = str(hit.get("governance", {}).get("source_repository") or "")
            if source_diversity and not is_template and source and selected_per_source[source] >= 3:
                reject_context(hit, "source_diversity")
                return False
            if hit.get("context_type") == "code_example" and getattr(self, "root", None):
                from .context_packages import ContextPackager
                if self._context_packager is None:
                    release = getattr(self, "_deployment", None) or {}
                    self._context_packager = ContextPackager(self.root, self.corpus_hash,
                        data_root=getattr(self, "data_root", self.root),
                        recovered_manifest=release.get("paths", {}).get("recovered_manifest"))
                hit = self._context_packager.package(hit, token_budget=token_budget - selected_tokens)
                if not hit["context_package"]["eligible"]:
                    reject_context(hit, "whole_unit_budget_or_source")
                    return False
            estimated_tokens = max(1, len(_tokens(hit.get("text", ""))))
            if selected_tokens + estimated_tokens > token_budget:
                reject_context(hit, "token_budget")
                return False
            selected.append({**hit, "estimated_tokens": estimated_tokens})
            if include_selection_trace:
                selection_decisions.append({"chunk_id": chunk_id,
                    "document_id": hit.get("governance", {}).get("document_id"),
                    "decision": "selected", "reason": "legacy", "marginal_tokens": estimated_tokens})
            selected_tokens += estimated_tokens
            selected_ids.add(chunk_id)
            selected_content_hashes.add(content_hash)
            if model_id and not is_template:
                selected_chunks_per_model[model_id] += 1
            if source and not is_template:
                selected_per_source[source] += 1
            if fingerprint:
                selected_fingerprints.add(fingerprint)
            return True

        for context_type in (("property_template", "code_example") if template_policy == "legacy_guardrail" and context_selection == "legacy" else ()):
            # An oversized leading hit need not hide a smaller usable one.
            for match in ranked:
                if match.get("context_type") == context_type and select(match):
                    break
        for hit in (ranked if context_selection == "legacy" else ()):
            if hit.get("chunk_id") not in selected_ids:
                select(hit)
            if len(selected) >= limit:
                break
        if context_selection != "legacy":
            from .context_packages import ContextPackager
            from .context_selection import select_complete_context
            if self._context_packager is None:
                release = getattr(self, "_deployment", None) or {}
                self._context_packager = ContextPackager(self.root, self.corpus_hash,
                    data_root=getattr(self, "data_root", self.root),
                    recovered_manifest=release.get("paths", {}).get("recovered_manifest"))
            selected, selected_tokens, context_rejections, selection_decisions = select_complete_context(
                ranked, policy=context_selection, governance=self.governance, packager=self._context_packager,
                token_budget=token_budget, limit=limit, model_chunk_cap=model_chunk_cap,
                source_diversity=source_diversity)
        # Graph traces and hashes describe the context actually returned, not
        # graph candidates rejected by the final resource/source policy.
        graph = dict(graph_expansion["graph"])
        selected_paths = [dict(path) for hit in selected for path in hit.get("graph_paths", [])
                          if isinstance(path, Mapping)]
        graph.update({
            "selected_paths": selected_paths,
            "selected_documents": list(dict.fromkeys(str(path["selected_document"])
                                                      for path in selected_paths)),
            "candidate_expansion_count": graph.get("expansion_count", 0),
            "expansion_count": sum(bool(hit.get("graph_only_expansion")) for hit in selected),
            "selection_scope": "final_context_after_policy",
            "safe_fallback": not bool(selected_paths),
            "context_hash": canonical_sha256([{
                "chunk_id": hit.get("chunk_id"), "source_sha256": hit.get("source_sha256"),
                "graph_contribution": hit.get("graph_rerank_contribution"),
                "path_hashes": [path.get("path_content_sha256") for path in hit.get("graph_paths", [])],
                **({"context_package_sha256": hit["context_package"]["package_sha256"]} if "context_package" in hit else {}),
            } for hit in selected]),
        })
        paper_references = self._paper_references(query,
            enabled=paper_references_enabled and channel_mode in {"hybrid", "bm25_only", "chunk_only"},
            token_budget=max(0, token_budget - selected_tokens), max_hits=max(0, limit - len(selected)))
        return {
            "schema_version": "6.0", "retriever": "hybrid-tamarin-rag-v3-model-first",
            "corpus_hash": self.corpus_hash, "query_sha256": _sha256(query),
            "obligation_ids": list(dict.fromkeys(obligation_ids)),
            "category_filter": sorted(set(categories or ())),
            "property_family_filter": sorted(set(property_families)),
            "query_expansion": expansion,
            "query_policy": {"version": "raw-plus-sparse-hypotheses/2.0", "primary_query_sha256": _sha256(query),
                "expansion_template_ids": expansion_ids, "expanded_query_sha256": _sha256(expanded_query),
                "template_policy": template_policy,
                "hypotheses": [{"template_id": key, "query_sha256": _sha256(text)} for key, text in hypotheses],
                "property_routing_guardrail": guardrail_id,
                "expanded_channels": [c for c in ("structural_chunk_bm25", "model_catalog_bm25") if expansion and c in enabled_channels],
                "fusion_unit": "unique candidate per engine; variants are not independent votes"},
            "fusion": {"method": "weighted_reciprocal_rank_fusion", "rrf_k": RRF_K},
            "channel_mode": channel_mode,
            "enabled_channels": sorted(enabled_channels),
            "channels": {
                "model_first": len(model_first["hits"]),
                "property_template_bm25": len(template_lexical),
                "semantic_vector": len(vector_hits),
                "neural_vector": len(neural_templates) + len(neural_models) + len(neural_chunks),
                "structural_chunk_bm25": len(structural),
                "model_catalog_bm25": len(catalog),
                "obligation_bm25": len(obligation["hits"]),
            },
            "governance": {
                "corpus_hash": self.governance.corpus_hash,
                "fail_closed": True,
                "rejected_by_channel": dict(sorted(governance_rejections.items())),
                "semantic_cluster_diversity": True,
                "context_rejections": dict(sorted(context_rejections.items())),
            },
            "model_first": model_first,
            "context_policy": {
                "selection": context_selection,
                "dependency_completeness_scope": "catalog closure only; not target semantics or proof",
                "source_diversity": source_diversity,
                "max_chunks_per_model": max_chunks_per_model,
                "context_token_budget": context_token_budget,
                "estimated_context_tokens": selected_tokens,
                "estimated_paper_reference_tokens": paper_references.get("estimated_tokens", 0),
                "estimated_total_context_tokens": selected_tokens + paper_references.get("estimated_tokens", 0),
                "token_estimation": "sum of lexical Latin-word/CJK-bigram counts over returned hit.text; not provider tokenizer tokens",
                "max_total_hits": max_total_hits,
                "effective_max_total_hits": limit,
                "max_chunks_per_source_repository": 3 if source_diversity else None,
            },
            "routed": obligation["routed"],
            "graph": graph,
            "graph_version": graph.get("graph_version"),
            "graph_query": graph.get("graph_query"),
            "selected_graph_paths": graph.get("selected_paths", []),
            "selected_graph_documents": graph.get("selected_documents", []),
            "graph_context_hash": graph.get("context_hash"),
            "graph_hash": graph["graph_hash"],
            "knowledge_graph_hash": graph["graph_hash"],
            **({"selection_trace": {
                "scope": "source-governed diagnostic candidates; no target applicability qualification",
                "fused_candidates": fusion_trace,
                "context_candidates": [{"chunk_id": h.get("chunk_id"),
                    "document_id": h.get("governance", {}).get("document_id"),
                    "score": h.get("score"), "channels": h.get("fusion", {}).get("channels", {})} for h in ranked],
                "decisions": selection_decisions,
                "returned_document_ids": list(dict.fromkeys(h.get("governance", {}).get("document_id") for h in selected)),
                "target_applicability": "not_attested_full_corpus_diagnostic_only",
            }} if include_selection_trace else {}),
            "hits": selected,
            "paper_references": paper_references,
        }

    def close(self) -> None:
        with self._resource_condition:
            self._closed = True
            while self._active_operations:
                self._resource_condition.wait()
            if self.neural is not None:
                self.neural.close()
            if hasattr(self, "_paper_reference_index"):
                self._paper_reference_index.close()

    def __enter__(self) -> "HybridTamarinRetriever":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


__all__ = ["HybridTamarinRetriever"]
