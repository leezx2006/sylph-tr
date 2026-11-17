"""Production hybrid retrieval across templates, models, vectors, and code chunks."""

from __future__ import annotations

from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import sqlite3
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


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _template_context(item: Mapping[str, Any]) -> dict[str, Any]:
    text = "\n".join(
        [
            f"PROPERTY TEMPLATE {item['template_id']}: {item['name_en']} / {item['name_zh']}",
            "Verification scope: the fixed fixture pair alone; this does not prove the target protocol or any generated candidate.",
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
        "verification_scope": "fixed_template_fixture_pair_only",
        "text": text[:6_000],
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
        "text": str(item.get("text", ""))[:6_000],
    }


class HybridTamarinRetriever:
    """Fuses six real retrieval channels and returns generation-ready context."""

    def __init__(self, repository_root: Path, obligation: ObligationAwareRetriever,
                 *, channel_mode: str = "hybrid") -> None:
        if channel_mode not in {"hybrid", "bm25_only"}:
            raise ValueError("hybrid retriever initialization mode must be hybrid or bm25_only")
        self._configured_channel_mode = channel_mode
        self.root = repository_root.resolve()
        self.obligation = obligation
        self.active = self.root / "knowledge_base" / "active"
        self.templates = self.root / "knowledge_base" / "security_property_templates"
        self.vector_path = self.root / "knowledge_base" / "hybrid_retrieval" / "semantic_vectors.sqlite3"
        self.neural_root = self.root / "knowledge_base" / "vector_store"
        self.governance_root = self.root / "knowledge_base" / "governance"
        required = [
            self.active / "tamarin_rag.sqlite3",
            self.active / "model_catalog.sqlite3",
            self.templates / "property_templates.sqlite3",
            self.governance_root / "manifest.json",
            self.governance_root / "documents.jsonl",
        ]
        if channel_mode == "hybrid":
            required.extend([
                self.vector_path,
                self.neural_root / "vectors.faiss",
                self.neural_root / "metadata.sqlite3",
                self.neural_root / "manifest.json",
                self.governance_root / "model_level.sqlite3",
                self.governance_root / "model_level_manifest.json",
                self.governance_root / "cross_protocol_graph.sqlite3",
                self.governance_root / "cross_protocol_graph_manifest.json",
            ])
        missing = [str(path) for path in required if not path.is_file()]
        if missing:
            raise FileNotFoundError("hybrid RAG indexes are missing: " + ", ".join(missing))
        self.vector = SemanticVectorIndex(self.vector_path) if channel_mode == "hybrid" else None
        self.governance = KnowledgeGovernanceIndex(self.governance_root)
        self.model_level = ModelLevelIndex(self.root) if channel_mode == "hybrid" else None
        self.neural = NeuralVectorStore(
            self.neural_root,
            model_cache=Path(os.environ["SYLPH_TR_VECTOR_MODEL_CACHE"])
            if os.environ.get("SYLPH_TR_VECTOR_MODEL_CACHE")
            else None,
        ) if channel_mode == "hybrid" else None
        self.graph = CrossProtocolGraphRag(
            self.governance_root / "cross_protocol_graph.sqlite3",
            self.governance_root / "cross_protocol_graph_manifest.json",
            self.active / "tamarin_rag.sqlite3",
            self.governance,
        ) if channel_mode == "hybrid" else None
        with sqlite3.connect(self.active / "tamarin_rag.sqlite3") as connection:
            self.structural_chunk_count = int(connection.execute("SELECT COUNT(*) FROM chunks").fetchone()[0])
            self.structural_source_count = int(connection.execute("SELECT COUNT(DISTINCT source_path) FROM chunks").fetchone()[0])
        with sqlite3.connect(self.active / "model_catalog.sqlite3") as connection:
            self.model_count = int(connection.execute("SELECT COUNT(*) FROM models").fetchone()[0])
        with sqlite3.connect(self.templates / "property_templates.sqlite3") as connection:
            self.property_template_count = int(connection.execute("SELECT COUNT(*) FROM templates").fetchone()[0])
        lexical_hashes = [hashlib.sha256(path.read_bytes()).hexdigest() for path in required[:3]]
        if self.vector is not None and self.neural is not None:
            corpus_parts = [obligation.corpus_hash, self.vector.manifest["source_sha256"],
                str(self.vector.manifest["encoder"]), str(self.vector.manifest["dimensions"]),
                _sha256(json.dumps(self.neural.manifest, sort_keys=True)),
                self.governance.corpus_hash, json.dumps(CHANNEL_WEIGHTS, sort_keys=True),
                *lexical_hashes]
        else:
            corpus_parts = [obligation.corpus_hash, self.governance.corpus_hash,
                            json.dumps(CHANNEL_WEIGHTS, sort_keys=True), channel_mode,
                            *lexical_hashes]
        self.corpus_hash = _sha256("\0".join(corpus_parts))

    @classmethod
    def from_repository(cls, repository_root: Path, *, channel_mode: str = "hybrid") -> "HybridTamarinRetriever":
        return cls(repository_root, ObligationAwareRetriever.from_repository(repository_root),
                   channel_mode=channel_mode)

    def stats(self) -> dict[str, Any]:
        base = self.obligation.stats()
        enabled_channels = (set(CHANNEL_WEIGHTS) if self._configured_channel_mode == "hybrid"
                            else {"property_template_bm25", "structural_chunk_bm25",
                                  "model_catalog_bm25", "obligation_bm25"})
        return {
            **base,
            "schema_version": "3.0",
            "retriever": "hybrid-tamarin-rag-v3-model-first",
            "corpus_hash": self.corpus_hash,
            "hybrid": self._configured_channel_mode == "hybrid",
            "channel_mode": self._configured_channel_mode,
            "enabled_channels": sorted(enabled_channels),
            "chunk_count": self.structural_chunk_count,
            "source_count": self.structural_source_count,
            "model_count": self.model_count,
            "fusion": {"method": "weighted_reciprocal_rank_fusion", "rrf_k": RRF_K,
                       "weights": {key: weight for key, weight in CHANNEL_WEIGHTS.items()
                                   if key in enabled_channels}},
            "channels": {
                "model_first": {
                    "engine": "governed model FTS plus structural/semantic reranking",
                    "models": self.model_level.manifest["model_count"] if self.model_level else 0,
                    "model_chunk_links": self.model_level.manifest["model_chunk_link_count"] if self.model_level else 0,
                },
                "property_template_bm25": {"engine": "SQLite FTS5/BM25", "verified_only": True},
                "semantic_vector": {
                    "engine": "dense cosine", "encoder": ENCODER_NAME,
                    "dimensions": self.vector.manifest["dimensions"] if self.vector else 0,
                    "documents": self.vector.manifest["document_count"] if self.vector else 0,
                },
                "neural_vector": {
                    "engine": self.neural.manifest["engine"] if self.neural else "disabled",
                    "model": self.neural.manifest["embedding_model"] if self.neural else None,
                    "dimensions": self.neural.manifest["dimensions"] if self.neural else 0,
                    "documents": self.neural.manifest["document_count"] if self.neural else 0,
                    "document_types": self.neural.manifest["document_types"] if self.neural else {},
                    "normalized_l2": self.neural.manifest["normalized_l2"] if self.neural else None,
                },
                "structural_chunk_bm25": {"engine": "SQLite FTS5/BM25", "chunks": self.structural_chunk_count},
                "model_catalog_bm25": {"engine": "SQLite FTS5/BM25", "models": self.model_count, "trusted_only": True},
                "obligation_bm25": {"engine": "in-memory BM25", "chunks": base["chunk_count"]},
            },
            "graphrag": self.graph.stats() if self.graph else {"enabled": False},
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

    def retrieve(
        self,
        *,
        query: str,
        obligation_ids: Sequence[str],
        categories: Sequence[str] | None = None,
        property_families: Sequence[str] = (),
        top_k_per_obligation: int = 3,
        max_total_hits: int = 12,
        graph_enabled: bool = True,
        graph_rerank: bool = True,
        graph_ablation: str = "none",
        removed_relation_types: Iterable[str] = (),
        model_first_enabled: bool = True,
        source_diversity: bool = True,
        max_chunks_per_model: int = 2,
        context_token_budget: int = 6_000,
        channel_mode: str = "hybrid",
    ) -> dict[str, Any]:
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
        if getattr(self, "_configured_channel_mode", "hybrid") == "bm25_only" and channel_mode != "bm25_only":
            raise ValueError("retriever initialized for bm25_only mode cannot enable unavailable channels")
        enabled_channels = channel_sets[channel_mode]
        bound_templates = {
            item["template_id"]: {key: value for key, value in item.items() if key != "retrieval_score"}
            for item in retrieve_property_templates(
                self.templates / "property_templates.sqlite3", "", verified_only=True, top_k=20,
            )
        }
        bound_template_ids = set(bound_templates)
        vector_templates = (self.vector.search(
            query, document_types=["property_template"], top_k=10
        ) if "semantic_vector" in enabled_channels else [])
        vector_templates = [
            item for item in vector_templates
            if item["metadata"] == bound_templates.get(item["metadata"].get("template_id"))
            and self.governance.govern_hit(_template_context(item["metadata"])) is not None
        ]
        if property_families:
            wanted_families = {item.upper() for item in property_families}
            vector_templates = [
                hit for hit in vector_templates
                if hit["metadata"]["family"].upper() in wanted_families
            ]
        vector_models = (self.vector.search(query, document_types=["model"], top_k=18)
                         if "semantic_vector" in enabled_channels else [])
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
                reciprocal_rank_contribution(rank=rank, weight=CHANNEL_WEIGHTS["property_template_bm25"], rrf_k=RRF_K)
            )
        for rank, item in enumerate(vector_templates, 1):
            template = item["metadata"]
            template_id = str(template["template_id"])
            template_seed_data[template_id] = template
            template_seed_scores[template_id] = template_seed_scores.get(template_id, 0.0) + (
                reciprocal_rank_contribution(rank=rank, weight=CHANNEL_WEIGHTS["semantic_vector"], rrf_k=RRF_K)
            )
        best_template = None
        if template_seed_scores:
            best_template_id = max(
                template_seed_scores,
                key=lambda template_id: (template_seed_scores[template_id], template_id),
            )
            best_template = template_seed_data[best_template_id]
        expansion = ""
        if best_template:
            expansion = " ".join(
                [best_template["name_en"], best_template["property_type"], *best_template["retrieval_tags"]]
            )
        expanded_query = f"{query}\n{expansion}".strip()

        model_first = self.model_level.retrieve(
            expanded_query,
            top_models=max(12, max_total_hits),
            max_total_hits=max(12, max_total_hits),
            max_chunks_per_model=max_chunks_per_model,
            context_token_budget=context_token_budget,
            source_diversity=source_diversity,
            model_level_enabled=model_first_enabled,
        ) if "model_first" in enabled_channels and model_first_enabled else {"hits": []}

        neural_templates = self.neural.search(
            expanded_query, document_types=["property_template"],
            property_families=property_families, trusted_only=True, top_k=6,
        ) if "neural_vector" in enabled_channels else []
        neural_templates = [
            item for item in neural_templates
            if item["metadata"] == bound_templates.get(item["metadata"].get("template_id"))
        ]
        neural_models = self.neural.search(
            expanded_query, document_types=["model"],
            property_families=property_families, capabilities=["generation"],
            trusted_only=True, top_k=18,
        ) if "neural_vector" in enabled_channels else []
        neural_chunks = self.neural.search(
            expanded_query, document_types=["chunk"],
            property_families=property_families, capabilities=["generation"],
            trusted_only=True, top_k=18,
        ) if "neural_vector" in enabled_channels else []

        structural = retrieve_chunks(
            self.active / "tamarin_rag.sqlite3", expanded_query,
            capability="generation", property_families=property_families, top_k=12,
        ) if "structural_chunk_bm25" in enabled_channels else []
        catalog = retrieve_models(
            self.active / "model_catalog.sqlite3", expanded_query,
            capabilities=["generation"], property_families=property_families,
            trusted_only=True, top_k=12,
        ) if "model_catalog_bm25" in enabled_channels else []
        obligation = self.obligation.retrieve(
            query=expanded_query, obligation_ids=obligation_ids,
            categories=categories, top_k_per_obligation=top_k_per_obligation,
            max_total_hits=max_total_hits,
        ) if "obligation_bm25" in enabled_channels else {"hits": [], "routed": []}

        candidates: dict[str, dict[str, Any]] = {}
        governance_rejections: Counter[str] = Counter()

        def add(channel: str, rank: int, key: str, hit: dict[str, Any]) -> None:
            if channel not in enabled_channels:
                return
            if (hit.get("context_type") == "property_template"
                    and hit.get("template_id") not in bound_template_ids):
                governance_rejections[channel] += 1
                return
            governed = self.governance.govern_hit(hit)
            if governed is None:
                governance_rejections[channel] += 1
                return
            candidate = candidates.setdefault(key, {"hit": governed, "rrf_score": 0.0, "channels": {}})
            contribution = reciprocal_rank_contribution(rank=rank, weight=CHANNEL_WEIGHTS[channel], rrf_k=RRF_K)
            candidate["rrf_score"] += contribution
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
        vector_code = self._model_chunks(vector_models, expanded_query) if vector_models else []
        for rank, hit in enumerate(vector_code, 1):
            add("semantic_vector", rank, f"chunk:{hit['chunk_id']}", hit)
        neural_model_code = self._model_chunks(neural_models, expanded_query) if neural_models else []
        for rank, hit in enumerate(neural_model_code, 1):
            add("neural_vector", rank, f"chunk:{hit['chunk_id']}", hit)
        for rank, item in enumerate(neural_chunks, 1):
            hit = _chunk_context(item["metadata"])
            hit["vector_score"] = item["vector_score"]
            add("neural_vector", rank, f"chunk:{hit['chunk_id']}", hit)
        for rank, item in enumerate(obligation["hits"], 1):
            hit = dict(item)
            hit["context_type"] = "obligation_reference"
            add("obligation_bm25", rank, f"obligation:{item['chunk_id']}", hit)

        ranked: list[dict[str, Any]] = []
        for candidate in candidates.values():
            hit = dict(candidate["hit"])
            hit["score"] = round(candidate["rrf_score"], 8)
            hit["fusion"] = {"method": "weighted_rrf", "channels": candidate["channels"]}
            ranked.append(hit)
        ranked.sort(key=lambda hit: (-hit["score"], hit["chunk_id"]))
        limit = max(2, min(int(max_total_hits), 30))
        selected: list[dict[str, Any]] = []
        selected_fingerprints: set[str] = set()
        selected_chunks_per_model: Counter[str] = Counter()
        selected_per_source: Counter[str] = Counter()
        selected_tokens = 0
        context_rejections: Counter[str] = Counter()

        def select(hit: dict[str, Any]) -> bool:
            nonlocal selected_tokens
            fingerprint = str(
                hit.get("normalized_sha256")
                or (hit.get("governance", {}).get("semantic_fingerprint") if hit.get("context_type") == "property_template" else "")
                or _sha256(str(hit.get("text", "")))
            )
            if fingerprint and fingerprint in selected_fingerprints:
                context_rejections["semantic_duplicate"] += 1
                return False
            is_template = hit.get("context_type") == "property_template"
            document_id = str(hit.get("governance", {}).get("document_id") or "")
            model_id = str(hit.get("model_id") or document_id.removeprefix("model:"))
            if not is_template and model_id and selected_chunks_per_model[model_id] >= max(1, max_chunks_per_model):
                context_rejections["model_chunk_cap"] += 1
                return False
            source = str(hit.get("governance", {}).get("source_repository") or "")
            if source_diversity and not is_template and source and selected_per_source[source] >= 3:
                context_rejections["source_diversity"] += 1
                return False
            estimated_tokens = max(1, len(_tokens(hit.get("text", ""))))
            if selected_tokens + estimated_tokens > max(128, context_token_budget):
                context_rejections["token_budget"] += 1
                return False
            selected.append(hit)
            selected_tokens += estimated_tokens
            if model_id and not is_template:
                selected_chunks_per_model[model_id] += 1
            if source and not is_template:
                selected_per_source[source] += 1
            if fingerprint:
                selected_fingerprints.add(fingerprint)
            return True

        for context_type in ("property_template", "code_example"):
            match = next((hit for hit in ranked if hit.get("context_type") == context_type), None)
            if match and match not in selected:
                select(match)
        for hit in ranked:
            if hit not in selected:
                select(hit)
            if len(selected) >= limit:
                break
        selected = selected[:limit]
        graph_expansion = self.graph.expand(
            query=query,
            obligation_ids=obligation_ids,
            hits=selected,
            graph_rerank=graph_rerank,
            enabled=graph_enabled and channel_mode != "bm25_only",
            graph_ablation=graph_ablation,
            removed_relation_types=removed_relation_types,
        ) if self.graph is not None else {"hits": selected, "graph": {
            "graph_hash": _sha256(self.corpus_hash + "\0bm25_only_no_graph"),
            "enabled": False, "authority": "graph_not_loaded_for_pure_bm25"}}
        selected = graph_expansion["hits"]
        return {
            "schema_version": "6.0", "retriever": "hybrid-tamarin-rag-v3-model-first",
            "corpus_hash": self.corpus_hash, "query_sha256": _sha256(query),
            "obligation_ids": list(dict.fromkeys(obligation_ids)),
            "category_filter": sorted(set(categories or ())),
            "property_family_filter": sorted(set(property_families)),
            "query_expansion": expansion,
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
                "source_diversity": source_diversity,
                "max_chunks_per_model": max_chunks_per_model,
                "context_token_budget": context_token_budget,
                "estimated_context_tokens": selected_tokens,
            },
            "routed": obligation["routed"],
            "graph": graph_expansion["graph"],
            "graph_version": graph_expansion["graph"].get("graph_version"),
            "graph_query": graph_expansion["graph"].get("graph_query"),
            "selected_graph_paths": graph_expansion["graph"].get("selected_paths", []),
            "selected_graph_documents": graph_expansion["graph"].get("selected_documents", []),
            "graph_context_hash": graph_expansion["graph"].get("context_hash"),
            "graph_hash": graph_expansion["graph"]["graph_hash"],
            "knowledge_graph_hash": graph_expansion["graph"]["graph_hash"],
            "hits": selected,
        }

    def close(self) -> None:
        if self.neural is not None:
            self.neural.close()

    def __enter__(self) -> "HybridTamarinRetriever":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


__all__ = ["HybridTamarinRetriever"]
