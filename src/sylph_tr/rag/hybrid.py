"""Production hybrid retrieval across templates, models, vectors, and code chunks."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sqlite3
from typing import Any, Mapping, Sequence

from .model_catalog import retrieve_models
from .neural_vector import NeuralVectorStore
from .paper_aligned import retrieve as retrieve_chunks
from .property_templates import retrieve_property_templates
from .retriever import ObligationAwareRetriever, _tokens
from .semantic_vector import ENCODER_NAME, SemanticVectorIndex


RRF_K = 60
CHANNEL_WEIGHTS = {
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

    def __init__(self, repository_root: Path, obligation: ObligationAwareRetriever) -> None:
        self.root = repository_root.resolve()
        self.obligation = obligation
        self.active = self.root / "knowledge_base" / "active"
        self.templates = self.root / "knowledge_base" / "security_property_templates"
        self.vector_path = self.root / "knowledge_base" / "hybrid_retrieval" / "semantic_vectors.sqlite3"
        self.neural_root = self.root / "knowledge_base" / "vector_store"
        required = [
            self.active / "tamarin_rag.sqlite3",
            self.active / "model_catalog.sqlite3",
            self.templates / "property_templates.sqlite3",
            self.vector_path,
            self.neural_root / "vectors.faiss",
            self.neural_root / "metadata.sqlite3",
            self.neural_root / "manifest.json",
        ]
        missing = [str(path) for path in required if not path.is_file()]
        if missing:
            raise FileNotFoundError("hybrid RAG indexes are missing: " + ", ".join(missing))
        self.vector = SemanticVectorIndex(self.vector_path)
        self.neural = NeuralVectorStore(
            self.neural_root,
            model_cache=Path(os.environ["SYLPH_TR_VECTOR_MODEL_CACHE"])
            if os.environ.get("SYLPH_TR_VECTOR_MODEL_CACHE")
            else None,
        )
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
                    self.vector.manifest["source_sha256"],
                    str(self.vector.manifest["encoder"]),
                    str(self.vector.manifest["dimensions"]),
                    _sha256(json.dumps(self.neural.manifest, sort_keys=True)),
                    json.dumps(CHANNEL_WEIGHTS, sort_keys=True),
                    *(hashlib.sha256(path.read_bytes()).hexdigest() for path in required[:3]),
                ]
            )
        )

    @classmethod
    def from_repository(cls, repository_root: Path) -> "HybridTamarinRetriever":
        return cls(repository_root, ObligationAwareRetriever.from_repository(repository_root))

    def stats(self) -> dict[str, Any]:
        base = self.obligation.stats()
        return {
            **base,
            "schema_version": "3.0",
            "retriever": "hybrid-tamarin-rag-v1",
            "corpus_hash": self.corpus_hash,
            "hybrid": True,
            "chunk_count": self.structural_chunk_count,
            "source_count": self.structural_source_count,
            "model_count": self.model_count,
            "fusion": {"method": "weighted_reciprocal_rank_fusion", "rrf_k": RRF_K, "weights": CHANNEL_WEIGHTS},
            "channels": {
                "property_template_bm25": {"engine": "SQLite FTS5/BM25", "verified_only": True},
                "semantic_vector": {
                    "engine": "dense cosine", "encoder": ENCODER_NAME,
                    "dimensions": self.vector.manifest["dimensions"],
                    "documents": self.vector.manifest["document_count"],
                },
                "neural_vector": {
                    "engine": self.neural.manifest["engine"],
                    "model": self.neural.manifest["embedding_model"],
                    "dimensions": self.neural.manifest["dimensions"],
                    "documents": self.neural.manifest["document_count"],
                    "document_types": self.neural.manifest["document_types"],
                    "normalized_l2": self.neural.manifest["normalized_l2"],
                },
                "structural_chunk_bm25": {"engine": "SQLite FTS5/BM25", "chunks": self.structural_chunk_count},
                "model_catalog_bm25": {"engine": "SQLite FTS5/BM25", "models": self.model_count, "trusted_only": True},
                "obligation_bm25": {"engine": "in-memory BM25", "chunks": base["chunk_count"]},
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
    ) -> dict[str, Any]:
        vector_templates = self.vector.search(
            query, document_types=["property_template"], top_k=10
        )
        if property_families:
            wanted_families = {item.upper() for item in property_families}
            vector_templates = [
                hit for hit in vector_templates
                if hit["metadata"]["family"].upper() in wanted_families
            ]
        vector_models = self.vector.search(query, document_types=["model"], top_k=18)
        vector_hits = [*vector_templates, *vector_models]
        template_lexical = retrieve_property_templates(
            self.templates / "property_templates.sqlite3", query,
            families=property_families, verified_only=True, top_k=6,
        )
        template_seed_scores: dict[str, float] = {}
        template_seed_data: dict[str, Mapping[str, Any]] = {}
        for rank, item in enumerate(template_lexical, 1):
            template_id = str(item["template_id"])
            template_seed_data[template_id] = item
            template_seed_scores[template_id] = template_seed_scores.get(template_id, 0.0) + (
                CHANNEL_WEIGHTS["property_template_bm25"] / (RRF_K + rank)
            )
        for rank, item in enumerate(vector_templates, 1):
            template = item["metadata"]
            template_id = str(template["template_id"])
            template_seed_data[template_id] = template
            template_seed_scores[template_id] = template_seed_scores.get(template_id, 0.0) + (
                CHANNEL_WEIGHTS["semantic_vector"] / (RRF_K + rank)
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

        neural_templates = self.neural.search(
            expanded_query, document_types=["property_template"],
            property_families=property_families, trusted_only=True, top_k=6,
        )
        neural_models = self.neural.search(
            expanded_query, document_types=["model"],
            property_families=property_families, capabilities=["generation"],
            trusted_only=True, top_k=18,
        )
        neural_chunks = self.neural.search(
            expanded_query, document_types=["chunk"],
            property_families=property_families, capabilities=["generation"],
            trusted_only=True, top_k=18,
        )

        structural = retrieve_chunks(
            self.active / "tamarin_rag.sqlite3", expanded_query,
            capability="generation", property_families=property_families, top_k=12,
        )
        catalog = retrieve_models(
            self.active / "model_catalog.sqlite3", expanded_query,
            capabilities=["generation"], property_families=property_families,
            trusted_only=True, top_k=12,
        )
        obligation = self.obligation.retrieve(
            query=expanded_query, obligation_ids=obligation_ids,
            categories=categories, top_k_per_obligation=top_k_per_obligation,
            max_total_hits=max_total_hits,
        )

        candidates: dict[str, dict[str, Any]] = {}

        def add(channel: str, rank: int, key: str, hit: dict[str, Any]) -> None:
            candidate = candidates.setdefault(key, {"hit": hit, "rrf_score": 0.0, "channels": {}})
            contribution = CHANNEL_WEIGHTS[channel] / (RRF_K + rank)
            candidate["rrf_score"] += contribution
            candidate["channels"][channel] = {"rank": rank, "contribution": round(contribution, 8)}
            if len(hit.get("text", "")) > len(candidate["hit"].get("text", "")):
                candidate["hit"] = hit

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
        vector_code = self._model_chunks(vector_models, expanded_query)
        for rank, hit in enumerate(vector_code, 1):
            add("semantic_vector", rank, f"chunk:{hit['chunk_id']}", hit)
        neural_model_code = self._model_chunks(neural_models, expanded_query)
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
        for context_type in ("property_template", "code_example"):
            match = next((hit for hit in ranked if hit.get("context_type") == context_type), None)
            if match and match not in selected:
                selected.append(match)
        for hit in ranked:
            if hit not in selected:
                selected.append(hit)
            if len(selected) >= limit:
                break
        selected = selected[:limit]
        return {
            "schema_version": "3.0", "retriever": "hybrid-tamarin-rag-v1",
            "corpus_hash": self.corpus_hash, "query_sha256": _sha256(query),
            "obligation_ids": list(dict.fromkeys(obligation_ids)),
            "category_filter": sorted(set(categories or ())),
            "property_family_filter": sorted(set(property_families)),
            "query_expansion": expansion,
            "fusion": {"method": "weighted_reciprocal_rank_fusion", "rrf_k": RRF_K},
            "channels": {
                "property_template_bm25": len(template_lexical),
                "semantic_vector": len(vector_hits),
                "neural_vector": len(neural_templates) + len(neural_models) + len(neural_chunks),
                "structural_chunk_bm25": len(structural),
                "model_catalog_bm25": len(catalog),
                "obligation_bm25": len(obligation["hits"]),
            },
            "routed": obligation["routed"], "hits": selected,
        }

    def close(self) -> None:
        self.neural.close()

    def __enter__(self) -> "HybridTamarinRetriever":
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()


__all__ = ["HybridTamarinRetriever"]
