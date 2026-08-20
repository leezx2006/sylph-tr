#!/usr/bin/env python3
"""Evaluate BM25/vector/chunk-only/model-first retrieval without generation."""

from __future__ import annotations

from collections import Counter
import argparse
import json
import math
from pathlib import Path
import shutil
import sqlite3
import sys
import tempfile
from typing import Any, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag.governance import KnowledgeGovernanceIndex, canonical_json, sha256_file, sha256_text  # noqa: E402
from sylph_tr.rag.model_catalog import retrieve_models  # noqa: E402
from sylph_tr.rag.model_level import ModelLevelIndex  # noqa: E402
from sylph_tr.rag.paper_aligned import retrieve as retrieve_chunks  # noqa: E402
from sylph_tr.rag.semantic_vector import SemanticVectorIndex  # noqa: E402


def _model_id(governance: KnowledgeGovernanceIndex, hit: Mapping[str, Any]) -> str | None:
    explicit = hit.get("model_id")
    if explicit:
        return str(explicit)
    document = governance.document_for_hit(hit)
    if document and str(document["document_id"]).startswith("model:"):
        return str(document["document_id"])[6:]
    return None


def _dedup(values: Sequence[str]) -> list[str]:
    return list(dict.fromkeys(value for value in values if value))


def _rrf(*rankings: tuple[float, Sequence[str]]) -> list[str]:
    scores: Counter[str] = Counter()
    for weight, ranking in rankings:
        for rank, model_id in enumerate(ranking, 1):
            scores[model_id] += weight / (60 + rank)
    return [model_id for model_id, _ in sorted(scores.items(), key=lambda item: (-item[1], item[0]))]


def _metrics(
    ranked: Sequence[str], evidence: Sequence[Mapping[str, Any]], query: Mapping[str, Any],
    governance: KnowledgeGovernanceIndex,
) -> dict[str, Any]:
    expected = set(query["expected_model_ids"])
    top = list(ranked[:5])
    rank = next((index for index, model_id in enumerate(ranked, 1) if model_id in expected), None)
    expected_evidence = set(query["expected_evidence_ids"])
    forbidden = set(query["forbidden_evidence_ids"])
    evidence_ids = [str(hit.get("chunk_id", "")) for hit in evidence]
    unauthorized = [
        chunk_id for chunk_id, hit in zip(evidence_ids, evidence)
        if chunk_id in forbidden or governance.govern_hit(hit) is None
    ]
    sources = []
    semantic = []
    for model_id in top:
        document = governance.by_id.get(f"model:{model_id}")
        if document:
            sources.append(str(document["source_repository"]))
            semantic.append(str(document["semantic_fingerprint"]))
    duplicate_concentration = max(Counter(semantic).values(), default=0) / max(1, len(semantic))
    return {
        "ranked_model_ids": list(ranked[:20]),
        "evidence_ids": evidence_ids,
        "expected_rank": rank,
        "recall_at_1": float(rank is not None and rank <= 1),
        "recall_at_3": float(rank is not None and rank <= 3),
        "recall_at_5": float(rank is not None and rank <= 5),
        "reciprocal_rank": 0.0 if rank is None else 1.0 / rank,
        "average_precision": 0.0 if rank is None else 1.0 / rank,
        "ndcg_at_5": 0.0 if rank is None or rank > 5 else 1.0 / math.log2(rank + 1),
        "irrelevant_retrieval_rate": sum(model_id not in expected for model_id in top) / max(1, len(top)),
        "unauthorized_leakage": bool(unauthorized),
        "unauthorized_evidence_ids": unauthorized,
        "source_diversity": len(set(sources)) / max(1, len(sources)),
        "duplicate_concentration": duplicate_concentration,
        "context_tokens": sum(max(1, len(str(hit.get("text", "")).split())) for hit in evidence),
        "evidence_recall_at_5": float(bool(expected_evidence.intersection(evidence_ids[:5]))),
    }


def _aggregate(rows: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    names = (
        "recall_at_1", "recall_at_3", "recall_at_5", "reciprocal_rank", "average_precision",
        "ndcg_at_5", "irrelevant_retrieval_rate", "source_diversity", "duplicate_concentration",
        "context_tokens", "evidence_recall_at_5",
    )
    result = {name: round(sum(float(row[name]) for row in rows) / max(1, len(rows)), 6) for name in names}
    result["MRR"] = result.pop("reciprocal_rank")
    result["MAP"] = result.pop("average_precision")
    result["unauthorized_leakage_rate"] = round(
        sum(bool(row["unauthorized_leakage"]) for row in rows) / max(1, len(rows)), 6
    )
    result["query_count"] = len(rows)
    return result


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--benchmark", type=Path, default=ROOT / "benchmarks/retrieval/model-first-dev-v1.json")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    benchmark = json.loads(args.benchmark.read_text(encoding="utf-8"))
    governance = KnowledgeGovernanceIndex(ROOT / "knowledge_base/governance")
    model_level = ModelLevelIndex(ROOT)
    vector = SemanticVectorIndex(ROOT / "knowledge_base/hybrid_retrieval/semantic_vectors.sqlite3")

    evaluations: dict[str, list[dict[str, Any]]] = {
        "A_bm25": [], "B_vector": [], "C_chunk_only_hybrid": [],
        "D_model_first": [], "E_model_first_hybrid": [],
    }
    for query in benchmark["queries"]:
        text = str(query["query"])
        bm25_models = retrieve_models(
            ROOT / "knowledge_base/active/model_catalog.sqlite3", text,
            capabilities=["generation"], trusted_only=True, top_k=50,
        )
        bm25_ids = _dedup([
            model["model_id"] for model in bm25_models
            if governance.govern_hit({"chunk_id": f"model:{model['model_id']}", "source_path": model["source_path"]})
        ])
        vector_models = vector.search(text, document_types=["model"], trusted_only=True, top_k=50)
        vector_ids = _dedup([
            hit["metadata"]["model_id"] for hit in vector_models
            if governance.govern_hit({
                "chunk_id": f"model:{hit['metadata']['model_id']}",
                "source_path": hit["metadata"]["source_path"],
            })
        ])
        chunk_hits = [
            hit for hit in retrieve_chunks(
                ROOT / "knowledge_base/active/tamarin_rag.sqlite3", text,
                capability="generation", top_k=12,
            )
            if governance.govern_hit(hit) is not None
        ]
        chunk_ids = _dedup([model_id for hit in chunk_hits if (model_id := _model_id(governance, hit))])
        legacy_ids = _rrf((1.0, bm25_ids), (1.6, vector_ids), (1.15, chunk_ids))
        first = model_level.retrieve(text, top_models=30, max_total_hits=12)
        first_ids = [row["model_id"] for row in first["model_candidates"]]
        combined_ids = _rrf((2.25, first_ids), (1.0, bm25_ids), (1.8, vector_ids), (1.15, chunk_ids))
        combined_hits: list[dict[str, Any]] = list(first["hits"])
        seen = {str(hit["chunk_id"]) for hit in combined_hits}
        per_model = Counter(str(hit.get("model_id") or _model_id(governance, hit) or "") for hit in combined_hits)
        sources = Counter(str(hit.get("governance", {}).get("source_repository", "")) for hit in combined_hits)
        for hit in chunk_hits:
            governed = governance.govern_hit(hit)
            if governed is None or str(hit["chunk_id"]) in seen:
                continue
            model_id = _model_id(governance, hit) or ""
            source = str(governed["governance"]["source_repository"])
            if per_model[model_id] >= 2 or sources[source] >= 3:
                continue
            combined_hits.append(governed)
            seen.add(str(hit["chunk_id"]))
            per_model[model_id] += 1
            sources[source] += 1
            if len(combined_hits) >= 12:
                break
        method_values = {
            "A_bm25": (bm25_ids, []),
            "B_vector": (vector_ids, []),
            "C_chunk_only_hybrid": (legacy_ids, chunk_hits),
            "D_model_first": (first_ids, first["hits"]),
            "E_model_first_hybrid": (combined_ids, combined_hits),
        }
        for method, (ranking, evidence) in method_values.items():
            evaluations[method].append({"query_id": query["query_id"], **_metrics(ranking, evidence, query, governance)})

    # Counterfactuals use the real index and real unauthorized/variant records.
    broad = "Tamarin authentication secrecy protocol proof model"
    diverse = model_level.retrieve(broad, top_models=12, source_diversity=True)
    concentrated = model_level.retrieve(broad, top_models=12, source_diversity=False)
    capped = model_level.retrieve("Signal Double Ratchet state compromise recovery", top_models=8, max_total_hits=20, max_chunks_per_model=2)
    uncapped = model_level.retrieve("Signal Double Ratchet state compromise recovery", top_models=8, max_total_hits=20, max_chunks_per_model=20)
    unauthorized_id = "model:tm_d776b7b34d4fd728df202471"
    unauthorized_query = model_level.retrieve("FirstTimeUser Error1 parse error", top_models=30, max_total_hits=30)
    attack_id = "model:tm_101265762813d8630482025a"
    fixed_id = "model:tm_10079e02eb2e4e09ad6bb0d3"
    with tempfile.TemporaryDirectory() as directory:
        copied = Path(directory) / "knowledge_base/governance"
        copied.mkdir(parents=True)
        for name in ("manifest.json", "documents.jsonl", "duplicate_clusters.json"):
            shutil.copy2(ROOT / "knowledge_base/governance" / name, copied / name)
        manifest = json.loads((copied / "manifest.json").read_text(encoding="utf-8"))
        manifest["document_count"] += 1
        (copied / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        tamper_rejected = False
        tamper_error = ""
        try:
            KnowledgeGovernanceIndex(copied)
        except ValueError as error:
            tamper_rejected = True
            tamper_error = str(error)

    def concentration(result: Mapping[str, Any]) -> float:
        values = [row["source_repository"] for row in result["model_candidates"]]
        return max(Counter(values).values(), default=0) / max(1, len(values))

    def maximum_chunks(result: Mapping[str, Any]) -> int:
        return max(Counter(str(row.get("model_id")) for row in result["hits"]).values(), default=0)

    counterfactuals = {
        "model_level_disabled_changes_ranking": {
            "passed": any(
                row_c["ranked_model_ids"][:5] != row_e["ranked_model_ids"][:5]
                for row_c, row_e in zip(evaluations["C_chunk_only_hybrid"], evaluations["E_model_first_hybrid"])
            ),
            "changed_query_count": sum(
                row_c["ranked_model_ids"][:5] != row_e["ranked_model_ids"][:5]
                for row_c, row_e in zip(evaluations["C_chunk_only_hybrid"], evaluations["E_model_first_hybrid"])
            ),
        },
        "source_diversity_reduces_concentration": {
            "passed": concentration(diverse) < concentration(concentrated),
            "enabled_max_source_share": concentration(diverse),
            "disabled_max_source_share": concentration(concentrated),
        },
        "chunk_cap_prevents_model_flooding": {
            "passed": maximum_chunks(capped) < maximum_chunks(uncapped),
            "enabled_max_chunks_per_model": maximum_chunks(capped),
            "disabled_max_chunks_per_model": maximum_chunks(uncapped),
        },
        "unauthorized_document_excluded": {
            "passed": all(row["model_id"] != unauthorized_id.removeprefix("model:") for row in unauthorized_query["model_candidates"]),
            "document_id": unauthorized_id,
            "document_generation_authorized": "generation" in governance.by_id[unauthorized_id]["allowed_capabilities"],
        },
        "attack_and_fixed_not_merged": {
            "passed": governance.by_id[attack_id]["semantic_fingerprint"] != governance.by_id[fixed_id]["semantic_fingerprint"],
            "attack_fingerprint": governance.by_id[attack_id]["semantic_fingerprint"],
            "fixed_fingerprint": governance.by_id[fixed_id]["semantic_fingerprint"],
        },
        "manifest_tamper_fail_closed": {"passed": tamper_rejected, "error": tamper_error},
    }
    aggregates = {method: _aggregate(rows) for method, rows in evaluations.items()}
    payload = {
        "schema_version": "1.0",
        "benchmark_id": benchmark["benchmark_id"],
        "benchmark_sha256": sha256_file(args.benchmark),
        "governance_corpus_hash": governance.corpus_hash,
        "model_level_index_sha256": model_level.manifest["index_sha256"],
        "methods": {
            "A_bm25": "model catalog FTS/BM25",
            "B_vector": "persisted semantic vector model retrieval",
            "C_chunk_only_hybrid": "legacy RRF over BM25/vector/direct chunk retrieval, no model-first stage",
            "D_model_first": "governed model candidate retrieval, structural rerank, then chunk selection",
            "E_model_first_hybrid": "model-first plus BM25/vector/chunk weighted RRF",
        },
        "metrics": aggregates,
        "per_query": evaluations,
        "counterfactuals": counterfactuals,
    }
    payload["content_sha256"] = sha256_text(canonical_json(payload))
    destination = args.output or ROOT / "artifacts/retrieval-benchmark-phase2.json"
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(destination), "metrics": aggregates, "counterfactuals": counterfactuals, "content_sha256": payload["content_sha256"]}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
