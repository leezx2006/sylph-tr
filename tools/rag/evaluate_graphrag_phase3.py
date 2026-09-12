#!/usr/bin/env python3
"""Run the five-way Phase-3 GraphRAG retrieval ablation."""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))

from sylph_tr.rag import HybridTamarinRetriever  # noqa: E402


BENCHMARK = ROOT / "benchmarks/retrieval/graphrag-semantic-dev-v1.json"
OUTPUT = ROOT / "artifacts/graphrag-benchmark-phase3.json"


def canonical_hash(value: object) -> str:
    return hashlib.sha256(json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")).hexdigest()


def document_ids(retriever: HybridTamarinRetriever, hits: Sequence[Mapping[str, Any]]) -> list[str]:
    result = []
    for hit in hits:
        document = retriever.governance.document_for_hit(hit)
        if document and document["document_id"] not in result:
            result.append(str(document["document_id"]))
    return result


def ndcg(ranked: Sequence[str], expected: set[str], k: int = 5) -> float:
    dcg = sum((1.0 / math.log2(index + 2)) for index, value in enumerate(ranked[:k]) if value in expected)
    ideal = sum(1.0 / math.log2(index + 2) for index in range(min(len(expected), k)))
    return dcg / ideal if ideal else 0.0


def aggregate(rows: Sequence[Mapping[str, Any]], name: str) -> dict[str, Any]:
    count = len(rows)
    def mean(key: str) -> float:
        return round(sum(float(row[key]) for row in rows) / count, 6) if count else 0.0
    return {
        "method": name, "query_count": count,
        "recall_at_1": mean("recall_at_1"), "recall_at_3": mean("recall_at_3"),
        "recall_at_5": mean("recall_at_5"), "MRR": mean("MRR"),
        "ndcg_at_5": mean("ndcg_at_5"), "useful_path_rate": mean("useful_path"),
        "irrelevant_path_rate": mean("irrelevant_path_rate"),
        "rerank_change_rate": mean("rerank_changed"),
        "selected_context_change_rate": mean("context_changed"),
        "source_diversity": mean("source_diversity"),
        "unauthorized_leakage_rate": mean("unauthorized_leakage"),
        "accepted_rate": None,
        "accepted_rate_status": "not_measured_in_retrieval_ablation",
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--limit", type=int)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    args = parser.parse_args()
    benchmark = json.loads(BENCHMARK.read_text(encoding="utf-8"))
    cases = benchmark["queries"][: args.limit or None]
    methods = {
        "A_hybrid_no_graph": [], "B_graph_expansion_only": [],
        "C_hybrid_graph": [], "D_hybrid_graph_shuffled_edges": [],
        "E_hybrid_graph_key_relation_removed": [],
    }
    traces = []
    with HybridTamarinRetriever.from_repository(ROOT) as retriever:
        for position, case in enumerate(cases, 1):
            base = retriever.retrieve(
                query=case["query"], obligation_ids=["O_syn", "O_pres_snd"],
                max_total_hits=8, graph_enabled=False,
            )
            base_hits = [dict(row) for row in base["hits"]]
            variants = {
                "A_hybrid_no_graph": base,
                "B_graph_expansion_only": retriever.graph.expand(
                    query=case["query"], obligation_ids=["O_syn", "O_pres_snd"],
                    hits=base_hits[:2], graph_rerank=True,
                ),
                "C_hybrid_graph": retriever.graph.expand(
                    query=case["query"], obligation_ids=["O_syn", "O_pres_snd"],
                    hits=base_hits, graph_rerank=True,
                ),
                "D_hybrid_graph_shuffled_edges": retriever.graph.expand(
                    query=case["query"], obligation_ids=["O_syn", "O_pres_snd"],
                    hits=base_hits, graph_rerank=True, graph_ablation="shuffle",
                ),
                "E_hybrid_graph_key_relation_removed": retriever.graph.expand(
                    query=case["query"], obligation_ids=["O_syn", "O_pres_snd"],
                    hits=base_hits, graph_rerank=True,
                    removed_relation_types=[case["key_relation_type"]],
                ),
            }
            expected, forbidden = set(case["expected_document_ids"]), set(case["forbidden_document_ids"])
            base_ids = document_ids(retriever, base_hits)[:5]
            case_trace = {"query_id": case["query_id"], "expected": sorted(expected),
                          "key_relation_type": case["key_relation_type"], "methods": {}}
            for name, result in variants.items():
                hits = [row for row in result.get("hits", []) if isinstance(row, Mapping)]
                if name == "B_graph_expansion_only":
                    graph_hits = [row for row in hits if row.get("graph_only_expansion")]
                    hits = graph_hits or hits
                ranked = document_ids(retriever, hits)[:5]
                graph = result.get("graph", {}) if isinstance(result.get("graph"), Mapping) else {}
                paths = [row for row in graph.get("selected_paths", []) if isinstance(row, Mapping)]
                relevant_path_count = sum(str(path.get("selected_document")) in expected for path in paths)
                first = next((index + 1 for index, value in enumerate(ranked) if value in expected), None)
                repositories = {
                    str((retriever.governance.by_id.get(value) or {}).get("source_repository"))
                    for value in ranked if retriever.governance.by_id.get(value)
                }
                row = {
                    "query_id": case["query_id"],
                    "recall_at_1": len(expected & set(ranked[:1])) / len(expected),
                    "recall_at_3": len(expected & set(ranked[:3])) / len(expected),
                    "recall_at_5": len(expected & set(ranked[:5])) / len(expected),
                    "MRR": 1.0 / first if first else 0.0,
                    "ndcg_at_5": ndcg(ranked, expected),
                    "useful_path": float(relevant_path_count > 0),
                    "irrelevant_path_rate": (
                        (len(paths) - relevant_path_count) / len(paths) if paths else 0.0
                    ),
                    "rerank_changed": float(ranked != base_ids),
                    "context_changed": float(set(ranked) != set(base_ids)),
                    "source_diversity": len(repositories) / max(1, len(ranked)),
                    "unauthorized_leakage": float(bool(set(ranked) & forbidden)),
                }
                methods[name].append(row)
                case_trace["methods"][name] = {
                    "ranked_document_ids": ranked,
                    "selected_path_hashes": [path.get("path_content_sha256") for path in paths],
                    "selected_path_relations": [path.get("relations", []) for path in paths],
                    "graph_context_hash": graph.get("context_hash"),
                    "safe_fallback": graph.get("safe_fallback"),
                    "metrics": row,
                }
            traces.append(case_trace)
            print(f"{position}/{len(cases)} {case['query_id']}", flush=True)
    metrics = {name: aggregate(rows, name) for name, rows in methods.items()}
    c, d = metrics["C_hybrid_graph"], metrics["D_hybrid_graph_shuffled_edges"]
    payload = {
        "schema_version": "1.0", "benchmark_id": benchmark["benchmark_id"],
        "benchmark_sha256": benchmark["content_sha256"],
        "executed_at": datetime.now(timezone.utc).isoformat(),
        "query_count": len(cases), "cross_protocol_query_count": sum(row["cross_protocol_required"] for row in cases),
        "methods": metrics, "traces": traces,
        "counterfactuals": {
            "graph_changes_candidates_or_ranking": c["rerank_change_rate"] > 0,
            "graph_changes_selected_context": c["selected_context_change_rate"] > 0,
            "shuffled_edges_degrade_mrr": d["MRR"] < c["MRR"],
            "shuffled_edges_degrade_ndcg": d["ndcg_at_5"] < c["ndcg_at_5"],
            "unauthorized_leakage_zero": all(row["unauthorized_leakage_rate"] == 0 for row in metrics.values()),
        },
        "accepted_rate": {
            "value": None, "status": "requires_separate_real_llm_tamarin_pilot",
            "not_inferred_from_retrieval_metrics": True,
        },
    }
    payload["content_sha256"] = canonical_hash(payload)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"output": str(args.output), "metrics": metrics,
                      "counterfactuals": payload["counterfactuals"],
                      "content_sha256": payload["content_sha256"]}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
