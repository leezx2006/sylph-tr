"""Actual final-context retrieval ablation; development evidence, never blind or generation accuracy."""
import argparse
from datetime import datetime, timezone
import importlib.util
import inspect
import json
import os
from pathlib import Path
import statistics
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.hybrid import HybridTamarinRetriever


def load_before(directory):
    """Isolate the two saved components, retaining the same data/runtime."""
    loaded = {}
    for name in ("cross_protocol_graph", "hybrid"):
        spec = importlib.util.spec_from_file_location("sylph_tr.rag._before_" + name,
            directory / "src/sylph_tr/rag" / (name + ".py"))
        module = importlib.util.module_from_spec(spec)
        sys.modules[spec.name] = module
        spec.loader.exec_module(module)
        loaded[name] = module
    loaded["hybrid"].CrossProtocolGraphRag = loaded["cross_protocol_graph"].CrossProtocolGraphRag
    return loaded["hybrid"].HybridTamarinRetriever


def evaluate_case(retriever, case, mode, template_policy=None, context_selection=None):
    supports_trace = "include_selection_trace" in inspect.signature(retriever.retrieve).parameters
    result = retriever.retrieve(query=case["query"], obligation_ids=["O_syn", "O_pres_snd"],
        max_total_hits=8, graph_enabled=mode == "hybrid",
        channel_mode="bm25_only" if mode == "bm25_only" else "hybrid",
        **({"template_policy": template_policy} if template_policy else {}),
        **({"context_selection": context_selection} if context_selection else {}),
        **({"include_selection_trace": True} if supports_trace else {}))
    ids = list(dict.fromkeys(hit.get("governance", {}).get("document_id") for hit in result["hits"]
                              if hit.get("governance", {}).get("document_id")))
    expected = set(case["expected_document_ids"])
    rank = next((i + 1 for i, identifier in enumerate(ids[:5]) if identifier in expected), None)
    trace = result.get("selection_trace", {})
    candidate_ids = list(dict.fromkeys(h.get("document_id") for h in trace.get("context_candidates", trace.get("fused_candidates", [])) if h.get("document_id")))
    return {"query_id": case["query_id"], "status": "retrieved", "ranked_document_ids": ids,
        "candidate_ranked_document_ids": candidate_ids,
        "candidate_recall_at_5": len(expected & set(candidate_ids[:5])) / len(expected) if supports_trace else None,
        "candidate_pool_recall": len(expected & set(candidate_ids)) / len(expected) if supports_trace else None,
        "selection_trace": trace,
        "recall_at_5": len(expected & set(ids[:5])) / len(expected), "mrr_at_5": 1 / rank if rank else 0,
        "forbidden_document_hits": list(set(ids) & set(case.get("forbidden_document_ids", []))),
        "context_tokens_estimated": result["context_policy"]["estimated_context_tokens"],
        "context_sha256": canonical_sha256(result["hits"]),
        "packages": [{"root": hit.get("chunk_id"), "status": hit["context_package"]["status"],
                      "omitted_units": len(hit["context_package"].get("omitted_chunk_ids", [])),
                      "fragment_or_mixed_units": len(hit["context_package"].get("fragment_or_mixed_unit_ids", [])),
                      "catalog_dependency_complete": hit["context_package"].get("catalog_dependency_complete"),
                      "shared_units": len(hit["context_package"].get("shared_unit_references", [])),
                      "mechanism_adoption_eligible": hit["context_package"].get("mechanism_adoption_eligible"),
                      "unresolved_symbols": hit["context_package"].get("unresolved_symbols", [])}
                     for hit in result["hits"] if "context_package" in hit]}


def summarize_rows(rows):
    attempted = [row for row in rows if row["status"] != "not_run"]
    measured = [row["seconds"] for row in attempted if isinstance(row.get("seconds"), (float, int))]
    return {"query_count": len(rows), "metric_denominator": len(attempted),
        "not_run": len(rows) - len(attempted),
        "recall_at_5": statistics.mean(row.get("recall_at_5", 0) for row in attempted) if attempted else None,
        "mrr_at_5": statistics.mean(row.get("mrr_at_5", 0) for row in attempted) if attempted else None,
        "median_seconds": statistics.median(measured) if measured else None,
        "latency_denominator": len(measured),
        "forbidden_hits": sum(len(row.get("forbidden_document_hits", [])) for row in attempted),
        "retrieval_failures": sum(row["status"] != "retrieved" for row in attempted), "rows": rows}


def evaluate(retriever, cases, modes, template_policy=None, checkpoint=None, context_selection=None):
    all_rows = {mode: [{"query_id": case["query_id"], "status": "not_run"} for case in cases] for mode in modes}
    results = {mode: summarize_rows(rows) for mode, rows in all_rows.items()}
    if checkpoint:
        checkpoint(results)
    for mode in modes:
        rows = all_rows[mode]
        for index, case in enumerate(cases):
            started = time.perf_counter()
            cancellation = None
            rows[index] = {"query_id": case["query_id"], "status": "in_flight_outcome_unknown"}
            results[mode] = summarize_rows(rows)
            if checkpoint:
                checkpoint(results)
            try:
                row = evaluate_case(retriever, case, mode, template_policy,
                    **({"context_selection": context_selection} if context_selection else {}))
            except BaseException as exc:
                if not isinstance(exc, Exception):
                    cancellation = exc
                row = {"query_id": case["query_id"], "status": "cancelled" if cancellation else "retrieval_failed", "error_type": type(exc).__name__,
                       "error": str(exc)[:1000], "ranked_document_ids": [], "recall_at_5": 0, "mrr_at_5": 0,
                       "forbidden_document_hits": [], "context_tokens_estimated": 0, "packages": []}
            rows[index] = {**row, "seconds": round(time.perf_counter() - started, 4)}
            results[mode] = summarize_rows(rows)
            if checkpoint:
                checkpoint(results)
            if cancellation is not None:
                raise cancellation
            print(f"{mode} {case['query_id']} {index + 1}/{len(cases)}", flush=True)
    return results


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", type=Path, required=True)
    parser.add_argument("--model-cache", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--before-sources", type=Path)
    parser.add_argument("--release", type=Path)
    parser.add_argument("--template-policy", choices=("legacy_guardrail", "independent_hypotheses", "raw_only"))
    parser.add_argument("--context-selection", choices=("legacy", "complete_ranked", "complete_cost"))
    parser.add_argument("--limit", type=int)
    parser.add_argument("--modes", nargs="+", choices=("bm25_only", "hybrid_no_graph", "hybrid"), default=["hybrid_no_graph", "hybrid"])
    args = parser.parse_args()
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["SYLPH_TR_RAG_RELEASE"] = str(args.release.resolve()) if args.release else ""
    os.environ["SYLPH_TR_VECTOR_STORE_ROOT"] = str(args.store.resolve())
    os.environ["SYLPH_TR_VECTOR_MODEL_CACHE"] = str(args.model_cache.resolve())
    path = ROOT / "benchmarks/retrieval/graphrag-semantic-dev-v1.json"
    benchmark = json.loads(path.read_text(encoding="utf-8"))
    cases = benchmark["queries"][:args.limit]
    cls = load_before(args.before_sources.resolve()) if args.before_sources else HybridTamarinRetriever
    with cls.from_repository(ROOT) as retriever:
        report = {"schema_version": "sylph-tr.rag-upgrade-evaluation/1.0", "executed_at": datetime.now(timezone.utc).isoformat(),
                  "release_sha256": (getattr(retriever, "_deployment", None) or {}).get("release_sha256"),
                  "retrieval_defaults": (getattr(retriever, "_deployment", None) or {}).get("retrieval_defaults"),
                  "scope": "existing development set; final returned contexts; no LLM/prover and no blind generalization claim",
                  "benchmark_sha256": canonical_sha256(benchmark), "store_manifest_sha256": canonical_sha256(
                      json.loads((args.store / "manifest.json").read_text(encoding="utf-8"))),
                  "before_components": bool(args.before_sources), "template_policy": args.template_policy,
                  "context_selection": args.context_selection,
                  "generation_metrics": {"status": "not_run", "semantic_fidelity": None, "verified_goals": None}}
        def checkpoint(conditions):
            report["conditions"] = conditions
            report["evaluation_status"] = ("cancelled" if any(r["status"] == "cancelled" for v in conditions.values() for r in v["rows"])
                else "running" if any(v["not_run"] for v in conditions.values()) else "completed")
            args.output.parent.mkdir(parents=True, exist_ok=True)
            pending = args.output.with_suffix(".next.json")
            pending.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            pending.replace(args.output)
        evaluate(retriever, cases, args.modes, args.template_policy, checkpoint=checkpoint, context_selection=args.context_selection)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({key: {k: v for k, v in value.items() if k != "rows"} for key, value in report["conditions"].items()}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
