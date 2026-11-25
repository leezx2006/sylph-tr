"""Fixed-input offline paper retrieval comparison; no model-provider calls."""
import argparse
import json
import math
from pathlib import Path
import statistics
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.rag.paper_reference_runtime import PaperReferenceIndex
from sylph_tr.rag.paper_collection import digest, json_bytes


def evaluate(config, cases_path, output):
    output.mkdir(parents=True, exist_ok=False)
    case_bytes = cases_path.read_bytes()
    cases = json.loads(case_bytes)["cases"]
    (output / "frozen-cases.json").write_bytes(case_bytes)
    rows, summaries = [], {}
    for mode in ("bm25_only", "neural_only", "hybrid"):
        start = time.perf_counter()
        index = PaperReferenceIndex(ROOT, config_path=config)
        initialized = time.perf_counter()-start
        times = []
        try:
            for i, case in enumerate(cases):
                tick = time.perf_counter()
                row = {"mode": mode, **case, "status": "executed"}
                try:
                    result = index.diagnostic(case["query"], mode=mode, top_k=5,
                        max_chars=12000, token_budget=6000, max_hits=5)
                    pre = [h["id"] for h in result["ranking"]["hits"]]
                    post = [h["document_id"] for h in result["hits"]]
                    target = case.get("expected_source")
                    source_rank = next((i+1 for i, key in enumerate(pre)
                        if any(o["source_id"] == target for o in index.documents[key]["origins"])), None) if target else None
                    packed = any(o["source_id"] == target for key in post for o in index.documents[key]["origins"]) if target else None
                    row.update(candidate_ids=pre, context_ids=post, expected_source_rank=source_rank,
                        context_contains_expected_source=packed, estimated_tokens=result["estimated_tokens"],
                        context_characters=result["characters_used"], omissions=result["omissions"],
                        applicability="unverified explanatory references; no adoption qualification",
                        citation_entailment="not_judged", dependency_completeness="unestablished")
                    (output / f"{mode}-{i:02}.json").write_bytes(json_bytes(result))
                except Exception as error:
                    row.update(status="failed", error=f"{type(error).__name__}: {error}")
                row["elapsed_seconds"] = time.perf_counter()-tick
                times.append(row["elapsed_seconds"])
                rows.append(row)
                print(json.dumps({k:v for k,v in row.items() if k not in {"query","candidate_ids","context_ids","omissions"}}, ensure_ascii=False), flush=True)
        finally:
            index.close()
        current = [r for r in rows if r["mode"] == mode]
        labelled = [r for r in current if r.get("expected_source")]
        summaries[mode] = {"executed": sum(r["status"]=="executed" for r in current),
            "failed": sum(r["status"]=="failed" for r in current), "denominator": len(current),
            "source_labelled_denominator": len(labelled),
            "source_at_5": sum(r.get("expected_source_rank") is not None for r in labelled),
            "source_mrr_at_5": sum(1/r["expected_source_rank"] for r in labelled if r.get("expected_source_rank"))/len(labelled) if labelled else None,
            "context_source_at_5": sum(r.get("context_contains_expected_source") is True for r in labelled),
            "cold_index_initialization_seconds": initialized,
            "first_query_including_lazy_neural_seconds": times[0],
            "query_latency_seconds": {"p50":statistics.median(times), "p95_sample":sorted(times)[math.ceil(.95*len(times))-1],
                "p99_sample":sorted(times)[math.ceil(.99*len(times))-1], "sample_count":len(times)},
            "mean_context_characters": statistics.mean(r.get("context_characters",0) for r in current),
            "condition_conflict_rate": None, "condition_unknown": "all new references unreviewed; no compatibility conclusion",
            "qualified_mechanism_adoptions": 0}
    report = {"config_sha256": digest(config.read_bytes()), "cases_sha256": digest(case_bytes),
        "scope": "same licensed diagnostic corpus; source-name development labels plus unlabelled counterfactual probes; not blind",
        "budgets": {"top_k":5,"max_chars":12000,"estimated_tokens":6000,"candidates_per_channel":40},
        "summaries":summaries,"rows":rows,"model_provider_calls":0,"actual_model_adoption":"not_measured",
        "security_benefit":"not_measured","production_capacity_conclusion":False,
        "citation_relevance":"source identity only; not mechanism relevance or entailment"}
    (output / "report.json").write_bytes(json_bytes(report))
    return report


if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config",required=True,type=Path)
    p.add_argument("--cases",required=True,type=Path)
    p.add_argument("--output",required=True,type=Path)
    a=p.parse_args()
    result=evaluate(a.config.resolve(),a.cases.resolve(),a.output.resolve())
    print(json.dumps(result["summaries"],ensure_ascii=False,indent=2))
