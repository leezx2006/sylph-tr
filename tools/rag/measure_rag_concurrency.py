"""Measure a pinned release locally; no provider/prover or capacity claims."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
import math
import os
import platform
from pathlib import Path
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))


def percentile(values, fraction):
    values = sorted(values)
    return values[max(0, math.ceil(len(values) * fraction) - 1)] if values else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--workers", type=int, nargs="+", default=[1, 2, 4])
    parser.add_argument("--queries", type=int, default=12)
    parser.add_argument("--load-note", default="other machine activity is uncontrolled")
    args = parser.parse_args()
    if not 1 <= args.queries <= 24 or any(w not in (1, 2, 4) for w in args.workers):
        parser.error("use 1..24 frozen development queries and workers 1, 2 or 4")
    os.environ["HF_HUB_OFFLINE"] = "1"
    os.environ["SYLPH_TR_RAG_RELEASE"] = str(args.release.resolve())
    from sylph_tr.hashing import canonical_sha256
    from sylph_tr.rag.deployment import load_release
    from sylph_tr.rag.hybrid import HybridTamarinRetriever
    release = load_release(ROOT)
    benchmark = json.loads((ROOT / "benchmarks/retrieval/graphrag-semantic-dev-v1.json").read_text(encoding="utf-8"))
    cases = benchmark["queries"][:args.queries]
    report = {"schema_version": "sylph-tr.rag-concurrency/1.0",
        "executed_at": datetime.now(timezone.utc).isoformat(), "release_sha256": release["release_sha256"],
        "benchmark_sha256": canonical_sha256(benchmark), "external_model_calls": 0, "proof_calls": 0,
        "runtime": {"platform": platform.platform(), "logical_cpus": os.cpu_count(), "load_note": args.load_note},
        "scope": "local closed-loop development workload; nearest-rank percentiles; no production capacity inference",
        "conditions": [], "failures_in_denominator": True}
    reference = {}
    for workers in args.workers:
        # Fresh resources/cache for every concurrency level; warm up separately.
        started = time.perf_counter()
        with HybridTamarinRetriever.from_repository(ROOT) as retriever:
            retriever.retrieve(query="Tamarin executable trace", obligation_ids=["O_proof"], max_total_hits=2)
            warmup = time.perf_counter() - started
            def query(case):
                start = time.perf_counter()
                row = {"query_id": case["query_id"]}
                try:
                    result = retriever.retrieve(query=case["query"], obligation_ids=["O_syn", "O_pres_snd"],
                        max_total_hits=8, graph_enabled=False)
                    identity = canonical_sha256(result["hits"])
                    row.update(status="retrieved", hits_sha256=identity,
                        matches_serial=reference.get(case["query_id"], identity) == identity)
                except Exception as exc:
                    row.update(status="failed", error_type=type(exc).__name__, error=str(exc)[:500])
                row["seconds"] = time.perf_counter() - start
                return row
            start = time.perf_counter()
            with ThreadPoolExecutor(max_workers=workers) as pool:
                rows = list(pool.map(query, cases))
            elapsed = time.perf_counter() - start
            cache = getattr(getattr(retriever, "neural", None), "_cache", {})
            # The facade delegates to a windowed store in current releases.
            inner = getattr(getattr(retriever, "neural", None), "_windowed", None)
            if inner is not None:
                cache = inner._cache
            cache_bytes = sum(getattr(a, "nbytes", 0) for value in cache.values() for a in value)
            cache_entries = len(cache)
        if workers == 1:
            reference = {r["query_id"]: r["hits_sha256"] for r in rows if r["status"] == "retrieved"}
        values = [row["seconds"] for row in rows]
        report["conditions"].append({"workers": workers, "requests": len(rows), "warmup_seconds": warmup,
            "wall_seconds": elapsed, "throughput_requests_per_second": len(rows) / elapsed,
            "p50_seconds": percentile(values, .5), "p95_seconds": percentile(values, .95),
            "p99_seconds": percentile(values, .99), "failures": sum(r["status"] != "retrieved" for r in rows),
            "different_from_serial": sum(r.get("matches_serial") is False for r in rows),
            "rank_cache_entries": cache_entries, "rank_cache_array_bytes": cache_bytes, "rows": rows})
        print(f"workers={workers} completed={len(rows)} seconds={elapsed:.3f}", flush=True)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
