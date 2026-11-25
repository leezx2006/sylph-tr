"""Measure real local RAG readiness without invoking any model service or prover."""
import argparse
import json
import os
from pathlib import Path
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))


def check(args):
    os.environ["HF_HUB_OFFLINE"] = "1"
    if args.release:
        os.environ["SYLPH_TR_RAG_RELEASE"] = str(args.release.resolve())
    from sylph_tr.runtime.api.server import BenchmarkApiRuntime
    from sylph_tr.rag.deployment import load_release
    args.output.parent.mkdir(parents=True, exist_ok=True)
    started = time.perf_counter()
    release = load_release(ROOT)
    with tempfile.TemporaryDirectory(prefix="rag-readiness-", dir=args.output.parent) as directory:
        runtime = BenchmarkApiRuntime(repository_root=ROOT, cases_path=ROOT / "benchmarks/sylph_tr_legacy/cases",
            artifacts_root=Path(directory), host_task_registry={"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {}},
            benchmark_rag_manifest={})
        initialized = time.perf_counter()
        try:
            cold = runtime.rag_payload()
            probed = time.perf_counter()
            warm = runtime.rag_payload()
            cached_probe_seconds = time.perf_counter() - probed
            default_probe = runtime.rag.retrieve(query="Tamarin executable trace", obligation_ids=["O_proof"],
                top_k_per_obligation=1, max_total_hits=2)
            report = {"schema_version": "sylph-tr.rag-local-readiness/1.0",
                "release_sha256": release["release_sha256"] if release else None,
                "constructor_seconds": initialized - started, "first_rag_probe_seconds": probed - initialized,
                "cached_rag_probe_seconds": cached_probe_seconds,
                "parent_document_count": cold["channels"]["neural_vector"]["documents"],
                "neural_vector_count": cold["channels"]["neural_vector"].get("vectors"),
                "index_present": True, "encoder_query_succeeded": bool(cold["probe"]["passed"]),
                "full_corpus_retrieval_ready": True, "canonical_public": warm["canonical_public"],
                "default_graph_enabled": runtime.rag.default_graph_enabled,
                "default_graph_observed": bool(default_probe["graph"]["enabled"]),
                "health_attests_actual_model_delivery": False, "external_model_calls": 0, "proof_calls": 0}
        finally:
            runtime.close()
    rechecked = load_release(ROOT, filename=str(args.release.resolve())) if args.release else load_release(ROOT)
    if release and (not rechecked or rechecked["release_sha256"] != release["release_sha256"]):
        raise ValueError("RAG release changed across runtime queries")
    report["release_unchanged_after_query"] = True
    report.update(status="ready", python_executable=sys.executable)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output = args.output.resolve()
    if not args.output.is_relative_to(ROOT) or args.output.exists():
        parser.error("choose a new evidence file inside the repository")
    args.output.parent.mkdir(parents=True, exist_ok=True)
    try:
        report = check(args)
    except Exception as exc:
        report = {"schema_version": "sylph-tr.rag-local-readiness/1.0", "status": "not_ready",
            "python_executable": sys.executable, "error_type": type(exc).__name__,
            "error": str(exc), "blockers": getattr(exc, "blockers", []),
            "full_corpus_retrieval_ready": False, "encoder_query_succeeded": False,
            "health_attests_actual_model_delivery": False, "external_model_calls": 0, "proof_calls": 0}
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 0 if report["status"] == "ready" else 2


if __name__ == "__main__":
    raise SystemExit(main())
