"""Prespecified development ablations of routing and weights; no model calls."""
import argparse
import json
import os
from pathlib import Path
import runpy
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.hybrid import HybridTamarinRetriever, CHANNEL_WEIGHTS
from sylph_tr.rag.deployment import load_release


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--release", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    args.output = args.output.resolve()
    args.output.mkdir(parents=True, exist_ok=False)
    benchmark = json.loads((ROOT / "benchmarks/retrieval/graphrag-semantic-dev-v1.json").read_text(encoding="utf-8"))
    evaluate = runpy.run_path(str(ROOT / "tools/rag/evaluate_rag_upgrade.py"))["evaluate"]
    base = json.loads(args.release.read_text(encoding="utf-8"))
    configurations = [("legacy", "legacy_guardrail", CHANNEL_WEIGHTS),
                      ("independent", "independent_hypotheses", CHANNEL_WEIGHTS),
                      ("raw", "raw_only", CHANNEL_WEIGHTS),
                      ("uniform", "independent_hypotheses", {k: 1.0 for k in CHANNEL_WEIGHTS})]
    plan = {"benchmark_sha256": canonical_sha256(benchmark), "query_count": len(benchmark["queries"]),
        "scope": "development calibration; no holdout/generalization or generation claim",
        "selection_rule": "maximize no-graph Recall@5 then MRR@5; retain legacy on exact tie; no automatic graph promotion",
        "configurations": [{"id": n, "template_policy": p, "weights": w} for n, p, w in configurations]}
    (args.output / "plan.json").write_text(json.dumps(plan, indent=2), encoding="utf-8")
    reports = {}
    for name, policy, weights in configurations:
        body = {k: v for k, v in base.items() if k != "release_sha256"}
        body["retrieval_defaults"] = {**body["retrieval_defaults"], "template_policy": policy, "channel_weights": weights}
        manifest = {**body, "release_sha256": canonical_sha256(body)}
        path = args.output / (name + "-release.json")
        path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
        load_release(ROOT, filename=str(path.resolve()))
        os.environ["SYLPH_TR_RAG_RELEASE"] = str(path.resolve())
        with HybridTamarinRetriever.from_repository(ROOT) as retriever:
            modes = ["hybrid_no_graph"] + (["hybrid"] if name in {"legacy", "independent"} else [])
            conditions = evaluate(retriever, benchmark["queries"], modes, policy)
            report = {"configuration": name, "release_sha256": manifest["release_sha256"], "conditions": conditions,
                "model_calls": 0, "proof_calls": 0}
        reports[name] = report
        (args.output / (name + ".json")).write_text(json.dumps(report, indent=2), encoding="utf-8")
    best = max(range(len(configurations)), key=lambda i: (
        reports[configurations[i][0]]["conditions"]["hybrid_no_graph"]["recall_at_5"],
        reports[configurations[i][0]]["conditions"]["hybrid_no_graph"]["mrr_at_5"], -i))
    selected = configurations[best][0]
    summary = {"plan": plan, "selected_development_configuration": selected,
        "selected_release": str((args.output / (selected + "-release.json")).relative_to(ROOT)),
        "metrics": {n: {mode: {k: v for k, v in c.items() if k != "rows"} for mode, c in r["conditions"].items()} for n, r in reports.items()},
        "actual_generation_benefit": "unverified", "model_calls": 0, "proof_calls": 0}
    (args.output / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary))


if __name__ == "__main__":
    main()
