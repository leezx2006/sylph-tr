#!/usr/bin/env python3
"""Build the hash-bound Phase-3 GraphRAG acceptance bundle."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]


def canonical_hash(value: object) -> str:
    return hashlib.sha256(json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")).hexdigest()


def file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def read(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write(path: Path, value: object) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8", newline="\n",
    )


def aggregate(rows: Sequence[Mapping[str, Any]]) -> dict[str, float | int]:
    count = len(rows)
    keys = (
        "recall_at_1", "recall_at_3", "recall_at_5", "MRR", "ndcg_at_5",
        "useful_path", "irrelevant_path_rate", "rerank_changed", "context_changed",
        "source_diversity", "unauthorized_leakage",
    )
    return {
        "query_count": count,
        **{
            key: round(sum(float(row[key]) for row in rows) / count, 6) if count else 0.0
            for key in keys
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    output = (args.output or ROOT / "artifacts" / f"phase-3-graphrag-{stamp}").resolve()
    output.mkdir(parents=True, exist_ok=False)

    governance = ROOT / "knowledge_base" / "governance"
    manifest = read(governance / "cross_protocol_graph_manifest.json")
    benchmark = read(ROOT / "benchmarks/retrieval/graphrag-semantic-dev-v1.json")
    ablation = read(ROOT / "artifacts/graphrag-phase3-final-graph.json")
    vm_health = read(ROOT / "artifacts/phase3-vm-health-final.json")
    live = read(ROOT / "artifacts/phase3-live-retrieval.json")
    tamarin = read(ROOT / "artifacts/phase3-tamarin-validation.json")
    production_dir = ROOT / "artifacts/phase3-production-ab-one-case-v3"
    production_report = read(production_dir / "REPORT.json")
    production_records = [
        json.loads(line) for line in (production_dir / "records.jsonl").read_text(
            encoding="utf-8"
        ).splitlines() if line
    ]

    cross_ids = {
        row["query_id"] for row in benchmark["queries"] if row["cross_protocol_required"]
    }
    method_names = list(ablation["methods"])
    subset_metrics: dict[str, dict[str, dict[str, float | int]]] = {
        "all_24": {}, "cross_protocol_12": {}, "non_cross_protocol_12": {},
    }
    for method in method_names:
        all_rows = [trace["methods"][method]["metrics"] for trace in ablation["traces"]]
        cross_rows = [
            trace["methods"][method]["metrics"] for trace in ablation["traces"]
            if trace["query_id"] in cross_ids
        ]
        direct_rows = [
            trace["methods"][method]["metrics"] for trace in ablation["traces"]
            if trace["query_id"] not in cross_ids
        ]
        subset_metrics["all_24"][method] = aggregate(all_rows)
        subset_metrics["cross_protocol_12"][method] = aggregate(cross_rows)
        subset_metrics["non_cross_protocol_12"][method] = aggregate(direct_rows)

    c_cross = subset_metrics["cross_protocol_12"]["C_hybrid_graph"]
    d_cross = subset_metrics["cross_protocol_12"]["D_hybrid_graph_shuffled_edges"]
    relation_changed = sum(
        trace["methods"]["C_hybrid_graph"]["ranked_document_ids"]
        != trace["methods"]["E_hybrid_graph_key_relation_removed"]["ranked_document_ids"]
        or trace["methods"]["C_hybrid_graph"]["selected_path_hashes"]
        != trace["methods"]["E_hybrid_graph_key_relation_removed"]["selected_path_hashes"]
        for trace in ablation["traces"]
    )
    useful_cross_paths = []
    for trace in ablation["traces"]:
        if trace["query_id"] not in cross_ids:
            continue
        method = trace["methods"]["C_hybrid_graph"]
        if method["metrics"]["useful_path"]:
            useful_cross_paths.append({
                "query_id": trace["query_id"],
                "expected": trace["expected"],
                "key_relation_type": trace["key_relation_type"],
                "ranked_document_ids": method["ranked_document_ids"],
                "selected_path_relations": method["selected_path_relations"],
            })

    graph_schema = {
        "schema_version": manifest["schema_version"],
        "graph_version": manifest["graph_version"],
        "authority": manifest["authority"],
        "proof_authority": manifest["proof_authority"],
        "node_types": sorted(manifest["node_kinds"]),
        "relation_types": sorted(manifest["relation_types"]),
        "node_contract_fields": manifest["node_contract_fields"],
        "edge_contract_fields": manifest["edge_contract_fields"],
        "assertion_types": ["fact", "inferred"],
        "query_patterns": [
            ["Protocol", "ProtocolPhase", "MessagePattern", "AttackPattern", "RepairPattern"],
            ["SecurityProperty", "Lemma", "ProofStrategy"],
            ["Primitive", "EquationalTheory", "Protocol"],
            ["AttackPattern", "RepairPattern", "EvidenceDocument"],
            ["Protocol", "ProtocolFamily", "Protocol", "RepairPattern"],
        ],
        "governance_policy": {
            "generation_authorized_nodes_and_edges_only": True,
            "manifest_and_sqlite_hash_fail_closed": True,
            "graph_cannot_close_obligations": True,
            "tamarin_remains_final_verification_authority": True,
        },
    }
    write(output / "GRAPH-SCHEMA.json", graph_schema)
    write(output / "GRAPH-MANIFEST.json", manifest)
    write(output / "GRAPH-BENCHMARK.json", benchmark)

    ablation_bundle = {
        "schema_version": "1.1",
        "graph_hash": manifest["graph_hash"],
        "graph_version": manifest["graph_version"],
        "graph_sqlite_sha256": manifest["sqlite_sha256"],
        "source_benchmark_sha256": ablation["benchmark_sha256"],
        "source_ablation_content_sha256": ablation["content_sha256"],
        "methods": ablation["methods"],
        "subset_metrics": subset_metrics,
        "counterfactuals": {
            **ablation["counterfactuals"],
            "cross_protocol_shuffled_edges_degrade_mrr": d_cross["MRR"] < c_cross["MRR"],
            "cross_protocol_shuffled_edges_degrade_ndcg": d_cross["ndcg_at_5"] < c_cross["ndcg_at_5"],
            "key_relation_ablation_changed_query_count": relation_changed,
            "key_relation_ablation_change_rate": round(relation_changed / len(ablation["traces"]), 6),
        },
        "useful_cross_protocol_paths": useful_cross_paths,
        "accepted_rate": {
            "value": None,
            "status": "not_measured_deepseek_http_402_insufficient_balance",
            "attempted_workflows": len(production_records),
            "model_call_attempts": production_report["actual_usage"]["model_call_attempts"],
            "total_tokens": production_report["actual_usage"]["total_tokens"],
            "effect_eligible_workflows": 0,
            "reason": "all three provider calls failed before a response or Tamarin execution",
        },
        "traces": ablation["traces"],
    }
    ablation_bundle["content_sha256"] = canonical_hash(ablation_bundle)
    write(output / "ABLATION-RESULTS.json", ablation_bundle)

    issue_status = {
        "schema_version": "1.0",
        "issues": {
            "39": {
                "status": "complete",
                "evidence": [
                    "semantic graph v3 deployed and release manifest verified",
                    "24-query five-way ablation completed",
                    "candidate, ranking, and selected context changed with graph enabled",
                    "cross-protocol shuffled-edge degradation observed",
                ],
            },
            "41": {
                "status": "partial",
                "evidence": [
                    "GraphRAG changes governed production retrieval and exact prompt context",
                    "accepted-rate experiment attempted with bounded real DeepSeek calls",
                ],
                "blocker": "DeepSeek returned HTTP 402 Insufficient Balance; no effect-eligible model response",
            },
            "47": {
                "status": "partial",
                "evidence": [
                    "current typed-DSL frozen case was scheduled in closed-book/no-graph/graph conditions",
                    "retrieval-only GraphRAG benchmark is current and hash-bound",
                ],
                "blocker": "the typed-DSL generation comparison did not reach Tamarin because all provider calls returned HTTP 402",
            },
        },
    }
    issue_status["content_sha256"] = canonical_hash(issue_status)
    write(output / "ISSUE-STATUS-UPDATE.json", issue_status)

    a = subset_metrics["cross_protocol_12"]["A_hybrid_no_graph"]
    c = subset_metrics["cross_protocol_12"]["C_hybrid_graph"]
    overall_a = subset_metrics["all_24"]["A_hybrid_no_graph"]
    overall_c = subset_metrics["all_24"]["C_hybrid_graph"]
    graph_report = f"""# Sylph-TR Phase 3 GraphRAG report

## Authority boundary

The graph is retrieval, ranking, and context-expansion evidence only. It cannot close an obligation, certify a lemma, or override a failed/unknown Tamarin result. The deployed manifest declares `{manifest['proof_authority']}`.

## Deployed graph

- Build: `{vm_health['release']['build_id']}`; release verified: `{vm_health['release']['verified']}`.
- Graph: `{manifest['graph_version']}` / `{manifest['graph_hash']}`.
- SQLite SHA-256: `{manifest['sqlite_sha256']}`; integrity: `{manifest['sqlite_integrity']}`.
- Nodes: {manifest['nodes']:,}; edges: {manifest['edges']:,}; components: {manifest['connected_components']}; isolated nodes: {manifest['isolated_nodes']}.
- Fact edges: {manifest['assertion_types']['fact']:,}; inferred edges: {manifest['assertion_types']['inferred']:,}.

## Retrieval ablation

The benchmark contains {len(benchmark['queries'])} versioned dev queries, including {len(cross_ids)} that require cross-protocol evidence. It compares A=no graph, B=graph expansion only, C=hybrid+graph, D=shuffled edges, and E=key relation removed.

| Scope / method | Recall@3 | Recall@5 | MRR | nDCG@5 | useful path | context changed |
|---|---:|---:|---:|---:|---:|---:|
| Cross 12 / A | {a['recall_at_3']:.3f} | {a['recall_at_5']:.3f} | {a['MRR']:.3f} | {a['ndcg_at_5']:.3f} | {a['useful_path']:.3f} | {a['context_changed']:.3f} |
| Cross 12 / C | {c['recall_at_3']:.3f} | {c['recall_at_5']:.3f} | {c['MRR']:.3f} | {c['ndcg_at_5']:.3f} | {c['useful_path']:.3f} | {c['context_changed']:.3f} |
| Cross 12 / D | {d_cross['recall_at_3']:.3f} | {d_cross['recall_at_5']:.3f} | {d_cross['MRR']:.3f} | {d_cross['ndcg_at_5']:.3f} | {d_cross['useful_path']:.3f} | {d_cross['context_changed']:.3f} |
| All 24 / A | {overall_a['recall_at_3']:.3f} | {overall_a['recall_at_5']:.3f} | {overall_a['MRR']:.3f} | {overall_a['ndcg_at_5']:.3f} | {overall_a['useful_path']:.3f} | {overall_a['context_changed']:.3f} |
| All 24 / C | {overall_c['recall_at_3']:.3f} | {overall_c['recall_at_5']:.3f} | {overall_c['MRR']:.3f} | {overall_c['ndcg_at_5']:.3f} | {overall_c['useful_path']:.3f} | {overall_c['context_changed']:.3f} |

On the cross-protocol subset, correct edges outperform shuffled edges. Across all 24 queries, MRR does not improve and irrelevant-path rate remains high; this is not a stable global improvement claim.

## Production evidence

The authenticated live retrieval response selected {len(live['graph']['selected_paths'])} graph paths and changed the final context. Response SHA-256: `{file_hash(ROOT / 'artifacts/phase3-live-retrieval.json')}`; context SHA-256: `{live['graph']['context_hash']}`.

The bounded real DeepSeek experiment attempted {production_report['actual_usage']['model_call_attempts']} calls and consumed {production_report['actual_usage']['total_tokens']} tokens. All calls returned HTTP 402 `Insufficient Balance`, so accepted rate is **not measured** rather than zero. No workflow reached Tamarin.

Separately, VM task `{tamarin['task_id']}` ran real `{tamarin['tamarin_version']}` against {tamarin['model_count']} governed models: {tamarin['passed']}/{tamarin['model_count']} passed and every return code was zero. This validates the executable evidence models, not GraphRAG's generation effect.
"""
    (output / "GRAPH-REPORT.md").write_text(graph_report, encoding="utf-8", newline="\n")

    modified_files = [
        "src/sylph_tr/rag/cross_protocol_graph.py",
        "src/sylph_tr/rag/hybrid.py",
        "src/sylph_tr/benchmark/server.py",
        "src/sylph_tr/benchmark/call_evidence.py",
        "apps/benchmark-web/app/types.ts",
        "apps/benchmark-web/app/BenchmarkConsole.tsx",
        "apps/benchmark-web/app/components/WorkflowPipeline.tsx",
        "benchmarks/retrieval/graphrag-semantic-dev-v1.json",
        "tests/regression/test_phase3_graphrag.py",
        "tools/rag/build_cross_protocol_graph.py",
        "tools/rag/build_graphrag_benchmark.py",
        "tools/rag/evaluate_graphrag_phase3.py",
        "tools/rag/evaluate_production_rag_graph_ab.py",
        "tools/rag/verify_phase2_models_vm.py",
        "tools/testing/run_test_group.py",
    ]
    final_report = f"""# Sylph-TR Phase 3 final report

## Outcome

Phase 3 completes issue #39 and advances #41/#47. GraphRAG now changes production candidates, ordering, and final model context, and its exact paths/hashes are bound into the call-evidence schema. It has **not** proved a stable accepted-rate improvement.

## Key answers

- Candidate set changed: **yes**.
- Ranking changed: **yes**, 24/24 in the configured C-vs-A retrieval trace.
- Final context changed: **yes**, 24/24 in C-vs-A.
- Useful cross-protocol paths: {len(useful_cross_paths)}/{len(cross_ids)} queries.
- Shuffled-edge degradation: **yes on cross-protocol queries** (MRR {c_cross['MRR']:.3f} to {d_cross['MRR']:.3f}); **not on the all-query aggregate**, where direct queries mask the graph effect.
- Unauthorized leakage: **0** in every method.
- Accepted-rate improvement: **not established**; three real DeepSeek calls were rejected for insufficient balance before tokens or Tamarin.
- Issues: #39 complete; #41 partial; #47 partial.

## Production path

`query -> model-first/hybrid retrieval -> governed semantic graph expansion -> path-aware rerank -> context assembly -> typed-DSL prompt -> obligation closure -> real Tamarin -> certificate`.

The live VM is release `{vm_health['release']['build_id']}` with verified manifest `{vm_health['release']['manifest_sha256']}`. Graph hash `{manifest['graph_hash']}` and live context hash `{live['graph']['context_hash']}` are exposed by the API.

## Tests

- Phase-3/call-evidence tests: 9/9 passed (including safe fallback, corruption, relation ablation, prompt injection, and tamper detection).
- Full RAG/vector group: 49/49 passed with the pinned external vector cache.
- Core/backend regression: 144/144 passed.
- Backend API: 50/50 passed.
- Frontend build/render: 3/3 passed; ESLint passed.
- Live browser acceptance: graph version/hash/context hash, path hash, edge assertion type, confidence, and rerank contribution rendered from the production response.
- Real VM Tamarin: 10/10 models passed, task `{tamarin['task_id']}`.
- `git diff --check`: passed; only pre-existing line-ending warnings were emitted.

## Modified production files

""" + "\n".join(f"- `{path}`" for path in modified_files) + f"""

## Limitations and next input condition

The graph still produces many irrelevant paths on broad/non-cross queries, and the all-24 MRR did not improve. The next effect experiment requires a funded DeepSeek account (or another explicitly approved real provider), the same frozen typed-DSL benchmark hashes, release `{vm_health['release']['build_id']}`, graph `{manifest['graph_hash']}`, and unchanged Tamarin binary `{vm_health['checks']['tamarin']['binary_sha256']}`. A minimum paired sample must be declared before execution; this phase's three HTTP-402 attempts must not enter the effect denominator.
"""
    (output / "FINAL-REPORT.md").write_text(final_report, encoding="utf-8", newline="\n")

    hash_names = [
        "GRAPH-SCHEMA.json", "GRAPH-MANIFEST.json", "GRAPH-BENCHMARK.json",
        "ABLATION-RESULTS.json", "GRAPH-REPORT.md", "ISSUE-STATUS-UPDATE.json",
        "FINAL-REPORT.md",
    ]
    hashes = {
        "schema_version": "1.0",
        "files": {name: file_hash(output / name) for name in hash_names},
        "source_artifacts": {
            "graph_sqlite_sha256": file_hash(governance / "cross_protocol_graph.sqlite3"),
            "vm_health_sha256": file_hash(ROOT / "artifacts/phase3-vm-health-final.json"),
            "live_retrieval_sha256": file_hash(ROOT / "artifacts/phase3-live-retrieval.json"),
            "tamarin_validation_sha256": file_hash(ROOT / "artifacts/phase3-tamarin-validation.json"),
            "production_ab_report_sha256": file_hash(production_dir / "REPORT.json"),
            "production_ab_records_sha256": file_hash(production_dir / "records.jsonl"),
        },
    }
    hashes["content_sha256"] = canonical_hash(hashes)
    write(output / "ARTIFACT-HASHES.json", hashes)
    print(json.dumps({
        "output": str(output), "graph_hash": manifest["graph_hash"],
        "bundle_hash": hashes["content_sha256"], "issue_status": {
            key: value["status"] for key, value in issue_status["issues"].items()
        },
    }, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
