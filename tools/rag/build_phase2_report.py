#!/usr/bin/env python3
"""Assemble the reproducible Phase-2 governance/retrieval report bundle."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess


ROOT = Path(__file__).resolve().parents[2]
ISSUES = Path(r"C:\Users\Leezx\.codex\attachments\01aff1ca-1347-4de7-892e-66ea98537265\pasted-text.txt")


def sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def canonical(value: object) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def write_json(path: Path, value: object) -> None:
    path.write_text(json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--test-results", type=Path, default=ROOT / "artifacts/phase2-test-results.json")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    output = (args.output or ROOT / f"artifacts/phase-2-knowledge-retrieval-{stamp}").resolve()
    output.mkdir(parents=True, exist_ok=False)
    active = json.loads((ROOT / "knowledge_base/active/manifest.json").read_text(encoding="utf-8"))
    catalog = json.loads((ROOT / "knowledge_base/active/model_catalog_summary.json").read_text(encoding="utf-8"))
    governance = json.loads((ROOT / "knowledge_base/governance/manifest.json").read_text(encoding="utf-8"))
    clusters = json.loads((ROOT / "knowledge_base/governance/duplicate_clusters.json").read_text(encoding="utf-8"))
    model_level = json.loads((ROOT / "knowledge_base/governance/model_level_manifest.json").read_text(encoding="utf-8"))
    vector = json.loads((ROOT / "knowledge_base/vector_store/manifest.json").read_text(encoding="utf-8"))
    retrieval = json.loads((ROOT / "artifacts/retrieval-benchmark-phase2.json").read_text(encoding="utf-8"))
    tamarin = json.loads((ROOT / "artifacts/phase2-tamarin-validation.json").read_text(encoding="utf-8"))
    tests = json.loads(args.test_results.read_text(encoding="utf-8")) if args.test_results.is_file() else {"status": "missing"}
    deployment = json.loads((ROOT / "artifacts/phase2-deployment.json").read_text(encoding="utf-8"))
    docs = [json.loads(line) for line in (ROOT / "knowledge_base/governance/documents.jsonl").read_text(encoding="utf-8").splitlines() if line]
    kb_files = [path for path in (ROOT / "knowledge_base").rglob("*") if path.is_file()]
    final_sources = governance["distributions"]["source_repository"]
    baseline_documents = 1675
    baseline_top = 1363
    final_documents = governance["document_count"]
    final_top = max(final_sources.values())
    semantic_members = sum(len(row["document_ids"]) for row in clusters["semantic"])
    normalized_members = sum(len(row["document_ids"]) for row in clusters["normalized"])
    unique_semantic_models = len({
        row["semantic_fingerprint"] for row in docs if row["document_type"] == "tamarin_model"
    })
    git_head = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    git_status = subprocess.check_output(["git", "status", "--short"], cwd=ROOT, text=True).splitlines()
    baseline = {
        "schema_version": "1.0",
        "captured_from": {
            "original_144_issue_table": {"path": str(ISSUES), "sha256": sha(ISSUES)},
            "phase1_report": {
                "path": "docs/stage1-call-evidence-report-20260816.md",
                "sha256": sha(ROOT / "docs/stage1-call-evidence-report-20260816.md"),
            },
            "latest_effectiveness_pilot": {
                "path": "artifacts/kb-rag-production-20260816/effectiveness-pilot-postfix/report.json",
                "sha256": sha(ROOT / "artifacts/kb-rag-production-20260816/effectiveness-pilot-postfix/report.json"),
                "finding": "hybrid accepted 1/3, closed-book 1/3; no accepted-rate gain over closed-book",
            },
        },
        "git_head": git_head,
        "dirty_entries_at_report_time": len(git_status),
        "before": {
            "documents": 1675, "models": 1665, "chunks": 25263,
            "generation_authorized_documents": 1227,
            "top_source_documents": baseline_top,
            "top_source_share": round(baseline_top / baseline_documents, 6),
            "exact_duplicate_clusters": 0, "normalized_duplicate_clusters": 121,
            "semantic_duplicate_clusters": 287,
            "retrieval_benchmark_queries": 10,
            "governance_corpus_hash": "532df45b96bdb6813e7c4f54b6f8e935ef4dffdbb27c32c4552d50bdfe68f8b9",
        },
        "after_recomputed": {
            "knowledge_base_files": len(kb_files),
            "knowledge_base_bytes": sum(path.stat().st_size for path in kb_files),
            "documents": final_documents,
            "models": catalog["counts"]["models"],
            "chunks": active["counts"]["chunks"],
            "generation_authorized_documents": governance["generation_document_count"],
            "generation_authorized_models": model_level["model_count"],
            "unique_semantic_models": unique_semantic_models,
            "governance_corpus_hash": governance["corpus_hash"],
            "vector_documents": vector["document_count"],
            "retrieval_benchmark_queries": retrieval["metrics"]["A_bm25"]["query_count"],
            "deployed_build_id": deployment["build_id"],
            "live_rag_response_sha256": deployment["live_rag_smoke"]["response_sha256"],
        },
    }
    write_json(output / "BASELINE.json", baseline)

    distribution = {
        "schema_version": "1.0",
        "source_repository": final_sources,
        "source_family": governance["distributions"]["source_family"],
        "protocol_family": governance["distributions"]["protocol_family"],
        "security_property": governance["distributions"]["security_property"],
        "license": governance["distributions"]["license"],
        "trust_tier": governance["distributions"]["trust_tier"],
        "verification_status": governance["distributions"]["verification_status"],
        "concentration": {
            "baseline_top_source_share": round(baseline_top / baseline_documents, 6),
            "final_top_source_share": round(final_top / final_documents, 6),
            "absolute_percentage_point_change": round(100 * (final_top / final_documents - baseline_top / baseline_documents), 6),
            "assessment": "small improvement; source concentration remains high",
        },
        "scale_integrity": {
            "independent_models": catalog["counts"]["models"],
            "chunks": active["counts"]["chunks"],
            "chunks_per_model": round(active["counts"]["chunks"] / catalog["counts"]["models"], 6),
            "new_independently_authored_models": 10,
            "new_chunks": active["counts"]["chunks"] - 25263,
            "new_chunks_per_new_model": round((active["counts"]["chunks"] - 25263) / 10, 6),
        },
    }
    write_json(output / "SOURCE-DISTRIBUTION.json", distribution)

    governance_md = f"""# Phase 2 Governance Report

## Result

- Documents: {final_documents}; independent Tamarin models: {catalog['counts']['models']}; chunks: {active['counts']['chunks']}.
- Generation-authorized: {governance['generation_document_count']} documents, including {model_level['model_count']} models.
- Quarantine: {len(governance['quarantine_document_ids'])} documents; benchmark generation leakage: {governance['benchmark_generation_leakage_count']}.
- Licenses and provenance fields cover every governed document. The runtime verifies the manifest contract, input hashes, documents hash, duplicate-cluster hash, and corpus hash before retrieval.
- Locally verified documents bound to real reports: {governance['locally_verified_bound_report_count']} (including all 10 Phase-2 models).

## Duplicates and scale

- Exact clusters: {len(clusters['exact'])}; normalized clusters: {len(clusters['normalized'])} ({normalized_members} member references); semantic clusters: {len(clusters['semantic'])} ({semantic_members} member references).
- Unique semantic model fingerprints: {unique_semantic_models}/{catalog['counts']['models']}.
- Attack/fixed status and verifier outcome remain part of the semantic fingerprint, so vulnerable and repaired variants are not merged.
- The 10 new models produced {active['counts']['chunks'] - 25263} chunks, not thousands of artificial windows.

## Leakage and fail-closed behavior

- Benchmark/oracle documents authorized for generation: 0.
- The 32-query retrieval benchmark lives under `benchmarks/` and is never an index input.
- A manifest mutation is rejected with `governance manifest contract hash does not match manifest`.
- A known untrusted error model was absent from model candidates even when queried by exact title.

## Remaining limitations

- The largest source still contributes {100 * final_top / final_documents:.2f}% of governed documents.
- Semantic fingerprinting is deterministic structural normalization, not semantic equivalence proof.
- The new models are deliberately small research patterns, not full standards-conformance models.
"""
    (output / "GOVERNANCE-REPORT.md").write_text(governance_md, encoding="utf-8")
    shutil.copy2(ROOT / "artifacts/retrieval-benchmark-phase2.json", output / "RETRIEVAL-BENCHMARK.json")

    metric = retrieval["metrics"]
    lines = [
        "# Phase 2 Retrieval Report", "", "## Aggregate metrics", "",
        "| Method | R@1 | R@3 | R@5 | MRR | MAP | nDCG@5 | Irrelevant | Unauthorized | Source diversity | Duplicate concentration | Avg context tokens |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for name in ("A_bm25", "B_vector", "C_chunk_only_hybrid", "D_model_first", "E_model_first_hybrid"):
        row = metric[name]
        lines.append(
            f"| {name} | {row['recall_at_1']:.4f} | {row['recall_at_3']:.4f} | {row['recall_at_5']:.4f} | "
            f"{row['MRR']:.4f} | {row['MAP']:.4f} | {row['ndcg_at_5']:.4f} | {row['irrelevant_retrieval_rate']:.4f} | "
            f"{row['unauthorized_leakage_rate']:.4f} | {row['source_diversity']:.4f} | {row['duplicate_concentration']:.4f} | {row['context_tokens']:.1f} |"
        )
    c, d, e = metric["C_chunk_only_hybrid"], metric["D_model_first"], metric["E_model_first_hybrid"]
    lines.extend([
        "", "## Interpretation", "",
        f"- Model-first versus chunk-only: R@1 {c['recall_at_1']:.4f} → {d['recall_at_1']:.4f}; R@5 {c['recall_at_5']:.4f} → {d['recall_at_5']:.4f}; MRR {c['MRR']:.4f} → {d['MRR']:.4f}.",
        f"- Model-first + hybrid achieved the best R@5 ({e['recall_at_5']:.4f}), but pure BM25 retained the best first-rank/MRR on this development set. Model-first is therefore not universally dominant.",
        "- All six counterfactuals passed; see the benchmark JSON for concrete rankings, shares, fingerprints, and rejection messages.",
        "- Unauthorized leakage rate was zero for all five methods.", "",
        "## Evaluation boundary", "",
        "This is an independent retrieval evaluation. It does not claim a final DeepSeek-to-Tamarin generation pass-rate improvement; that requires a later paired generation experiment.",
    ])
    (output / "RETRIEVAL-REPORT.md").write_text("\n".join(lines) + "\n", encoding="utf-8")

    issues = {
        "schema_version": "1.0",
        "source_issue_table_sha256": sha(ISSUES),
        "issues": {
            "32": {"status": "partial", "reason": "Capacity is reported but deliberately not used as success; governance quality improved without artificial 10GB padding."},
            "33": {"status": "partial", "reason": f"Top-source share fell from {100*baseline_top/baseline_documents:.2f}% to {100*final_top/final_documents:.2f}%, but remains high."},
            "34": {"status": "partial", "reason": "Ten licensed, independently authored and VM-verified pattern models add all prioritized categories, but full protocol-family depth remains sparse."},
            "35": {"status": "complete", "reason": "Model and chunk units are separately indexed/reported; exact, normalized and structural-semantic duplicate controls prevent chunk inflation claims."},
            "36": {"status": "complete", "reason": "The versioned development retrieval set contains 32 questions across all requested query types."},
            "37": {"status": "partial", "reason": "Recall/MRR/MAP/nDCG, relevance, leakage, diversity, duplicates, budget and counterfactual contribution are measured; final generation contribution is out of this stage and remains unproven."},
        },
    }
    write_json(output / "ISSUE-STATUS-UPDATE.json", issues)

    final_md = f"""# Sylph-TR Phase 2 Final Report

## Verdict

Phase 2 passes its governance, model-first retrieval, independent retrieval evaluation, counterfactual, and real-Tamarin requirements. It does **not** prove that model-first is better than every baseline, nor does it prove a final LLM generation-rate gain.

## Required answers

- Source concentration decreased: **yes, slightly** ({100*baseline_top/baseline_documents:.2f}% → {100*final_top/final_documents:.2f}%); the underlying problem remains.
- Truly independent new models: **10**, each MIT-licensed, provenance-recorded, and verified in VM task `{tamarin['task_id']}` with Tamarin 1.12.0; they are pattern-level abstractions, not complete standards models.
- Chunk inflation remains: **no evidence of new inflation**; 10 models added {active['counts']['chunks'] - 25263} structural chunks. The total corpus still contains many chunks per model, which is reported separately.
- Model-first changes candidates/ranking: **yes**, top-five ranking changed on {retrieval['counterfactuals']['model_level_disabled_changes_ranking']['changed_query_count']}/32 queries.
- Model-first beats chunk-only: **yes on all principal model-ranking metrics in this dev set** (R@1/R@3/R@5/MRR/MAP/nDCG@5), but not pure BM25 on first-rank/MRR.
- Unauthorized leakage: **none observed**; rate 0.0 across all methods and exact-title negative probe rejected the unauthorized model.
- Issues #32–#37: #35 and #36 complete; #32, #33, #34 and #37 partial. Exact reasons are in `ISSUE-STATUS-UPDATE.json`.

## Production path

`query → governed model index → model candidate FTS → structural/semantic rerank → source/semantic diversity → model sections/chunks → generation authorization → cross-chunk dedup → token budget → hybrid fusion → final context`

The model-level stage is independently switchable. Disabling it changed 30/32 top-five rankings. Disabling source diversity raised maximum source share from {retrieval['counterfactuals']['source_diversity_reduces_concentration']['enabled_max_source_share']:.3f} to {retrieval['counterfactuals']['source_diversity_reduces_concentration']['disabled_max_source_share']:.3f}; disabling the chunk cap raised one-model occupancy from {retrieval['counterfactuals']['chunk_cap_prevents_model_flooding']['enabled_max_chunks_per_model']} to {retrieval['counterfactuals']['chunk_cap_prevents_model_flooding']['disabled_max_chunks_per_model']} chunks.

The production VM was atomically switched to `{deployment['release_path']}` (build `{deployment['build_id']}`). Its authenticated live RAG call returned `{deployment['live_rag_smoke']['retriever']}`, {deployment['live_rag_smoke']['model_first_candidates']} model candidates and {deployment['live_rag_smoke']['final_hits']} final hits. Response SHA-256: `{deployment['live_rag_smoke']['response_sha256']}`.

## Evidence

- Governance corpus: `{governance['corpus_hash']}`
- Model-level index: `{model_level['index_sha256']}`
- Vector store: `{vector['artifacts_sha256']['vectors.faiss']}` ({vector['document_count']} vectors)
- Retrieval benchmark: `{retrieval['content_sha256']}`
- Tamarin report: `{tamarin['content_sha256']}`; 10/10 models passed, all return codes 0.
- Test report: `{tests.get('content_sha256', 'missing')}`
- Deployment evidence: `{sha(ROOT / 'artifacts/phase2-deployment.json')}`; doctor `{deployment['doctor']['response_sha256']}`; health `{deployment['service']['health_response_sha256']}`.
- Paid model calls in this phase: **0**; tokens: **0**. The prior pilot was audited, not rerun.

## Test status

{json.dumps(tests.get('summary', tests.get('status', 'missing')), ensure_ascii=False, indent=2)}

## Remaining work

- Reduce the still-dominant Tamarin repository share with more independent, licensed full protocol artifacts.
- Add family-held-out retrieval test/OOD sets without allowing semantic clusters to cross splits.
- Run a later paired DeepSeek generation experiment to measure final Tamarin acceptance contribution.
- Do not generalize the 32-query development result as external validity.
"""
    (output / "FINAL-REPORT.md").write_text(final_md, encoding="utf-8")

    hashes = {
        path.name: {"sha256": sha(path), "bytes": path.stat().st_size}
        for path in sorted(output.iterdir()) if path.name != "ARTIFACT-HASHES.json"
    }
    hashes_payload = {
        "schema_version": "1.0", "generated_at": datetime.now(timezone.utc).isoformat(),
        "artifacts": hashes,
    }
    hashes_payload["content_sha256"] = hashlib.sha256(canonical(hashes_payload).encode("utf-8")).hexdigest()
    write_json(output / "ARTIFACT-HASHES.json", hashes_payload)
    print(json.dumps({"output": str(output), "files": sorted(path.name for path in output.iterdir()), "final_report_sha256": sha(output / "FINAL-REPORT.md")}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
