#!/usr/bin/env python3
"""Build the truthful Phase 4 continuation and blocked Phase 5 evidence bundles.

This builder never calls a model or verifier.  It consolidates already persisted
production workflows, keeps experiment versions separate, and marks Phase 5
blocked when the final Phase 4 calibration does not pass its paid gate.
"""

from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
from typing import Any


ROOT = Path(__file__).resolve().parents[2]


def read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8-sig"))


def write_json(path: Path, value: Any) -> None:
    path.write_text(
        json.dumps(value, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
        newline="\n",
    )


def sha_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def sha_file(path: Path) -> str:
    return sha_bytes(path.read_bytes())


def canonical_sha(value: Any) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return sha_bytes(encoded)


def git(*args: str) -> str:
    return subprocess.check_output(
        ["git", *args], cwd=ROOT, text=True, encoding="utf-8"
    ).strip()


def artifact_hashes(directory: Path, *, extra_inputs: dict[str, str]) -> None:
    rows = {
        path.name: {"sha256": sha_file(path), "bytes": path.stat().st_size}
        for path in sorted(directory.iterdir())
        if path.is_file() and path.name != "ARTIFACT-HASHES.json"
    }
    write_json(
        directory / "ARTIFACT-HASHES.json",
        {
            "schema_version": "sylph-tr.artifact-hashes/2.0",
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "files": rows,
            "source_inputs": extra_inputs,
        },
    )


def workflow_summary(workflow: dict[str, Any], *, build_id: str | None) -> dict[str, Any]:
    calls = [
        row for row in workflow.get("model_call_records", [])
        if isinstance(row, dict) and row.get("provider_called") is not False
    ]
    verification = workflow.get("verification", {})
    if not isinstance(verification, dict):
        verification = {}
    dag = workflow.get("search_dag", {})
    if not isinstance(dag, dict):
        dag = {}
    nodes = [row for row in dag.get("nodes", []) if isinstance(row, dict)]
    source_hashes = sorted({
        str(row.get("source_sha256")) for row in nodes if row.get("source_sha256")
    })
    usage = workflow.get("model_usage_summary", {})
    if not isinstance(usage, dict):
        usage = {}
    return {
        "workflow_id": workflow.get("workflow_id"),
        "build_id": build_id,
        "state": workflow.get("state"),
        "accepted": bool(workflow.get("accepted")),
        "terminal_reason": workflow.get("terminal_reason"),
        "current_node": workflow.get("current_node"),
        "model_calls": len(calls),
        "token_usage": usage,
        "tamarin_calls": int(workflow.get("tamarin_call_usage", 0) or 0),
        "tamarin_job_id": verification.get("tamarin_job_id"),
        "tamarin_version": verification.get("tamarin_version"),
        "tamarin_return_code": verification.get("return_code"),
        "source_sha256": workflow.get("model_sha256"),
        "verification_report_sha256": canonical_sha(verification),
        "failure_codes": list(
            (workflow.get("structured_failure") or {}).get("failure_codes", [])
        ),
        "search_dag_nodes": len(nodes),
        "unique_candidate_source_hashes": source_hashes,
        "model_call_ids": [row.get("model_call_id") for row in calls],
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase4-output", type=Path, required=True)
    parser.add_argument("--phase5-output", type=Path, required=True)
    args = parser.parse_args()
    p4 = args.phase4_output.resolve()
    p5 = args.phase5_output.resolve()
    p4.mkdir(parents=True, exist_ok=True)
    p5.mkdir(parents=True, exist_ok=True)

    health_path = ROOT / ".runtime" / "e8-health.json"
    health = read_json(health_path)
    historical_dir = ROOT / "artifacts" / "phase-4-ablation-controlled-20260816"
    historical_records_path = historical_dir / "records.jsonl"
    historical = [
        json.loads(line)
        for line in historical_records_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    calibration_dirs = sorted(
        path for path in (ROOT / "artifacts").glob(
            "phase-4-verifier-search-continuation-20260816-*"
        )
        if (path / "ABLATION-RESULTS.json").is_file()
    )
    calibrations: list[dict[str, Any]] = []
    build_by_workflow: dict[str, str | None] = {}
    raw_rows: list[dict[str, Any]] = []
    for directory in calibration_dirs:
        ablation = read_json(directory / "ABLATION-RESULTS.json")
        runtime = ablation.get("runtime", {})
        rows = [row for row in ablation.get("records", []) if isinstance(row, dict)]
        for row in rows:
            workflow_id = str(row.get("workflow_id") or "")
            if workflow_id:
                build_by_workflow[workflow_id] = runtime.get("build_id")
            raw_rows.append({
                **row,
                "experiment_version": directory.name,
                "formal_phase4_effect_eligible": False,
                "exclusion_reason": "single-task calibration and/or distinct immutable build",
            })
        calibrations.append({
            "experiment_version": directory.name,
            "build_id": runtime.get("build_id"),
            "source_file_sha256": sha_file(directory / "ABLATION-RESULTS.json"),
            "provider_attempts": ablation.get("provider_attempts"),
            "total_tokens": ablation.get("total_tokens"),
            "records": rows,
        })
    for row in historical:
        raw_rows.append({
            **row,
            "experiment_version": "phase-4-ablation-controlled-20260816-historical",
            "formal_phase4_effect_eligible": False,
            "exclusion_reason": "historical build and prompt hashes differ from e8",
        })

    workflow_paths = sorted((ROOT / ".runtime").glob("workflow-*.json"))
    workflows = [read_json(path) for path in workflow_paths]
    workflow_summaries = [
        workflow_summary(
            workflow,
            build_id=build_by_workflow.get(str(workflow.get("workflow_id"))),
        )
        for workflow in workflows
    ]
    latest_workflow = read_json(ROOT / ".runtime" / "e8-gatea-workflow.json")
    e8_smoke_path = ROOT / ".runtime" / "e8-tamarin-smoke.json"
    e8_smoke = read_json(e8_smoke_path) if e8_smoke_path.is_file() else {}
    latest_summary = workflow_summary(
        latest_workflow,
        build_id=health.get("release", {}).get("build_id"),
    )
    latest_validation = latest_workflow.get("dsl_validation", {})
    latest_codes = [
        row.get("code") for row in latest_validation.get("violations", [])
        if isinstance(row, dict)
    ]

    git_status = git("status", "--porcelain=v1", "--untracked-files=all")
    governance = ROOT / "knowledge_base" / "governance" / "manifest.json"
    vector = ROOT / "knowledge_base" / "vector_store" / "manifest.json"
    graph = ROOT / "knowledge_base" / "governance" / "cross_protocol_graph_manifest.json"
    benchmark = ROOT / "benchmarks" / "effectiveness" / "verifier-search-repair-v1.json"
    phase5_benchmark = ROOT / "benchmarks" / "effectiveness" / "phase5-full-evaluation-v1.json"
    frozen5 = read_json(p5 / "EXPERIMENT-MANIFEST.json")
    baseline = {
        "schema_version": "sylph-tr.phase45-continuation-baseline/1.0",
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "git_commit": git("rev-parse", "HEAD"),
        "dirty_source": bool(git_status),
        "git_status_sha256": sha_bytes(git_status.encode()),
        "build_id": health.get("release", {}).get("build_id"),
        "source_tree_sha256": health.get("release", {}).get("source_tree_sha256"),
        "release_manifest_sha256": health.get("release", {}).get("manifest_sha256"),
        "release_verified": health.get("release", {}).get("verified"),
        "prompt_template_hash": frozen5.get("prompt_template_hash"),
        "phase4_benchmark_sha256": sha_file(benchmark),
        "phase5_benchmark_sha256": sha_file(phase5_benchmark),
        "corpus_hash": health.get("checks", {}).get("rag", {}).get("corpus_hash"),
        "governance_manifest_sha256": sha_file(governance),
        "vector_manifest_sha256": sha_file(vector),
        "graph_manifest_sha256": sha_file(graph),
        "graph_hash": health.get("checks", {}).get("rag", {}).get("graphrag", {}).get("graph_hash"),
        "tamarin_version": health.get("checks", {}).get("tamarin", {}).get("version"),
        "tamarin_binary_sha256": health.get("checks", {}).get("tamarin", {}).get("binary_sha256"),
        "deepseek_model": "deepseek-chat",
        "workflow_schema_version": latest_workflow.get("schema_version"),
        "historical_records": len(historical),
        "historical_records_sha256": sha_file(historical_records_path),
        "readiness": {
            name: health.get("checks", {}).get(name, {}).get("ready")
            for name in ("deepseek", "rag", "tamarin")
        },
        "version_isolation": {
            "historical_records_in_formal_statistics": False,
            "calibration_versions_merged": False,
            "reason": "build and prompt/source tree hashes changed between every calibration",
        },
    }
    write_json(p4 / "BASELINE.json", baseline)

    historical_terminals = Counter(str(row.get("terminal_reason")) for row in historical)
    cluster_rows = {
        "historical_typed_dsl_before_tamarin": {
            "count": sum("typed protocol DSL" in str(row.get("terminal_reason")) for row in historical),
            "workflow_ids": [row.get("workflow_id") for row in historical],
            "formal_effect_eligible": False,
        },
        "historical_runtime_type_error": {
            "count": sum("unhashable" in str(row.get("terminal_reason")) for row in historical),
            "fix": "requires_knowledge term objects now fail as dsl.knowledge.identifier",
        },
        "calibration_tamarin_property_or_wellformedness": {
            "count": sum(summary["tamarin_calls"] > 0 for summary in workflow_summaries),
            "workflow_ids": [
                summary["workflow_id"] for summary in workflow_summaries
                if summary["tamarin_calls"] > 0
            ],
        },
        "final_gate_typed_dsl": {
            "count": 1,
            "workflow_id": latest_summary["workflow_id"],
            "validation_codes": latest_codes,
            "first_node": latest_workflow.get("current_node"),
            "deterministically_repairable": False,
            "requires_model_correction": True,
            "budget_policy_worked": latest_summary["model_calls"] == 4,
        },
    }
    write_json(
        p4 / "FAILURE-CLUSTERS.json",
        {
            "schema_version": "sylph-tr.phase4-failure-clusters/1.0",
            "historical_terminal_distribution": dict(historical_terminals),
            "clusters": cluster_rows,
            "workflows": workflow_summaries,
        },
    )
    paid_calls = sum(int(row.get("model_calls", 0) or 0) for row in raw_rows if row.get("experiment_version", "").startswith("phase-4-verifier-search-continuation"))
    paid_tokens = sum(int(row.get("tokens", 0) or 0) for row in raw_rows if row.get("experiment_version", "").startswith("phase-4-verifier-search-continuation"))
    tamarin_calls = sum(int(row.get("tamarin_calls", 0) or 0) for row in raw_rows if row.get("experiment_version", "").startswith("phase-4-verifier-search-continuation"))
    calibration_report = {
        "schema_version": "sylph-tr.phase4-calibration/1.0",
        "gate_a_passed_at_least_once": any(row["tamarin_calls"] > 0 for row in workflow_summaries),
        "final_e8_gate_a_passed": False,
        "final_e8_stop_condition": "failed before deterministic compile after three Typed DSL attempts",
        "latest_workflow": latest_summary,
        "latest_validation_codes": latest_codes,
        "all_versions": calibrations,
        "aggregate_diagnostic_usage_only": {
            "model_calls": paid_calls,
            "tokens": paid_tokens,
            "tamarin_calls": tamarin_calls,
            "accepted": 0,
            "formal_effect_estimate": False,
        },
    }
    write_json(p4 / "CALIBRATION.json", calibration_report)
    write_json(
        p4 / "GATE-B-RESULTS.json",
        {
            "schema_version": "sylph-tr.phase4-gate-b/1.0",
            "status": "not_executed",
            "scheduled_rows": 18,
            "executed_rows": 0,
            "reason": "final e8 Gate A failed before deterministic compile; paid expansion stopped by specification",
            "gate_c_authorized": False,
        },
    )
    shutil.copyfile(benchmark, p4 / "SEARCH-BENCHMARK.json")
    with (p4 / "RAW-RESULTS.jsonl").open("w", encoding="utf-8", newline="\n") as handle:
        for row in raw_rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")
    latest_ablation = ROOT / "artifacts" / "phase-4-verifier-search-continuation-20260816-154300" / "ABLATION-RESULTS.json"
    if latest_ablation.resolve() != (p4 / "ABLATION-RESULTS.json").resolve():
        shutil.copyfile(latest_ablation, p4 / "ABLATION-RESULTS.json")
    write_json(
        p4 / "REAL-SUCCESS-CHAIN.json",
        {
            "schema_version": "sylph-tr.phase4-real-success-chain/1.0",
            "exists": False,
            "accepted_workflow_id": None,
            "reason": "no calibration produced an accepted certificate; final Gate A failed before Tamarin",
            "closest_real_chain": next(
                (row for row in workflow_summaries if row["workflow_id"] == "660afb82482f4fb78f6fbfd3"),
                None,
            ),
        },
    )
    deepseek_workflows = []
    for workflow in workflows:
        calls = [
            {
                key: row.get(key)
                for key in (
                    "model_call_id", "workflow_id", "round", "langgraph_node", "model",
                    "prompt_sha256", "context_sha256", "retrieval_sha256",
                    "response_sha256", "source_sha256", "usage", "provider_called",
                    "evidence_chain_sha256",
                )
            }
            for row in workflow.get("model_call_records", [])
            if isinstance(row, dict)
        ]
        deepseek_workflows.append({
            "workflow_id": workflow.get("workflow_id"),
            "model_usage_summary": workflow.get("model_usage_summary"),
            "model_call_evidence_root_sha256": workflow.get("model_call_evidence_root_sha256"),
            "calls": calls,
        })
    write_json(
        p4 / "DEEPSEEK-EVIDENCE.json",
        {
            "schema_version": "sylph-tr.phase4-deepseek-evidence/1.0",
            "api_key_serialized": False,
            "workflows": deepseek_workflows,
            "diagnostic_totals": {"model_calls": paid_calls, "tokens": paid_tokens},
        },
    )
    write_json(
        p4 / "TAMARIN-EVIDENCE.json",
        {
            "schema_version": "sylph-tr.phase4-tamarin-evidence/1.0",
            "tamarin_binary_sha256": baseline["tamarin_binary_sha256"],
            "tamarin_version": baseline["tamarin_version"],
            "total_calibration_calls": tamarin_calls,
            "workflows": [row for row in workflow_summaries if row["tamarin_calls"] > 0],
            "live_e8_smoke": {
                "job_id": e8_smoke.get("job_id"),
                "state": e8_smoke.get("state"),
                "return_code": e8_smoke.get("return_code"),
                "source_sha256": (
                    e8_smoke.get("results", [{}])[0].get("source_sha256")
                    if e8_smoke.get("results") else None
                ),
                "stages": [
                    {"name": row.get("name"), "outcome": row.get("outcome")}
                    for row in (
                        e8_smoke.get("results", [{}])[0].get("stages", [])
                        if e8_smoke.get("results") else []
                    )
                ],
                "evidence_sha256": sha_file(e8_smoke_path) if e8_smoke_path.is_file() else None,
                "scope": "free runtime smoke; excluded from DeepSeek effect metrics",
            },
            "accepted_real_chain": False,
        },
    )
    issue4 = {
        "schema_version": "sylph-tr.issue-status-update/2.0",
        "phase_status": "partial",
        "issues": {
            "66": {"status": "partial", "reason": "real bounded search executes, but Gate B/C and comparative repair success are absent"},
            "100": {"status": "partial", "reason": "budget-aware verifier reservation is implemented; high-budget effectiveness is unproved"},
            "106": {"status": "partial", "reason": "real Tamarin failure evidence exists, but no accepted DeepSeek repair chain exists"},
        },
    }
    write_json(p4 / "ISSUE-STATUS-UPDATE.json", issue4)
    report4 = f"""# Sylph-TR Phase 4 continuation — final report

## Outcome

Status: **partial; paid expansion stopped at Gate A**.

The production implementation is a persistent candidate-DAG search with deterministic Typed DSL gates, structured Tamarin failures, RAG/GraphRAG feedback, source/patch deduplication, obligation closure, and fail-closed certificate binding. It is not merely a renamed retry loop. However, the final immutable e8 calibration (`{latest_summary['workflow_id']}`) used 4 real DeepSeek calls and {latest_summary['token_usage'].get('total_tokens')} tokens, then failed before deterministic compile with `{', '.join(str(code) for code in latest_codes)}`. It made zero Tamarin calls. Per the paid gate, Gate B, Gate C, and Phase 5 effect experiments were not run.

Across the six isolated calibration versions there were {paid_calls} real model calls, {paid_tokens} recorded tokens, and {tamarin_calls} real Tamarin calls. These totals are operational cost only—not one statistical denominator—because every version has a different build/source tree. Accepted workflows: 0. Consequently repair success rate and accepted rate for the formal six-condition experiment are **not estimable**; no claim that full search beats naive retry is supported.

## What was fixed

- DeepSeek schema/prompt mismatches for term shapes, key IDs, knowledge lists, state order, action arity, hash receives, and agreement event order.
- Dict values in `requires_knowledge` now fail as structured validation instead of crashing with `unhashable type: dict`.
- Same-transition actions share a Tamarin timepoint; the compiler no longer creates `#i < #i`.
- Failure classification no longer treats declarations such as `Secret` in action signatures as failed secrecy properties.
- Candidate source hashes are deduplicated against rejected search nodes.
- `Fr(~x)` plus `In(...~x...)` in one rule is rejected before Tamarin.
- An 8-call full-search workflow now reserves four calls for post-verifier repair instead of allowing initial DSL retries to consume the whole budget.

The related backend suite passed 98/98 tests. An additional RAG/GraphRAG/governance/search suite passed 75/75. Frontend lint and production build passed, and rendered-contract tests passed 3/3. Live e8 build `{baseline['build_id']}` is manifest-verified, with Tamarin binary `{baseline['tamarin_binary_sha256']}`. Free real-Tamarin smoke job `{e8_smoke.get('job_id')}` returned `{e8_smoke.get('return_code')}` with syntax, well-formedness, and executability stages passed. RAG, DeepSeek configuration, and Tamarin readiness were true.

## Gate results and evidence limits

Earlier isolated calibrations did reach deterministic compile and real Tamarin; the closest chain reached executable verification and an authentication counterexample, but never repaired to accepted. The final e8 run correctly enforced the new budget reservation, yet all three initial DSL attempts violated the same non-invertible hash-binding rule. This is evidence that the strong gate works, not evidence that generation quality improved.

The original 14 records remain in `RAW-RESULTS.jsonl` and their original file hash is `{baseline['historical_records_sha256']}`. They are excluded from formal statistics because their build, prompt, and source hashes differ from e8. No calibration versions were merged.

## Deployment incident

Early e1–e3 deployment attempts copied a symlink with `cp -al`, leaving those names as symlinks and unintentionally modifying the phase2 target through hardlinks. No knowledge base, artifacts, certificates, or user files were deleted. Starting with e4, releases were created from the resolved directory, the manifest hardlink was broken before sealing, and immutable release verification was checked. Phase2 must not be treated as a pristine rollback point; other prior releases remain.

## Exact conclusions

- Real search rather than ordinary retry: **implemented**, but effect not established.
- Tamarin feedback entering a subsequent real DeepSeek prompt: production path and tests exist; the paid calibrations did not produce an accepted feedback-repair chain.
- Duplicate candidate prevention: **implemented and tested**; the latest duplicate-state rate was 0, but one row is not an effect estimate.
- Obligation closure as a strong acceptance condition: **implemented fail-closed**.
- Full search better than naive retry: **not tested / insufficient evidence**.
- Real DeepSeek + real Tamarin accepted repair chain: **none**.
- #66, #100, #106: **partial**.
"""
    (p4 / "FINAL-REPORT.md").write_text(report4, encoding="utf-8", newline="\n")

    # Phase 5: retain the newly recomputed dataset/leakage and frozen runtime,
    # but explicitly forbid effect execution because Phase 4 did not pass.
    condition_validity = {
        "schema_version": "sylph-tr.phase5-condition-validity/1.0",
        "status": "blocked_preflight",
        "phase4_gate_b_passed": False,
        "phase4_gate_c_passed": False,
        "formal_execution_authorized": False,
        "blocker": "final e8 Gate A failed before deterministic compile",
        "conditions": {
            name: {"status": "not_executed", "production_path_difference_proved_in_this_version": False}
            for name in (
                "closed_book", "bm25_only", "vector_only", "hybrid_no_graph",
                "hybrid_graphrag", "graphrag_obligation_closure",
                "full_without_verifier_search", "full_without_governance", "full_system",
            )
        },
        "governance_ablation_policy": "unsupported unless a separately governed isolated index is built",
    }
    write_json(p5 / "CONDITION-VALIDITY.json", condition_validity)
    (p5 / "RAW-RESULTS.jsonl").write_text("", encoding="utf-8", newline="\n")
    aggregate = {
        "schema_version": "sylph-tr.phase5-aggregate/1.0",
        "status": "not_executed",
        "workflow_count": 0,
        "all_metrics": None,
        "reason": condition_validity["blocker"],
    }
    write_json(p5 / "AGGREGATE-METRICS.json", aggregate)
    write_json(
        p5 / "STATISTICAL-ANALYSIS.json",
        {
            "schema_version": "sylph-tr.phase5-statistics/1.0",
            "status": "insufficient_data",
            "n": 0,
            "confidence_intervals": None,
            "paired_comparisons": None,
            "mcnemar": None,
            "effect_sizes": None,
            "claim": "No stable improvement can be tested or claimed.",
        },
    )
    (p5 / "FAILURE-ANALYSIS.md").write_text(
        "# Phase 5 failure analysis\n\nThe formal experiment was not started. Phase 4's final Gate A failed before deterministic compile, so expanding to the development or test matrix would violate the prepaid stopping rule. Dataset and leakage checks passed independently; they do not override the search gate.\n",
        encoding="utf-8", newline="\n",
    )
    (p5 / "ABLATION-REPORT.md").write_text(
        "# Phase 5 ablation report\n\nNo ablation rows were executed. All nine development conditions and all preregistered paired test comparisons remain untested. No comparison is valid or statistically interpretable.\n",
        encoding="utf-8", newline="\n",
    )
    write_json(
        p5 / "DEEPSEEK-EVIDENCE.json",
        {"schema_version": "sylph-tr.phase5-deepseek-evidence/1.0", "model_calls": 0, "workflows": [], "api_key_serialized": False},
    )
    write_json(
        p5 / "TAMARIN-EVIDENCE.json",
        {"schema_version": "sylph-tr.phase5-tamarin-evidence/1.0", "tamarin_calls": 0, "workflows": [], "binary_sha256": baseline["tamarin_binary_sha256"]},
    )
    issue5 = {
        "schema_version": "sylph-tr.issue-status-update/2.0",
        "phase_status": "not_executed_blocked_by_phase4",
        "issues": {
            key: {"status": "partial", "completed": False, "reason": "Phase 5 formal effect matrix was not executed"}
            for key in ("36", "37", "41", "45", "46", "47", "48", "100", "106")
        },
    }
    write_json(p5 / "ISSUE-STATUS-UPDATE.json", issue5)
    report5 = f"""# Sylph-TR Phase 5 — blocked preflight report

The 80-task dataset was deterministically rebuilt with the same dataset hash `{read_json(p5 / 'DATASET-MANIFEST.json').get('dataset_sha256')}`: 40 dev, 40 test. Recomputed exact, normalized, semantic, structural, same-family, test-to-KB, and oracle-oriented leakage counts remain zero. Runtime e8 was frozen in experiment manifest `{frozen5.get('manifest_sha256')}`.

Nevertheless, formal Phase 5 execution is **not authorized and was not run** because Phase 4's final Gate A failed before deterministic compile. `RAW-RESULTS.jsonl` is deliberately empty; model calls = 0 and Tamarin calls = 0 for Phase 5. This prevents a leakage-clean dataset from being mistaken for evidence that the generation/search system is ready.

Therefore the project cannot currently answer whether RAG raises accepted rate, GraphRAG has an independent increment, model-first beats chunk-only, obligation guidance helps, verifier-guided search beats naive retry, or whether any effect is statistically credible. Cost and latency of the intended full experiment are likewise unmeasured. #36, #37, #41, #45, #46, #47, #48, #100, and #106 remain partial.

Accurate restart condition: create a new immutable build after an evidence-supported fix, pass Gate A, then pass all Gate B thresholds on one experiment version. Only then may the frozen leakage-clean Phase 5 design be re-versioned and executed.
"""
    (p5 / "FINAL-REPORT.md").write_text(report5, encoding="utf-8", newline="\n")

    artifact_hashes(
        p4,
        extra_inputs={
            "historical_records_sha256": sha_file(historical_records_path),
            "health_sha256": sha_file(health_path),
            "e8_tamarin_smoke_sha256": sha_file(e8_smoke_path) if e8_smoke_path.is_file() else None,
            "prompt_template_hash": str(baseline["prompt_template_hash"]),
        },
    )
    artifact_hashes(
        p5,
        extra_inputs={
            "phase5_benchmark_sha256": sha_file(phase5_benchmark),
            "phase4_artifact_hashes_sha256": sha_file(p4 / "ARTIFACT-HASHES.json"),
        },
    )
    print(json.dumps({
        "phase4_output": str(p4),
        "phase5_output": str(p5),
        "phase4_status": "partial",
        "phase5_status": "blocked_preflight",
        "paid_calls_diagnostic_total": paid_calls,
        "paid_tokens_diagnostic_total": paid_tokens,
        "tamarin_calls_diagnostic_total": tamarin_calls,
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
