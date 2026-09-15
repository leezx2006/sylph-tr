#!/usr/bin/env python3
"""Bounded production RAG/GraphRAG ablation using DeepSeek and VM Tamarin.

The frozen cases are read-only evaluation inputs.  They are never added to an
index, prompt example library, training set, or oracle.  The three conditions
exercise the same production LangGraph and differ only in retrieval policy.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import random
import time
from typing import Any, Mapping
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[2]
DATASET = ROOT / "benchmarks" / "effectiveness" / "typed-dsl-evaluation-v1.json"
DEFAULT_CASES = ("tdsl-01-01", "tdsl-03-01", "tdsl-07-01")
CONDITIONS = ("closed_book", "hybrid_no_graph", "hybrid")
TERMINAL_STATES = {"succeeded", "rejected", "failed", "cancelled", "interrupted"}


def canonical_hash(value: Any) -> str:
    encoded = json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def file_hash(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def request_json(base_url: str, path: str, payload: Mapping[str, Any] | None = None,
                 *, timeout: int = 180) -> dict[str, Any]:
    body = None if payload is None else json.dumps(payload, ensure_ascii=False).encode("utf-8")
    request = Request(
        f"{base_url.rstrip('/')}{path}", data=body,
        method="GET" if payload is None else "POST",
        headers={
            "Accept": "application/json",
            "X-Sylph-TR-Client": "benchmark-console",
            **({"Content-Type": "application/json"} if body else {}),
        },
    )
    with urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def load_cases(case_ids: list[str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    dataset = json.loads(DATASET.read_text(encoding="utf-8"))
    declared_dataset_hash = dataset.get("dataset_sha256")
    dataset_without_hash = {key: value for key, value in dataset.items() if key != "dataset_sha256"}
    if declared_dataset_hash != canonical_hash(dataset_without_hash):
        raise RuntimeError("frozen evaluation dataset canonical hash is invalid")
    by_id = {str(row["id"]): row for row in dataset["cases"]}
    missing = sorted(set(case_ids) - set(by_id))
    if missing:
        raise ValueError(f"unknown frozen case ids: {missing}")
    selected = []
    for case_id in case_ids:
        row = dict(by_id[case_id])
        declared_case_hash = row.pop("case_sha256")
        if declared_case_hash != canonical_hash(row):
            raise RuntimeError(f"frozen case hash is invalid: {case_id}")
        row["case_sha256"] = declared_case_hash
        selected.append(row)
    return dataset, selected


def wait_workflow(base_url: str, workflow_id: str, deadline_seconds: int) -> dict[str, Any]:
    deadline = time.monotonic() + deadline_seconds
    while True:
        workflow = request_json(base_url, f"/api/generation-workflows/{workflow_id}", timeout=180)
        if workflow.get("state") in TERMINAL_STATES:
            return workflow
        if time.monotonic() >= deadline:
            raise TimeoutError(f"workflow {workflow_id} exceeded experiment wall-time budget")
        time.sleep(2)


def stage_statuses(workflow: Mapping[str, Any]) -> dict[str, str]:
    verification = workflow.get("verification")
    if not isinstance(verification, Mapping):
        return {}
    results = verification.get("results")
    if not isinstance(results, list) or not results or not isinstance(results[0], Mapping):
        return {}
    stages = results[0].get("stages")
    if not isinstance(stages, list):
        return {}
    return {
        str(stage.get("name")): str(stage.get("outcome"))
        for stage in stages if isinstance(stage, Mapping)
    }


def retrieval_evidence(workflow: Mapping[str, Any]) -> dict[str, Any]:
    retrieval = workflow.get("retrieval")
    retrieval = retrieval if isinstance(retrieval, Mapping) else {}
    hits = retrieval.get("hits") if isinstance(retrieval.get("hits"), list) else []
    rag_evidence = workflow.get("rag_evidence")
    rag_evidence = rag_evidence if isinstance(rag_evidence, Mapping) else {}
    graph = retrieval.get("graph") if isinstance(retrieval.get("graph"), Mapping) else {}
    return {
        "evaluation_retrieval_mode": retrieval.get("evaluation_retrieval_mode"),
        "retriever": retrieval.get("retriever"),
        "corpus_hash": retrieval.get("corpus_hash"),
        "knowledge_graph_hash": retrieval.get("knowledge_graph_hash") or retrieval.get("graph_hash"),
        "graph_version": retrieval.get("graph_version") or graph.get("graph_version"),
        "graph_context_hash": retrieval.get("graph_context_hash") or graph.get("context_hash"),
        "selected_graph_documents": (
            retrieval.get("selected_graph_documents") or graph.get("selected_documents", [])
        ),
        "selected_graph_path_hashes": [
            row.get("path_content_sha256") for row in (
                retrieval.get("selected_graph_paths") or graph.get("selected_paths", [])
            ) if isinstance(row, Mapping)
        ],
        "graph_hashes": retrieval.get("graph_hashes", []),
        "planned_queries": retrieval.get("planned_queries", []),
        "hit_ids": [row.get("chunk_id") for row in hits if isinstance(row, Mapping)],
        "hit_count": len(hits),
        "context_injected": rag_evidence.get("context_injected"),
        "context_sha256": rag_evidence.get("context_sha256"),
        "prompt_binding": rag_evidence.get("retrieval_binding"),
    }


def summarize(records: list[dict[str, Any]]) -> dict[str, Any]:
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        grouped[record["condition"]].append(record)
    aggregates = {}
    for condition in CONDITIONS:
        rows = grouped[condition]
        n = len(rows)
        eligible = [row for row in rows if row.get("effect_eligible") is True]
        valid_n = len(eligible)
        aggregates[condition] = {
            "n": n,
            "effect_eligible_n": valid_n,
            "accepted_rate": (
                sum(bool(row.get("accepted")) for row in eligible) / valid_n if valid_n else None
            ),
            "tamarin_reached_rate": (
                sum(bool(row.get("tamarin_reached")) for row in eligible) / valid_n
                if valid_n else None
            ),
            "syntax_wellformed_pass_rate": (
                sum(row.get("syntax_wellformed_passed") is True for row in eligible) / valid_n
                if valid_n else None
            ),
            "mean_model_calls": sum(int(row.get("model_usage", {}).get("call_count", 0)) for row in rows) / n if n else None,
            "total_tokens": sum(int(row.get("model_usage", {}).get("total_tokens", 0) or 0) for row in rows),
            "tamarin_calls": sum(int(row.get("tamarin_call_usage", 0)) for row in rows),
        }
    pairs = {}
    for left, right, name in (
        ("closed_book", "hybrid_no_graph", "rag_without_graph_minus_closed_book"),
        ("hybrid_no_graph", "hybrid", "graph_increment_over_rag"),
        ("closed_book", "hybrid", "full_retrieval_minus_closed_book"),
    ):
        per_case = []
        for case_id in sorted({row["case_id"] for row in records}):
            a = next((row for row in grouped[left] if row["case_id"] == case_id), None)
            b = next((row for row in grouped[right] if row["case_id"] == case_id), None)
            if a and b and a.get("effect_eligible") is True and b.get("effect_eligible") is True:
                per_case.append(int(bool(b.get("accepted"))) - int(bool(a.get("accepted"))))
        pairs[name] = {
            "n_pairs": len(per_case),
            "accepted_rate_difference": sum(per_case) / len(per_case) if per_case else None,
            "per_case_differences": per_case,
        }
    return {"aggregates": aggregates, "paired_effects": pairs}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://localhost:3000/api/sylph")
    parser.add_argument("--cases", nargs="+", default=list(DEFAULT_CASES))
    parser.add_argument("--model", default="deepseek-chat")
    parser.add_argument("--model-call-budget", type=int, default=3)
    parser.add_argument("--tamarin-call-budget", type=int, default=12)
    parser.add_argument("--max-rounds", type=int, default=1)
    parser.add_argument("--max-paid-calls", type=int, default=27)
    parser.add_argument("--max-workflows", type=int, default=9)
    parser.add_argument("--workflow-deadline", type=int, default=900)
    parser.add_argument("--seed", type=int, default=20260816)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not 1 <= args.model_call_budget <= 12:
        parser.error("--model-call-budget must be between 1 and 12")
    if not 1 <= args.tamarin_call_budget <= 24:
        parser.error("--tamarin-call-budget must be between 1 and 24")

    dataset, cases = load_cases(args.cases)
    schedule = [(case, condition) for case in cases for condition in CONDITIONS]
    if len(schedule) > args.max_workflows:
        raise RuntimeError("schedule exceeds --max-workflows")
    authorized_paid_calls = len(schedule) * args.model_call_budget
    if authorized_paid_calls > args.max_paid_calls:
        raise RuntimeError("schedule exceeds --max-paid-calls")
    random.Random(args.seed).shuffle(schedule)

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    output = (args.output or ROOT / "artifacts" / f"production-rag-graph-ab-{timestamp}").resolve()
    output.mkdir(parents=True, exist_ok=False)
    (output / "workflows").mkdir()
    (output / "candidates").mkdir()

    health = request_json(args.base_url, "/api/health", timeout=180)
    rag = request_json(args.base_url, "/api/rag", timeout=240)
    if health.get("status") != "ok" or not health.get("checks", {}).get("deepseek", {}).get("ready"):
        raise RuntimeError("production backend or DeepSeek is not ready")
    if rag.get("governance", {}).get("benchmark_generation_leakage_count") != 0:
        raise RuntimeError("benchmark leakage is non-zero; refusing experiment")

    records: list[dict[str, Any]] = []
    for index, (case, condition) in enumerate(schedule, start=1):
        started = time.monotonic()
        print(f"[{index}/{len(schedule)}] {case['id']} condition={condition}", flush=True)
        payload = {
            **case["input"],
            "model": args.model,
            "reasoning_mode": "structured_cot",
            "retrieval_mode": condition,
            "max_rounds": args.max_rounds,
            "model_call_budget": args.model_call_budget,
            "tamarin_call_budget": args.tamarin_call_budget,
            "timeout_seconds": min(600, int(case["budgets"]["wall_time_seconds"])),
            "extra_instruction": (
                "This is a blinded evaluation input. Do not infer an oracle. "
                "Return only the requested structured artifacts and obey all typed DSL constraints."
            ),
        }
        created = request_json(args.base_url, "/api/generation-workflows", payload, timeout=180)
        workflow = wait_workflow(args.base_url, str(created["workflow_id"]), args.workflow_deadline)
        safe_workflow = dict(workflow)
        # Responses contain hashes and usage, never API credentials.  Keep full auditable state.
        (output / "workflows" / f"{case['id']}__{condition}.json").write_text(
            json.dumps(safe_workflow, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
        )
        source = workflow.get("model_spthy")
        source_sha256 = None
        if isinstance(source, str) and source:
            candidate = output / "candidates" / f"{case['id']}__{condition}.spthy"
            candidate.write_text(source, encoding="utf-8")
            source_sha256 = hashlib.sha256(source.encode("utf-8")).hexdigest()
        stages = stage_statuses(workflow)
        usage = workflow.get("model_usage_summary")
        usage = dict(usage) if isinstance(usage, Mapping) else {}
        record = {
            "case_id": case["id"], "case_sha256": case["case_sha256"],
            "protocol_family": case["protocol_family"], "split": case["split"],
            "condition": condition, "workflow_id": workflow["workflow_id"],
            "state": workflow.get("state"), "accepted": bool(workflow.get("accepted")),
            "terminal_reason": workflow.get("terminal_reason"),
            "effect_eligible": (
                int(usage.get("usage_record_count", 0) or 0) > 0
                and "Insufficient Balance" not in str(workflow.get("terminal_reason", ""))
            ),
            "model_sha256": source_sha256, "model_usage": usage,
            "model_call_budget": args.model_call_budget,
            "model_budget_respected": int(usage.get("call_count", 0)) <= args.model_call_budget,
            "tamarin_call_usage": int(workflow.get("tamarin_call_usage", 0) or 0),
            "tamarin_call_budget": args.tamarin_call_budget,
            "tamarin_budget_respected": int(workflow.get("tamarin_call_usage", 0) or 0) <= args.tamarin_call_budget,
            "retrieval": retrieval_evidence(workflow),
            "tamarin_reached": bool(stages), "tamarin_stages": stages,
            "syntax_wellformed_passed": stages.get("syntax_wellformed") == "passed",
            "obligation_certificate": workflow.get("obligation_certificate"),
            "artifact_hashes": workflow.get("artifact_hashes", {}),
            "duration_seconds": round(time.monotonic() - started, 3),
        }
        records.append(record)
        (output / "records.jsonl").write_text(
            "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in records), encoding="utf-8"
        )
        print(
            f"  state={record['state']} accepted={record['accepted']} "
            f"model_calls={usage.get('call_count', 0)} tokens={usage.get('total_tokens', 0)} "
            f"tamarin_calls={record['tamarin_call_usage']}", flush=True,
        )

    report = {
        "schema_version": "1.0", "generated_at": datetime.now(timezone.utc).isoformat(),
        "claim_scope": "bounded_three-case_pilot_not_population_accuracy",
        "design": {
            "dataset_path": DATASET.relative_to(ROOT).as_posix(),
            "dataset_file_sha256": file_hash(DATASET),
            "dataset_canonical_sha256": dataset["dataset_sha256"],
            "dataset_status": dataset["status"], "selected_cases": args.cases,
            "conditions": list(CONDITIONS), "schedule_seed": args.seed,
            "schedule_sha256": canonical_hash([(case["id"], condition) for case, condition in schedule]),
            "model": args.model, "model_call_budget_per_workflow": args.model_call_budget,
            "authorized_paid_call_ceiling": authorized_paid_calls,
            "tamarin_call_budget_per_workflow": args.tamarin_call_budget,
            "max_rounds": args.max_rounds,
            "isolation_interpretation": "evaluation cases are query inputs only and never corpus/training/oracle records",
        },
        "runtime": {
            "build_id": health.get("release", {}).get("build_id"),
            "release_verified": health.get("release", {}).get("verified"),
            "tamarin_version": health.get("checks", {}).get("tamarin", {}).get("version"),
            "tamarin_binary_sha256": health.get("checks", {}).get("tamarin", {}).get("binary_sha256"),
            "retriever": rag.get("retriever"), "corpus_hash": rag.get("corpus_hash"),
            "governance_corpus_hash": rag.get("governance", {}).get("corpus_hash"),
            "knowledge_graph_hash": rag.get("graphrag", {}).get("graph_hash"),
            "benchmark_generation_leakage_count": rag.get("governance", {}).get("benchmark_generation_leakage_count"),
        },
        "actual_usage": {
            "model_call_attempts": sum(int(row["model_usage"].get("call_count", 0)) for row in records),
            "total_tokens": sum(int(row["model_usage"].get("total_tokens", 0) or 0) for row in records),
            "tamarin_calls": sum(int(row["tamarin_call_usage"]) for row in records),
        },
        "summary": summarize(records), "records": records,
        "limitations": [
            "Three cases provide a paired pilot, not a statistically powered estimate over all 40 frozen cases.",
            "An accepted formal model is conditional on the encoded protocol interpretation and threat model.",
            "A zero or negative effect is retained; no failed record is removed from the denominator.",
        ],
    }
    report_path = output / "report.json"
    report_path.write_text(json.dumps(report, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    hashes = {
        "report_sha256": file_hash(report_path),
        "records_sha256": file_hash(output / "records.jsonl"),
    }
    (output / "artifact-hashes.json").write_text(
        json.dumps(hashes, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(json.dumps({"output": str(output), "usage": report["actual_usage"], "summary": report["summary"], **hashes}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
