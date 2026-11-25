"""Frozen-budget, process-isolated ablation; structural labels are not semantics."""
import argparse
import json
import math
import os
from pathlib import Path
import statistics
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "src"))
from sylph_tr.rag.paper_collection import digest, json_bytes
from sylph_tr.rag.paper_reference_runtime import PaperReferenceIndex

CONDITIONS = [f"{unit}-{mode}" for unit in ("file", "mechanism")
    for mode in ("bm25_only", "neural_only", "hybrid")] + ["mechanism-summary-bm25_only", "mechanism-summary-hybrid"]


def case_result(index, case, result, *, mechanism):
    candidates = [r["id"] for r in result["ranking"]["hits"]]
    parent = lambda key: index.mechanisms.mechanisms[key]["parent_id"] if mechanism else key
    source = case.get("expected_source")
    matches = lambda key: bool(source) and any(o["source_id"] == source for o in index.documents[parent(key)]["origins"])
    contexts = [r["document_id"] for r in result["hits"]]
    target = case.get("expected_root_unit_id")
    candidate_target = context_target = None
    if target:
        candidate_target = any(target in index.mechanisms.mechanisms[k]["required_unit_ids"] for k in candidates) if mechanism else case["expected_parent_id"] in candidates
        context_target = any(u["unit_id"] == target for u in result["units"]) if mechanism else case["expected_parent_id"] in contexts
    deps = ({status: sum(index.mechanisms.mechanisms[k]["dependency_status"] == status for k in candidates)
        for status in ("bounded_symbol_closure", "unresolved")} if mechanism else {"unestablished": len(candidates)})
    return {"candidate_ids": candidates, "context_ids": contexts,
        "source_rank": next((i + 1 for i, k in enumerate(candidates) if matches(k)), None),
        "context_source": any(matches(k) for k in contexts), "structural_target_candidate_coverage": candidate_target,
        "structural_target_context_coverage": context_target, "dependency_observations": deps,
        "context_characters": result["characters_used"], "estimated_tokens": result["estimated_tokens"],
        "omissions": result["omissions"], "shared_unit_references": result.get("shared_unit_references", 0),
        "actual_context_units": len(result.get("units", [])), "applicability": "pending; no actual target binding",
        "condition_conflict": None, "citation_entailment": "not_judged", "semantic_mechanism_relevance": "not_judged"}


def _save(path, value):
    """Atomic replacement only inside this new run's mutable progress files."""
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_bytes(json_bytes(value))
    temporary.replace(path)


def run_condition(staged, cases_path, output, condition):
    """Worker: durable starts/results, including initialization failures."""
    data = json.loads(cases_path.read_bytes())
    cases, budgets = data["cases"], data["budgets"]
    output.mkdir(parents=True, exist_ok=False)
    config = staged / (condition + ".json")
    state = {"condition": condition, "phase": "initializing", "planned_denominator": len(cases),
        "config_sha256": digest(config.read_bytes()) if config.is_file() else None}
    _save(output / "state.json", state)
    index = None
    tick = time.perf_counter()
    try:
        index = PaperReferenceIndex(ROOT, config_path=config)
    except (Exception, KeyboardInterrupt) as error:
        state.update(phase="initialization_failed", error=f"{type(error).__name__}: {error}")
        _save(output / "state.json", state)
        return 2
    state.update(phase="querying", cold_initialization_seconds=time.perf_counter() - tick)
    _save(output / "state.json", state)
    try:
        for ordinal, case in enumerate(cases):
            row = {"condition": condition, **case, "status": "running"}
            path = output / f"row-{ordinal:02}.json"
            _save(path, row)
            tick = time.perf_counter()
            try:
                result = index.diagnostic(case["query"], **budgets)
                row.update(case_result(index, case, result, mechanism=condition.startswith("mechanism")), status="executed")
                (output / f"result-{ordinal:02}.json").write_bytes(json_bytes(result))
            except (Exception, KeyboardInterrupt) as error:
                row.update(status="cancelled" if isinstance(error, KeyboardInterrupt) else "failed",
                    error=f"{type(error).__name__}: {error}")
            row["elapsed_seconds"] = time.perf_counter() - tick
            _save(path, row)
            print(json.dumps({"condition": condition, "case": case.get("id", ordinal),
                "status": row["status"], "elapsed_seconds": row["elapsed_seconds"]}), flush=True)
            if row["status"] == "cancelled":
                state["phase"] = "cancelled"
                break
        else:
            state["phase"] = "completed"
    finally:
        index.close()
        _save(output / "state.json", state)
    return 0 if state["phase"] == "completed" else 3


def recover_condition(directory, cases, condition, returncode):
    """Include interrupted and unstarted cases after a native/worker exit."""
    state_path = directory / "state.json"
    state = json.loads(state_path.read_bytes()) if state_path.is_file() else {"phase": "worker_not_started"}
    if returncode and state["phase"] in {"initializing", "querying"}:
        suffix = "timed_out" if returncode == "timeout" else "interrupted"
        state["phase"] = "initialization_" + suffix if state["phase"] == "initializing" else suffix
    rows = []
    for ordinal, case in enumerate(cases):
        path = directory / f"row-{ordinal:02}.json"
        row = json.loads(path.read_bytes()) if path.is_file() else {"condition": condition, **case,
            "status": "not_executed", "reason": state["phase"]}
        if row["status"] == "running":
            row.update(status="timed_out" if returncode == "timeout" else "interrupted",
                error=f"worker exited during this query: {returncode}")
        rows.append(row)
    return rows, state


def summarize(rows, state, returncode):
    times = sorted(r["elapsed_seconds"] for r in rows if "elapsed_seconds" in r)
    labelled = [r for r in rows if r.get("expected_source")]
    anchored = [r for r in rows if r.get("expected_root_unit_id")]
    return {"status": state["phase"], "worker_exit_code": returncode, "config_sha256": state.get("config_sha256"),
        "planned_denominator": len(rows), **{s: sum(r["status"] == s for r in rows) for s in
            ("executed", "failed", "cancelled", "interrupted", "timed_out", "not_executed")},
        "initialization_error": state.get("error"), "source_labelled_denominator": len(labelled),
        "source_at_5": sum(r.get("source_rank") is not None for r in labelled),
        "context_source": sum(r.get("context_source") is True for r in labelled),
        "source_mrr_at_5": sum(1/r["source_rank"] for r in labelled if r.get("source_rank"))/len(labelled) if labelled else None,
        "structural_target_denominator": len(anchored),
        "structural_target_candidate_coverage": sum(r.get("structural_target_candidate_coverage") is True for r in anchored),
        "structural_target_context_coverage": sum(r.get("structural_target_context_coverage") is True for r in anchored),
        "cold_initialization_seconds": state.get("cold_initialization_seconds"),
        "query_seconds": {"p50": statistics.median(times), "p95_sample": times[math.ceil(.95*len(times))-1],
            "maximum": max(times), "n": len(times)} if times else None,
        "mean_context_characters_per_planned_case": sum(r.get("context_characters", 0) for r in rows)/len(rows),
        "mean_estimated_tokens_per_planned_case": sum(r.get("estimated_tokens", 0) for r in rows)/len(rows),
        "shared_unit_references": sum(r.get("shared_unit_references", 0) for r in rows),
        "condition_conflict_rate": None, "unknown_conditions": "all unreviewed, no target binding",
        "semantic_mechanism_relevance": "not_judged", "citation_entailment": "not_judged"}


def evaluate(staged, cases_path, output, *, condition_timeout_seconds=300):
    if type(condition_timeout_seconds) is not int or not 1 <= condition_timeout_seconds <= 3600:
        raise ValueError("condition timeout must be 1..3600 seconds")
    output.mkdir(parents=True, exist_ok=False)
    raw = cases_path.read_bytes()
    data = json.loads(raw)
    cases = data["cases"]
    (output / "frozen-cases.json").write_bytes(raw)
    rows = [{"condition": condition, **case, "status": "not_executed", "reason": "worker_not_started"}
        for condition in CONDITIONS for case in cases]
    summaries = {condition: {"status": "not_started", "planned_denominator": len(cases),
        "executed": 0, "not_executed": len(cases)} for condition in CONDITIONS}
    env = {**os.environ, "HF_HUB_OFFLINE": "1", "TRANSFORMERS_OFFLINE": "1", "DEEPSEEK_API_KEY": ""}
    report = {"cases_sha256": digest(raw), "budgets": data["budgets"], "conditions": summaries, "rows": rows,
        "planned_conditions": CONDITIONS, "process_isolation": "one sequential worker per condition",
        "condition_timeout_seconds": condition_timeout_seconds,
        "labels": "development source lookups/structural anchors; no expert semantic or blind labels",
        "mechanism_scope": "licensed Tamarin rule anchors; file baseline also contains other languages",
        "failure_denominators_preserved": True, "external_llm_calls": 0, "proof_experiments": 0,
        "model_adoption": "not_measured", "security_benefit": "not_measured", "production_capacity": "not_established"}
    _save(output / "report.json", report)
    for condition in CONDITIONS:
        directory = output / condition
        command = [sys.executable, "-X", "utf8", str(Path(__file__).resolve()), "--staged", str(staged),
            "--cases", str(cases_path), "--output", str(directory), "--condition", condition]
        with (output / (condition + ".log")).open("wb") as stream:
            try:
                result = subprocess.run(command, cwd=ROOT, env=env, stdout=stream, stderr=subprocess.STDOUT,
                    check=False, timeout=condition_timeout_seconds)
                returncode = result.returncode
            except subprocess.TimeoutExpired:
                returncode = "timeout"
        (output / (condition + "-supervisor.json")).write_bytes(json_bytes({"command": command,
            "timeout_seconds": condition_timeout_seconds, "returncode": returncode}))
        current, state = recover_condition(directory, cases, condition, returncode)
        rows[:] = [r for r in rows if r["condition"] != condition] + current
        summaries[condition] = summarize(current, state, returncode)
        print(json.dumps({"condition": condition, "state": state["phase"], "exit_code": returncode}), flush=True)
        _save(output / "report.json", report)
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--staged", type=Path, required=True)
    p.add_argument("--cases", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--condition", choices=CONDITIONS)
    p.add_argument("--condition-timeout-seconds", type=int, default=300)
    a = p.parse_args()
    if a.condition:
        raise SystemExit(run_condition(a.staged.resolve(), a.cases.resolve(), a.output.resolve(), a.condition))
    report = evaluate(a.staged.resolve(), a.cases.resolve(), a.output.resolve(),
        condition_timeout_seconds=a.condition_timeout_seconds)
    print(json.dumps(report["conditions"], ensure_ascii=False, indent=2))
    raise SystemExit(1 if any(r["worker_exit_code"] or r["failed"] for r in report["conditions"].values()) else 0)
