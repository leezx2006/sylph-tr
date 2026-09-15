#!/usr/bin/env python3
"""Run a paired small-sample LLM generation uplift experiment via the canonical API.

The baseline and treatment use the same frozen tasks, provider, model, reasoning
effort, and maximum model/Tamarin call budgets.  The manipulated factor is the
generation policy:

* baseline: one closed-book generation (no repair rounds);
* treatment: verifier-conditioned hybrid RAG plus bounded online repair.

Success is fail-closed canonical acceptance after typed-DSL validation,
deterministic compilation, rule sealing, and real Tamarin proof closure.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
TERMINAL_STATES = {"succeeded", "rejected", "failed", "cancelled", "interrupted"}
DEFAULT_TASK_IDS = (
    "p5-test-vpn_secure_channel-01",
    "p5-test-openid4vci_holder_binding-02",
    "p5-test-stateful_access_control-04",
)
ARMS = {
    "single_closed_book": {
        "search_ablation": "single_generation",
        "retrieval_mode": "closed_book",
        "max_rounds": 1,
    },
    "full_online_rag": {
        "search_ablation": "full_verifier_guided_search",
        "retrieval_mode": "hybrid",
        "max_rounds": 5,
    },
}


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def canonical_sha256(value: Any) -> str:
    material = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def request_json(
    base_url: str,
    path: str,
    *,
    payload: Mapping[str, Any] | None = None,
    timeout: int = 60,
) -> dict[str, Any]:
    data = None
    method = "GET"
    headers = {"Accept": "application/json", "X-Sylph-TR-Client": "benchmark-console"}
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        method = "POST"
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}{path}", data=data, headers=headers, method=method
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            parsed = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} for {path}: {body}") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError(f"non-object JSON response for {path}")
    return parsed


def stage_map(verification: Any) -> dict[str, Mapping[str, Any]]:
    stages: dict[str, Mapping[str, Any]] = {}
    if not isinstance(verification, Mapping):
        return stages
    for result in verification.get("results", []):
        if not isinstance(result, Mapping):
            continue
        for stage in result.get("stages", []):
            if isinstance(stage, Mapping) and isinstance(stage.get("name"), str):
                stages[str(stage["name"])] = stage
    return stages


def proof_passed(stage: Mapping[str, Any] | None) -> bool:
    if not isinstance(stage, Mapping) or stage.get("outcome") != "passed":
        return False
    details = stage.get("details")
    obligations = details.get("obligations") if isinstance(details, Mapping) else None
    return bool(obligations) and all(
        isinstance(row, Mapping) and row.get("observed") == "verified"
        for row in obligations
    )


def summarize_cell(task_id: str, arm: str, job: Mapping[str, Any]) -> dict[str, Any]:
    stages = stage_map(job.get("verification"))
    syntax = stages.get("syntax_wellformed", stages.get("syntax"))
    executable = stages.get("executability", stages.get("reachability"))
    security = stages.get("property_verification", stages.get("security_properties"))
    usage = job.get("model_usage_summary")
    if not isinstance(usage, Mapping):
        usage = {}
    local = job.get("local_derivability")
    if not isinstance(local, Mapping):
        local = job.get("knowledge_flow")
    terminal_reason = str(job.get("terminal_reason") or job.get("error") or "")
    row = {
        "task_id": task_id,
        "arm": arm,
        "workflow_id": job.get("workflow_id"),
        "state": job.get("state"),
        "structured_dsl_generated": isinstance(job.get("protocol_dsl"), Mapping),
        "dsl_valid": isinstance(job.get("dsl_validation"), Mapping)
        and job["dsl_validation"].get("passed") is True,
        "local_derivability_passed": isinstance(local, Mapping)
        and local.get("passed") is True,
        "rule_seal_passed": isinstance(job.get("rule_seal_report"), Mapping)
        and job["rule_seal_report"].get("passed") is True,
        "tamarin_syntax_passed": isinstance(syntax, Mapping)
        and syntax.get("outcome") == "passed",
        "executability_proved": proof_passed(executable),
        "security_goal_proved": proof_passed(security),
        "canonical_accepted": job.get("accepted") is True,
        "rounds": job.get("round_index", 0),
        "model_calls": job.get("model_calls", usage.get("call_count", 0)),
        "prompt_tokens": usage.get("prompt_tokens", 0),
        "completion_tokens": usage.get("completion_tokens", 0),
        "total_tokens": usage.get("total_tokens", 0),
        "tamarin_calls": job.get("tamarin_call_usage", 0),
        "patch_requests": job.get("patch_request_count", 0),
        "terminal_reason": terminal_reason[:2_000],
    }
    row["proof_endpoint_passed"] = bool(
        row["executability_proved"] and row["security_goal_proved"]
    )
    return row


def wilson_interval(successes: int, total: int, z: float = 1.959963984540054) -> list[float]:
    if total == 0:
        return [0.0, 1.0]
    p = successes / total
    denominator = 1 + z * z / total
    centre = (p + z * z / (2 * total)) / denominator
    radius = z * math.sqrt((p * (1 - p) + z * z / (4 * total)) / total) / denominator
    return [max(0.0, centre - radius), min(1.0, centre + radius)]


def exact_mcnemar_two_sided(baseline_only: int, treatment_only: int) -> float:
    discordant = baseline_only + treatment_only
    if discordant == 0:
        return 1.0
    tail_to = min(baseline_only, treatment_only)
    lower = sum(math.comb(discordant, k) for k in range(tail_to + 1)) / (2**discordant)
    return min(1.0, 2 * lower)


def build_report(
    experiment: Mapping[str, Any],
    selected_ids: Sequence[str],
    rows: Sequence[Mapping[str, Any]],
    health: Mapping[str, Any],
) -> dict[str, Any]:
    by_arm: dict[str, dict[str, Any]] = {}
    endpoints = (
        "structured_dsl_generated",
        "dsl_valid",
        "local_derivability_passed",
        "rule_seal_passed",
        "tamarin_syntax_passed",
        "executability_proved",
        "security_goal_proved",
        "proof_endpoint_passed",
        "canonical_accepted",
    )
    for arm in ARMS:
        arm_rows = [row for row in rows if row["arm"] == arm]
        counts = {key: sum(row.get(key) is True for row in arm_rows) for key in endpoints}
        accepted = counts["canonical_accepted"]
        by_arm[arm] = {
            "n": len(arm_rows),
            "counts": counts,
            "rates": {key: counts[key] / len(arm_rows) if arm_rows else 0.0 for key in endpoints},
            "canonical_acceptance_wilson_95": wilson_interval(accepted, len(arm_rows)),
            "total_model_calls": sum(int(row.get("model_calls") or 0) for row in arm_rows),
            "total_tamarin_calls": sum(int(row.get("tamarin_calls") or 0) for row in arm_rows),
            "total_tokens": sum(int(row.get("total_tokens") or 0) for row in arm_rows),
        }
    paired = []
    baseline_only = 0
    treatment_only = 0
    both = 0
    neither = 0
    for task_id in selected_ids:
        lookup = {
            str(row["arm"]): bool(row["canonical_accepted"])
            for row in rows
            if row["task_id"] == task_id
        }
        base = lookup.get("single_closed_book", False)
        treatment = lookup.get("full_online_rag", False)
        paired.append({"task_id": task_id, "baseline": base, "treatment": treatment})
        if base and treatment:
            both += 1
        elif base:
            baseline_only += 1
        elif treatment:
            treatment_only += 1
        else:
            neither += 1
    n = len(selected_ids)
    uplift = (treatment_only - baseline_only) / n if n else 0.0
    body = {
        "schema_version": "sylph-tr.llm-generation-uplift-small/1.0",
        "generated_at": utc_now(),
        "status": "exploratory_paired_pilot",
        "endpoint": (
            "canonical acceptance after typed DSL validation, deterministic compilation, "
            "per-rule Tamarin seal, executability proof, security-goal proof, and obligation closure"
        ),
        "claim_boundary": (
            "This estimates system-level generation uplift, not base-model training uplift. "
            "Natural-language semantic fidelity remains a separate independent evaluation endpoint."
        ),
        "provider": {
            "name": "codex_app_cli",
            "model": "gpt-5.6-sol",
            "reasoning_effort": "low",
            "sampling_seed_controlled": False,
        },
        "controls": {
            "paired_tasks": True,
            "same_model": True,
            "same_reasoning_effort": True,
            "same_model_call_ceiling": 12,
            "same_tamarin_call_ceiling": 24,
            "same_provider_call_timeout_seconds": 600,
            "baseline": ARMS["single_closed_book"],
            "treatment": ARMS["full_online_rag"],
        },
        "task_ids": list(selected_ids),
        "experiment_sha256": experiment.get("experiment_sha256")
        or canonical_sha256(experiment),
        "runtime": {
            "tamarin_version": health.get("checks", {}).get("tamarin", {}).get("version"),
            "tamarin_binary_sha256": health.get("checks", {}).get("tamarin", {}).get("binary_sha256"),
            "rag_corpus_hash": health.get("checks", {}).get("rag", {}).get("corpus_hash"),
            "knowledge_graph_hash": health.get("checks", {}).get("rag", {}).get("graphrag", {}).get("graph_hash"),
            "codex_cli_sha256": health.get("checks", {}).get("codex_app", {}).get("binary_sha256"),
            "prompt_version": health.get("generation_contract", {}).get("prompt_version"),
        },
        "by_arm": by_arm,
        "paired_outcomes": {
            "both": both,
            "baseline_only": baseline_only,
            "treatment_only": treatment_only,
            "neither": neither,
            "absolute_uplift": uplift,
            "mcnemar_exact_two_sided_p": exact_mcnemar_two_sided(baseline_only, treatment_only),
            "pairs": paired,
        },
        "rows": list(rows),
    }
    body["report_sha256"] = canonical_sha256(body)
    return body


def markdown_report(report: Mapping[str, Any]) -> str:
    lines = [
        "# Small paired LLM generation uplift experiment",
        "",
        f"Generated: `{report['generated_at']}`",
        "",
        "Primary success requires canonical acceptance after typed-DSL checks and real Tamarin proof closure.",
        "",
        "| Arm | n | DSL valid | Rule seal | Exec proved | Security proved | Accepted | Model calls | Tamarin calls |",
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for arm in ARMS:
        item = report["by_arm"][arm]
        count = item["counts"]
        lines.append(
            f"| {arm} | {item['n']} | {count['dsl_valid']} | {count['rule_seal_passed']} | "
            f"{count['executability_proved']} | {count['security_goal_proved']} | "
            f"{count['canonical_accepted']} | {item['total_model_calls']} | {item['total_tamarin_calls']} |"
        )
    paired = report["paired_outcomes"]
    lines.extend(
        [
            "",
            "## Paired result",
            "",
            f"Absolute uplift: `{paired['absolute_uplift']:.3f}`; "
            f"treatment-only successes: `{paired['treatment_only']}`; "
            f"baseline-only successes: `{paired['baseline_only']}`; "
            f"exact McNemar p: `{paired['mcnemar_exact_two_sided_p']:.4f}`.",
            "",
            "This is an exploratory three-task pilot. It supports a pipeline-effect claim only, not a statistically stable model-capability claim.",
            "",
            "## Per task",
            "",
            "| Task | Arm | DSL | Seal | Exec | Security | Accepted | Calls | Terminal reason |",
            "|---|---|---:|---:|---:|---:|---:|---:|---|",
        ]
    )
    for row in report["rows"]:
        reason = str(row["terminal_reason"]).replace("|", "\\|").replace("\n", " ")[:180]
        lines.append(
            f"| {row['task_id']} | {row['arm']} | {int(row['dsl_valid'])} | "
            f"{int(row['rule_seal_passed'])} | {int(row['executability_proved'])} | "
            f"{int(row['security_goal_proved'])} | {int(row['canonical_accepted'])} | "
            f"{row['model_calls']} | {reason} |"
        )
    lines.extend(["", f"Report SHA-256: `{report['report_sha256']}`", ""])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8788")
    parser.add_argument(
        "--experiment",
        type=Path,
        default=ROOT / "benchmarks" / "paper-b" / "small-validation-v6-security-proof.json",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=ROOT / "artifacts" / "llm-generation-uplift-small-timeout-fix-20260828",
    )
    parser.add_argument("--task-ids", nargs="*", default=list(DEFAULT_TASK_IDS))
    parser.add_argument("--arms", nargs="*", choices=tuple(ARMS), default=list(ARMS))
    parser.add_argument("--poll-seconds", type=float, default=5.0)
    parser.add_argument("--cell-timeout-seconds", type=int, default=7_200)
    parser.add_argument(
        "--skip-health-check",
        action="store_true",
        help="skip the expensive RAG health probe after readiness was checked externally",
    )
    args = parser.parse_args()

    experiment = json.loads(args.experiment.resolve().read_text(encoding="utf-8"))
    task_by_id = {str(task["task_id"]): task for task in experiment["tasks"]}
    unknown = set(args.task_ids) - set(task_by_id)
    if unknown:
        raise ValueError(f"unknown task ids: {sorted(unknown)}")
    output = args.output_dir.resolve()
    records = output / "records"
    records.mkdir(parents=True, exist_ok=True)
    health: dict[str, Any] = {}
    if not args.skip_health_check:
        health = request_json(args.base_url, "/api/health", timeout=180)
        required_ready = {
            key: health.get("checks", {}).get(key, {}).get("ready") is True
            for key in ("codex_app", "tamarin", "rag")
        }
        if not all(required_ready.values()):
            raise RuntimeError(f"backend dependencies are not ready: {required_ready}")

    rows: list[dict[str, Any]] = []
    for task_id in args.task_ids:
        task = task_by_id[task_id]
        for arm in args.arms:
            record_path = records / f"{task_id}__{arm}.json"
            if record_path.exists():
                job = json.loads(record_path.read_text(encoding="utf-8"))
                if job.get("state") in TERMINAL_STATES:
                    row = summarize_cell(task_id, arm, job)
                    rows.append(row)
                    print(json.dumps({"event": "resume", **row}, ensure_ascii=False), flush=True)
                    continue
            policy = ARMS[arm]
            payload = {
                "workflow_kind": "typed_dsl",
                "natural_language": task["natural_language"],
                "threat_model": (
                    "Dolev-Yao network adversary; compromise only at explicitly modeled reveal events."
                ),
                "security_goals": list(task["security_properties"]),
                "modeling_notes": (
                    "Preserve the declared roles, message flow, cryptographic primitives, "
                    "compromise boundary, and every requested security goal."
                ),
                "provider": "codex_app_cli",
                "model": "gpt-5.6-sol",
                "reasoning_effort": "low",
                "reasoning_mode": "verifier_guided_search",
                "search_ablation": policy["search_ablation"],
                "retrieval_mode": policy["retrieval_mode"],
                "max_rounds": policy["max_rounds"],
                "timeout_seconds": 600,
                "model_call_budget": 12,
                "tamarin_call_budget": 24,
                "obligation_guidance_enabled": True,
            }
            created = request_json(
                args.base_url, "/api/generation-workflows", payload=payload, timeout=90
            )
            workflow_id = str(created["workflow_id"])
            print(
                json.dumps(
                    {"event": "started", "task_id": task_id, "arm": arm, "workflow_id": workflow_id},
                    ensure_ascii=False,
                ),
                flush=True,
            )
            deadline = time.monotonic() + args.cell_timeout_seconds
            last_status: tuple[Any, ...] | None = None
            while True:
                job = request_json(
                    args.base_url, f"/api/generation-workflows/{workflow_id}", timeout=90
                )
                status = (
                    job.get("state"),
                    job.get("current_node"),
                    job.get("round_index"),
                    job.get("model_calls"),
                    job.get("tamarin_call_usage"),
                )
                if status != last_status:
                    print(
                        json.dumps(
                            {
                                "event": "progress",
                                "task_id": task_id,
                                "arm": arm,
                                "workflow_id": workflow_id,
                                "state": status[0],
                                "node": status[1],
                                "round": status[2],
                                "model_calls": status[3],
                                "tamarin_calls": status[4],
                            },
                            ensure_ascii=False,
                        ),
                        flush=True,
                    )
                    last_status = status
                if job.get("state") in TERMINAL_STATES:
                    record_path.write_text(
                        json.dumps(job, ensure_ascii=False, indent=2), encoding="utf-8"
                    )
                    row = summarize_cell(task_id, arm, job)
                    rows.append(row)
                    print(json.dumps({"event": "finished", **row}, ensure_ascii=False), flush=True)
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"workflow {workflow_id} exceeded cell timeout")
                time.sleep(args.poll_seconds)

    report = build_report(experiment, args.task_ids, rows, health)
    (output / "REPORT.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (output / "REPORT.md").write_text(markdown_report(report), encoding="utf-8")
    print(json.dumps({"event": "complete", "report": report}, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
