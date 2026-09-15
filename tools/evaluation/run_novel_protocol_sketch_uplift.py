#!/usr/bin/env python3
"""Paired family-OOD pilot isolating the public semantic-v3 sketch context.

Both arms use the same model, one generation round, closed-book legacy RAG,
and no repair.  The treatment arm alone receives deterministically selected
public cross-family semantic sketch units.  The target protocols are not
members of the semantic-v3 catalog.
"""

from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import re
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Sequence


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))

from run_llm_generation_uplift_small import (  # noqa: E402
    canonical_sha256,
    proof_passed,
    request_json,
    stage_map,
)
from sylph_tr.generation.semantic_protocol_sketch import semantic_rag_catalog  # noqa: E402


TERMINAL_STATES = {"succeeded", "rejected", "failed", "cancelled", "interrupted"}
ARMS = ("closed_book", "cross_family_sketch_rag")


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def tokens(value: Any) -> set[str]:
    text = json.dumps(value, ensure_ascii=False).lower() if not isinstance(value, str) else value.lower()
    return {row for row in re.findall(r"[a-z][a-z0-9_-]{2,}", text) if row not in {"the", "and", "with", "for", "must"}}


def compact_unit(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "pilot_id": row.get("pilot_id"),
        "protocol_skeleton_layer": row.get("protocol_skeleton_layer"),
        "semantic_decision_layer": row.get("semantic_decision_layer"),
        "verified_operator_layer": row.get("verified_operator_layer"),
        "security_contract": row.get("security_contract"),
        "proof_authority": "retrieval_guidance_only",
    }


def retrieve_public_sketches(task: Mapping[str, Any], *, top_k: int = 3) -> list[dict[str, Any]]:
    hint_tokens = tokens(task.get("retrieval_hints", []))
    requirement_tokens = tokens(task.get("natural_language", ""))
    ranked = []
    for row in semantic_rag_catalog():
        unit_tokens = tokens(row)
        hint_overlap = sorted(hint_tokens & unit_tokens)
        requirement_overlap = sorted(requirement_tokens & unit_tokens)
        phrase_bonus = sum(
            4
            for hint in task.get("retrieval_hints", [])
            if str(hint).lower() in json.dumps(row, ensure_ascii=False).lower()
        )
        score = 3 * len(hint_overlap) + len(requirement_overlap) + phrase_bonus
        ranked.append((score, str(row.get("pilot_id")), hint_overlap, row))
    ranked.sort(key=lambda item: (-item[0], item[1]))
    return [
        {**compact_unit(row), "retrieval_score": score, "matched_terms": overlap}
        for score, _pilot_id, overlap, row in ranked[:top_k]
    ]


def modeling_notes(task: Mapping[str, Any], arm: str) -> tuple[str, list[dict[str, Any]]]:
    common = (
        "This is a family-OOD protocol-composition evaluation. Preserve every declared role, "
        "message binding, linear-state condition, compromise boundary, and security goal. "
        "Produce a complete typed Protocol DSL; do not assume an omitted requirement."
    )
    if arm == "closed_book":
        return common, []
    retrieved = retrieve_public_sketches(task)
    context = json.dumps(retrieved, ensure_ascii=False, separators=(",", ":"))
    notes = (
        common
        + " The following public units come from different protocol families. They are guidance, "
        "not a target solution and have no proof authority. Compose only the elements justified by "
        "the new requirement; do not copy a complete source model. CROSS_FAMILY_SKETCHES="
        + context
    )
    if len(notes) > 9_800:
        raise ValueError(f"retrieval context exceeds modeling_notes bound: {len(notes)}")
    return notes, retrieved


def collect_term_kinds(value: Any) -> set[str]:
    kinds: set[str] = set()
    if isinstance(value, Mapping):
        kind = value.get("kind")
        if isinstance(kind, str):
            kinds.add(kind)
        for child in value.values():
            kinds.update(collect_term_kinds(child))
    elif isinstance(value, list):
        for child in value:
            kinds.update(collect_term_kinds(child))
    return kinds


def hidden_contract_result(task: Mapping[str, Any], job: Mapping[str, Any]) -> dict[str, Any]:
    contract = task["hidden_contract"]
    intent = job.get("protocol_intent") if isinstance(job.get("protocol_intent"), Mapping) else {}
    dsl = job.get("protocol_dsl") if isinstance(job.get("protocol_dsl"), Mapping) else {}
    intent_roles = set(map(str, intent.get("roles", [])))
    dsl_roles = {
        str(row.get("id")) for row in dsl.get("roles", []) if isinstance(row, Mapping)
    }
    required_roles = set(map(str, contract["required_roles"]))
    properties = {
        str(row.get("kind"))
        for row in dsl.get("security_properties", [])
        if isinstance(row, Mapping)
    }
    required_properties = set(map(str, contract["required_property_kinds"]))
    states = [row for row in dsl.get("states", []) if isinstance(row, Mapping)]
    checks = {
        "intent_roles_exact": intent_roles == required_roles,
        "dsl_roles_exact": dsl_roles == required_roles,
        "minimum_message_steps": len(intent.get("message_topology", [])) >= int(contract["minimum_message_steps"]),
        "minimum_dsl_transitions": len(dsl.get("transitions", [])) >= int(contract["minimum_message_steps"]),
        "required_property_kinds": required_properties <= properties,
        "linear_state_present": any(row.get("persistent") is False for row in states),
        "terminal_state_present": any(row.get("terminal") is True for row in states),
    }
    task_id = str(task["task_id"])
    term_kinds = collect_term_kinds(dsl)
    if "delegated-device-recovery" in task_id:
        checks["signature_verification_present"] = "signature_verify" in term_kinds
    if "cross-domain-workload-join" in task_id:
        checks["dh_shares_present"] = "dh_share" in term_kinds
        checks["signature_verification_present"] = "signature_verify" in term_kinds
    return {
        "passed": all(checks.values()),
        "checks": checks,
        "observed_term_kinds": sorted(term_kinds),
        "unscored_semantic_concepts": list(contract.get("required_concepts", [])),
        "claim_boundary": "Structural hidden-contract check; not a complete natural-language refinement proof.",
    }


def summarize(task: Mapping[str, Any], arm: str, job: Mapping[str, Any], retrieved: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    stages = stage_map(job.get("verification"))
    executable = stages.get("executability", stages.get("reachability"))
    security = stages.get("property_verification", stages.get("security_properties"))
    contract = hidden_contract_result(task, job)
    validation = job.get("dsl_validation") if isinstance(job.get("dsl_validation"), Mapping) else {}
    violations = [row for row in validation.get("violations", []) if isinstance(row, Mapping)]
    violation_codes = Counter(str(row.get("code", "unknown")) for row in violations)
    row = {
        "task_id": task["task_id"],
        "arm": arm,
        "workflow_id": job.get("workflow_id"),
        "state": job.get("state"),
        "dsl_valid": isinstance(job.get("dsl_validation"), Mapping) and job["dsl_validation"].get("passed") is True,
        "local_derivability_passed": isinstance(job.get("local_derivability"), Mapping) and job["local_derivability"].get("passed") is True,
        "rule_seal_passed": isinstance(job.get("rule_seal_report"), Mapping) and job["rule_seal_report"].get("passed") is True,
        "executability_proved": proof_passed(executable),
        "security_goal_proved": proof_passed(security),
        "canonical_accepted": job.get("accepted") is True,
        "dsl_violation_count": len(violations),
        "dsl_violation_codes": dict(sorted(violation_codes.items())),
        "hidden_contract": contract,
        "retrieved_pilot_ids": [row.get("pilot_id") for row in retrieved],
        "model_calls": job.get("model_calls", 0),
        "tamarin_calls": job.get("tamarin_call_usage", 0),
        "terminal_reason": str(job.get("terminal_reason") or job.get("error") or "")[:2_000],
    }
    row["strict_novel_success"] = bool(
        contract["passed"]
        and row["executability_proved"]
        and row["security_goal_proved"]
        and row["canonical_accepted"]
    )
    return row


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base-url", default="http://127.0.0.1:8788")
    parser.add_argument("--experiment", type=Path, default=ROOT / "benchmarks" / "paper-b" / "novel-protocol-composition-pilot.json")
    parser.add_argument("--output-dir", type=Path, default=ROOT / "artifacts" / "novel-protocol-sketch-uplift-20260901")
    parser.add_argument("--poll-seconds", type=float, default=5.0)
    parser.add_argument("--cell-timeout-seconds", type=int, default=7_200)
    args = parser.parse_args()

    experiment = json.loads(args.experiment.resolve().read_text(encoding="utf-8"))
    output = args.output_dir.resolve()
    records_dir = output / "records"
    records_dir.mkdir(parents=True, exist_ok=True)
    health = request_json(args.base_url, "/api/health", timeout=180)
    required = {
        name: health.get("checks", {}).get(name, {}).get("ready") is True
        for name in ("api", "codex_app", "tamarin")
    }
    if not all(required.values()):
        raise RuntimeError(f"required runtime is not ready: {required}")

    rows: list[dict[str, Any]] = []
    retrieval_evidence: dict[str, Any] = {}
    for task in experiment["tasks"]:
        for arm in ARMS:
            notes, retrieved = modeling_notes(task, arm)
            retrieval_evidence[f"{task['task_id']}::{arm}"] = {
                "pilot_ids": [row.get("pilot_id") for row in retrieved],
                "context_sha256": hashlib.sha256(notes.encode("utf-8")).hexdigest(),
                "context_chars": len(notes),
            }
            record_path = records_dir / f"{task['task_id']}__{arm}.json"
            if record_path.exists():
                job = json.loads(record_path.read_text(encoding="utf-8"))
                if job.get("state") in TERMINAL_STATES:
                    row = summarize(task, arm, job, retrieved)
                    rows.append(row)
                    print(json.dumps({"event": "resume", **row}, ensure_ascii=False), flush=True)
                    continue
            payload = {
                "workflow_kind": "typed_dsl",
                "natural_language": task["natural_language"],
                "threat_model": "Dolev-Yao network adversary; compromise only at explicitly modeled reveal events.",
                "security_goals": list(task["security_properties"]),
                "modeling_notes": notes,
                "provider": "codex_app_cli",
                "model": "gpt-5.6-sol",
                "reasoning_effort": "low",
                "reasoning_mode": "verifier_guided_search",
                "search_ablation": "single_generation",
                "retrieval_mode": "closed_book",
                "max_rounds": 1,
                "timeout_seconds": 600,
                "model_call_budget": 4,
                "tamarin_call_budget": 24,
                "obligation_guidance_enabled": True
            }
            created = request_json(args.base_url, "/api/generation-workflows", payload=payload, timeout=90)
            workflow_id = str(created["workflow_id"])
            print(json.dumps({"event": "started", "task_id": task["task_id"], "arm": arm, "workflow_id": workflow_id, "retrieved": [row.get("pilot_id") for row in retrieved]}, ensure_ascii=False), flush=True)
            deadline = time.monotonic() + args.cell_timeout_seconds
            last_status = None
            while True:
                job = request_json(args.base_url, f"/api/generation-workflows/{workflow_id}", timeout=90)
                status = (job.get("state"), job.get("current_node"), job.get("round_index"), job.get("model_calls"), job.get("tamarin_call_usage"))
                if status != last_status:
                    print(json.dumps({"event": "progress", "task_id": task["task_id"], "arm": arm, "status": status}, ensure_ascii=False), flush=True)
                    last_status = status
                if job.get("state") in TERMINAL_STATES:
                    record_path.write_text(json.dumps(job, ensure_ascii=False, indent=2), encoding="utf-8")
                    row = summarize(task, arm, job, retrieved)
                    rows.append(row)
                    print(json.dumps({"event": "finished", **row}, ensure_ascii=False), flush=True)
                    break
                if time.monotonic() >= deadline:
                    raise TimeoutError(f"workflow {workflow_id} exceeded cell timeout")
                time.sleep(args.poll_seconds)

    by_arm = {}
    for arm in ARMS:
        arm_rows = [row for row in rows if row["arm"] == arm]
        by_arm[arm] = {
            "n": len(arm_rows),
            "hidden_contract_passed": sum(row["hidden_contract"]["passed"] is True for row in arm_rows),
            "executability_proved": sum(row["executability_proved"] is True for row in arm_rows),
            "security_goal_proved": sum(row["security_goal_proved"] is True for row in arm_rows),
            "canonical_accepted": sum(row["canonical_accepted"] is True for row in arm_rows),
            "strict_novel_success": sum(row["strict_novel_success"] is True for row in arm_rows),
            "model_calls": sum(int(row.get("model_calls") or 0) for row in arm_rows),
            "tamarin_calls": sum(int(row.get("tamarin_calls") or 0) for row in arm_rows),
            "dsl_violations": sum(int(row.get("dsl_violation_count") or 0) for row in arm_rows),
            "mean_dsl_violations": (
                sum(int(row.get("dsl_violation_count") or 0) for row in arm_rows) / len(arm_rows)
                if arm_rows else 0.0
            ),
        }
    report = {
        "schema_version": "sylph-tr.novel-protocol-sketch-uplift/1.0",
        "generated_at": utc_now(),
        "status": "exploratory_family_ood_pilot",
        "primary_endpoint": "hidden structural contract AND canonical acceptance AND executability proved AND all security goals proved",
        "manipulated_factor": "public semantic-v3 cross-family sketch context only",
        "controls": experiment["controls"],
        "runtime": {
            "tamarin_version": health.get("checks", {}).get("tamarin", {}).get("version"),
            "codex_cli_sha256": health.get("checks", {}).get("codex_app", {}).get("binary_sha256"),
        },
        "target_family_absent_from_catalog": True,
        "retrieval_evidence": retrieval_evidence,
        "by_arm": by_arm,
        "rows": rows,
        "claim_boundary": "Two-task exploratory family-OOD pilot. It can detect a large pipeline effect but cannot establish statistical generalization or complete natural-language semantic fidelity."
    }
    report["report_sha256"] = canonical_sha256(report)
    (output / "REPORT.json").write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    lines = [
        "# Novel-protocol cross-family sketch uplift pilot", "",
        "| Arm | n | Hidden contract | Executability | Security | Canonical | Strict novel success |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]
    for arm in ARMS:
        item = by_arm[arm]
        lines.append(f"| {arm} | {item['n']} | {item['hidden_contract_passed']} | {item['executability_proved']} | {item['security_goal_proved']} | {item['canonical_accepted']} | {item['strict_novel_success']} |")
    lines.extend(["", report["claim_boundary"], "", f"Report SHA-256: `{report['report_sha256']}`", ""])
    (output / "REPORT.md").write_text("\n".join(lines), encoding="utf-8")
    print(json.dumps({"event": "complete", "report": report}, ensure_ascii=False), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
