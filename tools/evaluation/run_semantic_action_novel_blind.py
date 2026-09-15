#!/usr/bin/env python3
"""Two-phase family-OOD evaluation through the canonical Semantic Action API.

Generation reads only the public split. Hidden contracts are joined only by
``--score`` after every selected output has been atomically frozen.
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys
import time
from typing import Any, Mapping
import urllib.error
import urllib.request


ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from sylph_tr.benchmark.semantic_action_pipeline import (  # noqa: E402
    REQUIRED_SEMANTIC_FIDELITY_CHECKS,
    make_semantic_action_fidelity_evidence,
    semantic_action_fidelity_binding,
)
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan  # noqa: E402
from sylph_tr.hashing import canonical_sha256  # noqa: E402


PUBLIC_SCHEMA = "sylph-tr.novel-protocol-composition-public/1.0"
PLAN_SCHEMA = "sylph-tr.semantic-action-novel-blind-plan/1.0"
STATE_SCHEMA = "sylph-tr.semantic-action-novel-blind-state/1.0"
FREEZE_SCHEMA = "sylph-tr.semantic-action-novel-blind-freeze/1.0"
REPORT_SCHEMA = "sylph-tr.semantic-action-novel-blind-report/1.0"
TERMINAL_GENERATION_STATES = {
    "awaiting_fidelity",
    "rejected",
    "failed",
    "cancelled",
    "interrupted",
    "succeeded",
}
EXPERIMENT_ARMS = {
    "no_sketch": {
        "text_rag_enabled": False,
        "executable_operator_mode": False,
    },
    "text_rag": {
        "text_rag_enabled": True,
        "executable_operator_mode": False,
    },
    "executable_operator": {
        "text_rag_enabled": True,
        "executable_operator_mode": True,
    },
}
DEFAULT_EXECUTION_BUDGET = {
    "cell_timeout_seconds": 7200,
    "model_timeout_seconds": 1800,
    "proof_timeout_seconds": 180,
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"expected JSON object: {path}")
    return value


def _write_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
        newline="\n",
    )
    temporary.replace(path)


def _contains_forbidden_oracle_key(value: Any) -> bool:
    if isinstance(value, Mapping):
        for key, child in value.items():
            lowered = str(key).lower()
            if "hidden" in lowered or "oracle" in lowered:
                return True
            if _contains_forbidden_oracle_key(child):
                return True
    elif isinstance(value, list):
        return any(_contains_forbidden_oracle_key(child) for child in value)
    return False


def load_public_experiment(path: Path) -> dict[str, Any]:
    public = _read_json(path.resolve())
    if public.get("schema_version") != PUBLIC_SCHEMA:
        raise ValueError("unexpected public blind-split schema")
    if _contains_forbidden_oracle_key(public):
        raise ValueError("public blind split contains hidden/oracle material")
    tasks = public.get("tasks")
    if not isinstance(tasks, list) or len(tasks) < 2:
        raise ValueError("public blind split must contain at least two tasks")
    for task in tasks:
        if not isinstance(task, Mapping):
            raise ValueError("public task must be an object")
        required = {"task_id", "protocol_family", "protocol_id", "natural_language"}
        if not required <= set(task):
            raise ValueError("public task is incomplete")
    return public


def request_json(
    base_url: str,
    path: str,
    *,
    payload: Mapping[str, Any] | None = None,
    timeout: int = 60,
) -> dict[str, Any]:
    data = None
    method = "GET"
    headers = {
        "Accept": "application/json",
        "X-Sylph-TR-Client": "benchmark-console",
    }
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        method = "POST"
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        f"{base_url.rstrip('/')}{path}", data=data, headers=headers, method=method
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            value = json.loads(response.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"HTTP {exc.code} for {path}: {body}") from exc
    if not isinstance(value, dict):
        raise RuntimeError(f"non-object response for {path}")
    return value


def _new_plan(
    public: Mapping[str, Any],
    output: Path,
    arm: str,
    execution_budget: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    frozen_budget = dict(execution_budget or DEFAULT_EXECUTION_BUDGET)
    rows = []
    for task in public["tasks"]:
        task_id = str(task["task_id"])
        rows.append({
            "task_id": task_id,
            "protocol_family": str(task["protocol_family"]),
            "public_task_sha256": canonical_sha256(task),
            "state": "pending",
            "workflow_id": None,
            "record_path": str((output / "frozen" / f"{task_id}.json").resolve()),
        })
    body = {
        "schema_version": PLAN_SCHEMA,
        "created_at": _utc_now(),
        "model": str(public.get("model", "gpt-5.6-sol")),
        "reasoning_effort": str(public.get("reasoning_effort", "low")),
        "arm": arm,
        "arm_configuration": dict(EXPERIMENT_ARMS[arm]),
        "execution_budget": frozen_budget,
        "public_split_sha256": canonical_sha256(public),
        "oracle_loaded_during_generation": False,
        "runs": rows,
    }
    return {**body, "plan_sha256": canonical_sha256(body)}


def _load_or_create_plan(
    public: Mapping[str, Any],
    output: Path,
    arm: str,
    execution_budget: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    path = output / "experiment-plan.json"
    proposed = _new_plan(public, output, arm, execution_budget)
    if path.is_file():
        frozen = _read_json(path)
        for key in (
            "model",
            "reasoning_effort",
            "public_split_sha256",
            "arm",
            "execution_budget",
        ):
            if frozen.get(key) != proposed.get(key):
                raise RuntimeError("experiment plan is immutable; use a new output directory")
        if [row.get("task_id") for row in frozen.get("runs", [])] != [
            row.get("task_id") for row in proposed["runs"]
        ]:
            raise RuntimeError("experiment task set is immutable")
        return frozen
    _write_json(path, proposed)
    return proposed


def _state(plan: Mapping[str, Any], output: Path) -> dict[str, Any]:
    path = output / "experiment-state.json"
    if path.is_file():
        current = _read_json(path)
        if current.get("plan_sha256") != plan.get("plan_sha256"):
            raise RuntimeError("experiment state does not match frozen plan")
        return current
    body = {
        "schema_version": STATE_SCHEMA,
        "plan_sha256": plan["plan_sha256"],
        "updated_at": _utc_now(),
        "runs": [dict(row) for row in plan["runs"]],
    }
    _write_json(path, body)
    return body


def _freeze(task: Mapping[str, Any], row: dict[str, Any], job: Mapping[str, Any]) -> None:
    body = {
        "schema_version": FREEZE_SCHEMA,
        "frozen_at": _utc_now(),
        "task_id": task["task_id"],
        "public_task_sha256": row["public_task_sha256"],
        "workflow_id": job.get("workflow_id"),
        "terminal_state": job.get("state"),
        "job": dict(job),
        "job_sha256": canonical_sha256(job),
    }
    path = Path(row["record_path"])
    _write_json(path, body)
    row.update({
        "state": "frozen",
        "terminal_state": job.get("state"),
        "terminal_status": job.get("current_node"),
        "frozen_at": body["frozen_at"],
        "job_sha256": body["job_sha256"],
    })


def execute(
    *,
    public: Mapping[str, Any],
    output: Path,
    base_url: str,
    poll_seconds: float,
    cell_timeout_seconds: int,
    proof_timeout_seconds: int,
    model_timeout_seconds: int,
    arm: str,
) -> int:
    execution_budget = {
        "cell_timeout_seconds": cell_timeout_seconds,
        "model_timeout_seconds": model_timeout_seconds,
        "proof_timeout_seconds": proof_timeout_seconds,
    }
    plan = _load_or_create_plan(public, output, arm, execution_budget)
    frozen_budget = plan["execution_budget"]
    state = _state(plan, output)
    tasks = {str(task["task_id"]): task for task in public["tasks"]}
    for row in state["runs"]:
        task = tasks[str(row["task_id"])]
        record_path = Path(row["record_path"])
        if row.get("state") == "frozen" and record_path.is_file():
            continue
        workflow_id = row.get("workflow_id")
        if workflow_id:
            job = request_json(
                base_url, f"/api/generation-workflows/{workflow_id}", timeout=90
            )
        else:
            payload = {
                "workflow_kind": "semantic_action",
                "natural_language": task["natural_language"],
                "protocol_id": task["protocol_id"],
                "provider": "codex_app_cli",
                "model": plan["model"],
                "reasoning_effort": plan["reasoning_effort"],
                "model_timeout_seconds": frozen_budget["model_timeout_seconds"],
                "rule_seal_timeout_seconds": frozen_budget["proof_timeout_seconds"],
                "static_timeout_seconds": frozen_budget["proof_timeout_seconds"],
                "proof_timeout_seconds": frozen_budget["proof_timeout_seconds"],
                "benchmark_mode": True,
                "excluded_family_ids": [task["protocol_family"], task["task_id"]],
                **EXPERIMENT_ARMS[arm],
            }
            job = request_json(
                base_url, "/api/generation-workflows", payload=payload, timeout=180
            )
            workflow_id = str(job["workflow_id"])
            row.update({"workflow_id": workflow_id, "state": "running", "started_at": _utc_now()})
            state["updated_at"] = _utc_now()
            _write_json(output / "experiment-state.json", state)
        deadline = time.monotonic() + frozen_budget["cell_timeout_seconds"]
        last = None
        while str(job.get("state")) not in TERMINAL_GENERATION_STATES:
            status = (job.get("state"), job.get("current_node"), job.get("updated_at"))
            if status != last:
                print(json.dumps({"task_id": row["task_id"], "workflow_id": workflow_id, "status": status}, ensure_ascii=False), flush=True)
                last = status
            if time.monotonic() >= deadline:
                raise TimeoutError(f"workflow {workflow_id} exceeded observation budget")
            time.sleep(poll_seconds)
            job = request_json(
                base_url, f"/api/generation-workflows/{workflow_id}", timeout=90
            )
        _freeze(task, row, job)
        state["updated_at"] = _utc_now()
        _write_json(output / "experiment-state.json", state)
        print(json.dumps({"task_id": row["task_id"], "workflow_id": workflow_id, "event": "frozen", "state": job.get("state"), "status": job.get("current_node")}, ensure_ascii=False), flush=True)
    return 0


def _validated_frozen_rows(output: Path, plan: Mapping[str, Any]) -> list[tuple[dict[str, Any], dict[str, Any]]]:
    state = _state(plan, output)
    rows: list[tuple[dict[str, Any], dict[str, Any]]] = []
    incomplete = []
    for row in state["runs"]:
        path = Path(row["record_path"])
        if row.get("state") != "frozen" or not path.is_file():
            incomplete.append(str(row.get("task_id")))
            continue
        frozen = _read_json(path)
        if frozen.get("schema_version") != FREEZE_SCHEMA:
            raise RuntimeError(f"invalid frozen record: {path}")
        if canonical_sha256(frozen.get("job")) != frozen.get("job_sha256"):
            raise RuntimeError(f"frozen job digest mismatch: {path}")
        rows.append((dict(row), frozen))
    if incomplete:
        raise RuntimeError(
            "refusing oracle join before every output is frozen: " + ", ".join(incomplete)
        )
    return rows


def _operation_kinds(job: Mapping[str, Any]) -> set[str]:
    ir = job.get("typed_action_ir") if isinstance(job.get("typed_action_ir"), Mapping) else {}
    result = set()
    for transition in ir.get("transitions", []):
        if not isinstance(transition, Mapping):
            continue
        for operation in transition.get("operations", []):
            if isinstance(operation, Mapping):
                result.add(str(operation.get("op", operation.get("kind", ""))))
    return result


def _proof_status_counts(job: Mapping[str, Any]) -> dict[str, int]:
    counts: dict[str, int] = {}
    proofs = job.get("proofs")
    if not isinstance(proofs, list):
        return counts
    for proof in proofs:
        if not isinstance(proof, Mapping):
            continue
        status = str(proof.get("status", "missing"))
        counts[status] = counts.get(status, 0) + 1
    return counts


def _contract_checks(contract: Mapping[str, Any], job: Mapping[str, Any]) -> tuple[dict[str, bool], dict[str, bool]]:
    raw_input = job.get("input") if isinstance(job.get("input"), Mapping) else {}
    environment = raw_input.get("requirement_environment") if isinstance(raw_input.get("requirement_environment"), Mapping) else {}
    ir = job.get("typed_action_ir") if isinstance(job.get("typed_action_ir"), Mapping) else {}
    roles = {str(row.get("id")) for row in environment.get("roles", []) if isinstance(row, Mapping)}
    required_roles = set(map(str, contract.get("required_roles", [])))
    observed_property_kinds = {str(row.get("kind")) for row in ir.get("security_goals", []) if isinstance(row, Mapping)}
    normalized = {"exists_trace" if value == "executability" else value for value in contract.get("required_property_kinds", [])}
    operations = _operation_kinds(job)
    states = [row for row in environment.get("states", []) if isinstance(row, Mapping)]
    transitions = [row for row in ir.get("transitions", []) if isinstance(row, Mapping)]
    structural = {
        "roles_exact": roles == required_roles,
        "minimum_message_steps": len(environment.get("messages", [])) >= int(contract.get("minimum_message_steps", 0)),
        "minimum_transitions": len(transitions) >= int(contract.get("minimum_message_steps", 0)),
        "required_property_kinds": normalized <= observed_property_kinds,
        "linear_state_present": any(row.get("persistent") is False for row in states),
        "terminal_transition_present": any(row.get("terminal") is True for row in transitions),
    }
    task_text = str(job.get("input", {}).get("natural_language", "")).lower()
    if "signature" in task_text or "signed" in task_text:
        structural["signature_verification_present"] = "verify_registered_signature" in operations
    if "diffie-hellman" in task_text:
        structural["dh_contributions_present"] = "contribute_dh_share" in operations
        structural["session_key_derivation_present"] = "derive_session_key" in operations
    provenance = environment.get("provenance") if isinstance(environment.get("provenance"), Mapping) else {}
    fidelity = {
        "roles_and_trust_preserved": structural["roles_exact"] and bool(environment.get("keys")),
        "message_flow_preserved": structural["minimum_message_steps"] and structural["minimum_transitions"],
        "cryptographic_bindings_preserved": all(value for key, value in structural.items() if key.endswith("_present") and key not in {"linear_state_present", "terminal_transition_present"}),
        "state_lifecycle_preserved": structural["linear_state_present"] and structural["terminal_transition_present"],
        "security_intent_preserved": structural["required_property_kinds"],
        "threat_model_and_abstractions_recorded": bool(provenance.get("threat_assumptions")) and bool(provenance.get("modeling_abstractions")),
    }
    return structural, fidelity


def score(
    *,
    public: Mapping[str, Any],
    output: Path,
    oracle_path: Path,
    evaluator: str,
    private_key: Path | None,
    base_url: str,
    submit_fidelity: bool,
    arm: str,
    execution_budget: Mapping[str, int] | None = None,
) -> int:
    plan = _load_or_create_plan(public, output, arm, execution_budget)
    frozen_rows = _validated_frozen_rows(output, plan)
    public_tasks = {
        str(row["task_id"]): row
        for row in public.get("tasks", [])
        if isinstance(row, Mapping)
    }
    # This is the first permitted oracle read. The preceding function proves
    # every selected candidate is frozen and hash-stable before this line.
    oracle = _read_json(oracle_path.resolve())
    tasks = {str(row["task_id"]): row for row in oracle.get("tasks", []) if isinstance(row, Mapping)}
    scored = []
    for state_row, frozen in frozen_rows:
        task_id = str(state_row["task_id"])
        oracle_task = tasks[task_id]
        contract = oracle_task.get("hidden_contract")
        if not isinstance(contract, Mapping):
            raise ValueError(f"oracle task lacks hidden contract: {task_id}")
        job = frozen["job"]
        structural, fidelity_checks = _contract_checks(contract, job)
        report = {
            "schema_version": "sylph-tr.semantic-action-independent-fidelity-report/1.0",
            "evaluator": evaluator,
            "task_id": task_id,
            "oracle_joined_after_output_freeze": True,
            "frozen_job_sha256": frozen["job_sha256"],
            "structural_checks": structural,
            "checks": fidelity_checks,
            "passed": all(structural.values()) and all(fidelity_checks.values()),
            "claim_boundary": "Independent hidden-contract structural refinement check; it is not full standards, computational, or implementation security certification.",
        }
        final_job = None
        if report["passed"] and private_key is not None:
            raw_input = job["input"]
            projection = compile_semantic_action_plan(
                job["semantic_action_plan"], raw_input["requirement_environment"]
            )
            binding = semantic_action_fidelity_binding(projection)
            report["binding"] = binding
            report_path = output / "fidelity-reports" / f"{task_id}.json"
            _write_json(report_path, report)
            evidence = make_semantic_action_fidelity_evidence(
                binding,
                checks={name: fidelity_checks[name] for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS},
                evaluator=evaluator,
                signing_private_key=private_key.resolve().read_bytes(),
                evaluation_report_sha256=hashlib.sha256(report_path.read_bytes()).hexdigest(),
            )
            _write_json(output / "fidelity-evidence" / f"{task_id}.json", evidence)
            if submit_fidelity:
                final_job = request_json(
                    base_url,
                    f"/api/generation-workflows/{job['workflow_id']}/semantic-fidelity",
                    payload=evidence,
                    timeout=1800,
                )
                _write_json(output / "post-oracle-final" / f"{task_id}.json", final_job)
        else:
            _write_json(output / "fidelity-reports" / f"{task_id}.json", report)
        endpoint_job = final_job or job
        proof_status_counts = _proof_status_counts(endpoint_job)
        seal_report = endpoint_job.get("rule_seal_report")
        seals = (
            seal_report.get("seals", [])
            if isinstance(seal_report, Mapping)
            else []
        )
        seals = [row for row in seals if isinstance(row, Mapping)]
        scored.append({
            "task_id": task_id,
            "difficulty_tier": public_tasks.get(task_id, {}).get(
                "difficulty_tier", "unclassified"
            ),
            "generation_state": job.get("state"),
            "structural_fidelity_passed": report["passed"],
            "semantic_fidelity_passed": endpoint_job.get("semantic_fidelity_passed") is True,
            "executability_proved": endpoint_job.get("executability_proved") is True,
            "security_goal_proved": endpoint_job.get("security_goal_proved") is True,
            "strict_success": endpoint_job.get("accepted") is True,
            "model_calls": endpoint_job.get("model_usage_summary", {}).get("call_count", 0),
            "online_local_repairs": len(endpoint_job.get("semantic_action_repairs", [])),
            "online_global_repairs": len(endpoint_job.get("semantic_action_global_repairs", [])),
            "rule_seals_accepted": sum(row.get("accepted") is True for row in seals),
            "rule_seals_total": len(seals),
            "proof_status_counts": proof_status_counts,
            "proof_timeouts": proof_status_counts.get("timeout", 0),
            "terminal_status": endpoint_job.get("current_node"),
            "structural_checks": structural,
            "fidelity_checks": fidelity_checks,
        })
    tier_reports = []
    for tier in sorted({str(row["difficulty_tier"]) for row in scored}):
        tier_rows = [row for row in scored if str(row["difficulty_tier"]) == tier]
        tier_reports.append({
            "difficulty_tier": tier,
            "run_count": len(tier_rows),
            "strict_successes": sum(row["strict_success"] for row in tier_rows),
            "structural_fidelity_passed": sum(
                row["structural_fidelity_passed"] for row in tier_rows
            ),
            "semantic_fidelity_passed": sum(
                row["semantic_fidelity_passed"] for row in tier_rows
            ),
            "executability_proved": sum(
                row["executability_proved"] for row in tier_rows
            ),
            "security_goal_proved": sum(
                row["security_goal_proved"] for row in tier_rows
            ),
            "model_calls": sum(int(row["model_calls"] or 0) for row in tier_rows),
            "online_local_repairs": sum(
                row["online_local_repairs"] for row in tier_rows
            ),
            "online_global_repairs": sum(
                row["online_global_repairs"] for row in tier_rows
            ),
            "proof_timeouts": sum(row["proof_timeouts"] for row in tier_rows),
        })
    body = {
        "schema_version": REPORT_SCHEMA,
        "scored_at": _utc_now(),
        "arm": arm,
        "arm_configuration": dict(EXPERIMENT_ARMS[arm]),
        "all_outputs_frozen_before_oracle_join": True,
        "run_count": len(scored),
        "strict_successes": sum(row["strict_success"] for row in scored),
        "executability_proved": sum(row["executability_proved"] for row in scored),
        "security_goal_proved": sum(row["security_goal_proved"] for row in scored),
        "semantic_fidelity_passed": sum(row["semantic_fidelity_passed"] for row in scored),
        "model_calls": sum(int(row["model_calls"] or 0) for row in scored),
        "online_local_repairs": sum(row["online_local_repairs"] for row in scored),
        "online_global_repairs": sum(row["online_global_repairs"] for row in scored),
        "proof_timeouts": sum(row["proof_timeouts"] for row in scored),
        "by_difficulty_tier": tier_reports,
        "runs": scored,
        "claim_boundary": (
            f"{len(scored)}-task exploratory family-OOD pilot. Automated hidden-contract "
            "fidelity is reported separately from the strict endpoint; without an "
            "allowlisted independent evaluator signature, semantic_fidelity_passed and "
            "strict_success remain false."
        ),
    }
    result = {**body, "report_sha256": canonical_sha256(body)}
    _write_json(output / "REPORT.json", result)
    print(json.dumps(result, ensure_ascii=False, indent=2), flush=True)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--score", action="store_true")
    parser.add_argument("--confirm-model-calls", action="store_true")
    parser.add_argument("--submit-fidelity", action="store_true")
    parser.add_argument("--base-url", default="http://127.0.0.1:8788")
    parser.add_argument("--public", type=Path, default=ROOT / "benchmarks" / "paper-b" / "novel-protocol-composition-public.json")
    parser.add_argument("--oracle", type=Path, default=ROOT / "benchmarks" / "paper-b" / "novel-protocol-composition-pilot.json")
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts" / "semantic-action-novel-blind-20260901")
    parser.add_argument("--poll-seconds", type=float, default=5.0)
    parser.add_argument("--cell-timeout", type=int, default=7200)
    parser.add_argument("--model-timeout", type=int, default=1800)
    parser.add_argument("--proof-timeout", type=int, default=180)
    parser.add_argument("--evaluator", default="novel-blind-independent-evaluator/1")
    parser.add_argument("--private-key", type=Path)
    parser.add_argument(
        "--arm",
        choices=sorted(EXPERIMENT_ARMS),
        required=True,
        help="frozen ablation arm; use a distinct output directory per arm",
    )
    args = parser.parse_args()
    if args.execute == args.score:
        raise ValueError("select exactly one of --execute or --score")
    public = load_public_experiment(args.public)
    output = args.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    if args.execute:
        if not args.confirm_model_calls:
            raise RuntimeError("--execute requires --confirm-model-calls")
        return execute(
            public=public,
            output=output,
            base_url=args.base_url,
            poll_seconds=args.poll_seconds,
            cell_timeout_seconds=args.cell_timeout,
            proof_timeout_seconds=args.proof_timeout,
            model_timeout_seconds=args.model_timeout,
            arm=args.arm,
        )
    if args.submit_fidelity and args.private_key is None:
        raise ValueError("--submit-fidelity requires --private-key")
    return score(
        public=public,
        output=output,
        oracle_path=args.oracle,
        evaluator=args.evaluator,
        private_key=args.private_key,
        base_url=args.base_url,
        submit_fidelity=args.submit_fidelity,
        arm=args.arm,
        execution_budget={
            "cell_timeout_seconds": args.cell_timeout,
            "model_timeout_seconds": args.model_timeout,
            "proof_timeout_seconds": args.proof_timeout,
        },
    )


if __name__ == "__main__":
    raise SystemExit(main())
