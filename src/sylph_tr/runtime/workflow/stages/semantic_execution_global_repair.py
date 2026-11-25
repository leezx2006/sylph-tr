"""Existing bounded repair/search policy with explicit borrowed generation ports.

No task storage, model budget, proof queue or trust roots are created here.
Callbacks must revalidate the current candidate; returned candidates are not
acceptance receipts. This extraction does not widen repair authority.
"""
from __future__ import annotations
from sylph_tr.evaluation.local_repair import repair_levels, record_repair_revalidation
import threading
from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob
from sylph_tr.runtime.workflow.runtime_repair_policy import RepairPolicySession
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import EvaluateCandidate
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import RepairCandidate
from copy import deepcopy
from dataclasses import dataclass
import json
from typing import Any, Callable, Mapping, Protocol
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import GenerationHost
from sylph_tr.generation.repair.semantic_repair_authority import (
    build_repair_authority, validate_repair_candidate, RepairAuthorityError,
)

class Dependencies(Protocol):
    _make_semantic_action_checkpoint: Callable[..., Any]
    canonical_sha256: Callable[..., Any]
    semantic_action_plan_contract: Callable[..., Any]


@dataclass(frozen=True)
class GlobalRepairResult:
    action_diagnostic: Mapping[str, Any] | None
    action_retrieval: dict[str, Any]
    plan: dict[str, Any]
    result: dict[str, Any]


def run_global_repair(host: GenerationHost, *,
    action_diagnostic: Mapping[str, Any] | None,
    action_retrieval: dict[str, Any],
    atomic_only_retrieval: bool,
    cancel_event: threading.Event,
    environment: RequirementEnvironment,
    evaluate: EvaluateCandidate,
    global_repair_attempts: list[dict[str, Any]],
    global_repair_fingerprints: set[str],
    job: CanonicalWorkflowJob,
    operator_composition: dict[str, Any],
    operator_repair_decision: dict[str, Any] | None,
    plan: dict[str, Any],
    public_environment: dict[str, Any],
    repair_deterministic_lifecycle_failures: RepairCandidate,
    repair_policy: RepairPolicySession,
    result: dict[str, Any],
    workflow_id: str,
    _ports: Dependencies,
    host_contract: Mapping[str, Any] | None = None,
) -> GlobalRepairResult:
    while (
        operator_repair_decision is None
        and
        result.get("status") == "semantic_action_rejected"
        and isinstance(action_diagnostic, Mapping)
        and action_diagnostic.get("code")
        in {"plan.cyclic_step_dependencies", "lifecycle.no_terminal_transition"}
        and len(global_repair_attempts) < 2
        and not cancel_event.is_set()
    ):
        fingerprint = _ports.canonical_sha256(
            {
                "diagnostic": dict(action_diagnostic),
                "semantic_action_plan_sha256": _ports.canonical_sha256(plan),
            }
        )
        if fingerprint in global_repair_fingerprints:
            global_repair_attempts.append({
                "attempt": len(global_repair_attempts) + 1,
                "accepted": False,
                "status": "stalled_identical_global_failure",
                "failure_fingerprint": fingerprint,
                "diagnostic": dict(action_diagnostic),
                "authority": "host_stagnation_guard_no_additional_model_call",
            })
            break
        global_repair_fingerprints.add(fingerprint)
        candidate_id = f"{workflow_id}:{_ports.canonical_sha256(plan)}"
        authority = build_repair_authority(plan, environment, action_diagnostic,
            job=job, candidate_id=candidate_id, phase="global", host_contract=host_contract,
            result=result, previous=global_repair_attempts[-1].get("repair_authority") if global_repair_attempts else None)
        if not authority["repair_allowed"]:
            global_repair_attempts.append({"accepted": False, "status": authority["decision"],
                "repair_authority": authority, "diagnostic": dict(action_diagnostic)})
            result = {**result, "repair_disposition": authority["decision"], "repair_authority": authority}
            break
        repair_policy.begin(phase="global", attempt=len(global_repair_attempts),
            plan=plan, result=result, environment=environment.normalized,
            cancelled=cancel_event.is_set(), checkpoint_allowed=True)
        terminal_completion = action_diagnostic.get("code") == "lifecycle.no_terminal_transition"
        repair_node = "semantic_action_terminal_completion" if terminal_completion else "semantic_action_global_cycle_repair"
        host._model_call_context.node = repair_node
        host._model_call_context.purpose = "complete_explicit_terminal_marker" if terminal_completion else "break_host_proved_dependency_cycle"
        host._model_call_context.round_index = len(
            host._model_ledger_snapshot(workflow_id).get(
                "model_call_records", []
            )
        )
        host._update_workflow_job(
            workflow_id,
            state="running",
            result={
                **dict(job.result or {}),
                "semantic_action_plan": deepcopy(plan),
                "semantic_action_global_repairs": deepcopy(
                    global_repair_attempts
                ),
                "current_node": repair_node,
                "accepted": False,
                "terminal_reason": "repairing missing terminal marker" if terminal_completion else "repairing host-proved action dependency cycle",
            },
        )
        action_retrieval = host._build_workflow_retrieval(job, phase="repair",
            natural_language=job.natural_language, atomic_only=atomic_only_retrieval,
            excluded_family_ids=job.excluded_family_ids,
            requirement_environment=environment.normalized, plan=plan)
        host._model_call_context.retrieval_payload = action_retrieval
        cycle_request = {
            "repair_authority": authority,
            "natural_language_requirement": job.natural_language,
            "public_requirement_environment": public_environment,
            **host._workflow_prompt_guidance(job, action_retrieval),
            "rejected_semantic_action_plan": plan,
            "host_dependency_cycle": {
                key: action_diagnostic.get(key)
                for key in ("code", "path", "message")
            },
            "instruction": (
                "Return one complete replacement Semantic Action Plan that is acyclic under all "
                "listed host dependency edges. Only reorder or redistribute unchanged operations "
                "among the existing steps of the same role, inside repair_authority. Preserve step "
                "IDs and metadata, all messages, state operations, transcript bindings, verification "
                "and security events. This request does not authorize new steps, operations, "
                "messages or state declarations. If those changes are necessary, retain the candidate "
                "for host escalation instead of inventing permission. Never weaken goals, make a "
                "secret public/initial, or emit variables, types, terms, Tamarin rules or proof claims."
            ),
        }
        if terminal_completion:
            cycle_request["host_global_diagnostic"] = cycle_request.pop("host_dependency_cycle")
            cycle_request["instruction"] = (
                "The host requires at least one explicit terminate operation. Return the complete plan, "
                "adding only {kind: terminate} as the last operation of an appropriate existing completion step. "
                "Keep all original steps, their order, roles, messages, state operations, cryptographic operations, "
                "transcript bindings and events exactly unchanged. Do not delete or reorder anything. "
                "The entire result will be recompiled and reverified; this is not a proof or permission to weaken goals."
            )
        repaired_response = host._call_generation_chat(
            messages=[
                {
                    "role": "system",
                    "content": ("Complete an explicit terminal marker after a host lifecycle diagnostic. "
                                "Existing protocol behavior and requirements are immutable." if terminal_completion else
                        "Repair a complete high-level semantic action plan after the host "
                        "proved that its message, role-order, and authentication-event graph "
                        "contains a cycle. Security goals and requirement semantics are immutable."
                    ),
                },
                {
                    "role": "user",
                    "content": json.dumps(cycle_request, ensure_ascii=False),
                },
            ],
            model=job.model,
            temperature=0.0,
            max_tokens=8_000,
            timeout_seconds=job.model_timeout_seconds,
            response_schema=_ports.semantic_action_plan_contract(environment),
            schema_name="semantic_action_plan",
        )
        candidate = (
            host._extract_deepseek_result(repaired_response)
            if isinstance(repaired_response.get("choices"), list)
            else dict(repaired_response)
        )
        attempt = {
            "repair_authority": authority,
            "repair_authority_sha256": authority["scope_sha256"],
            "attempt": len(global_repair_attempts) + 1,
            "diagnostic": dict(action_diagnostic),
            "plan_sha256_before": _ports.canonical_sha256(plan),
            "candidate_sha256": _ports.canonical_sha256(candidate),
            "failure_fingerprint": fingerprint,
            "authority": (
                "model_global_semantic_repair_subject_to_complete_host_revalidation"
            ),
            "accepted": False,
            "repair_levels": repair_levels(template_applicable=True),
            "candidate_committed": False,
        }
        if attempt["candidate_sha256"] == attempt["plan_sha256_before"]:
            attempt["status"] = "stalled_identical_candidate"
            global_repair_attempts.append(attempt)
            repair_policy.finish(plan=plan, result=result, environment=environment.normalized, outcome="no_progress")
            break
        if terminal_completion:
            # This repair may append markers, not rewrite the
            # protocol under a lifecycle-error pretext.
            without_markers = deepcopy(candidate)
            marker_count = 0
            shape_ok = isinstance(without_markers.get("steps"), list)
            for step in without_markers.get("steps", []) if shape_ok else []:
                if not isinstance(step, dict) or not isinstance(step.get("operations"), list):
                    shape_ok = False
                    break
                ops = step["operations"]
                if ops and ops[-1] == {"kind": "terminate"}:
                    ops.pop()
                    marker_count += 1
            if not shape_ok or not marker_count or without_markers != plan:
                attempt["status"] = "terminal_completion_changed_existing_behavior"
                global_repair_attempts.append(attempt)
                repair_policy.finish(plan=plan, result=result, environment=environment.normalized, outcome="patch_rejected")
                break
        try:
            attempt["patch_authority_check"] = validate_repair_candidate(authority, plan, candidate,
                environment, action_diagnostic, job=job, candidate_id=candidate_id, host_contract=host_contract)
            attempt['repair_levels']['delta_compliant'] = True
            attempt['actual_delta'] = attempt['patch_authority_check'].get('actual_delta')
        except RepairAuthorityError as exc:
            attempt.update(status="patch_not_authorized", patch_diagnostic=exc.to_data())
            global_repair_attempts.append(attempt)
            repair_policy.finish(plan=plan, result=result, environment=environment.normalized, outcome="patch_rejected")
            break
        plan = candidate
        host._update_workflow_job(
            workflow_id,
            semantic_action_checkpoint=_ports._make_semantic_action_checkpoint(
                plan,
                environment.normalized,
                source_text=job.natural_language,
            ),
        )
        result = evaluate(plan, environment, operator_composition)
        attempt['candidate_committed'] = True
        record_repair_revalidation(attempt, plan, environment, result)
        repair_policy.finish(plan=plan, result=result, environment=environment.normalized)
        plan, result = repair_deterministic_lifecycle_failures(
            plan, result, environment
        )
        global_repair_attempts.append(attempt)
        action_diagnostic = result.get("diagnostic")

    return GlobalRepairResult(action_diagnostic, action_retrieval, plan, result)
