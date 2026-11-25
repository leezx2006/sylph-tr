"""Extracted execution stage. No executors, stores or trust roots are owned here."""
from __future__ import annotations
from sylph_tr.runtime.workflow.runtime_repair_policy import RepairPolicySession
from copy import deepcopy
import threading
from typing import Any, Callable, Protocol
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import CompletionHost
from sylph_tr.evaluation.local_repair import repair_levels, repair_statistics

class Dependencies(Protocol):
    TaskCancelledError: type[Exception]
    canonical_sha256: Callable[..., Any]


def complete_workflow(host: CompletionHost, workflow_id: str, cancel_event: threading.Event, *,
                      result: dict[str, Any],
                      plan: dict[str, Any],
                      requirement_stage: dict[str, Any],
                      requirement_semantic_plan: dict[str, Any] | None,
                      requirement_elaboration: dict[str, Any] | None,
                      requirement_semantic_plan_attempts: list[dict[str, Any]],
                      repair_attempts: list[dict[str, Any]],
                      global_repair_attempts: list[dict[str, Any]],
                      cross_layer_feedback: list[dict[str, Any]],
                      repair_policy: RepairPolicySession,
                      rag_isolation: dict[str, Any],
                      action_retrieval: dict[str, Any],
                      operator_composition: dict[str, Any],
                      operator_cegis: list[dict[str, Any]],
                      operator_repair_decision: dict[str, Any] | None,
                      _ports: Dependencies) -> None:
    if cancel_event.is_set():
        raise _ports.TaskCancelledError("workflow cancelled during local semantic repair")
    ledger = host._model_ledger_snapshot(workflow_id)
    all_repairs = [*repair_attempts, *global_repair_attempts, *cross_layer_feedback]
    for attempt in all_repairs:
        attempt.setdefault('repair_levels', repair_levels())
        attempt['accepted'] = attempt['repair_levels'].get('task_accepted') is True
        attempt.setdefault('candidate_committed', False)
    result = {
        **result,
        **ledger,
        "semantic_action_plan": plan,
        "requirement_stage": requirement_stage,
        **({"requirement_semantic_plan": requirement_semantic_plan} if requirement_semantic_plan is not None else {}),
        **({"requirement_elaboration": requirement_elaboration} if requirement_elaboration is not None else {}),
        **(
            {"requirement_semantic_plan_attempts": requirement_semantic_plan_attempts}
            if requirement_semantic_plan_attempts
            else {}
        ),
        "semantic_action_repairs": repair_attempts,
        "semantic_action_global_repairs": global_repair_attempts,
        "cross_layer_feedback": cross_layer_feedback,
        "repair_statistics": repair_statistics(all_repairs),
        "repair_policy": repair_policy.summary(),
        "current_node": str(result.get("status", "complete")),
        "terminal_reason": (
            "strict three-part endpoint passed"
            if result.get("accepted") is True
            else str(result.get("status", "not accepted"))
        ),
        "rag_isolation": rag_isolation,
        "retrieval": action_retrieval,
        "operator_composition": deepcopy(operator_composition),
        **(
            {"operator_cegis": operator_cegis}
            if operator_cegis
            else {}
        ),
        **(
            {"operator_repair_decision": operator_repair_decision}
            if operator_repair_decision is not None
            else {}
        ),
    }
    result.pop("result_sha256", None)
    result["result_sha256"] = _ports.canonical_sha256(result)
    status = str(result.get("status", "failed"))
    state = (
        "succeeded" if result.get("accepted") is True
        else "awaiting_fidelity" if status == "semantic_fidelity_required" or result.get("repair_disposition") == "awaiting_fidelity"
        else status if status in {"timeout", "paused", "cancelled"}
        else "rejected"
    )
    host._update_workflow_job(workflow_id, state=state, result=result, error=None)
