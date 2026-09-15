"""Dependency-free state transitions suitable for LangGraph nodes.

The project does not currently depend on LangGraph.  These functions follow
its node convention—take shared state, perform one bounded action, and return a
partial state update—without making the mathematical kernel depend on an agent
framework.  A future ``StateGraph`` can register them through small closures
that capture ``ObligationService`` and the trusted checker token.
"""

from __future__ import annotations

from typing import Any, Literal, Mapping, TypedDict

from .runtime import EvidenceBindingError, ObligationService


Route = Literal["generate", "check", "retry_or_repair", "accept", "reject"]


class ObligationWorkflowState(TypedDict, total=False):
    attempt_id: str
    graph_hash: str
    artifacts: dict[str, str]
    required_obligations: list[str]
    obligation_status: dict[str, str]
    missing_leaf_obligations: list[str]
    accepted: bool
    last_action: str
    remaining_budget: int


def _state_update(attempt: Mapping[str, Any], *, last_action: str) -> dict[str, Any]:
    return {
        "attempt_id": attempt["attempt_id"],
        "graph_hash": attempt["graph_hash"],
        "artifacts": dict(attempt["artifacts"]),
        "required_obligations": list(attempt["closure"]["required"]),
        "obligation_status": {
            item["id"]: item["status"] for item in attempt["obligations"]
        },
        "missing_leaf_obligations": list(attempt["missing_leaf_obligations"]),
        "accepted": bool(attempt["accepted"]),
        "last_action": last_action,
    }


def initialize_attempt_node(
    service: ObligationService,
    payload: Mapping[str, Any],
) -> dict[str, Any]:
    """Create a fixed attempt and return the initial shared-state update."""

    return _state_update(service.create_attempt(payload), last_action="initialize")


def refresh_attempt_node(
    service: ObligationService,
    state: Mapping[str, Any],
) -> dict[str, Any]:
    """Recompute closure and acceptance, rejecting graph/artifact state drift."""

    attempt_id = state.get("attempt_id")
    if not isinstance(attempt_id, str):
        raise ValueError("workflow state has no attempt_id")
    attempt = service.get_attempt(attempt_id)
    if attempt is None:
        raise ValueError(f"unknown attempt: {attempt_id}")
    state_graph_hash = state.get("graph_hash")
    if state_graph_hash is not None and state_graph_hash != attempt["graph_hash"]:
        raise EvidenceBindingError("workflow graph_hash drifted from the attempt")
    state_artifacts = state.get("artifacts")
    if state_artifacts is not None and state_artifacts != attempt["artifacts"]:
        raise EvidenceBindingError("workflow artifacts drifted from the attempt")
    return _state_update(attempt, last_action="refresh")


def submit_candidate_node(
    service: ObligationService,
    state: Mapping[str, Any],
    *,
    obligation_id: str,
    content: str,
    summary: str = "",
) -> dict[str, Any]:
    """Store an LLM proposal as candidate-only data."""

    attempt_id = state.get("attempt_id")
    if not isinstance(attempt_id, str):
        raise ValueError("workflow state has no attempt_id")
    attempt = service.submit_candidate(
        attempt_id,
        {
            "obligation_id": obligation_id,
            "content": content,
            "summary": summary,
        },
    )
    return _state_update(attempt, last_action=f"candidate:{obligation_id}")


def record_checker_node(
    service: ObligationService,
    state: Mapping[str, Any],
    *,
    evidence: Mapping[str, Any],
    checker_token: str,
) -> dict[str, Any]:
    """Record a trusted checker result and recompute the certificate."""

    attempt_id = state.get("attempt_id")
    if not isinstance(attempt_id, str):
        raise ValueError("workflow state has no attempt_id")
    attempt, replay = service.record_evidence(
        attempt_id,
        evidence,
        checker_token=checker_token,
    )
    action = "checker_replay" if replay else "checker_result"
    return _state_update(attempt, last_action=action)


def route_after_audit(state: Mapping[str, Any]) -> Route:
    """Fail-closed conditional edge for a LangGraph-style workflow."""

    if state.get("accepted") is True:
        return "accept"
    remaining_budget = state.get("remaining_budget")
    if isinstance(remaining_budget, int) and remaining_budget <= 0:
        return "reject"
    statuses = set(
        status
        for status in (state.get("obligation_status") or {}).values()
        if isinstance(status, str)
    )
    if "conflict" in statuses or "failed" in statuses or "unknown" in statuses:
        return "retry_or_repair"
    if "candidate" in statuses:
        return "check"
    return "generate"
