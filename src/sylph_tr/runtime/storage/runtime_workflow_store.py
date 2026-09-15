"""Canonical workflow persistence, projections, ledgers and history.

Functions operate on the single host runtime supplied by the facade; this
module owns no executor, locks, task dictionaries, or trust roots. Dependencies
are explicit immutable host ports. No runtime import of the HTTP facade.
"""
from __future__ import annotations

from dataclasses import dataclass
import re
from copy import deepcopy
from dataclasses import field
from pathlib import Path
from typing import Any, Mapping, Sequence
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob


@dataclass(frozen=True)
class Dependencies:
    """Host callbacks, type identities and policy values used by this service."""
    CanonicalWorkflowJob: Any
    OnlineWorkflowPayload: Any
    SemanticActionWorkflowPayload: Any
    SemanticV3WorkflowPayload: Any
    SketchWorkflowPayload: Any
    TypedDslWorkflowPayload: Any
    _atomic_write_json: Any
    _utc_now: Any
    canonical_sha256: Any
    model_call_evidence_root: Any


def _workflow_job_dir(self, workflow_id: str, *, _ports: Dependencies) -> Path:
    if (
        not isinstance(workflow_id, str)
        or len(workflow_id) != 24
        or any(ch not in "0123456789abcdef" for ch in workflow_id)
    ):
        raise ValueError("invalid workflow id")
    parent = (self.artifacts_root / "generation-workflows").resolve()
    path = (parent / workflow_id).resolve()
    if path.parent != parent:
        raise ValueError("invalid workflow path")
    return path


def _canonicalize_workflow_job(value: Any, *, _ports: Dependencies) -> CanonicalWorkflowJob:
    if isinstance(value, _ports.CanonicalWorkflowJob):
        return value
    if isinstance(value, _ports.TypedDslWorkflowPayload):
        return _ports.CanonicalWorkflowJob(workflow_kind="typed_dsl", payload=value)
    if isinstance(value, _ports.OnlineWorkflowPayload):
        return _ports.CanonicalWorkflowJob(workflow_kind="online", payload=value)
    if isinstance(value, _ports.SketchWorkflowPayload):
        return _ports.CanonicalWorkflowJob(workflow_kind="sketch", payload=value)
    if isinstance(value, _ports.SemanticActionWorkflowPayload):
        return _ports.CanonicalWorkflowJob(workflow_kind="semantic_action", payload=value)
    if isinstance(value, _ports.SemanticV3WorkflowPayload):
        return _ports.CanonicalWorkflowJob(workflow_kind="semantic_v3", payload=value)
    raise TypeError("invalid canonical workflow payload")


def _update_workflow_job(self, workflow_id: str, *, _ports: Dependencies, **changes: Any) -> None:
    with self._lock:
        job = self._canonicalize_workflow_job(self._workflow_jobs[workflow_id])
        expected_states = changes.pop("_expected_states", None)
        explicit_resume = changes.pop("_proof_resume", False)
        if expected_states is not None and job.state not in expected_states:
            return
        if job.workflow_kind == "semantic_action":
            # A late control response must not overwrite a worker acknowledgement.
            # Discard the entire update (including evidence), not just its state.
            target = changes.get("state")
            if job.state == "cancelled":
                return
            if target in {"running", "queued"} and job.state not in {"queued", "running"}:
                if not (explicit_resume and target == "running" and job.state in {
                    "paused", "interrupted", "timeout", "failed", "rejected", "awaiting_fidelity", "succeeded"
                }):
                    return
            if target == "pausing" and job.state != "running":
                return
            if target == "cancelling" and job.state not in {"queued", "running", "pausing", "paused"}:
                return
            if job.state == "cancelling" and target not in {None, "cancelled"}:
                # A worker completion acknowledges its exit, not cancellation reversal.
                changes["state"] = "cancelled"
                changes["result"] = {**dict(changes.get("result", job.result) or {}),
                                     "accepted": False, "status": "cancelled"}
        expected_result = changes.pop("_expected_result_sha256", None)
        if expected_result is not None and _ports.canonical_sha256(job.result or {}) != expected_result:
            raise ValueError("workflow changed before evidence commit; retry review against current proof report")
        self._workflow_jobs[workflow_id] = job
        if job.workflow_kind not in {"typed_dsl", "sketch", "semantic_action", "semantic_v3"}:
            raise ValueError("workflow is not stored in the canonical workflow directory")
        for key, value in changes.items():
            setattr(job.payload, key, value)
        job.payload._host_verdict_provider = self._workflow_verdict
        owner = self._workflow_search_budget_owners.get(workflow_id)
        search_budget = self._workflow_search_budgets.get(owner)
        if job.workflow_kind == "semantic_action" and search_budget is not None:
            changes["result"] = job.payload.result = {
                **dict(job.result or {}), "search_budget": search_budget.report()}
        if "result" in changes and isinstance(job.result, Mapping):
            result = deepcopy(dict(job.result))
            if job.workflow_id in self._retrieval_packets:
                result["retrieval_audit_packets"] = deepcopy(self._retrieval_packets[job.workflow_id])
            if job.workflow_id in self._retrieval_search_audit:
                result["retrieval_search_audit"] = deepcopy(self._retrieval_search_audit[job.workflow_id])
            result.pop("result_sha256", None)
            result["result_sha256"] = _ports.canonical_sha256(result)
            job.payload.result = result
        if "result" in changes and self._contract_store.load(workflow_id) is not None:
            if (job.result or {}).get("schema_version") == "sylph-tr.semantic-action-pipeline-result/1.0":
                self._execution_receipts[workflow_id] = self._contract_store.execution_receipt(workflow_id, job.result or {})
            else:
                self._execution_receipts.pop(workflow_id, None)
        job.payload.updated_at = _ports._utc_now()
        snapshot = job.public_dict()
        if workflow_id in self._execution_receipts:
            snapshot["_host_execution_receipt"] = deepcopy(self._execution_receipts[workflow_id])
        if job.workflow_kind == "semantic_action":
            if owner is not None:
                snapshot["_host_search_budget_owner"] = owner
            result_snapshot = deepcopy(job.result or {})
            snapshot["_semantic_action_result"] = {
                "schema_version": "sylph-tr.semantic-action-result-snapshot/1.0",
                "result": result_snapshot,
                "sha256": _ports.canonical_sha256(result_snapshot),
            }
        self._readiness_cache = None
        directory = self._workflow_job_dir(workflow_id)
        directory.mkdir(parents=True, exist_ok=True)
        _ports._atomic_write_json(directory / "workflow.json", snapshot)


def get_generation_workflow(
    self,
    workflow_id: str,
    *,
    _ports: Dependencies,
) -> CanonicalWorkflowJob | None:
    with self._lock:
        raw = self._workflow_jobs.get(workflow_id)
        if raw is None:
            return None
        job = self._canonicalize_workflow_job(raw)
        job.payload._host_verdict_provider = self._workflow_verdict
        self._workflow_jobs[workflow_id] = job
    # Do not hold the store lock while checking queue authentication / leases.
    if job.workflow_kind == "semantic_action" and job.state in {"pausing", "cancelling"}:
        from sylph_tr.runtime.workflow.runtime_proof_control import reconcile_stopped_proof_control
        reconcile_stopped_proof_control(self, job)
    return job


def _model_ledger_snapshot(self, workflow_id: str, *, _ports: Dependencies) -> dict[str, Any]:
    records = [dict(row) for row in self._model_call_ledgers.get(workflow_id, [])]
    provider_records = [row for row in records if row.get("provider_called") is not False]
    patch_provider_records = [
        row
        for row in provider_records
        if row.get("purpose") == "propose_protocol_dsl_patch"
    ]
    patch_attempt_events = [
        dict(row)
        for row in self._patch_attempt_ledgers.get(workflow_id, [])
        if isinstance(row, Mapping)
    ]
    usage_records = [row for row in records if row.get("usage_missing") is False]
    def total(field: str) -> int:
        return sum(int(row.get(field) or 0) for row in usage_records)
    return {
        "model_call_records": records,
        "model_call_evidence_schema_version": "2.0",
        "model_call_evidence_root_sha256": _ports.model_call_evidence_root(records),
        "model_calls": len(provider_records),
        "patch_request_count": len(patch_provider_records),
        "patch_attempt_events": patch_attempt_events,
        "model_budget_denials": len(records) - len(provider_records),
        "model_usage": [
            {
                key: row.get(key)
                for key in ("call_id", "prompt_tokens", "completion_tokens", "total_tokens", "cached_tokens")
            }
            for row in usage_records
        ],
        "model_usage_summary": {
            "call_count": len(provider_records),
            "usage_record_count": len(usage_records),
            "prompt_tokens": total("prompt_tokens"),
            "completion_tokens": total("completion_tokens"),
            "total_tokens": total("total_tokens"),
            "cached_tokens": total("cached_tokens"),
        },
    }


def _direct_workflow_job_dir(self, workflow_id: str, *, _ports: Dependencies) -> Path:
    if not re.fullmatch(r"[0-9a-f]{24}", workflow_id):
        raise ValueError("invalid direct workflow id")
    parent = (self.artifacts_root / "direct-generation-workflows").resolve()
    path = (parent / workflow_id).resolve()
    if path.parent != parent:
        raise ValueError("invalid direct workflow path")
    return path


def _update_direct_workflow_job(
    self,
    workflow_id: str,
    *,
    _ports: Dependencies,
    **changes: Any,
) -> None:
    with self._lock:
        job = self._canonicalize_workflow_job(self._workflow_jobs[workflow_id])
        self._workflow_jobs[workflow_id] = job
        if job.workflow_kind != "online":
            raise ValueError("workflow is not an online workflow")
        for key, value in changes.items():
            setattr(job.payload, key, value)
        job.payload.updated_at = _ports._utc_now()
        snapshot = job.public_dict()
        directory = self._direct_workflow_job_dir(workflow_id)
        directory.mkdir(parents=True, exist_ok=True)
        _ports._atomic_write_json(directory / "workflow.json", snapshot)


def get_direct_generation_workflow(
    self,
    workflow_id: str,
    *,
    _ports: Dependencies,
) -> CanonicalWorkflowJob | None:
    with self._lock:
        raw = self._workflow_jobs.get(workflow_id)
        job = self._canonicalize_workflow_job(raw) if raw is not None else None
        if job is not None:
            self._workflow_jobs[workflow_id] = job
        return job if job is not None and job.workflow_kind == "online" else None


def history_payload(
    self,
    *,
    limit: int = 25,
    cursor: str | None = None,
    types: Sequence[str] = (),
    states: Sequence[str] = (),
    _ports: Dependencies,
) -> dict[str, Any]:
    """Return persisted-safe runtime history with stable offset pagination."""

    allowed_types = {"semantic_action_workflow", "semantic_v3_workflow", "protocol_sketch_workflow", "generation_workflow", "direct_generation_workflow", "generation_request", "benchmark_job", "obligation_attempt", "verifier_search", "capability_smoke"}
    requested_types = set(types) if types else allowed_types
    if not requested_types <= allowed_types:
        raise ValueError("history type filter is invalid")
    try:
        offset = int(cursor or "0")
    except ValueError as exc:
        raise ValueError("history cursor is invalid") from exc
    if offset < 0:
        raise ValueError("history cursor is invalid")
    rows: list[dict[str, Any]] = []
    with self._lock:
        workflows = [
            self._canonicalize_workflow_job(job)
            for job in self._workflow_jobs.values()
        ]
        requests = list(self._generation_requests.values())
        jobs = list(self._jobs.values())
    for job in workflows:
        job.payload._host_verdict_provider = self._workflow_verdict
        if job.workflow_kind == "semantic_action":
            public = job.public_dict()
            rows.append({
                "type": "semantic_action_workflow", "id": job.workflow_id,
                "state": job.state, "execution_state": public["execution_state"],
                "unified_verdict": public["unified_verdict"], "created_at": job.created_at,
                "updated_at": job.updated_at, "accepted": public.get("accepted") is True,
                "protocol_id": job.requirement_environment.get("protocol_id"),
                "current_node": public.get("current_node"),
                "terminal_reason": public.get("terminal_reason"),
                "model_usage_summary": public.get("model_usage_summary"),
                "link": f"/api/generation-workflows/{job.workflow_id}",
            })
            continue
        if job.workflow_kind == "semantic_v3":
            public = job.public_dict()
            rows.append({
                "type": "semantic_v3_workflow", "id": job.workflow_id,
                "state": job.state, "execution_state": public["execution_state"],
                "unified_verdict": public["unified_verdict"], "created_at": job.created_at,
                "updated_at": job.updated_at, "accepted": public.get("accepted") is True,
                "pilot_id": job.pilot_id, "current_node": public.get("current_node"),
                "terminal_reason": public.get("terminal_reason"),
                "model_usage_summary": public.get("model_usage_summary"),
                "link": f"/api/generation-workflows/{job.workflow_id}",
            })
            continue
        if job.workflow_kind == "sketch":
            public = job.public_dict()
            rows.append({
                "type": "protocol_sketch_workflow", "id": job.workflow_id,
                "state": job.state, "execution_state": public["execution_state"],
                "unified_verdict": public["unified_verdict"], "created_at": job.created_at,
                "updated_at": job.updated_at,
                "accepted": public.get("accepted") is True,
                "sketch_id": job.sketch_id,
                "current_node": public.get("current_node"),
                "terminal_reason": public.get("terminal_reason"),
                "link": f"/api/generation-workflows/{job.workflow_id}",
            })
            continue
        if job.workflow_kind != "typed_dsl":
            continue
        public = job.public_dict()
        base = {
            "type": "generation_workflow", "id": job.workflow_id,
            "state": public["state"], "execution_state": public["execution_state"],
            "unified_verdict": public["unified_verdict"], "created_at": job.created_at,
            "updated_at": job.updated_at, "accepted": public["accepted"],
            "current_node": public["current_node"], "terminal_reason": public["terminal_reason"],
            "model_usage_summary": public.get("model_usage_summary"),
            "link": f"/api/generation-workflows/{job.workflow_id}",
        }
        rows.append(base)
        result = job.result if isinstance(job.result, Mapping) else {}
        search_dag = result.get("search_dag")
        if (
            job.reasoning_mode == "verifier_guided_search"
            and isinstance(search_dag, Mapping)
            and bool(search_dag.get("nodes"))
        ):
            rows.append({**base, "type": "verifier_search", "id": job.workflow_id + ":search", "parent_id": job.workflow_id})
    for job in workflows:
        if job.workflow_kind != "online":
            continue
        public = job.public_dict()
        rows.append({
            "type": "direct_generation_workflow", "id": job.workflow_id,
            "state": job.state, "execution_state": public["execution_state"],
                "unified_verdict": public["unified_verdict"], "created_at": job.created_at,
            "updated_at": job.updated_at,
            "accepted": public["accepted"],
            "model_usage_summary": public.get("model_usage_summary"),
            "link": f"/api/generation-workflows/{job.workflow_id}",
        })
    for request in requests:
        rows.append({
            "type": "generation_request", "id": request.request_id,
            "state": request.state, "created_at": request.created_at,
            "updated_at": request.updated_at,
            "link": f"/api/generation-requests/{request.request_id}",
        })
    for job in jobs:
        rows.append({
            "type": "benchmark_job", "id": job.job_id, "state": job.state,
            "created_at": job.created_at, "updated_at": job.updated_at,
            "mode": job.mode, "link": f"/api/runs/{job.job_id}",
        })
    for _path, attempt in self._snapshot_payloads(self.artifacts_root / "obligation-certificates", "attempt.json"):
        attempt_id = str(attempt.get("attempt_id", ""))
        rows.append({
            "type": "obligation_attempt", "id": attempt_id,
            "state": "accepted" if attempt.get("accepted") is True else "open",
            "created_at": attempt.get("created_at"), "updated_at": attempt.get("updated_at", attempt.get("created_at")),
            "accepted": bool(attempt.get("accepted")),
            "candidate_count": len(attempt.get("candidates", [])) if isinstance(attempt.get("candidates"), list) else 0,
            "trusted_evidence_count": len(attempt.get("evidence", [])) if isinstance(attempt.get("evidence"), list) else 0,
            "link": f"/api/obligation-attempts/{attempt_id}",
            "candidate_registration_note": "candidate registration alone never validates or changes accepted",
        })
    for _path, smoke in self._snapshot_payloads(self.artifacts_root / "capability-smokes", "smoke.json"):
        smoke_id = str(smoke.get("smoke_id", ""))
        rows.append({
            "type": "capability_smoke", "id": smoke_id,
            "state": str(smoke.get("state", "unknown")),
            "created_at": smoke.get("created_at"),
            "updated_at": smoke.get("updated_at", smoke.get("created_at")),
            "accepted": smoke.get("state") == "succeeded",
            "model_usage_summary": {"call_count": 0, "total_tokens": 0},
            "link": f"/api/capability-smokes/{smoke_id}",
            "scope": smoke.get("scope"),
        })
    state_filter = set(states)
    filtered = [row for row in rows if row["type"] in requested_types and (not state_filter or row.get("state") in state_filter)]
    filtered.sort(key=lambda row: (str(row.get("updated_at") or ""), str(row["id"])), reverse=True)
    page = filtered[offset : offset + limit]
    next_offset = offset + len(page)
    return {
        "schema_version": "1.0", "items": page, "limit": limit,
        "next_cursor": str(next_offset) if next_offset < len(filtered) else None,
        "total": len(filtered), "source": "persisted_backend_runtime",
    }
