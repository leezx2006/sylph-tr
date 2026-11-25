"""Bound proof execution, queue controls, review and strict downloads.

Functions operate on the single host runtime supplied by the facade; this
module owns no executor, locks, task dictionaries, or trust roots. Dependencies
are explicit immutable host ports. No runtime import of the HTTP facade.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
import sys
import tempfile
import time
import uuid
from copy import deepcopy
from dataclasses import replace
from functools import wraps
from pathlib import Path
from typing import Any, Mapping, Sequence
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob
from sylph_tr.runtime.api.runtime_clarification import validate_workflow_clarification


@dataclass(frozen=True)
class Dependencies:
    """Host callbacks, type identities and policy values used by this service."""
    CandidateSource: Any
    LegacyV3RetiredError: Any
    SemanticActionPipelineConfig: Any
    SemanticActionWorkflowPayload: Any
    TaskQueueFullError: Any
    WEB_TAMARIN_EXTRA_ARGS: Any
    _atomic_write_json: Any
    _canonical_hash: Any
    _server_source_identity: Any
    _utc_now: Any
    canonical_sha256: Any
    evaluate_strict_verdict: Any
    get_tamarin_version: Any
    resolve_tamarin_binary: Any
    run_generic_check: Any
    run_semantic_action_pipeline: Any
    strict_review_binding: Any
    text_sha256: Any
    unverified_verdict: Any
    verified_model_bytes: Any


def _workflow_verifier(
    self,
    model_spthy: str,
    *,
    workflow_id: str,
    timeout_seconds: int,
    lemma_names: Sequence[str] | None = None,
    _ports: Dependencies,
) -> Mapping[str, Any]:
    context_workflow = str(
        getattr(self._model_call_context, "workflow_id", "unbound")
    )
    if context_workflow != workflow_id:
        self._model_call_context.workflow_id = workflow_id
        self._model_call_context.tamarin_call_usage = 0
    used = int(getattr(self._model_call_context, "tamarin_call_usage", 0))
    limit = int(getattr(self._model_call_context, "tamarin_call_budget", 12))
    if used >= limit:
        raise RuntimeError(
            f"Tamarin call budget exhausted for this workflow (limit={limit})"
        )
    self._model_call_context.tamarin_call_usage = used + 1
    started_at = _ports._utc_now()
    started_clock = time.monotonic()
    tamarin_job_id = _ports._canonical_hash(
        {
            "workflow_id": workflow_id,
            "call": used + 1,
            "source_sha256": _ports.text_sha256(model_spthy),
            "scope": "targeted" if lemma_names is not None else "full_regression",
        }
    )[:24]
    self.artifacts_root.mkdir(parents=True, exist_ok=True)
    tamarin_binary = str(_ports.resolve_tamarin_binary(self.tamarin))
    tamarin_version = _ports.get_tamarin_version(tamarin_binary)
    with tempfile.TemporaryDirectory(
        prefix=f"workflow-{workflow_id}-",
        dir=self.artifacts_root,
    ) as temp_name:
        temp_root = Path(temp_name)
        entry = temp_root / "candidate.spthy"
        entry.write_text(model_spthy, encoding="utf-8")
        report = _ports.run_generic_check(
            candidate=_ports.CandidateSource(entry_path=entry, project_root=temp_root),
            display_name="candidate.spthy",
            tamarin=tamarin_binary,
            timeout_seconds=timeout_seconds,
            extra_args=_ports.WEB_TAMARIN_EXTRA_ARGS,
            lemma_names=lemma_names,
        )
    return {
        "tamarin_job_id": tamarin_job_id,
        "tamarin_version": tamarin_version,
        "started_at": started_at,
        "elapsed_seconds": round(time.monotonic() - started_clock, 6),
        "model_sha256": _ports.text_sha256(model_spthy),
        "release": self._release.public_dict(),
        "return_code": report.return_code,
        "message": report.message,
        "summary": report.summary_payload,
        "results": report.results,
        "stdout": report.stdout,
        "stderr": report.stderr,
        "checker": {
            "name": "tamarin-prover",
            "version": tamarin_version,
            "command": (
                f"{tamarin_binary} candidate.spthy "
                f"{_ports.WEB_TAMARIN_EXTRA_ARGS[0]}"
                + (
                    " " + " ".join(f"--prove={name}" for name in lemma_names)
                    if lemma_names
                    else ""
                )
            ),
            "scope": "targeted" if lemma_names is not None else "full_regression",
            "targeted_lemmas": list(lemma_names or ()),
        },
    }


def _workflow_verdict(self, payload, *, receipt=None, _ports: Dependencies) -> dict[str, Any]:
    """Out-of-band context shared by all public projections and downloads."""
    try:
        contract = self._contract_store.load(payload.workflow_id)
        result = payload.result or {}
        if contract is None:
            return _ports.unverified_verdict(reason="legacy_unverified or unregistered task; host contract required")
        if not isinstance(payload, _ports.SemanticActionWorkflowPayload):
            return _ports.unverified_verdict(reason="legacy adapter cannot produce current canonical evidence")
        if (payload.natural_language != contract["natural_language"] or
                payload.requirement_environment != contract["requirement_environment"] or
                payload.benchmark_mode != contract.get("benchmark_mode", False)):
            return _ports.unverified_verdict(reason="task input changed from frozen host contract")
        if any(key in contract and getattr(payload, key, None) != contract[key]
               for key in ("task_mode", "document_contract")):
            return _ports.unverified_verdict(reason="task mode or source contract changed from frozen host identity")
        current_receipt = self._execution_receipts.get(payload.workflow_id) if receipt is None else receipt
        if not self._contract_store.validate_receipt(payload.workflow_id, result, current_receipt):
            return _ports.unverified_verdict(reason="host execution receipt missing, changed, or from another runtime version")
        if not result.get("proof_queue"):
            return _ports.unverified_verdict("pending" if payload.state in {"queued", "running"} else "needs_revalidation",
                                      reason="bound proof queue evidence not available")
        if not _ports._server_source_identity(self.repository_root)["matches_repository"]:
            return _ports.unverified_verdict(reason="running source differs from disk; controlled restart required")
        queue = self._queue_for_job(payload)
        isolation = self._validate_workflow_rag(payload, result) if contract.get("benchmark_mode") is True else None
        return _ports.evaluate_strict_verdict(result, contract=contract, receipt_valid=True, queue=queue,
            model_root=self.artifacts_root / "semantic-action-workflows",
            trusted_fidelity_evaluators=self._semantic_fidelity_trust, benchmark_isolation=isolation)
    except (ValueError, OSError, TypeError, KeyError) as exc:
        return _ports.unverified_verdict(reason=f"host verification failed: {exc}")


def _queue_for_job(self, job, *, _ports: Dependencies):
    from sylph_tr.runtime.workflow.semantic_action_pipeline import _verifier_configuration
    from sylph_tr.verification.resumable_proofs import ResumableProofConfig, ResumableProofQueue
    config = _ports.SemanticActionPipelineConfig(tamarin=_ports.resolve_tamarin_binary(self.tamarin),
        artifact_dir=self.artifacts_root / "semantic-action-workflows",
        rule_seal_timeout_seconds=job.rule_seal_timeout_seconds,
        static_timeout_seconds=job.static_timeout_seconds, proof_timeout_seconds=job.proof_timeout_seconds)
    args = _verifier_configuration(config)[0]
    queue_key = (job.proof_timeout_seconds, args)
    queue = self._proof_queues.get(queue_key)
    if queue is None:
        queue = ResumableProofQueue(ResumableProofConfig(tamarin=config.tamarin,
            store_dir=self.artifacts_root / "canonical-proof-store-v1", timeout_seconds=job.proof_timeout_seconds,
            extra_args=args))
        self._proof_queues[queue_key] = queue
    return queue


def _frozen_properties(self, job, *, _ports: Dependencies):
    contract = self._contract_store.load(job.workflow_id)
    return deepcopy(contract["property_ast"]["properties"]) if contract else None


def _run_bound_semantic_pipeline(self, job, *, _ports: Dependencies, **kwargs):
    """Execution adapter used by direct, search and fixed-model candidates."""
    validate_workflow_clarification(self, job)
    contract = self._contract_store.load(job.workflow_id)
    if contract is not None:
        self._contract_store.resolve_input(contract["task_id"], {
            "natural_language": job.natural_language,
            "requirement_environment": job.requirement_environment,
            "task_mode": job.task_mode, "document_contract": job.document_contract,
        }, parent_workflow_id=job.workflow_id)
        if "document_contract" in contract:
            if "document_contract" in kwargs and kwargs["document_contract"] != contract["document_contract"]:
                raise ValueError("candidate changed frozen host document_contract")
            kwargs["document_contract"] = deepcopy(contract["document_contract"])
        if kwargs.get("source_text", job.natural_language) != job.natural_language:
            raise ValueError("candidate changed frozen host natural_language")
        kwargs["source_text"] = job.natural_language
    if job.clarification_id and 'requirement_environment' in kwargs:
        from sylph_tr.runtime.api.runtime_clarification import bind_clarification, get_requirement_clarification
        from sylph_tr.requirements.structured_requirement_review import check_candidate_relations
        bound = bind_clarification(self, {'clarification_id': job.clarification_id})
        if bound.get('requirement_environment'):
            check_candidate_relations(bound['requirement_environment'], kwargs['requirement_environment'])
        review = get_requirement_clarification(self, job.clarification_id)
        if review.get('semantic_plan') and review.get('elaboration'):
            kwargs['source_review'] = deepcopy(review)
    kwargs["frozen_properties"] = self._frozen_properties(job)
    kwargs["config"] = replace(kwargs["config"],
        proof_store_dir=self.artifacts_root / "canonical-proof-store-v1")
    kwargs["on_proof_progress"] = lambda manifest: self._update_workflow_job(job.workflow_id,
        result={**dict(job.result or {}), "proof_progress": deepcopy(dict(manifest)),
                "proof_resume_run_id": kwargs["run_id"]})
    if job.candidate_generation.get("provider") == "v7_lora":
        from sylph_tr.runtime.providers.local_lora_provider import run_bound_lora_pipeline
        return run_bound_lora_pipeline(self, job, pipeline_kwargs=kwargs,
                                       evaluate_pipeline=_ports.run_semantic_action_pipeline)
    return _ports.run_semantic_action_pipeline(**kwargs)


def serialized_proof_control(function):
    """Serialize HTTP controls without preventing worker acknowledgements."""
    @wraps(function)
    def controlled(self, *args, **kwargs):
        with self._proof_control_lock:
            return function(self, *args, **kwargs)
    return controlled


def reconcile_stopped_proof_control(self, job):
    """Repair only control state, never infer proof success from a queue status."""
    from sylph_tr.verification.resumable_proofs import ProofRunBusyError
    # A worker can read its job during an HTTP control; never wait on that HTTP.
    if not self._proof_control_lock.acquire(blocking=False):
        return
    try:
        state = job.state
        if state not in {"pausing", "cancelling"} or self._task_executor.is_active(f"workflow:{job.workflow_id}"):
            return
        prior = deepcopy(job.result or {})
        try:
            progress = prior.get("proof_progress") or prior.get("proof_queue")
            if not isinstance(progress, Mapping) or not isinstance(progress.get("run_id"), str):
                raise ValueError("missing bound proof queue")
            run_id = progress["run_id"]
            if any(prior.get(key, run_id) != run_id for key in ("run_id", "proof_resume_run_id")):
                raise ValueError("proof run identity mismatch")
            identity = progress.get("identity_sha256")
            if not isinstance(identity, str):
                raise ValueError("missing bound proof identity")
            manifest = self._queue_for_job(job).reconcile_control(run_id, expected_identity=identity)
            target = manifest["state"] if manifest["state"] in {"paused", "cancelled"} else "interrupted"
            # Cancellation requested in the service must never turn into paused.
            if state == "cancelling" and target != "cancelled":
                self._queue_for_job(job).cancel(run_id)
                manifest = self._queue_for_job(job).reconcile_control(run_id, expected_identity=identity)
                target = "cancelled"
            error = None if target in {"paused", "cancelled"} else "proof worker stopped without control acknowledgement; revalidation required"
            result = {**prior, "proof_progress": manifest, "status": target, "accepted": False}
        except ProofRunBusyError:
            return  # Another process owns the proof: absence in our executor is insufficient.
        except (ValueError, OSError, TypeError, KeyError) as exc:
            target = "interrupted"
            error = f"proof control recovery requires revalidation: {exc}"
            result = {**prior, "accepted": False, "status": "interrupted"}
        self._update_workflow_job(job.workflow_id, state=target, result=result, error=error,
                                  _expected_states={state})
    finally:
        self._proof_control_lock.release()


@serialized_proof_control
def pause_semantic_action_workflow(self, workflow_id, *, _ports: Dependencies):
    job = self.get_generation_workflow(workflow_id)
    if job is None:
        raise KeyError(workflow_id)
    progress = (job.result or {}).get("proof_progress")
    if job.workflow_kind != "semantic_action" or not isinstance(progress, Mapping) or job.state != "running":
        raise ValueError("pause is available at the per-lemma proof-queue stage")
    self._queue_for_job(job).pause(progress["run_id"])
    self._update_workflow_job(workflow_id, state="pausing", _expected_states={"running"})
    return job


@serialized_proof_control
def resume_semantic_action_workflow(self, workflow_id, payload, *, _ports: Dependencies):
    job = self.get_generation_workflow(workflow_id)
    if job is None:
        raise KeyError(workflow_id)
    if job.workflow_kind == "semantic_v3":
        raise _ports.LegacyV3RetiredError()
    if self._workflow_verdict(job.payload).get("modeling_accepted") is True:
        raise ValueError("modeling.already_analyzed: retain the reviewed model and attack; a design revision requires a new authorized contract")
    if payload:
        raise ValueError("resume retains frozen budgets; request body must be empty")
    if job.workflow_kind != "semantic_action" or job.state in {"queued", "running", "pausing", "cancelling", "cancelled"}:
        raise ValueError("only an inactive non-cancelled semantic action proof can resume")
    if self._task_executor.is_active(f"workflow:{workflow_id}"):
        raise ValueError("proof worker is still exiting; retry resume after acknowledgement")
    contract = self._contract_store.load(workflow_id)
    prior = deepcopy(job.result or {})
    run_id = prior.get("run_id", prior.get("proof_resume_run_id"))
    plan = prior.get("semantic_action_plan")
    if contract is None or not isinstance(plan, Mapping) or not isinstance(run_id, str):
        raise ValueError("resume requires host-frozen goals and the last exact candidate")
    # Validate the authenticated queue identity before scheduling anything.
    self._queue_for_job(job)._read(run_id)
    def work(cancel_event):
        with self._run_lock:
            try:
                result = self._run_bound_semantic_pipeline(job, run_id=run_id,
                    requirement_environment=contract["requirement_environment"], semantic_action_plan=plan,
                    document_contract=job.document_contract, source_text=job.natural_language,
                    operator_composition=prior.get("operator_composition") if job.executable_operator_mode else None,
                    cancelled=cancel_event.is_set,
                    config=_ports.SemanticActionPipelineConfig(tamarin=_ports.resolve_tamarin_binary(self.tamarin),
                        artifact_dir=self.artifacts_root / "semantic-action-workflows",
                        rule_seal_timeout_seconds=job.rule_seal_timeout_seconds,
                        static_timeout_seconds=job.static_timeout_seconds, proof_timeout_seconds=job.proof_timeout_seconds))
                result = {**result, "semantic_action_plan": plan,
                          "retrieval_audit_packets": prior.get("retrieval_audit_packets", []),
                          # Retain historical guidance as audit data only;
                          # proof-only resume must not recreate live handles.
                          "retrieval_search_audit": prior.get("retrieval_search_audit", []),
                          "search_budget": prior.get("search_budget"),
                          "retrieval": prior.get("retrieval")}
                from sylph_tr.runtime.workflow.runtime_semantic_execution import existing_attack_disposition
                disposition = existing_attack_disposition(job.task_mode, result)
                if disposition is not None:
                    result["repair_disposition"] = disposition
                state = "awaiting_fidelity" if result["status"] == "semantic_fidelity_required" or disposition == "awaiting_fidelity" else result["status"] if result["status"] in {"paused", "cancelled", "timeout"} else "rejected"
                self._update_workflow_job(workflow_id, state=state, result=result)
            except Exception as exc:
                self._update_workflow_job(workflow_id, state="failed", error=f"proof resume rejected: {exc}")
    previous_state = job.state
    self._update_workflow_job(workflow_id, state="running", _expected_states={previous_state}, _proof_resume=True)
    if job.state != "running":
        raise ValueError("proof state changed before resume; no worker scheduled")
    try:
        self._task_executor.submit(f"workflow:{workflow_id}", work)
    except (_ports.TaskQueueFullError, ValueError):
        self._update_workflow_job(workflow_id, state=previous_state, _expected_states={"running"})
        raise
    return job


def download_generation_model(self, workflow_id: str, *, _ports: Dependencies) -> bytes:
    job = self.get_generation_workflow(workflow_id)
    if job is None:
        raise KeyError(workflow_id)
    if job.public_dict()["unified_verdict"]["accepted"] is not True:
        raise ValueError("model download requires current strictly accepted bound evidence")
    # Return exactly the bytes checked here, not a later file reopen.
    return _ports.verified_model_bytes(job.result or {}, self.artifacts_root / "semantic-action-workflows")


def runtime_identity(self, *, _ports: Dependencies) -> dict[str, Any]:
    from sylph_tr.verification.environment import collect_proof_toolchain_fingerprint
    return {"schema_version": "sylph-tr.runtime-identity/1.0", "pid": os.getpid(),
            "source": _ports._server_source_identity(self.repository_root),
            "python_executable": sys.executable, "task_runtime": self._task_executor.stats(),
            "toolchain": collect_proof_toolchain_fingerprint(_ports.resolve_tamarin_binary(self.tamarin)),
            "host_task_count": len(self.host_task_registry["tasks"]),
            "strict_policy": "sylph-tr.strict-verdict/1.0"}


def submit_semantic_action_fidelity(
    self,
    workflow_id: str,
    evidence: Mapping[str, Any],
    *,
    _ports: Dependencies,
) -> CanonicalWorkflowJob:
    """Verify fidelity against the frozen candidate and its exact proof report."""

    job = self.get_generation_workflow(workflow_id)
    if job is None:
        raise KeyError(workflow_id)
    if job.workflow_kind != "semantic_action":
        raise ValueError("workflow is not a semantic_action workflow")
    if not job.fidelity_review_available:
        raise ValueError("workflow is not awaiting semantic-fidelity evidence")
    if not self._semantic_fidelity_trust:
        raise ValueError("no semantic-fidelity trust store is configured")
    contract = self._contract_store.load(workflow_id)
    if contract is None:
        raise ValueError("legacy/unregistered task needs a new host-frozen task; old reviews cannot authorize strict acceptance")
    if "review" not in evidence or "evidence" not in evidence:
        raise ValueError("current review must bind task, candidate, Property AST and exact proof report")
    prior = deepcopy(job.result or {})
    if evidence["review"] != _ports.strict_review_binding(contract, prior):
        raise ValueError("review is not bound to the current frozen task and proof report")
    updated = {**prior, "strict_fidelity_review": deepcopy(evidence["review"]),
               "strict_fidelity_evidence": deepcopy(evidence["evidence"])}
    if 'candidate_evidence_manifest' in updated:
        from sylph_tr.verification.evidence_inventory import attach_candidate_evidence
        updated = attach_candidate_evidence(updated, source_text=contract['natural_language'],
            actual_model=_ports.verified_model_bytes(updated, self.artifacts_root / "semantic-action-workflows"))
    updated.pop("result_sha256", None)
    updated["result_sha256"] = _ports.canonical_sha256(updated)
    old_receipt = self._execution_receipts.get(workflow_id)
    if not self._contract_store.validate_receipt(workflow_id, prior, old_receipt):
        raise ValueError("prior execution evidence is not authenticated")
    # Validate against the authenticated proof run without rerunning and
    # changing the report which the reviewer just signed.
    review_receipt = self._contract_store.execution_receipt(workflow_id, updated)
    current = self._workflow_verdict(replace(job.payload, result=updated), receipt=review_receipt)
    if current["semantic_fidelity_passed"] is not True:
        raise ValueError("fidelity signature/binding invalid: " + current["reason"])
    review_id = uuid.uuid4().hex
    _ports._atomic_write_json(self.artifacts_root / "strict-fidelity-reviews" / workflow_id / f"{review_id}.json", dict(evidence))
    updated.update({key: current[key] for key in ("accepted", "semantic_fidelity_passed", "executability_proved", "security_goal_proved",
                                                "modeling_accepted", "modeling_status", "analysis_complete", "attack_found")})
    updated["current_node"] = current["status"]
    updated["terminal_reason"] = current["reason"]
    self._update_workflow_job(workflow_id, state="succeeded" if current["accepted"] else "completed" if current["modeling_accepted"] else "rejected", result=updated,
                              _expected_result_sha256=_ports.canonical_sha256(prior))
    return self.get_generation_workflow(workflow_id)
