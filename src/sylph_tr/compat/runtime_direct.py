"""Direct generation workflow admission, execution and fidelity submission.

Functions operate on the single host runtime supplied by the facade; this
module owns no executor, locks, task dictionaries, or trust roots. Dependencies
are explicit immutable host ports. No runtime import of the HTTP facade.
"""
from __future__ import annotations

from dataclasses import dataclass
import os
import re
import threading
import uuid
from pathlib import Path
from typing import Any, Mapping, Sequence
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob


@dataclass(frozen=True)
class Dependencies:
    """Host callbacks, type identities and policy values used by this service."""
    CanonicalPipelineConfig: Any
    CanonicalWorkflowJob: Any
    CodexCliProvider: Any
    DIRECT_GENERATION_PROVIDERS: Any
    DeepSeekIntegrationError: Any
    LeanKernelClient: Any
    OnlineWorkflowPayload: Any
    ProofBackedConstraintEngine: Any
    RequiredActionSpec: Any
    RetrievalScope: Any
    TaskCancelledError: Any
    TaskQueueFullError: Any
    VerifierConditionedRag: Any
    _bounded_int: Any
    _utc_now: Any
    canonical_sha256: Any
    evaluate_paper_b_security_endpoint: Any
    paper_b_required_actions_v2: Any
    resolve_tamarin_binary: Any
    run_canonical_pipeline: Any


def start_direct_generation_workflow(
    self,
    payload: Mapping[str, Any],
    *,
    _ports: Dependencies,
) -> CanonicalWorkflowJob:
    if payload.get("paid_provider_confirmed") is not True:
        raise ValueError("paid_provider_confirmed must be true")
    provider = str(payload.get("provider", "deepseek")).strip()
    if provider not in _ports.DIRECT_GENERATION_PROVIDERS:
        raise ValueError(
            "provider must be one of: "
            + ", ".join(sorted(_ports.DIRECT_GENERATION_PROVIDERS))
        )
    if provider == "deepseek" and not self.deepseek_api_key:
        raise _ports.DeepSeekIntegrationError(
            "DEEPSEEK_API_KEY is not configured on the backend"
        )
    if provider == "codex_app_cli" and not self._codex_app_readiness()["ready"]:
        raise RuntimeError("Codex App CLI provider is not ready")
    theory_name = payload.get("theory_name")
    if not isinstance(theory_name, str) or not re.fullmatch(
        r"[A-Za-z][A-Za-z0-9_]*", theory_name
    ):
        raise ValueError("theory_name must be a Tamarin identifier")
    natural_language = payload.get("natural_language")
    if (
        not isinstance(natural_language, str)
        or not natural_language.strip()
        or len(natural_language) > 32_000
    ):
        raise ValueError("natural_language must be a non-empty bounded string")
    raw_properties = payload.get("security_properties")
    allowed_properties = {"authentication", "secrecy", "forward_secrecy"}
    if (
        not isinstance(raw_properties, list)
        or not raw_properties
        or any(row not in allowed_properties for row in raw_properties)
    ):
        raise ValueError(
            "security_properties must be a non-empty list containing only "
            "authentication, secrecy, or forward_secrecy"
        )
    security_properties = list(dict.fromkeys(str(row) for row in raw_properties))
    contract_task = {
        "security_interface_version": "2.0",
        "security_properties": ["executability", *security_properties],
    }
    expected_actions = _ports.paper_b_required_actions_v2(contract_task)
    raw_actions = payload.get("required_actions", expected_actions)
    if not isinstance(raw_actions, list) or not 1 <= len(raw_actions) <= 32:
        raise ValueError("required_actions must contain from 1 to 32 actions")
    required = [
        _ports.RequiredActionSpec(
            name=row.get("name") if isinstance(row, Mapping) else None,
            arity=row.get("arity") if isinstance(row, Mapping) else None,
        )
        for row in raw_actions
    ]
    if len({(row.name, row.arity) for row in required}) != len(required):
        raise ValueError("required_actions must be unique")
    if [row.to_data() for row in required] != expected_actions:
        raise ValueError(
            "required_actions must exactly match the backend-owned v2 security interface"
        )
    max_model_calls = _ports._bounded_int(
        payload.get("max_model_calls"),
        default=min(32, self.security.max_model_calls_per_workflow),
        minimum=1,
        maximum=self.security.max_model_calls_per_workflow,
    )
    max_rejected = _ports._bounded_int(
        payload.get("max_rejected_proposals"),
        default=min(8, max_model_calls),
        minimum=0,
        maximum=max_model_calls,
    )
    timeout_seconds = _ports._bounded_int(
        payload.get("timeout_seconds"), default=180, minimum=10, maximum=600
    )
    default_model = (
        self.codex_model if provider == "codex_app_cli" else self.deepseek_model
    )
    model = payload.get("model", default_model)
    if not isinstance(model, str) or not model.strip() or len(model) > 120:
        raise ValueError("model must be a bounded string")
    reasoning_effort = str(
        payload.get("reasoning_effort", self.codex_reasoning_effort)
    ).strip()
    if reasoning_effort not in {"low", "medium", "high", "xhigh"}:
        raise ValueError(
            "reasoning_effort must be low, medium, high, or xhigh"
        )
    rag_enabled = payload.get("rag_enabled", True)
    if not isinstance(rag_enabled, bool):
        raise ValueError("rag_enabled must be a boolean")
    benchmark_mode = payload.get("benchmark_mode", False)
    if not isinstance(benchmark_mode, bool):
        raise ValueError("benchmark_mode must be a boolean")
    evaluation_case_id = payload.get("evaluation_case_id", "")
    if not isinstance(evaluation_case_id, str) or len(evaluation_case_id) > 240:
        raise ValueError("evaluation_case_id must be a bounded string")
    raw_excluded_hashes = payload.get("retrieval_excluded_source_sha256", [])
    if not isinstance(raw_excluded_hashes, list) or not all(
        isinstance(row, str) and re.fullmatch(r"[0-9a-fA-F]{64}", row)
        for row in raw_excluded_hashes
    ):
        raise ValueError(
            "retrieval_excluded_source_sha256 must be a list of SHA-256 strings"
        )
    if benchmark_mode:
        if not rag_enabled:
            raise ValueError("benchmark workflows require verifier-conditioned RAG")
        if not self._semantic_fidelity_trust:
            raise ValueError(
                "benchmark workflows require a configured independent semantic-fidelity trust store"
            )
        if not evaluation_case_id.strip():
            raise ValueError("benchmark workflows require evaluation_case_id")
        if not raw_excluded_hashes:
            raise ValueError(
                "benchmark workflows require exact retrieval_excluded_source_sha256 values"
            )
    now = _ports._utc_now()
    online_payload = _ports.OnlineWorkflowPayload(
        workflow_id=uuid.uuid4().hex[:24],
        state="queued",
        created_at=now,
        updated_at=now,
        theory_name=theory_name,
        natural_language=natural_language.strip(),
        required_actions=[row.to_data() for row in required],
        security_properties=security_properties,
        max_model_calls=max_model_calls,
        max_rejected_proposals=max_rejected,
        timeout_seconds=timeout_seconds,
        provider=provider,
        model=model.strip(),
        reasoning_effort=reasoning_effort,
        rag_enabled=rag_enabled,
        benchmark_mode=benchmark_mode,
        evaluation_case_id=evaluation_case_id.strip(),
        retrieval_excluded_source_sha256=[
            row.lower() for row in raw_excluded_hashes
        ],
    )
    job = _ports.CanonicalWorkflowJob(workflow_kind="online", payload=online_payload)
    with self._lock:
        self._workflow_jobs[job.workflow_id] = job
    self._update_direct_workflow_job(job.workflow_id)
    try:
        self._task_executor.submit(
            f"workflow:{job.workflow_id}",
            lambda cancel_event: self._execute_direct_generation_workflow(
                job.workflow_id, cancel_event
            ),
        )
    except _ports.TaskQueueFullError as exc:
        self._update_direct_workflow_job(
            job.workflow_id, state="failed", error="task queue is full"
        )
        raise _ports.TaskQueueFullError(
            "bounded task queue is full", task_id=job.workflow_id
        ) from exc
    return job


def cancel_direct_generation_workflow(
    self,
    workflow_id: str,
    *,
    _ports: Dependencies,
) -> tuple[CanonicalWorkflowJob, bool]:
    job = self.get_direct_generation_workflow(workflow_id)
    if job is None:
        raise KeyError(workflow_id)
    if job.state in {
        "succeeded",
        "failed",
        "cancelled",
        "interrupted",
        "awaiting_fidelity",
    }:
        return job, True
    outcome = self._task_executor.cancel(f"workflow:{workflow_id}")
    if outcome == "cancelled":
        self._update_direct_workflow_job(
            workflow_id, state="cancelled", error=None
        )
    elif outcome == "cancelling":
        self._update_direct_workflow_job(workflow_id, state="cancelling")
    refreshed = self.get_direct_generation_workflow(workflow_id)
    if refreshed is None:
        raise KeyError(workflow_id)
    return refreshed, False


def _execute_direct_generation_workflow(
    self,
    workflow_id: str,
    cancel_event: threading.Event,
    *,
    _ports: Dependencies,
) -> None:
    with self._run_lock:
        job = self.get_direct_generation_workflow(workflow_id)
        if job is None:
            return
        self._model_call_ledgers[workflow_id] = []
        self._model_call_context.workflow_id = workflow_id
        self._model_call_context.model_call_budget = job.max_model_calls
        self._model_call_context.source_text = job.natural_language
        self._model_call_context.retrieval_payload = {}
        self._model_call_context.node = "direct_tamarin_action"
        self._model_call_context.purpose = "propose_direct_tamarin_action"
        call_index = 0
        codex_provider: _ports.CodexCliProvider | None = None
        try:
            if cancel_event.is_set():
                raise _ports.TaskCancelledError("workflow cancelled before execution")
            self._update_direct_workflow_job(workflow_id, state="running")
            lake_path = os.environ.get("SYLPH_TR_LAKE_PATH")
            installed_lake = Path(r"D:\Lean4\elan\bin\lake.exe")
            if not lake_path and installed_lake.is_file():
                lake_path = str(installed_lake)
            kernel = _ports.LeanKernelClient.discover(
                formal_root=self.repository_root / "formal",
                lake_path=lake_path,
                timeout_seconds=min(60, job.timeout_seconds),
            )
            engine = _ports.ProofBackedConstraintEngine(kernel)
            if job.provider == "codex_app_cli":
                codex_provider = _ports.CodexCliProvider(
                    cli_path=Path(str(self.codex_cli_path)),
                    artifacts_root=(
                        self.artifacts_root / "direct-generation-model-calls"
                    ),
                    model=job.model,
                    reasoning_effort=job.reasoning_effort,
                )
                codex_provider._model_call_context.workflow_id = workflow_id
                codex_provider._model_call_context.model_call_budget = (
                    job.max_model_calls
                )
                codex_provider._model_call_context.node = "direct_tamarin_action"
                codex_provider._model_call_context.purpose = (
                    "propose_direct_tamarin_action"
                )

            def provider_snapshot() -> dict[str, Any]:
                if codex_provider is not None:
                    return codex_provider._model_ledger_snapshot(workflow_id)
                return self._model_ledger_snapshot(workflow_id)

            def model_call(
                messages: Sequence[Mapping[str, str]],
                response_schema: Mapping[str, Any],
            ) -> Mapping[str, Any]:
                nonlocal call_index
                call_index += 1
                self._model_call_context.round_index = call_index
                if codex_provider is not None:
                    codex_provider._model_call_context.round_index = call_index
                    return codex_provider.call_json(
                        messages=messages,
                        response_schema=response_schema,
                        timeout_seconds=job.timeout_seconds,
                    )
                response = self._call_deepseek_chat(
                    messages=[dict(row) for row in messages],
                    model=job.model,
                    temperature=0.0,
                    max_tokens=4096,
                    timeout_seconds=job.timeout_seconds,
                    response_schema=response_schema,
                    schema_name=f"direct_tamarin_action_{call_index}",
                )
                return self._extract_deepseek_result(response)

            def progress(partial: Mapping[str, Any]) -> None:
                merged = dict(partial)
                merged.update(provider_snapshot())
                self._update_direct_workflow_job(
                    workflow_id, state="running", result=merged
                )

            if not job.rag_enabled:
                raise RuntimeError("canonical direct pipeline requires verifier-conditioned RAG")
            conditioned_retriever = _ports.VerifierConditionedRag(self.rag)

            def retrieval_update(evidence: Mapping[str, Any]) -> None:
                self._model_call_context.retrieval_payload = dict(evidence)
                if codex_provider is not None:
                    codex_provider._model_call_context.retrieval_payload = dict(
                        evidence
                    )

            task = {
                "task_id": workflow_id,
                "security_interface_version": "2.0",
                "security_properties": [
                    "executability",
                    *job.security_properties,
                ],
                "required_actions": list(job.required_actions),
            }
            result = _ports.run_canonical_pipeline(
                run_id=workflow_id,
                theory_name=job.theory_name,
                natural_language_requirement=job.natural_language,
                task=task,
                required_actions=[
                    _ports.RequiredActionSpec(
                        name=str(row["name"]), arity=int(row["arity"])
                    )
                    for row in job.required_actions
                ],
                model=model_call,
                engine=engine,
                retriever=conditioned_retriever,
                retrieval_scope=_ports.RetrievalScope(
                    evaluation_case_id=job.evaluation_case_id,
                    excluded_source_sha256=tuple(
                        job.retrieval_excluded_source_sha256
                    ),
                    benchmark_isolation_required=job.benchmark_mode,
                ),
                config=_ports.CanonicalPipelineConfig(
                    tamarin=_ports.resolve_tamarin_binary(self.tamarin),
                    artifact_dir=(
                        self.artifacts_root
                        / "direct-generation-workflows"
                        / workflow_id
                        / "canonical"
                    ),
                    static_timeout_seconds=job.timeout_seconds,
                    proof_timeout_seconds=job.timeout_seconds,
                    max_model_calls=job.max_model_calls,
                    max_rejected_proposals=job.max_rejected_proposals,
                    benchmark_mode=job.benchmark_mode,
                ),
                trusted_semantic_fidelity_evaluators=self._semantic_fidelity_trust,
                cancelled=cancel_event.is_set,
                on_progress=progress,
                on_retrieval=retrieval_update,
            )
            result.update(provider_snapshot())
            generation_status = str(
                result.get("generation", {}).get("status", "")
            )
            if cancel_event.is_set() or generation_status == "cancelled":
                final_state = "cancelled"
            elif result.get("accepted") is True:
                final_state = "succeeded"
            elif result.get("status") == "semantic_fidelity_required":
                final_state = "awaiting_fidelity"
            else:
                final_state = "failed"
            self._update_direct_workflow_job(
                workflow_id,
                state=final_state,
                result=result,
                error=(
                    None
                    if final_state in {"succeeded", "cancelled", "awaiting_fidelity"}
                    else str(result.get("error") or result.get("status"))
                ),
            )
        except _ports.TaskCancelledError:
            self._update_direct_workflow_job(
                workflow_id, state="cancelled", error=None
            )
        except Exception as exc:
            partial = dict(job.result or {})
            if codex_provider is not None:
                partial.update(codex_provider._model_ledger_snapshot(workflow_id))
            else:
                partial.update(self._model_ledger_snapshot(workflow_id))
            self._update_direct_workflow_job(
                workflow_id,
                state="failed",
                result=partial,
                error=f"{type(exc).__name__}: {exc}",
            )
        finally:
            self._model_call_context.workflow_id = "unbound"
            self._model_call_context.node = "idle"
            self._model_call_context.purpose = "none"
            self._model_call_context.round_index = 0
            self._model_call_context.retrieval_payload = {}
            self._model_call_context.source_text = ""


def submit_direct_semantic_fidelity(
    self,
    workflow_id: str,
    evidence: Mapping[str, Any],
    *,
    _ports: Dependencies,
) -> CanonicalWorkflowJob:
    """Attach signed evaluator evidence and rerun the authoritative endpoint."""

    job = self.get_direct_generation_workflow(workflow_id)
    if job is None:
        raise KeyError(workflow_id)
    if job.state not in {"awaiting_fidelity", "failed"}:
        raise ValueError("workflow is not awaiting semantic-fidelity evidence")
    if not self._semantic_fidelity_trust:
        raise ValueError("no semantic-fidelity trust store is configured")
    result = dict(job.result or {})
    generation = result.get("generation")
    if not isinstance(generation, Mapping):
        raise ValueError("workflow has no canonical generation result")
    rendered = generation.get("rendered")
    if not isinstance(rendered, Mapping) or not isinstance(rendered.get("source"), str):
        raise ValueError("workflow has no canonical candidate source")
    source = str(rendered["source"])
    task = {
        "task_id": workflow_id,
        "security_interface_version": "2.0",
        "security_properties": ["executability", *job.security_properties],
        "required_actions": list(job.required_actions),
    }
    endpoint = _ports.evaluate_paper_b_security_endpoint(
        source,
        task,
        output_path=(
            self.artifacts_root
            / "direct-generation-workflows"
            / workflow_id
            / "canonical"
            / f"{workflow_id}.proof.spthy"
        ),
        tamarin=_ports.resolve_tamarin_binary(self.tamarin),
        timeout_seconds=job.timeout_seconds,
        semantic_fidelity_evidence=evidence,
        trusted_semantic_fidelity_evaluators=self._semantic_fidelity_trust,
    )
    result.update(
        {
            "status": "verified" if endpoint["primary_endpoint_passed"] else str(endpoint["status"]),
            "accepted": endpoint["primary_endpoint_passed"] is True,
            "executability_proved": endpoint["executability_proved"] is True,
            "security_goal_proved": endpoint["security_goal_proved"] is True,
            "semantic_fidelity_passed": endpoint["semantic_fidelity_passed"] is True,
            "security_endpoint": endpoint,
        }
    )
    result["result_sha256"] = _ports.canonical_sha256(
        {key: value for key, value in result.items() if key != "result_sha256"}
    )
    self._update_direct_workflow_job(
        workflow_id,
        state="succeeded" if result["accepted"] else "awaiting_fidelity",
        result=result,
        error=None,
    )
    refreshed = self.get_direct_generation_workflow(workflow_id)
    if refreshed is None:  # pragma: no cover - protected by runtime lock
        raise KeyError(workflow_id)
    return refreshed
