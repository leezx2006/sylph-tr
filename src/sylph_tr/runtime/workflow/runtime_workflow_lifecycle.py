"""Workflow dispatch, retry/cancel and explicit retired-v3 rejection.

Functions operate on the single host runtime supplied by the facade; this
module owns no executor, locks, task dictionaries, or trust roots. Dependencies
are explicit immutable host ports. No runtime import of the HTTP facade.
"""
from __future__ import annotations

from dataclasses import dataclass
import threading
import uuid
from copy import deepcopy
from typing import Any, Mapping
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob
from sylph_tr.runtime.workflow.runtime_proof_control import serialized_proof_control


@dataclass(frozen=True)
class Dependencies:
    """Host callbacks, type identities and policy values used by this service."""
    CanonicalWorkflowJob: Any
    DIRECT_GENERATION_PROVIDERS: Any
    DeepSeekIntegrationError: Any
    GENERATION_PROMPT_VERSION: Any
    LegacyV3RetiredError: Any
    ObligationGuidedLangGraph: Any
    REQUIREMENT_CHECKPOINT_VERSION: Any
    SEARCH_ABLATIONS: Any
    SEMANTIC_ACTION_CHECKPOINT_VERSION: Any
    TaskCancelledError: Any
    TaskQueueFullError: Any
    TypedDslWorkflowPayload: Any
    WEB_TAMARIN_EXTRA_ARGS: Any
    _bounded_int: Any
    _utc_now: Any
    canonical_sha256: Any
    elaborate_requirement_semantic_plan: Any
    generation_workflow_beam_width: Any
    generation_workflow_retrieval_mode: Any
    text_sha256: Any
    verifier_cache_fingerprint: Any
    workflow_acceptance: Any


def start_semantic_v3_workflow(
    self,
    payload: Mapping[str, Any],
    *,
    retry_of: str | None = None,
    _ports: Dependencies,
) -> CanonicalWorkflowJob:
    """Compatibility shell: retired v3 cannot execute or mutate history."""
    raise _ports.LegacyV3RetiredError()


def resume_semantic_v3_workflow(
    self,
    workflow_id: str,
    payload: Mapping[str, Any],
    *,
    _ports: Dependencies,
) -> CanonicalWorkflowJob:
    """Compatibility shell: retired v3 cannot execute or mutate history."""
    raise _ports.LegacyV3RetiredError()


def _execute_semantic_v3_workflow(
    self,
    workflow_id: str,
    cancel_event: threading.Event,
    *,
    _ports: Dependencies,
) -> None:
    """Compatibility shell: retired v3 cannot execute or mutate history."""
    raise _ports.LegacyV3RetiredError()


def start_generation_workflow(
    self,
    payload: Mapping[str, Any],
    *,
    retry_of: str | None = None,
    _ports: Dependencies,
) -> CanonicalWorkflowJob:
    self._require_capability("generic_check")
    self._require_capability("rag")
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
    parsed = self._parse_generation_input(payload)
    max_rounds = _ports._bounded_int(
        payload.get("max_rounds"), default=3, minimum=1, maximum=5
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
    reasoning_mode = payload.get("reasoning_mode", "vost_cot")
    if reasoning_mode not in {"vost_cot", "structured_cot", "two_stage", "verifier_guided_search"}:
        raise ValueError("reasoning_mode must be vost_cot, structured_cot, two_stage, or verifier_guided_search")
    search_ablation = payload.get(
        "search_ablation", "full_verifier_guided_search"
    )
    if search_ablation not in _ports.SEARCH_ABLATIONS:
        raise ValueError("search_ablation is invalid")
    if search_ablation == "single_generation":
        max_rounds = 1
    extra_instruction = payload.get("extra_instruction", "")
    if not isinstance(extra_instruction, str) or len(extra_instruction) > 8_000:
        raise ValueError("extra_instruction must be a bounded string")
    retrieval_mode = payload.get("retrieval_mode", "hybrid")
    if retrieval_mode not in {
        "closed_book", "bm25_only", "vector_only", "chunk_only",
        "hybrid_no_graph", "hybrid",
    }:
        raise ValueError("retrieval_mode is invalid")
    retrieval_mode = _ports.generation_workflow_retrieval_mode(
        requested_mode=str(retrieval_mode),
        search_ablation=str(search_ablation),
    )
    prompt_version = payload.get(
        "prompt_version", _ports.GENERATION_PROMPT_VERSION
    )
    if prompt_version != _ports.GENERATION_PROMPT_VERSION:
        raise ValueError(
            "prompt_version does not match the running generation contract"
        )
    model_call_budget = _ports._bounded_int(
        payload.get("model_call_budget"),
        default=min(12, self.security.max_model_calls_per_workflow),
        minimum=1,
        maximum=self.security.max_model_calls_per_workflow,
    )
    tamarin_call_budget = _ports._bounded_int(
        payload.get("tamarin_call_budget"), default=12, minimum=1, maximum=24
    )
    obligation_guidance_enabled = payload.get("obligation_guidance_enabled", True)
    if not isinstance(obligation_guidance_enabled, bool):
        raise ValueError("obligation_guidance_enabled must be boolean")
    now = _ports._utc_now()
    typed_payload = _ports.TypedDslWorkflowPayload(
        workflow_id=uuid.uuid4().hex[:24],
        state="queued",
        created_at=now,
        updated_at=now,
        input_packet=parsed,
        max_rounds=max_rounds,
        timeout_seconds=timeout_seconds,
        provider=provider,
        model=model.strip(),
        reasoning_effort=reasoning_effort,
        reasoning_mode=reasoning_mode,
        extra_instruction=extra_instruction.strip(),
        retrieval_mode=str(retrieval_mode),
        model_call_budget=model_call_budget,
        tamarin_call_budget=tamarin_call_budget,
        search_ablation=str(search_ablation),
        obligation_guidance_enabled=obligation_guidance_enabled,
        prompt_version=_ports.GENERATION_PROMPT_VERSION,
        retry_of=retry_of,
    )
    job = _ports.CanonicalWorkflowJob(workflow_kind="typed_dsl", payload=typed_payload)
    with self._lock:
        self._workflow_jobs[job.workflow_id] = job
    self._update_workflow_job(job.workflow_id)
    try:
        self._task_executor.submit(
            f"workflow:{job.workflow_id}",
            lambda cancel_event: self._execute_generation_workflow(
                job.workflow_id, cancel_event
            ),
        )
    except _ports.TaskQueueFullError as exc:
        self._update_workflow_job(
            job.workflow_id,
            state="rejected",
            error="task queue is full",
            result={
                "accepted": False,
                "route": "reject",
                "terminal_reason": "task queue is full",
            },
        )
        raise _ports.TaskQueueFullError(
            "bounded task queue is full", task_id=job.workflow_id
        ) from exc
    return job


def retry_generation_workflow(
    self,
    workflow_id: str,
    *,
    _ports: Dependencies,
) -> CanonicalWorkflowJob:
    original = self.get_generation_workflow(workflow_id)
    if original is None:
        raise KeyError(workflow_id)
    if original.workflow_kind == "semantic_action":
        if (isinstance(original.result, Mapping)
                and original.result.get('legacy_semantics_review', {}).get('status') == 'needs_clarification'):
            raise ValueError('needs_clarification: legacy requirement semantics require an explicit reviewed new workflow; old proofs cannot be reused')
        if self._workflow_verdict(original.payload).get("modeling_accepted") is True:
            raise ValueError("modeling.already_analyzed: retain the reviewed model and attack; a design revision requires a new authorized contract")
        if original.state in {"queued", "running", "cancelling"}:
            raise RuntimeError("active workflow cannot be retried")
        retry_payload: dict[str, Any] = {
            "natural_language": original.natural_language,
            "task_mode": original.task_mode,
            "document_contract": deepcopy(original.document_contract),
            "clarification_id": original.clarification_id,
            "repair_policy": deepcopy(original.repair_policy),
            "fixed_semantic_action_plan": deepcopy(original.fixed_semantic_action_plan),
            "executable_operator_mode": original.executable_operator_mode,
            "text_rag_enabled": original.text_rag_enabled,
            "retrieval_scope": original.retrieval_scope,
            "candidate_generation": deepcopy(original.candidate_generation),
            "candidate_requirement_plan": deepcopy(original.candidate_requirement_plan),
            "synthesis_constraints": deepcopy(original.synthesis_constraints),
            "provider": original.provider,
            "model": original.model,
            "reasoning_effort": original.reasoning_effort,
            "model_timeout_seconds": original.model_timeout_seconds,
            "rule_seal_timeout_seconds": original.rule_seal_timeout_seconds,
            "static_timeout_seconds": original.static_timeout_seconds,
            "proof_timeout_seconds": original.proof_timeout_seconds,
            "benchmark_mode": original.benchmark_mode,
            "excluded_family_ids": original.excluded_family_ids,
            "operator_cegis_enabled": original.operator_cegis_enabled,
        }
        if original.clarification_id is not None:
            from sylph_tr.runtime.api.runtime_clarification import bind_clarification
            # A generated environment may contain host scheduling additions.
            # Retry starts from the authenticated review, never reverse-engineers
            # a weaker requirement or attaches an old candidate's proof.
            bound = bind_clarification(self, {
                "clarification_id": original.clarification_id,
                "natural_language": original.natural_language,
                "task_mode": original.task_mode,
                "benchmark_mode": original.benchmark_mode,
            })
            if bound.get("requirement_environment"):
                retry_payload.pop("fixed_semantic_action_plan", None)
                return self.start_semantic_action_workflow(
                    {**retry_payload, **bound}, retry_of=workflow_id,
                )
        if original.fixed_semantic_action_plan is not None:
            return self.start_semantic_action_workflow(
                {**retry_payload, "requirement_environment": deepcopy(original.requirement_environment)},
                retry_of=workflow_id,
            )
        if original.signature_goal is not None:
            return self.start_semantic_action_workflow(
                {
                    **retry_payload,
                    "signature_goal": deepcopy(original.signature_goal),
                    "executable_operator_mode": original.executable_operator_mode,
                    "text_rag_enabled": original.text_rag_enabled,
                    "synthesis_constraints": deepcopy(original.synthesis_constraints),
                },
                retry_of=workflow_id,
            )
        prior_result = original.result if isinstance(original.result, Mapping) else {}
        requirement_stage = prior_result.get("requirement_stage")
        requirement_mode = (
            requirement_stage.get("mode")
            if isinstance(requirement_stage, Mapping)
            else None
        )
        requirement_checkpoint: dict[str, Any] | None = None
        checkpoint_environment: dict[str, Any] | None = None
        if original.requirement_environment and requirement_mode == "external_environment":
            retry_payload["requirement_environment"] = original.requirement_environment
            checkpoint_environment = deepcopy(
                dict(original.requirement_environment)
            )
        else:
            protocol_id = (
                requirement_stage.get("protocol_id")
                if isinstance(requirement_stage, Mapping)
                else None
            )
            if not isinstance(protocol_id, str) or not protocol_id:
                raise RuntimeError(
                    "semantic-action retry is missing the original protocol_id"
                )
            retry_payload["protocol_id"] = protocol_id
            prior_plan = prior_result.get("requirement_semantic_plan")
            if (
                requirement_mode
                in {
                    "constrained_model_candidate",
                    "constrained_model_candidate_checkpoint",
                }
                and isinstance(prior_plan, Mapping)
            ):
                checkpoint_elaboration = _ports.elaborate_requirement_semantic_plan(
                    prior_plan,
                    source_text=original.natural_language,
                )
                requirement_checkpoint = {
                    "schema_version": _ports.REQUIREMENT_CHECKPOINT_VERSION,
                    "natural_language_sha256": _ports.text_sha256(
                        original.natural_language
                    ),
                    "requirement_semantic_plan": deepcopy(dict(prior_plan)),
                    "requirement_semantic_plan_sha256": (
                        checkpoint_elaboration[
                            "requirement_semantic_plan_sha256"
                        ]
                    ),
                    "requirement_environment_sha256": (
                        checkpoint_elaboration[
                            "requirement_environment_sha256"
                        ]
                    ),
                }
                checkpoint_environment = deepcopy(
                    dict(checkpoint_elaboration["requirement_environment"])
                )
        semantic_action_checkpoint: dict[str, Any] | None = None
        prior_action_plan = prior_result.get("semantic_action_plan")
        if (
            checkpoint_environment is not None
            and isinstance(prior_action_plan, Mapping)
        ):
            semantic_action_checkpoint = {
                "schema_version": _ports.SEMANTIC_ACTION_CHECKPOINT_VERSION,
                "natural_language_sha256": _ports.text_sha256(
                    original.natural_language
                ),
                "requirement_environment_sha256": _ports.canonical_sha256(
                    checkpoint_environment
                ),
                "semantic_action_plan": deepcopy(dict(prior_action_plan)),
                "semantic_action_plan_sha256": _ports.canonical_sha256(
                    prior_action_plan
                ),
            }
        return self.start_semantic_action_workflow(
            retry_payload,
            retry_of=workflow_id,
            requirement_checkpoint=requirement_checkpoint,
            semantic_action_checkpoint=semantic_action_checkpoint,
        )
    if original.workflow_kind == "semantic_v3":
        raise _ports.LegacyV3RetiredError()
    if original.workflow_kind == "sketch":
        if original.state in {"queued", "running", "cancelling"}:
            raise RuntimeError("active workflow cannot be retried")
        return self.start_sketch_workflow(
            {
                "sketch_id": original.sketch_id,
                "completion": original.completion,
                "timeout_seconds": original.timeout_seconds,
            },
            retry_of=workflow_id,
        )
    if original.workflow_kind != "typed_dsl":
        raise ValueError("online workflows do not support retry; start a new canonical workflow")
    if original.state in {"queued", "running", "cancelling"}:
        raise RuntimeError("active workflow cannot be retried")
    payload = {
        **original.input_packet,
        "max_rounds": original.max_rounds,
        "timeout_seconds": original.timeout_seconds,
        "provider": original.provider,
        "model": original.model,
        "reasoning_effort": original.reasoning_effort,
        "reasoning_mode": original.reasoning_mode,
        "extra_instruction": original.extra_instruction,
        "retrieval_mode": original.retrieval_mode,
        "model_call_budget": original.model_call_budget,
        "tamarin_call_budget": original.tamarin_call_budget,
        "search_ablation": original.search_ablation,
        "obligation_guidance_enabled": original.obligation_guidance_enabled,
        "prompt_version": original.prompt_version,
    }
    return self.start_generation_workflow(payload, retry_of=workflow_id)


@serialized_proof_control
def cancel_generation_workflow(
    self,
    workflow_id: str,
    *,
    _ports: Dependencies,
) -> tuple[CanonicalWorkflowJob, bool]:
    job = self.get_generation_workflow(workflow_id)
    if job is None:
        raise KeyError(workflow_id)
    if job.workflow_kind == "online":
        return self.cancel_direct_generation_workflow(workflow_id)
    if job.state in {"succeeded", "completed", "awaiting_fidelity", "rejected", "failed", "cancelled", "interrupted", "timeout"}:
        return job, True
    outcome = self._task_executor.cancel(f"workflow:{workflow_id}")
    if outcome in {None, "finished"} and job.workflow_kind == "semantic_action" and job.state == "paused":
        result = dict(job.result or {})
        manifest = result.get("proof_queue", result.get("proof_progress", {}))
        self._queue_for_job(job).cancel(manifest["run_id"])
        self._update_workflow_job(workflow_id, state="cancelled", result={**result, "status": "cancelled", "accepted": False})
        return job, False
    if outcome == "cancelled":
        partial = dict(job.result or {})
        partial.update(
            accepted=False,
            route="reject",
            terminal_reason="cancelled before execution",
        )
        self._update_workflow_job(
            workflow_id, state="cancelled", result=partial, error=None
        )
    elif outcome == "cancelling":
        self._update_workflow_job(workflow_id, state="cancelling")
    refreshed = self.get_generation_workflow(workflow_id)
    if refreshed is None:  # pragma: no cover - protected by runtime lock
        raise KeyError(workflow_id)
    return refreshed, False


def _execute_generation_workflow(
    self,
    workflow_id: str,
    cancel_event: threading.Event,
    *,
    _ports: Dependencies,
) -> None:
    with self._run_lock:
        job = self.get_generation_workflow(workflow_id)
        if job is None:
            return
        if job.workflow_kind == "semantic_v3":
            raise _ports.LegacyV3RetiredError()
        self._model_call_ledgers[workflow_id] = []
        self._patch_attempt_ledgers[workflow_id] = []
        self._model_call_context.workflow_id = workflow_id
        self._model_call_context.provider = job.provider
        self._model_call_context.reasoning_effort = job.reasoning_effort
        self._model_call_context.codex_provider = None
        self._model_call_context.retrieval_mode = job.retrieval_mode
        self._model_call_context.model_call_budget = job.model_call_budget
        self._model_call_context.tamarin_call_budget = job.tamarin_call_budget
        self._model_call_context.tamarin_call_usage = 0
        self._model_call_context.round_index = 0
        self._model_call_context.retrieval_payload = {}
        self._model_call_context.trajectory_retrieval_enabled = (
            job.search_ablation != "no_trajectory_retrieval"
        )
        self._model_call_context.source_text = str(
            job.input_packet.get("natural_language", "")
        )
        execution_events: list[dict[str, Any]] = []
        try:
            if cancel_event.is_set():
                raise _ports.TaskCancelledError("workflow cancelled before execution")
            self._update_workflow_job(workflow_id, state="running")
            workflow = _ports.ObligationGuidedLangGraph(
                service=self.obligations,
                checker_token=self._workflow_checker_token,
                generator=lambda payload: self._workflow_generator(
                    payload,
                    model=job.model,
                    reasoning_mode=job.reasoning_mode,
                    extra_instruction=job.extra_instruction,
                    timeout_seconds=job.timeout_seconds,
                ),
                verifier=lambda model: self._workflow_verifier(
                    model,
                    workflow_id=workflow_id,
                    timeout_seconds=job.timeout_seconds,
                ),
                targeted_verifier=lambda model, lemmas: self._workflow_verifier(
                    model,
                    workflow_id=workflow_id,
                    timeout_seconds=job.timeout_seconds,
                    lemma_names=lemmas,
                ),
                retriever=self._workflow_retriever,
                requirement_analyzer=lambda payload: self._workflow_requirement_analyzer(
                    payload,
                    model=job.model,
                    extra_instruction=job.extra_instruction,
                    timeout_seconds=job.timeout_seconds,
                ),
                beam_width=_ports.generation_workflow_beam_width(
                    reasoning_mode=job.reasoning_mode,
                    search_ablation=job.search_ablation,
                ),
                search_store=(
                    self._vost_store
                    if job.reasoning_mode in {"vost_cot", "verifier_guided_search"}
                    else None
                ),
                verifier_key=_ports.verifier_cache_fingerprint(
                    self.tamarin,
                    timeout_seconds=job.timeout_seconds,
                    extra_args=_ports.WEB_TAMARIN_EXTRA_ARGS,
                    scope="langgraph-targeted-and-full",
                ),
                event_sink=lambda event: execution_events.append(dict(event)),
                require_typed_dsl=(
                    getattr(self._workflow_generator, "__self__", None) is self
                ),
                search_ablation=job.search_ablation,
                obligation_guidance_enabled=job.obligation_guidance_enabled,
            )
            final: dict[str, Any] | None = None
            for state in workflow.stream(
                workflow_id=workflow_id,
                input_packet=job.input_packet,
                max_rounds=job.max_rounds,
            ):
                if cancel_event.is_set():
                    raise _ports.TaskCancelledError("workflow cancellation requested")
                final = dict(state)
                final.update(self._model_ledger_snapshot(workflow_id))
                final["tamarin_call_usage"] = int(
                    getattr(self._model_call_context, "tamarin_call_usage", 0)
                )
                self._update_workflow_job(
                    workflow_id,
                    state="running",
                    result=final,
                )
            if final is None:
                raise RuntimeError("LangGraph produced no state")
            if cancel_event.is_set():
                raise _ports.TaskCancelledError("workflow cancellation requested")
            accepted = _ports.workflow_acceptance(final, job.input_packet)
            if bool(final.get("accepted")) != accepted:
                final["accepted"] = False
                final["route"] = "reject"
                final["terminal_reason"] = (
                    "obligation certificate or artifact binding was not valid"
                )
            self._update_workflow_job(
                workflow_id,
                state="succeeded" if accepted else "rejected",
                result=final,
                error=None,
            )
        except _ports.TaskCancelledError as exc:
            partial = dict(job.result or {})
            partial.update(self._model_ledger_snapshot(workflow_id))
            partial["tamarin_call_usage"] = int(
                getattr(self._model_call_context, "tamarin_call_usage", 0)
            )
            partial["execution_events"] = list(execution_events)
            partial.update(
                accepted=False,
                route="reject",
                terminal_reason=str(exc),
            )
            self._update_workflow_job(
                workflow_id,
                state="cancelled",
                result=partial,
                error=None,
            )
        except _ports.DeepSeekIntegrationError as exc:
            partial = dict(job.result or {})
            provider_error_type = (
                "DeepSeekIntegrationError"
                if job.provider == "deepseek"
                else "GenerationProviderError"
            )
            failed_stage = str(exc.debug.get("failed_stage", "generation"))
            for field_name in (
                "requirement_analysis",
                "requirement_validation",
                "confirmed_ir",
                "ir_validation",
                "tamarin_plan",
                "tamarin_plan_validation",
                "codegen_validation",
                "property_ast_validation",
                "protocol_intent",
                "protocol_intent_validation",
                "protocol_dsl",
                "dsl_validation",
                "knowledge_flow",
                "state_lifecycle",
                "compiler_report",
                "rule_ast",
                "rag_evidence",
                "cegis",
            ):
                value = exc.debug.get(field_name)
                if isinstance(value, Mapping):
                    partial[field_name] = dict(value)
            if isinstance(exc.debug.get("patch_attempt_events"), list):
                partial["patch_attempt_events"] = [
                    dict(row)
                    for row in exc.debug["patch_attempt_events"]
                    if isinstance(row, Mapping)
                ]
            partial.update(self._model_ledger_snapshot(workflow_id))
            partial["tamarin_call_usage"] = int(
                getattr(self._model_call_context, "tamarin_call_usage", 0)
            )
            partial["execution_events"] = list(execution_events)
            partial.update(
                {
                    "current_node": failed_stage,
                    "route": "reject",
                    "accepted": False,
                    "terminal_reason": str(exc),
                }
            )
            self._update_workflow_job(
                workflow_id,
                state="failed",
                result=partial,
                error=f"{provider_error_type}: {exc}",
            )
        except Exception as exc:
            partial = dict(job.result or {})
            partial.update(self._model_ledger_snapshot(workflow_id))
            partial["tamarin_call_usage"] = int(
                getattr(self._model_call_context, "tamarin_call_usage", 0)
            )
            partial["execution_events"] = list(execution_events)
            partial.update({
                "accepted": False,
                "route": "reject",
                "terminal_reason": f"{type(exc).__name__}: {exc}",
            })
            self._update_workflow_job(
                workflow_id,
                state="failed",
                result=partial,
                error=f"{type(exc).__name__}: {exc}",
            )
        finally:
            self._model_call_context.workflow_id = "unbound"
            self._model_call_context.provider = "deepseek"
            self._model_call_context.reasoning_effort = self.codex_reasoning_effort
            self._model_call_context.codex_provider = None
            self._model_call_context.node = "idle"
            self._model_call_context.purpose = "none"
            self._model_call_context.round_index = 0
            self._model_call_context.retrieval_payload = {}
            self._model_call_context.trajectory_retrieval_enabled = True
            self._model_call_context.source_text = ""
