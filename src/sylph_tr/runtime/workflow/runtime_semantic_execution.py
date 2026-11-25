"""Semantic-action execution and frozen document-model execution.

Functions operate on the single host runtime supplied by the facade; this
module owns no executor, locks, task dictionaries, or trust roots. Dependencies
are explicit immutable host ports. No runtime import of the HTTP facade.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
import threading
from copy import deepcopy
from typing import Any, Mapping
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob
from sylph_tr.runtime.api.runtime_clarification import validate_workflow_clarification, reviewed_existing_admission
from sylph_tr.runtime.workflow.runtime_repair_policy import RepairPolicySession
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import GenerationHost
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import VerificationHost
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import CompletionHost
from sylph_tr.runtime.workflow.stages.semantic_execution_requirements import prepare_requirements
from sylph_tr.runtime.workflow.stages.semantic_execution_actions import generate_actions
from sylph_tr.runtime.workflow.stages.semantic_execution_evaluation import EvaluationState
from sylph_tr.runtime.workflow.stages.semantic_execution_evaluation import evaluate_candidate
from sylph_tr.runtime.workflow.stages.semantic_execution_deterministic import DeterministicRepairState
from sylph_tr.runtime.workflow.stages.semantic_execution_deterministic import repair_lifecycle
from sylph_tr.runtime.workflow.stages.semantic_execution_completion import complete_workflow
from sylph_tr.runtime.workflow.stages.semantic_execution_cross_repair import run_cross_repair
from sylph_tr.runtime.workflow.stages.semantic_execution_global_repair import run_global_repair
from sylph_tr.runtime.workflow.stages.semantic_execution_local_repair import run_local_repair
from sylph_tr.runtime.workflow.stages.semantic_execution_operator_search import run_operator_search


@dataclass(frozen=True)
class Dependencies:
    """Host callbacks, type identities and policy values used by this service."""
    AttackCausalityError: Any
    LegacyV3RetiredError: Any
    SearchStopped: Any
    SemanticActionError: Any
    SemanticActionPipelineConfig: Any
    TaskCancelledError: Any
    _make_requirement_checkpoint: Any
    _make_semantic_action_checkpoint: Any
    _validated_requirement_checkpoint: Any
    _validated_semantic_action_checkpoint: Any
    _generation_runtime_code_sha256: Any
    _verification_semantics_sha256: Any
    apply_semantic_action_plan_patch: Any
    apply_terminal_state_output_repair: Any
    assess_proof_progress: Any
    build_operator_attack_slice: Any
    canonical_sha256: Any
    classify_repair_escalation: Any
    elaborate_requirement_semantic_plan: Any
    enforce_requirement_transcript_components_repair: Any
    frozen_document_model_admission: Any
    previous_patch_feedback: Any
    public_requirement_environment: Any
    relocate_secret_events_after_confirmation_repair: Any
    reorder_local_value_producers_repair: Any
    requirement_semantic_plan_contract: Any
    resolve_tamarin_binary: Any
    semantic_action_plan_contract: Any
    semantic_action_plan_patch_contract: Any
    signature_source_admission: Any
    split_same_transition_linear_state_repair: Any
    validate_requirement_environment: Any


def existing_attack_disposition(task_mode: str, result: Mapping[str, Any]) -> str | None:
    """Stop redesign on a host-produced attack diagnosis, not grant acceptance.

    Fidelity and complete analysis still require the independent strict verdict.
    Even an incomplete attack is not evidence that the source was misread.
    """
    if task_mode == "model_existing" and result.get("attack_found") is True:
        return "awaiting_fidelity" if result.get("analysis_complete") is True else "analysis_incomplete"
    return None


def _execute_semantic_action_workflow(
    self,
    workflow_id: str,
    cancel_event: threading.Event,
    *,
    _ports: Dependencies,
) -> None:
    with self._run_lock:
        job = self.get_generation_workflow(workflow_id)
        if job is not None and job.workflow_kind == "semantic_v3":
            raise _ports.LegacyV3RetiredError()
        if job is None or job.workflow_kind != "semantic_action":
            return
        self._retrieval_search_handles[workflow_id] = {}
        self._model_call_ledgers.setdefault(workflow_id, [])
        self._model_call_context.workflow_id = workflow_id
        self._model_call_context.provider = job.provider
        self._model_call_context.candidate_provider = job.candidate_generation.get("provider", "compiler")
        self._model_call_context.reasoning_effort = job.reasoning_effort
        self._model_call_context.model_call_budget = min(
            7, self.security.max_model_calls_per_workflow
        )
        self._model_call_context.round_index = 0
        self._model_call_context.node = "semantic_action_plan"
        self._model_call_context.purpose = "high_level_semantic_actions_only"
        self._model_call_context.source_text = job.natural_language
        self._model_call_context.retrieval_payload = {}
        self._model_call_context.codex_provider = None
        self._model_call_context.cancelled = cancel_event.is_set
        repair_policy = None
        try:
            validate_workflow_clarification(self, job)
            host_contract = self._contract_store.load(workflow_id)
            if host_contract is not None:
                self._contract_store.resolve_input(host_contract["task_id"], {
                    "natural_language": job.natural_language,
                    "requirement_environment": job.requirement_environment,
                    "task_mode": job.task_mode, "document_contract": job.document_contract,
                }, parent_workflow_id=workflow_id)
            if cancel_event.is_set():
                raise _ports.TaskCancelledError("workflow cancelled before semantic action generation")
            if job.fixed_semantic_action_plan is not None:
                self._execute_frozen_document_model(job, cancelled=cancel_event.is_set)
                return
            repair_policy = RepairPolicySession(self, job,
                checkpoint_validator=_ports._validated_semantic_action_checkpoint,
                source_fingerprints=lambda: {"runtime": _ports._generation_runtime_code_sha256(),
                                             "verification": _ports._verification_semantics_sha256()})
            self._workflow_search_budget(job).cancelled = cancel_event.is_set
            # Recompute from immutable input, not a persisted caller-supplied
            # 'passed' field. This also protects restored legacy jobs.
            source_admission = _ports.signature_source_admission(
                job.natural_language, task_mode=job.task_mode,
                signature_only=job.signature_goal is not None or job.signature_goal_mode,
            )
            source_admission = reviewed_existing_admission(self, {
                'host_task_id': (host_contract or {}).get('task_id'),
                'task_mode': job.task_mode, 'clarification_id': job.clarification_id,
                'natural_language': job.natural_language, 'document_contract': job.document_contract,
                'requirement_environment': job.requirement_environment,
                'executable_operator_mode': job.executable_operator_mode,
                'operator_cegis_enabled': job.operator_cegis_enabled,
                'fixed_semantic_action_plan': job.fixed_semantic_action_plan,
                'synthesis_constraints': job.synthesis_constraints,
            }, parent_workflow_id=workflow_id if host_contract else None) or source_admission
            if not source_admission["allowed_to_search"] and not source_admission.get('allowed_to_generate_actions'):
                rejected = {
                    **dict(job.result or {}), "source_admission": source_admission,
                    "status": "source_requirement_rejected", "current_node": "source_admission",
                    "diagnostic": source_admission["diagnostic"], "accepted": False,
                    "semantic_fidelity_passed": False, "executability_proved": False,
                    "security_goal_proved": False,
                    "terminal_reason": source_admission["diagnostic"]["message"],
                    **self._model_ledger_snapshot(workflow_id),
                }
                rejected.pop("result_sha256", None)
                rejected["result_sha256"] = _ports.canonical_sha256(rejected)
                self._update_workflow_job(workflow_id, state="rejected", result=rejected, error=None)
                return
            generation_host = GenerationHost(
                self._build_workflow_retrieval, self._call_generation_chat,
                self._extract_deepseek_result, self._model_call_context,
                self._model_ledger_snapshot, self._search_workflow_candidate,
                self._update_workflow_job, self._workflow_prompt_guidance,
            )
            verification_host = VerificationHost(self._run_bound_semantic_pipeline,
                self._update_workflow_job, self.artifacts_root, self.tamarin)
            completion_host = CompletionHost(self._model_ledger_snapshot, self._update_workflow_job)
            requirements = prepare_requirements(generation_host, job, workflow_id, cancel_event, _ports=_ports)
            actions = generate_actions(generation_host, job, workflow_id, cancel_event, requirements, _ports=_ports)
            if actions is None:
                return
            requirement_stage = requirements.requirement_stage
            requirement_semantic_plan = requirements.requirement_semantic_plan
            requirement_elaboration = requirements.requirement_elaboration
            requirement_semantic_plan_attempts = requirements.requirement_semantic_plan_attempts
            atomic_only_retrieval = requirements.atomic_only_retrieval
            design_retrieval = requirements.design_retrieval
            direct_signature_goal = requirements.direct_signature_goal
            requirement_prompt = requirements.requirement_prompt
            environment = actions.environment
            operator_search_environment = actions.operator_search_environment
            operator_composition = actions.operator_composition
            operator_plan = actions.operator_plan
            action_retrieval = actions.action_retrieval
            rag_isolation = actions.rag_isolation
            response_schema = actions.response_schema
            prompt_payload = actions.prompt_payload
            plan = actions.plan
            public_environment = actions.public_environment
            repair_attempts: list[dict[str, Any]] = []
            global_repair_attempts: list[dict[str, Any]] = []
            global_repair_fingerprints: set[str] = set()
            model_local_repair_count = 0
            cross_layer_feedback: list[dict[str, Any]] = []
            cross_layer_failure_fingerprints: set[str] = set()
            cross_layer_repair_count = 0
            cross_layer_repairable_codes = frozenset(
                {
                    "lifecycle.missing_continuation_state",
                    "requirement.message_field_missing",
                    "requirement.transcript_alias_collision",
                    "requirement.reconstruction_alias_collision",
                    "event.secret_without_authenticated_peer_share",
                    "plan.cyclic_step_dependencies",
                }
            )
            # One full Requirement-level repair is available for each
            # independently modeled cross-layer failure class. Repeated
            # candidates are still stopped earlier by the fingerprint
            # guard, so this is a bounded fixed point rather than a blind
            # retry budget.
            max_cross_layer_repairs = len(cross_layer_repairable_codes)
            max_deterministic_repairs = max(
                8,
                2
                * len(
                    plan.get("steps", [])
                    if isinstance(plan.get("steps"), list)
                    else []
                ),
            )

            evaluation_state = EvaluationState()
            deterministic_state = DeterministicRepairState(max_deterministic_repairs)

            def evaluate(candidate: Mapping[str, Any], current_environment=None, current_composition=None) -> dict[str, Any]:
                # Environment/composition can change in CEGIS and cross-layer repair.
                # Resolve these current values at each call, not at construction.
                return evaluate_candidate(verification_host, job, workflow_id, candidate,
                    environment=environment if current_environment is None else current_environment,
                    operator_composition=operator_composition if current_composition is None else current_composition,
                    direct_signature_goal=direct_signature_goal, source_admission=source_admission,
                    repair_attempts=repair_attempts, state=evaluation_state,
                    cancel_event=cancel_event, _ports=_ports)

            def repair_deterministic_lifecycle_failures(candidate_plan, candidate_result, current_environment=None):
                return repair_lifecycle(completion_host, job, workflow_id, candidate_plan, candidate_result,
                    host_contract=host_contract,
                    environment=environment if current_environment is None else current_environment,
                    cancel_event=cancel_event, repair_attempts=repair_attempts,
                    state=deterministic_state,
                    evaluate=lambda candidate: evaluate(candidate, current_environment), _ports=_ports)

            result = evaluate(plan)
            if job.candidate_generation.get("provider") == "v7_lora":
                # V7 may repair model code against these same frozen plans.
                # Never enter the independent protocol-redesign loops or
                # silently fall back to a different model provider.
                complete_workflow(completion_host, workflow_id, cancel_event,
                    result=result, plan=plan, requirement_stage=requirement_stage,
                    requirement_semantic_plan=requirement_semantic_plan,
                    requirement_elaboration=requirement_elaboration,
                    requirement_semantic_plan_attempts=requirement_semantic_plan_attempts,
                    repair_attempts=repair_attempts, global_repair_attempts=global_repair_attempts,
                    cross_layer_feedback=cross_layer_feedback, repair_policy=repair_policy,
                    rag_isolation=rag_isolation, action_retrieval=action_retrieval,
                    operator_composition=operator_composition, operator_cegis=[],
                    operator_repair_decision=None, _ports=_ports)
                return
            if operator_plan is None:
                plan, result = repair_deterministic_lifecycle_failures(
                    plan, result
                )
            operator_search_result = run_operator_search(generation_host,
                host_contract=host_contract,
                atomic_only_retrieval=atomic_only_retrieval,
                environment=environment,
                evaluate=evaluate,
                job=job,
                operator_composition=operator_composition,
                operator_plan=operator_plan,
                operator_search_environment=operator_search_environment,
                plan=plan,
                result=result,
                workflow_id=workflow_id,
                _ports=_ports)
            environment = operator_search_result.environment
            operator_composition = operator_search_result.operator_composition
            operator_plan = operator_search_result.operator_plan
            plan = operator_search_result.plan
            result = operator_search_result.result
            operator_cegis = operator_search_result.operator_cegis
            operator_repair_decision = operator_search_result.operator_repair_decision
            # A local or global repair can expose a new requirement-layer
            # obligation. Redispatch without resetting any per-layer budget.
            repair_dispatch_seen: set[str] = set()
            while not cancel_event.is_set():
                disposition = existing_attack_disposition(job.task_mode, result)
                if disposition is not None:
                    result = {**result, "repair_disposition": disposition,
                              "repair_stop_reason": "attack is not authorization to redesign the existing protocol"}
                    break
                dispatch_fingerprint = _ports.canonical_sha256({
                    "environment": environment.normalized,
                    "plan": plan,
                    "status": result.get("status"),
                    "diagnostic": result.get("diagnostic"),
                })
                if dispatch_fingerprint in repair_dispatch_seen:
                    break
                repair_dispatch_seen.add(dispatch_fingerprint)
                action_diagnostic = result.get("diagnostic")
                cross_repair_result = run_cross_repair(generation_host,
                    host_contract=host_contract,
                    action_diagnostic=action_diagnostic,
                    action_retrieval=action_retrieval,
                    atomic_only_retrieval=atomic_only_retrieval,
                    cancel_event=cancel_event,
                    cross_layer_failure_fingerprints=cross_layer_failure_fingerprints,
                    cross_layer_feedback=cross_layer_feedback,
                    cross_layer_repair_count=cross_layer_repair_count,
                    cross_layer_repairable_codes=cross_layer_repairable_codes,
                    environment=environment,
                    evaluate=evaluate,
                    job=job,
                    max_cross_layer_repairs=max_cross_layer_repairs,
                    operator_composition=operator_composition,
                    operator_repair_decision=operator_repair_decision,
                    plan=plan,
                    public_environment=public_environment,
                    rag_isolation=rag_isolation,
                    repair_deterministic_lifecycle_failures=repair_deterministic_lifecycle_failures,
                    requirement_elaboration=requirement_elaboration,
                    requirement_prompt=requirement_prompt,
                    requirement_semantic_plan=requirement_semantic_plan,
                    requirement_semantic_plan_attempts=requirement_semantic_plan_attempts,
                    requirement_stage=requirement_stage,
                    result=result,
                    workflow_id=workflow_id,
                    _ports=_ports)
                action_diagnostic = cross_repair_result.action_diagnostic
                action_retrieval = cross_repair_result.action_retrieval
                cross_layer_repair_count = cross_repair_result.cross_layer_repair_count
                environment = cross_repair_result.environment
                plan = cross_repair_result.plan
                public_environment = cross_repair_result.public_environment
                rag_isolation = cross_repair_result.rag_isolation
                requirement_elaboration = cross_repair_result.requirement_elaboration
                requirement_semantic_plan = cross_repair_result.requirement_semantic_plan
                requirement_stage = cross_repair_result.requirement_stage
                result = cross_repair_result.result
                global_repair_result = run_global_repair(generation_host,
                    host_contract=host_contract,
                    action_diagnostic=action_diagnostic,
                    action_retrieval=action_retrieval,
                    atomic_only_retrieval=atomic_only_retrieval,
                    cancel_event=cancel_event,
                    environment=environment,
                    evaluate=evaluate,
                    global_repair_attempts=global_repair_attempts,
                    global_repair_fingerprints=global_repair_fingerprints,
                    job=job,
                    operator_composition=operator_composition,
                    operator_repair_decision=operator_repair_decision,
                    plan=plan,
                    public_environment=public_environment,
                    repair_deterministic_lifecycle_failures=repair_deterministic_lifecycle_failures,
                    repair_policy=repair_policy,
                    result=result,
                    workflow_id=workflow_id,
                    _ports=_ports)
                action_diagnostic = global_repair_result.action_diagnostic
                action_retrieval = global_repair_result.action_retrieval
                plan = global_repair_result.plan
                result = global_repair_result.result

                local_repair_result = run_local_repair(generation_host,
                    host_contract=host_contract,
                    atomic_only_retrieval=atomic_only_retrieval,
                    cancel_event=cancel_event,
                    environment=environment,
                    evaluate=evaluate,
                    job=job,
                    model_local_repair_count=model_local_repair_count,
                    operator_composition=operator_composition,
                    operator_repair_decision=operator_repair_decision,
                    plan=plan,
                    public_environment=public_environment,
                    repair_attempts=repair_attempts,
                    repair_deterministic_lifecycle_failures=repair_deterministic_lifecycle_failures,
                    repair_policy=repair_policy,
                    requirement_semantic_plan=requirement_semantic_plan,
                    result=result,
                    workflow_id=workflow_id,
                    _ports=_ports)
                model_local_repair_count = local_repair_result.model_local_repair_count
                plan = local_repair_result.plan
                result = local_repair_result.result
            complete_workflow(completion_host, workflow_id, cancel_event,
                result=result,
                plan=plan,
                requirement_stage=requirement_stage,
                requirement_semantic_plan=requirement_semantic_plan,
                requirement_elaboration=requirement_elaboration,
                requirement_semantic_plan_attempts=requirement_semantic_plan_attempts,
                repair_attempts=repair_attempts,
                global_repair_attempts=global_repair_attempts,
                cross_layer_feedback=cross_layer_feedback,
                repair_policy=repair_policy,
                rag_isolation=rag_isolation,
                action_retrieval=action_retrieval,
                operator_composition=operator_composition,
                operator_cegis=operator_cegis,
                operator_repair_decision=operator_repair_decision,
                _ports=_ports)
        except _ports.SearchStopped as exc:
            if repair_policy is not None:
                repair_policy.interrupt(cancelled=True)
            self._update_workflow_job(
                workflow_id, state=exc.status,
                result={**dict(job.result or {}), "accepted": False,
                        "current_node": "operator_search", "status": exc.status,
                        "terminal_reason": str(exc), "proof_authority": "none"},
                error=None,
            )
        except _ports.TaskCancelledError as exc:
            if repair_policy is not None:
                repair_policy.interrupt(cancelled=True)
            self._update_workflow_job(
                workflow_id,
                state="cancelled",
                result={**dict(job.result or {}), **self._model_ledger_snapshot(workflow_id),
                        "accepted": False, "current_node": "cancelled", "terminal_reason": str(exc)},
                error=None,
            )
        except Exception as exc:
            if repair_policy is not None:
                repair_policy.interrupt()
            ledger = self._model_ledger_snapshot(workflow_id)
            self._update_workflow_job(
                workflow_id,
                state="failed",
                result={
                    **dict(job.result or {}),
                    **ledger,
                    "accepted": False,
                    "current_node": "failed",
                    "terminal_reason": f"{type(exc).__name__}: {exc}",
                },
                error=f"{type(exc).__name__}: {exc}",
            )
        finally:
            self._model_call_context.candidate_provider = "compiler"


def _execute_frozen_document_model(
    self,
    job: CanonicalWorkflowJob,
    *,
    cancelled = None,
    _ports: Dependencies,
) -> None:
    """Use the canonical verifier on an immutable model; do not redesign it."""
    admission = _ports.frozen_document_model_admission(
        source_text=job.natural_language, task_mode=job.task_mode,
        document_contract=job.document_contract,
        requirement_environment=job.requirement_environment,
        semantic_action_plan=job.fixed_semantic_action_plan,
    )
    if job.executable_operator_mode or job.operator_cegis_enabled or job.text_rag_enabled or job.signature_goal_mode or job.signature_goal is not None:
        raise ValueError("frozen_model.no_search: persisted frozen models cannot enable generation or repair")
    plan = deepcopy(job.fixed_semantic_action_plan)
    run_id = f"{job.workflow_id}-frozen-model"
    self._update_workflow_job(job.workflow_id, state="running", result={
        **dict(job.result or {}), "source_admission": admission,
        "semantic_action_plan": plan, "current_node": "host_elaboration_and_tamarin",
        "accepted": False, "terminal_reason": "analyzing exact frozen model without synthesis",
    })
    result = self._run_bound_semantic_pipeline(job,
        run_id=run_id, requirement_environment=job.requirement_environment,
        semantic_action_plan=plan, document_contract=job.document_contract,
        source_text=job.natural_language,
        cancelled=cancelled,
        config=_ports.SemanticActionPipelineConfig(
            tamarin=_ports.resolve_tamarin_binary(self.tamarin),
            artifact_dir=self.artifacts_root / "semantic-action-workflows",
            rule_seal_timeout_seconds=job.rule_seal_timeout_seconds,
            static_timeout_seconds=job.static_timeout_seconds,
            proof_timeout_seconds=job.proof_timeout_seconds,
        ),
    )
    result = {
        **result, "source_admission": admission, "semantic_action_plan": plan,
        "evaluation_run_id": run_id,
        "requirement_stage": {"mode": "frozen_existing_model", "complete": True,
                              "protocol_id": job.requirement_environment["protocol_id"],
                              "authority": "user_supplied_frozen_interpretation_requires_independent_review"},
        "semantic_action_repairs": [], "semantic_action_global_repairs": [],
        "cross_layer_feedback": [],
        "rag_isolation": {"retrieval_performed": False, "reason": "frozen_model_no_retrieval"},
        "current_node": result["status"], "terminal_reason": result["status"],
        **self._model_ledger_snapshot(job.workflow_id),
    }
    result.pop("result_sha256", None)
    result["result_sha256"] = _ports.canonical_sha256(result)
    disposition = existing_attack_disposition(job.task_mode, result)
    if disposition is not None:
        result["repair_disposition"] = disposition
    state = "succeeded" if result["accepted"] else "awaiting_fidelity" if result["status"] == "semantic_fidelity_required" or disposition == "awaiting_fidelity" else result["status"] if result["status"] in {"paused", "cancelled", "timeout"} else "rejected"
    self._update_workflow_job(job.workflow_id, state=state, result=result, error=None)
