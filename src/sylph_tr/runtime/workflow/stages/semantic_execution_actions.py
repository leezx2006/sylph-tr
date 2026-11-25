"""Extracted execution stage. No executors, stores or trust roots are owned here."""
from __future__ import annotations
from copy import deepcopy
from dataclasses import dataclass
import json
import threading
from typing import Any, Callable, Protocol
from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import GenerationHost

from sylph_tr.runtime.workflow.stages.semantic_execution_requirements import RequirementStage

class Dependencies(Protocol):
    TaskCancelledError: type[Exception]
    _make_semantic_action_checkpoint: Callable[..., Any]
    _validated_semantic_action_checkpoint: Callable[..., Any]
    canonical_sha256: Callable[..., Any]
    public_requirement_environment: Callable[..., Any]
    semantic_action_plan_contract: Callable[..., Any]
    validate_requirement_environment: Callable[..., Any]


@dataclass(frozen=True)
class ActionStage:
    environment: RequirementEnvironment
    operator_search_environment: dict[str, Any]
    operator_composition: dict[str, Any]
    operator_plan: dict[str, Any] | None
    action_retrieval: dict[str, Any]
    rag_isolation: dict[str, Any]
    response_schema: dict[str, Any]
    prompt_payload: dict[str, Any]
    plan: dict[str, Any]
    public_environment: dict[str, Any]


def generate_actions(host: GenerationHost, job: CanonicalWorkflowJob, workflow_id: str, cancel_event: threading.Event, requirements: RequirementStage, *, _ports: Dependencies) -> ActionStage | None:
    environment = requirements.environment
    requirement_stage = requirements.requirement_stage
    requirement_semantic_plan = requirements.requirement_semantic_plan
    requirement_elaboration = requirements.requirement_elaboration
    requirement_semantic_plan_attempts = requirements.requirement_semantic_plan_attempts
    atomic_only_retrieval = requirements.atomic_only_retrieval
    design_retrieval = requirements.design_retrieval
    direct_signature_goal = requirements.direct_signature_goal
    requirement_prompt = requirements.requirement_prompt
    action_retrieval = host._build_workflow_retrieval(job, phase="initial",
        natural_language=job.natural_language,
        atomic_only=atomic_only_retrieval,
        excluded_family_ids=job.excluded_family_ids,
        requirement_environment=environment.normalized,
    )
    # Preserve the frozen Requirement Environment as the CEGIS
    # search root.  Individual candidates may add local aliases
    # and linear carrier state, but those augmentations must not
    # become the requirements for the next search round.
    operator_search_environment = deepcopy(
        job.signature_goal
        if job.signature_goal is not None
        else dict(environment.normalized)
    )
    operator_composition = (
        host._search_workflow_candidate(
            job, operator_search_environment, retrieval=action_retrieval,
            synthesis_constraints=job.synthesis_constraints,
        )
        if job.executable_operator_mode
        else {
            "schema_version": "sylph-tr.operator-composition-result/1.0",
            "supported": False,
            "mode": "legacy_model_action_plan_compatibility",
            "diagnostics": [],
        }
    )
    operator_plan: dict[str, Any] | None = None
    if job.clarification_id and operator_composition.get('supported') is True:
        from sylph_tr.requirements.structured_requirement_review import check_candidate_relations
        try:
            check_candidate_relations(
                environment.normalized, operator_composition['augmented_requirement_environment'])
        except ValueError as exc:
            # A design-oriented operator may enrich a packet. A confirmed
            # packet cannot be silently changed: use the existing action path
            # against the original environment, not another extraction.
            operator_composition = {"supported": False, "mode": "confirmed_relations_require_action_generation",
                "diagnostics": [{"code": "unsupported_semantics", "message": str(exc)}]}
    if operator_composition.get("supported") is True:
        environment = _ports.validate_requirement_environment(
            operator_composition["augmented_requirement_environment"]
        )
        operator_plan = deepcopy(
            operator_composition["semantic_action_plan"]
        )
        host._update_workflow_job(
            workflow_id,
            requirement_environment=deepcopy(
                dict(environment.normalized)
            ),
        )
    # Record retrieved vs actually delivered guidance separately;
    # a disabled RAG prompt still has an empty delivered list.
    host._model_call_context.retrieval_payload = action_retrieval
    rag_isolation = {
        "benchmark_mode": job.benchmark_mode,
        "retrieval_scope": action_retrieval["retrieval_scope"],
        "text_rag_enabled": job.text_rag_enabled,
        "executable_operator_mode": job.executable_operator_mode,
        "excluded_family_ids": list(job.excluded_family_ids),
        "retrieved_family_ids": list(action_retrieval["retrieved_family_ids"]),
        "retrieved_target_family": action_retrieval["retrieved_target_family"],
        "hidden_contract_in_prompt": False,
        "forbidden_oracle_material_present": action_retrieval["forbidden_oracle_material_present"],
        "design_retrieval_sha256": design_retrieval["retrieval_sha256"],
        "action_retrieval_sha256": action_retrieval["retrieval_sha256"],
        "retrieved_operator_ids": list(
            action_retrieval["retrieved_operator_ids"]
        ),
        "operator_catalog_sha256": action_retrieval[
            "operator_catalog_sha256"
        ],
        "retrieved_atomic_operator_ids": list(
            action_retrieval["retrieved_atomic_operator_ids"]
        ),
        "atomic_operator_catalog_sha256": action_retrieval[
            "atomic_operator_catalog_sha256"
        ],
        "authority": action_retrieval["authority"],
    }
    if (
        job.executable_operator_mode
        and operator_composition.get("supported") is not True
    ):
        ledger = host._model_ledger_snapshot(workflow_id)
        rejected = {
            "status": "operator_composition_rejected",
            "accepted": False,
            "semantic_fidelity_passed": False,
            "executability_proved": False,
            "security_goal_proved": False,
            "requirement_stage": requirement_stage,
            **(
                {"requirement_semantic_plan": requirement_semantic_plan}
                if requirement_semantic_plan is not None
                else {}
            ),
            **(
                {"requirement_elaboration": requirement_elaboration}
                if requirement_elaboration is not None
                else {}
            ),
            "operator_composition": deepcopy(operator_composition),
            "operator_repair_decision": {
                "decision": "sketch_rollback",
                "requires_sketch_rollback": True,
                "excluded_operator_combination": [],
                "authority": (
                    "host_fail_closed_no_supported_operator_composition"
                ),
            },
            "rag_isolation": rag_isolation,
            "retrieval": action_retrieval,
            **ledger,
            "current_node": "operator_composition_rejected",
            "terminal_reason": (
                "no closed executable-operator composition covers the "
                "validated Requirement environment"
            ),
        }
        rejected["result_sha256"] = _ports.canonical_sha256(rejected)
        host._update_workflow_job(
            workflow_id,
            state="rejected",
            result=rejected,
            error=None,
        )
        return
    host._model_call_context.node = "semantic_action_plan"
    host._model_call_context.purpose = "high_level_semantic_actions_only"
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
            "requirement_stage": requirement_stage,
            **({"requirement_semantic_plan": requirement_semantic_plan} if requirement_semantic_plan is not None else {}),
            **({"requirement_elaboration": requirement_elaboration} if requirement_elaboration is not None else {}),
            "rag_isolation": rag_isolation,
            "retrieval": action_retrieval,
            "operator_composition": deepcopy(operator_composition),
            "current_node": "semantic_action_plan",
            "accepted": False,
            "terminal_reason": "generating high-level semantic actions",
        },
    )
    response_schema = _ports.semantic_action_plan_contract(environment)
    public_environment = _ports.public_requirement_environment(environment)
    # Security goals belong to the host verifier.  The model chooses
    # actions from declared events but never receives Property ASTs
    # or proof formulas through this canonical prompt.
    public_environment.pop("security_goals", None)
    prompt_payload = {
        "task_mode": job.task_mode,
        "natural_language_requirement": job.natural_language,
        "public_requirement_environment": public_environment,
        **host._workflow_prompt_guidance(job, action_retrieval),
        "benchmark_isolation": {
            "benchmark_mode": job.benchmark_mode,
            "excluded_family_ids": list(job.excluded_family_ids),
        },
        "instruction": (
            "Return only a high-level Semantic Action Plan. Reference only declared IDs. "
            "Any value used by the same role in a later transition must be carried through "
            "a declared linear state; do not recreate a prior fresh value or make it global. "
            "Do not emit variables, type strings, recursive terms, state arguments, "
            "knowledge sets, Tamarin rules, lemmas, code, or proof claims."
        ),
    }
    if job.task_mode == 'model_existing':
        prompt_payload['modeling_boundary'] = (
            'Implement the user-confirmed existing protocol, not a new protocol design. '
            'Preserve the supplied roles, messages and field order, cryptographic bindings, '
            'trust and state lifecycle. Do not change requirements to obtain a proof. '
            'This is a candidate interpretation awaiting independent fidelity review.')
    if direct_signature_goal:
        prompt_payload["frozen_signature_goal"] = deepcopy(job.signature_goal)
    if operator_plan is not None:
        plan = operator_plan
        host._update_workflow_job(
            workflow_id,
            state="running",
            result={
                **dict(job.result or {}),
                "operator_composition": deepcopy(
                    operator_composition
                ),
                "semantic_action_plan": deepcopy(plan),
                "current_node": "host_elaboration_and_tamarin",
                "accepted": False,
                "terminal_reason": (
                    "executable operators produced a deterministic "
                    "Semantic Action Plan; running canonical validation"
                ),
            },
        )
    elif job.semantic_action_checkpoint is not None:
        action_checkpoint = _ports._validated_semantic_action_checkpoint(
            job.semantic_action_checkpoint,
            source_text=job.natural_language,
            requirement_environment=environment.normalized,
        )
        plan = deepcopy(action_checkpoint["semantic_action_plan"])
        host._update_workflow_job(
            workflow_id,
            state="running",
            result={
                **dict(job.result or {}),
                "semantic_action_plan": deepcopy(plan),
                "semantic_action_checkpoint": {
                    "semantic_action_plan_sha256": action_checkpoint[
                        "semantic_action_plan_sha256"
                    ],
                    "requirement_environment_sha256": action_checkpoint[
                        "requirement_environment_sha256"
                    ],
                    "authority": (
                        "untrusted_candidate_replayed_through_full_host_pipeline"
                    ),
                },
                "current_node": "host_elaboration_and_tamarin",
                "accepted": False,
                "terminal_reason": (
                    "replaying hash-bound semantic action candidate"
                ),
            },
        )
    else:
        response = host._call_generation_chat(
            messages=[
                {
                    "role": "system",
                    "content": (
                        "You choose protocol-level semantic actions inside a closed host contract. "
                        "The host owns typing, scoping, capabilities, compilation, and verification."
                    ),
                },
                {"role": "user", "content": json.dumps(prompt_payload, ensure_ascii=False)},
            ],
            model=job.model,
            temperature=0.0,
            max_tokens=8_000,
            timeout_seconds=job.model_timeout_seconds,
            response_schema=response_schema,
            schema_name="semantic_action_plan",
        )
        plan = host._extract_deepseek_result(response) if isinstance(response.get("choices"), list) else dict(response)
    host._update_workflow_job(
        workflow_id,
        semantic_action_checkpoint=_ports._make_semantic_action_checkpoint(
            plan,
            environment.normalized,
            source_text=job.natural_language,
        ),
    )
    if cancel_event.is_set():
        raise _ports.TaskCancelledError("workflow cancelled before deterministic elaboration")

    return ActionStage(environment, operator_search_environment, operator_composition, operator_plan, action_retrieval, rag_isolation, response_schema, prompt_payload, plan, public_environment)
