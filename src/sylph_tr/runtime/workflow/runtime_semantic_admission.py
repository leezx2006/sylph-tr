"""Canonical semantic-action task and contract admission.

Functions operate on the single host runtime supplied by the facade; this
module owns no executor, locks, task dictionaries, or trust roots. Dependencies
are explicit immutable host ports. No runtime import of the HTTP facade.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import re
import uuid
from copy import deepcopy
from typing import Any, Mapping
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob
from sylph_tr.runtime.api.runtime_clarification import bind_clarification, reviewed_existing_admission
from sylph_tr.requirements.requirement_clarification import require_resolved_document
from sylph_tr.runtime.workflow.runtime_repair_policy import validate_policy_input
from sylph_tr.requirements.semantic_action_environment import validate_canonical_requirement_environment
from sylph_tr.hashing import canonical_sha256


@dataclass(frozen=True)
class Dependencies:
    """Host callbacks, type identities and policy values used by this service."""
    CanonicalWorkflowJob: Any
    DIRECT_GENERATION_PROVIDERS: Any
    DeepSeekIntegrationError: Any
    MAX_NATURAL_LANGUAGE_CHARS: Any
    ResourceSearchBudget: Any
    SearchStopped: Any
    SemanticActionWorkflowPayload: Any
    TaskQueueFullError: Any
    _bounded_int: Any
    _utc_now: Any
    _validated_requirement_checkpoint: Any
    _validated_semantic_action_checkpoint: Any
    frozen_document_model_admission: Any
    resolve_benchmark_rag_policy: Any
    signature_source_admission: Any
    text_sha256: Any
    validate_document_contract: Any
    validate_requirement_environment: Any
    validate_task_mode: Any


def start_semantic_action_workflow(
    self,
    payload: Mapping[str, Any],
    *,
    retry_of: str | None = None,
    requirement_checkpoint: Mapping[str, Any] | None = None,
    semantic_action_checkpoint: Mapping[str, Any] | None = None,
    _ports: Dependencies,
) -> CanonicalWorkflowJob:
    """Queue the canonical Semantic Action Plan -> host elaborator -> Tamarin path."""

    forbidden = {"frozen_security_contract", "host_task_registry", "trusted_fidelity_evaluators",
                 "reviewer_public_key", "trust_store", "benchmark_rag_manifest", "strict_acceptance",
                 "search_budget", "search_limits", "search_budget_ledger", "_host_search_budget_owner",
                 "authorized_revision"} & payload.keys()
    if forbidden:
        raise ValueError("host authority cannot be supplied by candidate: " + ", ".join(sorted(forbidden)))
    payload = bind_clarification(self, payload, parent_workflow_id=retry_of)
    # HTTP checkpoints are untrusted candidates and use the same independent
    # source/environment/hash validators as retry's in-process handoff.
    if "requirement_checkpoint" in payload:
        if requirement_checkpoint is not None and requirement_checkpoint != payload["requirement_checkpoint"]:
            raise ValueError("conflicting requirement checkpoints")
        requirement_checkpoint = payload["requirement_checkpoint"]
    if "semantic_action_checkpoint" in payload:
        if semantic_action_checkpoint is not None and semantic_action_checkpoint != payload["semantic_action_checkpoint"]:
            raise ValueError("conflicting action checkpoints")
        semantic_action_checkpoint = payload["semantic_action_checkpoint"]
    # Project only public requirements, never the frozen evaluator Property AST.
    parent_contract = self._contract_store.load(retry_of) if retry_of else None
    host_task_id = parent_contract["task_id"] if parent_contract else payload.get("host_task_id")
    host_environment = None
    if host_task_id is not None:
        host_environment = self._contract_store.resolve_input(host_task_id, payload,
            parent_workflow_id=retry_of if parent_contract else None)
        payload = {**payload, "host_task_id": host_task_id}
        task = parent_contract or self._contract_store.registry["tasks"][host_task_id]
        # Only these public fields enter admission/generation. Frozen goals,
        # reviewer material and the registry remain evaluator-only.
        for field in ("task_mode", "document_contract"):
            if field in task:
                payload[field] = deepcopy(task[field])
        if payload.get("task_mode") == "model_existing":
            payload.setdefault("executable_operator_mode", False)
            payload.setdefault("operator_cegis_enabled", False)
    repair_policy = validate_policy_input(payload.get("repair_policy"), benchmark=payload.get("benchmark_mode", False),
        task_mode=payload.get("task_mode", "synthesize_new"), fixed_plan=payload.get("fixed_semantic_action_plan"))
    # Resolve host public identity before applying mode-dependent admission.
    require_resolved_document(payload.get("document_contract"), source_text=payload.get("natural_language", ""))
    self._require_capability("generic_check")
    natural_language = payload.get("natural_language")
    if not isinstance(natural_language, str) or not natural_language.strip():
        raise ValueError("natural_language must be a non-empty string")
    if len(natural_language) > _ports.MAX_NATURAL_LANGUAGE_CHARS:
        raise ValueError("natural_language is too long")
    workflow_id = uuid.uuid4().hex[:24]
    if retry_of:
        parent = self.get_generation_workflow(retry_of)
        if parent is None or parent.workflow_kind != "semantic_action":
            raise ValueError("search budget retry parent is missing; start a new task")
        search_budget = self._workflow_search_budget(parent)
        budget_owner = self._workflow_search_budget_owners[retry_of]
        if natural_language.strip() != parent.natural_language:
            raise ValueError("search budget retry source changed; start a new task")
        if any(self._workflow_jobs[key].state in {"queued", "running", "pausing", "cancelling"}
               for key, owner in self._workflow_search_budget_owners.items()
               if owner == budget_owner and key in self._workflow_jobs):
            raise ValueError("active search budget lineage cannot be retried")
        search_budget.cancelled = None
    else:
        budget_owner = workflow_id
        search_budget = _ports.ResourceSearchBudget.for_candidates(128)
        self._workflow_search_budgets[budget_owner] = search_budget
        self._workflow_search_budget_bindings[budget_owner] = {
            "owner_workflow_id": budget_owner,
            "natural_language_sha256": _ports.text_sha256(natural_language.strip()),
            "host_task_id": host_task_id,
        }
    self._workflow_search_budget_owners[workflow_id] = budget_owner
    self._persist_workflow_search_budget(budget_owner)
    task_mode = _ports.validate_task_mode(payload.get("task_mode", "synthesize_new"))
    fixed_plan = deepcopy(payload.get("fixed_semantic_action_plan"))
    from sylph_tr.runtime.providers.local_lora_provider import candidate_options, runtime_status
    candidate_generation = candidate_options(payload.get("candidate_generation"))
    candidate_requirement_plan = deepcopy(payload.get("candidate_requirement_plan"))
    local_candidate = candidate_generation["provider"] == "v7_lora"
    if local_candidate and (fixed_plan is not None or payload.get("signature_goal_mode") or payload.get("signature_goal") is not None):
        raise ValueError("lora.explicit_frozen_requirements_required: fixed-model and goal-design modes cannot use code proposals")
    if not local_candidate and candidate_requirement_plan is not None:
        raise ValueError("candidate_requirement_plan requires candidate_generation.provider=v7_lora")
    if fixed_plan is not None:
        if any(payload.get(key) is not None for key in ("signature_goal",)) or payload.get("signature_goal_mode") is True or requirement_checkpoint is not None or semantic_action_checkpoint is not None:
            raise ValueError("frozen_model.exclusive_inputs: fixed models cannot use synthesis or mutable checkpoints")
        if any(payload.get(key) is True for key in ("executable_operator_mode", "operator_cegis_enabled", "text_rag_enabled")) or payload.get("synthesis_constraints"):
            raise ValueError("frozen_model.no_search: fixed models cannot enable search, RAG or repair")
    document_contract = (
        _ports.validate_document_contract(payload["document_contract"], source_text=natural_language.strip())
        if payload.get("document_contract") is not None else None
    )
    if document_contract is not None and document_contract["task_mode"] != task_mode:
        raise ValueError("document_contract.task_mode must match workflow task_mode")
    source_admission = _ports.signature_source_admission(
        natural_language.strip(), task_mode=task_mode,
        signature_only=payload.get("signature_goal") is not None or payload.get("signature_goal_mode") is True,
    )
    source_admission = reviewed_existing_admission(self, payload, parent_workflow_id=retry_of) or source_admission
    checkpoint_data: dict[str, Any] | None = None
    checkpoint_elaboration: dict[str, Any] | None = None
    if requirement_checkpoint is not None:
        checkpoint_data, checkpoint_elaboration = _ports._validated_requirement_checkpoint(
            requirement_checkpoint, source_text=natural_language.strip()
        )
    raw_environment = payload.get("requirement_environment")
    if raw_environment is None and host_environment is not None and not any(
        (payload.get("signature_goal"), payload.get("signature_goal_mode"), requirement_checkpoint)
    ):
        raw_environment = host_environment
    signature_goal_mode = payload.get("signature_goal_mode", False)
    if not isinstance(signature_goal_mode, bool):
        raise ValueError("signature_goal_mode must be boolean")
    signature_goal_data = None
    admission_search_stop = None
    if payload.get("signature_goal") is not None:
        from sylph_tr.generation.search.signature_goal_search import validate_signature_goal

        if raw_environment is not None or checkpoint_data is not None or semantic_action_checkpoint is not None:
            raise ValueError("signature_goal and other requirement/action inputs are mutually exclusive")
        signature_goal_data = validate_signature_goal(payload["signature_goal"])
        if payload.get("executable_operator_mode", self.executable_operator_mode_default) is True and source_admission["allowed_to_search"]:
            try:
                initial_design = self._run_workflow_search(workflow_id, signature_goal_data)
            except _ports.SearchStopped as exc:
                admission_search_stop = exc
            else:
                if initial_design.get("supported") is not True:
                    raise ValueError(json.dumps(initial_design["diagnostics"], ensure_ascii=False))
                raw_environment = initial_design["goal_requirement_environment"]
        elif payload.get("executable_operator_mode", self.executable_operator_mode_default) is not True and payload.get("text_rag_enabled", True) is not False:
            raise ValueError("direct signature Goal baseline requires RAG disabled")
    if signature_goal_mode:
        if raw_environment is not None or signature_goal_data is not None or checkpoint_data is not None or semantic_action_checkpoint is not None:
            raise ValueError("signature_goal_mode is mutually exclusive with supplied requirement/action inputs")
        if payload.get("executable_operator_mode", self.executable_operator_mode_default) is not True:
            raise ValueError("signature_goal_mode requires executable_operator_mode")
    if raw_environment is not None and checkpoint_data is not None:
        raise ValueError(
            "requirement_environment and requirement_checkpoint are mutually exclusive"
        )
    if raw_environment is None:
        environment_data: dict[str, Any] = {}
        if checkpoint_elaboration is not None:
            protocol_id = str(
                checkpoint_elaboration["requirement_environment"]["protocol_id"]
            )
        else:
            raw_protocol_id = signature_goal_data["protocol_id"] if signature_goal_data else payload.get("protocol_id")
            protocol_id = (
                str(raw_protocol_id).strip()
                if isinstance(raw_protocol_id, str) and raw_protocol_id.strip()
                else "Protocol" + _ports.text_sha256(natural_language.strip())[:16]
            )
        if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]*", protocol_id) is None:
            raise ValueError("protocol_id must be an ASCII identifier")
    elif isinstance(raw_environment, Mapping):
        environment = (_ports.validate_requirement_environment(raw_environment) if signature_goal_data is not None
            else validate_canonical_requirement_environment(raw_environment, source_text=natural_language.strip()))
        environment_data = deepcopy(dict(environment.normalized))
        from sylph_tr.requirements.source_semantics import validate_source_task_mode
        validate_source_task_mode(environment_data.get('source_semantics', {}), task_mode)
        protocol_id = environment.protocol_id
    else:
        raise ValueError("requirement_environment must be a JSON object when provided")
    if document_contract is not None and document_contract["protocol_id"] != protocol_id:
        raise ValueError("document_contract.protocol_id must match workflow protocol_id")
    if fixed_plan is not None:
        source_admission = _ports.frozen_document_model_admission(
            source_text=natural_language.strip(), task_mode=task_mode,
            document_contract=document_contract, requirement_environment=environment_data,
            semantic_action_plan=fixed_plan,
        )
    action_checkpoint_data: dict[str, Any] | None = None
    if semantic_action_checkpoint is not None:
        action_checkpoint_environment = (
            environment_data
            if environment_data
            else checkpoint_elaboration["requirement_environment"]
            if checkpoint_elaboration is not None
            else None
        )
        if action_checkpoint_environment is None:
            raise ValueError(
                "semantic action checkpoint requires a validated Requirement environment"
            )
        action_checkpoint_data = _ports._validated_semantic_action_checkpoint(
            semantic_action_checkpoint,
            source_text=natural_language.strip(),
            requirement_environment=action_checkpoint_environment,
        )
    provider = str(payload.get("provider", "codex_app_cli")).strip()
    if provider not in _ports.DIRECT_GENERATION_PROVIDERS:
        raise ValueError("provider must be codex_app_cli or deepseek")
    if local_candidate:
        from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
        proposed = elaborate_requirement_semantic_plan(candidate_requirement_plan, source_text=natural_language.strip())
        if not environment_data or canonical_sha256(proposed["requirement_environment"]) != canonical_sha256(environment_data):
            raise ValueError("lora.frozen_requirement_plan_mismatch")
        if action_checkpoint_data is None and payload.get("executable_operator_mode", self.executable_operator_mode_default) is not True:
            raise ValueError("lora.action_plan_required: provide a checked action checkpoint or deterministic operator planning")
        if payload.get("operator_cegis_enabled", True) is not False:
            raise ValueError("lora.fixed_plan_required: explicitly disable operator_cegis_enabled")
        readiness = runtime_status(self.repository_root)
        if not readiness["available_for_attempt"]:
            raise ValueError("lora.runtime_unavailable: " + "; ".join(readiness["blockers"]))
    if not local_candidate and fixed_plan is None and provider == "deepseek" and not self.deepseek_api_key:
        raise _ports.DeepSeekIntegrationError("DEEPSEEK_API_KEY is not configured on the backend")
    if not local_candidate and fixed_plan is None and provider == "codex_app_cli" and not self._codex_app_readiness()["ready"]:
        raise RuntimeError("Codex App CLI provider is not ready")
    default_model = self.codex_model if provider == "codex_app_cli" else self.deepseek_model
    model = str(payload.get("model", default_model)).strip()
    if not model or len(model) > 120:
        raise ValueError("model must be a bounded string")
    reasoning_effort = str(payload.get("reasoning_effort", self.codex_reasoning_effort)).strip()
    if reasoning_effort not in {"low", "medium", "high", "xhigh"}:
        raise ValueError("reasoning_effort must be low, medium, high, or xhigh")
    benchmark_mode = payload.get("benchmark_mode", False)
    if not isinstance(benchmark_mode, bool):
        raise ValueError("benchmark_mode must be boolean")
    executable_operator_mode = payload.get(
        "executable_operator_mode", False if fixed_plan is not None else self.executable_operator_mode_default
    )
    if not isinstance(executable_operator_mode, bool):
        raise ValueError("executable_operator_mode must be boolean")
    operator_cegis_enabled = payload.get("operator_cegis_enabled", fixed_plan is None)
    if not isinstance(operator_cegis_enabled, bool):
        raise ValueError("operator_cegis_enabled must be boolean")
    text_rag_enabled = payload.get("text_rag_enabled", fixed_plan is None)
    if not isinstance(text_rag_enabled, bool):
        raise ValueError("text_rag_enabled must be boolean")
    retrieval_scope = payload.get("retrieval_scope", "public_and_atomic")
    if retrieval_scope not in {"public_and_atomic", "atomic_only"}:
        raise ValueError("retrieval_scope must be public_and_atomic or atomic_only")
    excluded = payload.get("excluded_family_ids", [])
    if not isinstance(excluded, list) or not all(isinstance(row, str) and row for row in excluded):
        raise ValueError("excluded_family_ids must be a non-empty-string array")
    if benchmark_mode and not isinstance(payload.get("host_task_id"), str):
        raise ValueError("benchmark_mode requires registered host_task_id, not client exclusions")
    raw_synthesis_constraints = payload.get("synthesis_constraints", {})
    if not isinstance(raw_synthesis_constraints, Mapping):
        raise ValueError("synthesis_constraints must be a JSON object")
    allowed_synthesis_constraints = {
        "commit_must_precede_verification",
        "forbid_freshness",
        "anonymous_signer",
        "require_explicit_identity_binding",
        "anonymous_identity_mechanism",
        "require_post_verification_confirmation",
        "confirmation_fields",
        "explore_state_reuse_first",
        "challenge_owner_order",
        "signature_field_order",
        "derivation_policy",
        "transcript_construction_order",
        "public_key_mode",
    }
    unknown_synthesis_constraints = set(raw_synthesis_constraints) - (
        allowed_synthesis_constraints
    )
    if unknown_synthesis_constraints:
        raise ValueError(
            "unsupported synthesis_constraints: "
            + ", ".join(sorted(unknown_synthesis_constraints))
        )
    for key in {
        "commit_must_precede_verification",
        "forbid_freshness",
        "anonymous_signer",
        "require_explicit_identity_binding",
        "require_post_verification_confirmation",
        "explore_state_reuse_first",
    }:
        if key in raw_synthesis_constraints and not isinstance(
            raw_synthesis_constraints[key], bool
        ):
            raise ValueError(f"synthesis_constraints.{key} must be boolean")
    confirmation_fields = raw_synthesis_constraints.get(
        "confirmation_fields", []
    )
    if not isinstance(confirmation_fields, list) or any(
        not isinstance(row, str) or not row for row in confirmation_fields
    ):
        raise ValueError(
            "synthesis_constraints.confirmation_fields must be a string array"
        )
    anonymous_identity_mechanism = raw_synthesis_constraints.get(
        "anonymous_identity_mechanism"
    )
    if anonymous_identity_mechanism is not None and not isinstance(
        anonymous_identity_mechanism, str
    ):
        raise ValueError(
            "synthesis_constraints.anonymous_identity_mechanism must be a string or null"
        )
    synthesis_constraints = deepcopy(dict(raw_synthesis_constraints))
    if synthesis_constraints.get("public_key_mode", "registered") not in ("registered", "derived_pinned"):
        raise ValueError("synthesis_constraints.public_key_mode must be registered or derived_pinned")
    construction_order = synthesis_constraints.get("transcript_construction_order", ["flat"])
    if (not isinstance(construction_order, list) or not construction_order
            or any(item not in ("flat", "staged") for item in construction_order)
            or len(construction_order) != len(set(construction_order))):
        raise ValueError("synthesis_constraints.transcript_construction_order must contain unique flat/staged choices")
    if synthesis_constraints.get("derivation_policy", "eager_closure") not in ("eager_closure", "interleaved"):
        raise ValueError("synthesis_constraints.derivation_policy must be eager_closure or interleaved")
    if synthesis_constraints.get("signature_field_order", "minimal_first") not in ("minimal_first", "maximal_first"):
        raise ValueError("synthesis_constraints.signature_field_order must be minimal_first or maximal_first")
    if "challenge_owner_order" in synthesis_constraints:
        owner_order = synthesis_constraints["challenge_owner_order"]
        if (not isinstance(owner_order, list) or len(owner_order) != 2
                or any(not isinstance(role, str) or not role for role in owner_order)
                or len(set(owner_order)) != 2):
            raise ValueError("synthesis_constraints.challenge_owner_order must contain two distinct role names")

    now = _ports._utc_now()
    semantic_payload = _ports.SemanticActionWorkflowPayload(
        workflow_id=workflow_id,
        state="queued",
        created_at=now,
        updated_at=now,
        natural_language=natural_language.strip(),
        requirement_environment=environment_data,
        provider=provider,
        model=model,
        reasoning_effort=reasoning_effort,
        model_timeout_seconds=_ports._bounded_int(payload.get("model_timeout_seconds"), default=1800, minimum=30, maximum=86400),
        rule_seal_timeout_seconds=_ports._bounded_int(payload.get("rule_seal_timeout_seconds"), default=180, minimum=10, maximum=86400),
        static_timeout_seconds=_ports._bounded_int(payload.get("static_timeout_seconds"), default=180, minimum=10, maximum=86400),
        proof_timeout_seconds=_ports._bounded_int(payload.get("proof_timeout_seconds"), default=180, minimum=10, maximum=86400),
        benchmark_mode=benchmark_mode,
        excluded_family_ids=list(dict.fromkeys(excluded)),
        synthesis_constraints=synthesis_constraints,
        signature_goal=signature_goal_data,
        signature_goal_mode=signature_goal_mode,
        task_mode=task_mode,
        document_contract=document_contract,
        clarification_id=payload.get("clarification_id"),
        repair_policy=repair_policy,
        fixed_semantic_action_plan=fixed_plan,
        executable_operator_mode=executable_operator_mode,
        operator_cegis_enabled=operator_cegis_enabled,
        text_rag_enabled=text_rag_enabled,
        retrieval_scope=retrieval_scope,
        candidate_generation=candidate_generation,
        candidate_requirement_plan=candidate_requirement_plan,
        requirement_checkpoint=checkpoint_data,
        semantic_action_checkpoint=action_checkpoint_data,
        retry_of=retry_of,
        result={
            "current_node": "queued",
            "accepted": False,
            "terminal_reason": "queued",
            "source_admission": source_admission,
            "requirement_stage": {
                "mode": (
                    "model_generated_signature_goal"
                    if signature_goal_mode
                    else "signature_goal_llm_design"
                    if signature_goal_data is not None and not executable_operator_mode
                    else "signature_goal_design_search"
                    if signature_goal_data is not None
                    else "external_environment"
                    if environment_data
                    else "constrained_model_candidate_checkpoint"
                    if checkpoint_data is not None
                    else "constrained_model_candidate"
                ),
                "protocol_id": protocol_id,
                "complete": bool(environment_data) or checkpoint_data is not None,
                **({
                    'input_contract': ('host_confirmed_structured_review' if payload.get('clarification_id')
                        else 'host_registered_requirements' if host_task_id is not None else 'explicit_raw_import'),
                    'authority': ('host_confirmed_structure_not_independent_fidelity' if payload.get('clarification_id')
                        else 'host_registered_contract_not_independent_fidelity' if host_task_id is not None
                        else 'client_declared_semantics_not_host_review'),
                    'user_confirmation_record_bound': payload.get('clarification_id') is not None,
                    'provenance_authority': ('host_revalidated_review' if payload.get('clarification_id')
                        else 'host_registered_contract' if host_task_id is not None else 'client_claim_only'),
                } if environment_data and signature_goal_data is None else {}),
                **(
                    {
                        "semantic_plan_sha256": checkpoint_data[
                            "requirement_semantic_plan_sha256"
                        ],
                        "environment_sha256": checkpoint_data[
                            "requirement_environment_sha256"
                        ],
                        "authority": (
                            "revalidated_candidate_checkpoint_until_independent_fidelity_signature"
                        ),
                    }
                    if checkpoint_data is not None
                    else {}
                ),
            },
            "rag_isolation": {
                "benchmark_mode": benchmark_mode,
                "excluded_family_ids": list(dict.fromkeys(excluded)),
                "retrieved_target_family": None,
                "isolation_status": "pending" if benchmark_mode else "isolation_unverified",
                "hidden_contract_in_prompt": False,
            },
        },
    )
    job = _ports.CanonicalWorkflowJob(workflow_kind="semantic_action", payload=semantic_payload)
    if payload.get("host_task_id") is not None:
        if job.requirement_environment != host_environment:
            raise ValueError("candidate requirement context differs from frozen host requirements")
        contract = (self._contract_store.inherit(job.workflow_id, retry_of) if parent_contract else
            self._contract_store.freeze(job.workflow_id, payload["host_task_id"],
                {"natural_language": job.natural_language, "requirement_environment": job.requirement_environment,
                 "task_mode": job.task_mode, "document_contract": job.document_contract},
                benchmark_rag_manifest=self.benchmark_rag_manifest))
        if contract.get("benchmark_mode", False) != benchmark_mode:
            raise ValueError("benchmark mode differs from host contract")
        if benchmark_mode:
            self._rag_policies[job.workflow_id] = _ports.resolve_benchmark_rag_policy(contract["task_id"],
                host_manifest=contract["benchmark_rag_manifest"], additional_excluded_family_ids=excluded)
    with self._lock:
        self._workflow_jobs[job.workflow_id] = job
    self._update_workflow_job(job.workflow_id)
    if admission_search_stop is not None:
        self._update_workflow_job(job.workflow_id, state=admission_search_stop.status,
            result={**dict(job.result or {}), "accepted": False,
                    "current_node": "operator_search", "status": admission_search_stop.status,
                    "terminal_reason": str(admission_search_stop), "proof_authority": "none"},
            error=None)
        return job
    try:
        self._task_executor.submit(
            f"workflow:{job.workflow_id}",
            lambda cancel_event: self._execute_semantic_action_workflow(job.workflow_id, cancel_event),
        )
    except _ports.TaskQueueFullError as exc:
        self._update_workflow_job(
            job.workflow_id,
            state="rejected",
            error="task queue is full",
            result={"current_node": "queue", "accepted": False, "terminal_reason": "task queue is full"},
        )
        raise _ports.TaskQueueFullError("bounded task queue is full", task_id=job.workflow_id) from exc
    return job
