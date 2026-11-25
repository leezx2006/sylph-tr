"""Existing bounded repair/search policy with explicit borrowed generation ports.

No task storage, model budget, proof queue or trust roots are created here.
Callbacks must revalidate the current candidate; returned candidates are not
acceptance receipts. This extraction does not widen repair authority.
"""
from __future__ import annotations
from sylph_tr.evaluation.local_repair import repair_levels, actual_repair_delta, record_repair_revalidation
import threading
from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import EvaluateCandidate
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import RepairCandidate
from sylph_tr.compiler.semantic_failure import diagnostic_identity
from copy import deepcopy
from dataclasses import dataclass
import json
from typing import Any, Callable, Mapping, Protocol
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import GenerationHost
from sylph_tr.generation.repair.semantic_repair_authority import (
    build_repair_authority, validate_continuation_requirement_repair,
    validate_continuation_action_repair, RepairAuthorityError,
)

class Dependencies(Protocol):
    SemanticActionError: type[Exception]
    _make_requirement_checkpoint: Callable[..., Any]
    _make_semantic_action_checkpoint: Callable[..., Any]
    canonical_sha256: Callable[..., Any]
    elaborate_requirement_semantic_plan: Callable[..., Any]
    public_requirement_environment: Callable[..., Any]
    requirement_semantic_plan_contract: Callable[..., Any]
    semantic_action_plan_contract: Callable[..., Any]
    validate_requirement_environment: Callable[..., Any]


@dataclass(frozen=True)
class CrossRepairResult:
    action_diagnostic: Mapping[str, Any] | None
    action_retrieval: dict[str, Any]
    cross_layer_repair_count: int
    environment: RequirementEnvironment
    plan: dict[str, Any]
    public_environment: dict[str, Any]
    rag_isolation: dict[str, Any]
    requirement_elaboration: dict[str, Any] | None
    requirement_semantic_plan: dict[str, Any] | None
    requirement_stage: dict[str, Any]
    result: dict[str, Any]


def run_cross_repair(host: GenerationHost, *,
    action_diagnostic: Mapping[str, Any] | None,
    action_retrieval: dict[str, Any],
    atomic_only_retrieval: bool,
    cancel_event: threading.Event,
    cross_layer_failure_fingerprints: set[str],
    cross_layer_feedback: list[dict[str, Any]],
    cross_layer_repair_count: int,
    cross_layer_repairable_codes: frozenset[str],
    environment: RequirementEnvironment,
    evaluate: EvaluateCandidate,
    job: CanonicalWorkflowJob,
    max_cross_layer_repairs: int,
    operator_composition: dict[str, Any],
    operator_repair_decision: dict[str, Any] | None,
    plan: dict[str, Any],
    public_environment: dict[str, Any],
    rag_isolation: dict[str, Any],
    repair_deterministic_lifecycle_failures: RepairCandidate,
    requirement_elaboration: dict[str, Any] | None,
    requirement_prompt: dict[str, Any] | None,
    requirement_semantic_plan: dict[str, Any] | None,
    requirement_semantic_plan_attempts: list[dict[str, Any]],
    requirement_stage: dict[str, Any],
    result: dict[str, Any],
    workflow_id: str,
    _ports: Dependencies,
    host_contract: Mapping[str, Any] | None = None,
) -> CrossRepairResult:
    while (
        operator_repair_decision is None
        and
        result.get("status") == "semantic_action_rejected"
        and isinstance(action_diagnostic, Mapping)
        and action_diagnostic.get("code")
        in cross_layer_repairable_codes
        and requirement_semantic_plan is not None
        and cross_layer_repair_count < max_cross_layer_repairs
        and not cancel_event.is_set()
    ):
        cross_layer_fingerprint = _ports.canonical_sha256(
            {
                "diagnostic": diagnostic_identity(action_diagnostic),
                "requirement_environment_sha256": _ports.canonical_sha256(
                    environment.normalized
                ),
                "semantic_action_plan_sha256": _ports.canonical_sha256(plan),
            }
        )
        if cross_layer_fingerprint in cross_layer_failure_fingerprints:
            cross_layer_feedback.append(
                {
                    "action_diagnostic": dict(action_diagnostic),
                    "accepted": False,
                    "status": "stalled_identical_cross_layer_failure",
                    "failure_fingerprint": cross_layer_fingerprint,
                    "authority": (
                        "host_stagnation_guard_no_additional_model_call"
                    ),
                }
            )
            break
        cross_layer_failure_fingerprints.add(cross_layer_fingerprint)
        candidate_id = f"{workflow_id}:{_ports.canonical_sha256(plan)}"
        authority = build_repair_authority(plan, environment, action_diagnostic, job=job,
            candidate_id=candidate_id, phase="cross", host_contract=host_contract, result=result,
            previous=cross_layer_feedback[-1].get("repair_authority") if cross_layer_feedback else None)
        if not authority["repair_allowed"]:
            cross_layer_feedback.append({"accepted": False, "status": authority["decision"],
                "action_diagnostic": dict(action_diagnostic), "repair_authority": authority})
            result = {**result, "repair_disposition": authority["decision"], "repair_authority": authority}
            break
        cross_layer_repair_count += 1
        prior_plan = deepcopy(requirement_semantic_plan)
        prior_actions = deepcopy(plan)
        prior_environment_sha256 = _ports.canonical_sha256(environment.normalized)
        host._model_call_context.node = "requirement_semantic_plan_cross_layer_repair"
        host._model_call_context.purpose = (
            "repair_explicit_cross_transition_edges_only"
        )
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
                "requirement_semantic_plan": prior_plan,
                "requirement_semantic_plan_attempts": deepcopy(
                    requirement_semantic_plan_attempts
                ),
                "semantic_action_plan": deepcopy(plan),
                "cross_layer_feedback": [
                    {
                        "action_diagnostic": dict(action_diagnostic),
                        "status": "repairing_requirement_cross_transition_topology",
                    }
                ],
                "current_node": "requirement_semantic_plan_cross_layer_repair",
                "accepted": False,
                "terminal_reason": (
                    "repairing explicit cross-transition topology"
                ),
            },
        )
        requirement_contract = _ports.requirement_semantic_plan_contract(
            environment.protocol_id
        )
        cycle_repair = (
            action_diagnostic.get("code")
            == "plan.cyclic_step_dependencies"
        )
        reconstruction_alias_repair = (
            action_diagnostic.get("code")
            == "requirement.reconstruction_alias_collision"
        )
        peer_share_authentication_repair = (
            action_diagnostic.get("code")
            == "event.secret_without_authenticated_peer_share"
        )
        repair_instruction = (
            "Return one complete replacement Requirement Semantic Plan. The host has proved "
            "that the generated action schedule contains a dependency cycle. Use the listed "
            "message_send_before_receive, same_role_order, and running_before_commit edges to "
            "introduce the minimal explicit intermediate message phases and non-initial linear "
            "continuation states required for an acyclic protocol in which every Running precedes "
            "its matching Commit. Preserve all roles, identities, transcript components, one-time "
            "state, cryptographic verification, compromise conditions, and security goals. Never "
            "delete an event, weaken a goal, make a secret public/initial, or add oracle material."
            if cycle_repair
            else (
                "Return one complete replacement Requirement Semantic Plan. The host has proved "
                "that a role derives a DH session key and emits its Secret event without evidence "
                "that the peer DH share is authentic. Add the minimal explicit peer-authentication "
                "phase: verify a registered signature/MAC over a transcript that binds the peer "
                "share and both endpoint identities. A hash or MAC proving possession of the derived "
                "session key may be retained as explicit key confirmation, but it cannot replace "
                "authentication of the claimed DH peer because an attacker can confirm a key derived "
                "from its own substituted share. "
                "Carry the evidence through an explicit message and, when needed, a non-initial "
                "linear continuation state. Both session-key owners that derive the key must retain "
                "their Secret event after valid evidence. Never delete or move away a Secret event, "
                "make the key/share public or initial, weaken a goal, trust an unauthenticated network "
                "key, or add oracle material."
                if peer_share_authentication_repair
                else (
                "Return one complete replacement Requirement Semantic Plan. The host has proved "
                "that an action receives or loads a value and then attempts to reconstruct a new "
                "transcript or hash into the same value_id. Preserve the received value as evidence. "
                "Declare a distinct local transcript relation or hash binding, with the same required "
                "components or input, for the host-computed expected value. The regenerated actions "
                "must reconstruct that distinct local value and compare it with the received value. "
                "Never overwrite the received binding, delete the comparison, trust network evidence "
                "without verification, weaken a goal, or add oracle material."
                if reconstruction_alias_repair
                else (
                    "Return one complete replacement Requirement Semantic Plan. The host has "
                    "proved that the action plan has missing cross-transition data-flow edges. "
                    "Parse every requirement in the host diagnostic and scan the complete rejected "
                    "action plan for the same conservative conditions. For same-role later uses, add "
                    "minimal non-initial linear continuation states carrying every missing_value_refs "
                    "member. For cross-role uses, add every missing_field_refs member to the exact "
                    "diagnosed message_id. For every transcript alias collision, declare a distinct local "
                    "transcript relation with the same semantic components so actions can reconstruct it "
                    "and explicitly compare it with the received transcript; never remove the binding check. "
                    "Do not invent a new trusted channel or repair only the first named value. Do not "
                    "make those values public or initial, recreate fresh or DH values, add oracle "
                    "material, weaken a security goal, or change unrelated protocol semantics."
                )
                )
            )
        )
        cross_retrieval = host._build_workflow_retrieval(job, phase="repair",
            natural_language=job.natural_language,
            requirement_environment=environment.normalized, plan=plan,
            atomic_only=atomic_only_retrieval,
            excluded_family_ids=job.excluded_family_ids)
        host._model_call_context.retrieval_payload = cross_retrieval
        cross_request = {
            "repair_authority": authority,
            **requirement_prompt,
            **host._workflow_prompt_guidance(job, cross_retrieval),
            "previous_candidate": prior_plan,
            "rejected_semantic_action_plan": plan,
            "host_diagnostic": {
                key: action_diagnostic.get(key)
                for key in ("code", "path", "message")
            },
            "repair_instruction": repair_instruction,
        }
        repaired_requirement_response = host._call_generation_chat(
            messages=[
                {
                    "role": "system",
                    "content": (
                        "Repair only public protocol state topology inside a closed host contract. "
                        "Cross-transition knowledge must be represented by explicit linear state "
                        "for same-role continuity or explicit message fields for cross-role flow."
                    ),
                },
                {
                    "role": "user",
                    "content": json.dumps(cross_request, ensure_ascii=False),
                },
            ],
            model=job.model,
            temperature=0.0,
            max_tokens=8_000,
            timeout_seconds=job.model_timeout_seconds,
            response_schema=requirement_contract,
            schema_name="requirement_semantic_plan",
        )
        repaired_requirement_plan = (
            host._extract_deepseek_result(repaired_requirement_response)
            if isinstance(
                repaired_requirement_response.get("choices"), list
            )
            else dict(repaired_requirement_response)
        )
        cross_attempt = {
            "repair_authority": authority,
            "repair_authority_sha256": authority["scope_sha256"],
            "action_diagnostic": dict(action_diagnostic),
            "action_plan_sha256_before": _ports.canonical_sha256(plan),
            "requirement_plan_sha256_before": _ports.canonical_sha256(prior_plan),
            "requirement_environment_sha256_before": prior_environment_sha256,
            "candidate_sha256": _ports.canonical_sha256(
                repaired_requirement_plan
            ),
            "authority": (
                "bounded_cross_layer_repair_subject_to_full_host_revalidation"
            ),
            "accepted": False,
            "repair_levels": repair_levels(template_applicable=True),
            "candidate_committed": False,
        }
        try:
            cross_attempt["patch_authority_check"] = validate_continuation_requirement_repair(
                authority, plan, prior_plan, repaired_requirement_plan, environment, action_diagnostic,
                job=job, candidate_id=candidate_id, host_contract=host_contract)
            cross_attempt['requirement_delta'] = actual_repair_delta(prior_plan, repaired_requirement_plan)
            repaired_requirement_elaboration = (
                _ports.elaborate_requirement_semantic_plan(
                    repaired_requirement_plan,
                    source_text=job.natural_language,
                )
            )
        except RepairAuthorityError as exc:
            cross_attempt.update(status="patch_not_authorized", diagnostic=exc.to_data())
            cross_layer_feedback.append(cross_attempt)
            result = {**result, "repair_disposition": "needs_authorized_revision",
                "repair_authority": authority, "repair_authority_diagnostic": exc.to_data()}
            break
        except _ports.SemanticActionError as exc:
            repaired_diagnostic = exc.to_data()
            cross_attempt["diagnostic"] = repaired_diagnostic
            cross_layer_feedback.append(cross_attempt)
            requirement_semantic_plan_attempts.append(
                {
                    "round_index": len(
                        requirement_semantic_plan_attempts
                    ),
                    "accepted": False,
                    "trigger": "action_scope_feedback",
                    "candidate_sha256": _ports.canonical_sha256(
                        repaired_requirement_plan
                    ),
                    "candidate": deepcopy(repaired_requirement_plan),
                    "diagnostic": repaired_diagnostic,
                }
            )
            result = {
                "status": "requirement_semantic_plan_rejected",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": False,
                "security_goal_proved": False,
                "diagnostic": repaired_diagnostic,
            }
        else:
            requirement_semantic_plan = repaired_requirement_plan
            requirement_elaboration = repaired_requirement_elaboration
            environment = _ports.validate_requirement_environment(
                repaired_requirement_elaboration[
                    "requirement_environment"
                ]
            )
            cross_attempt.update(
                requirement_elaboration_succeeded=True,
                requirement_plan_sha256_after=(
                    repaired_requirement_elaboration[
                        "requirement_semantic_plan_sha256"
                    ]
                ),
                requirement_environment_sha256_after=(
                    repaired_requirement_elaboration[
                        "requirement_environment_sha256"
                    ]
                ),
            )
            cross_layer_feedback.append(cross_attempt)
            requirement_semantic_plan_attempts.append(
                {
                    "round_index": len(
                        requirement_semantic_plan_attempts
                    ),
                    "accepted": True,
                    "trigger": "action_scope_feedback",
                    "candidate_sha256": _ports.canonical_sha256(
                        repaired_requirement_plan
                    ),
                    "diagnostic": None,
                }
            )
            requirement_stage = {
                "mode": "constrained_model_candidate",
                "protocol_id": environment.protocol_id,
                "complete": True,
                "semantic_plan_sha256": (
                    repaired_requirement_elaboration[
                        "requirement_semantic_plan_sha256"
                    ]
                ),
                "environment_sha256": (
                    repaired_requirement_elaboration[
                        "requirement_environment_sha256"
                    ]
                ),
                "authority": (
                    "candidate_until_independent_fidelity_signature"
                ),
            }
            action_retrieval = host._build_workflow_retrieval(job, phase="retry",
                natural_language=job.natural_language,
                atomic_only=atomic_only_retrieval,
                excluded_family_ids=job.excluded_family_ids,
                requirement_environment=environment.normalized,
                plan=plan,
            )
            host._model_call_context.retrieval_payload = action_retrieval
            rag_isolation = {
                **rag_isolation,
                "retrieved_family_ids": list(
                    action_retrieval["retrieved_family_ids"]
                ),
                "retrieved_target_family": action_retrieval[
                    "retrieved_target_family"
                ],
                "forbidden_oracle_material_present": action_retrieval[
                    "forbidden_oracle_material_present"
                ],
                "action_retrieval_sha256": action_retrieval[
                    "retrieval_sha256"
                ],
                "authority": action_retrieval["authority"],
            }
            public_environment = _ports.public_requirement_environment(environment)
            public_environment.pop("security_goals", None)
            host._update_workflow_job(
                workflow_id,
                requirement_environment=deepcopy(
                    dict(environment.normalized)
                ),
                requirement_checkpoint=_ports._make_requirement_checkpoint(
                    requirement_semantic_plan,
                    requirement_elaboration,
                    source_text=job.natural_language,
                ),
                semantic_action_checkpoint=None,
                state="running",
                result={
                    **dict(job.result or {}),
                    "requirement_stage": requirement_stage,
                    "requirement_semantic_plan": (
                        requirement_semantic_plan
                    ),
                    "requirement_semantic_plan_attempts": deepcopy(
                        requirement_semantic_plan_attempts
                    ),
                    "requirement_elaboration": requirement_elaboration,
                    "cross_layer_feedback": deepcopy(
                        cross_layer_feedback
                    ),
                    "rag_isolation": rag_isolation,
                    "current_node": "semantic_action_plan_regeneration",
                    "accepted": False,
                    "terminal_reason": (
                        "state topology repaired; regenerating semantic actions"
                    ),
                },
            )
            host._model_call_context.node = (
                "semantic_action_plan_regeneration"
            )
            host._model_call_context.purpose = (
                "high_level_semantic_actions_after_state_repair"
            )
            host._model_call_context.round_index = len(
                host._model_ledger_snapshot(workflow_id).get(
                    "model_call_records", []
                )
            )
            regenerated_prompt = {
                "repair_authority": authority,
                "natural_language_requirement": job.natural_language,
                "public_requirement_environment": public_environment,
                **host._workflow_prompt_guidance(job, action_retrieval),
                "prior_host_diagnostic": dict(action_diagnostic),
                "benchmark_isolation": {
                    "benchmark_mode": job.benchmark_mode,
                    "excluded_family_ids": list(
                        job.excluded_family_ids
                    ),
                },
                "instruction": (
                    "Return a complete high-level Semantic Action Plan using the repaired "
                    "explicit cross-transition edges. For every missing_value_refs member, create "
                    "the matching state in its producer transition and consume it in the later "
                    "same-role transition. For every missing_field_refs member, send and receive "
                    "the repaired message_id without inventing a different channel. For transcript alias "
                    "collisions, build the new distinct local transcript and compare it against the "
                    "received transcript before signing, verification, or acceptance. Never recreate an old "
                    "fresh or DH value, and do not emit variables, types, terms, state arguments, "
                    "Tamarin code, lemmas, or proof claims."
                ),
            }
            regenerated_response = host._call_generation_chat(
                messages=[
                    {
                        "role": "system",
                        "content": (
                            "Regenerate protocol semantic actions after a host-validated "
                            "state-topology repair. Explicit state is mandatory across transitions."
                        ),
                    },
                    {
                        "role": "user",
                        "content": json.dumps(
                            regenerated_prompt, ensure_ascii=False
                        ),
                    },
                ],
                model=job.model,
                temperature=0.0,
                max_tokens=8_000,
                timeout_seconds=job.model_timeout_seconds,
                response_schema=_ports.semantic_action_plan_contract(
                    environment
                ),
                schema_name="semantic_action_plan",
            )
            regenerated_plan = (
                host._extract_deepseek_result(
                    regenerated_response
                )
                if isinstance(
                    regenerated_response.get("choices"), list
                )
                else dict(regenerated_response)
            )
            try:
                cross_attempt["regenerated_action_authority_check"] = validate_continuation_action_repair(
                    prior_actions, regenerated_plan,
                    repaired_requirement_plan["states"][len(prior_plan.get("states", [])):],
                    cross_attempt['patch_authority_check']['failure_evidence']['details'])
                cross_attempt['repair_levels']['delta_compliant'] = True
                cross_attempt['actual_delta'] = actual_repair_delta(prior_actions, regenerated_plan)
                cross_attempt['plan_sha256_after'] = _ports.canonical_sha256(regenerated_plan)
            except RepairAuthorityError as exc:
                cross_attempt.update(accepted=False, status="regenerated_actions_not_authorized", diagnostic=exc.to_data())
                result = {**result, "repair_disposition": "needs_authorized_revision",
                    "repair_authority_diagnostic": exc.to_data(), "repair_authority": authority}
                break
            plan = regenerated_plan
            host._update_workflow_job(
                workflow_id,
                semantic_action_checkpoint=(
                    _ports._make_semantic_action_checkpoint(
                        plan,
                        environment.normalized,
                        source_text=job.natural_language,
                    )
                ),
            )
            result = evaluate(plan, environment, operator_composition)
            cross_attempt['candidate_committed'] = True
            record_repair_revalidation(cross_attempt, plan, environment, result)
            plan, result = repair_deterministic_lifecycle_failures(
                plan, result, environment
            )
            action_diagnostic = result.get("diagnostic")

    return CrossRepairResult(action_diagnostic, action_retrieval, cross_layer_repair_count, environment, plan, public_environment, rag_isolation, requirement_elaboration, requirement_semantic_plan, requirement_stage, result)
