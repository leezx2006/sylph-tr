"""Existing bounded repair/search policy with explicit borrowed generation ports.

No task storage, model budget, proof queue or trust roots are created here.
Callbacks must revalidate the current candidate; returned candidates are not
acceptance receipts. This extraction does not widen repair authority.
"""
from __future__ import annotations
from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import EvaluateCandidate
from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import GenerationHost
from sylph_tr.generation.repair.semantic_repair_authority import validate_design_repair, RepairAuthorityError

class Dependencies(Protocol):
    AttackCausalityError: type[Exception]
    _make_semantic_action_checkpoint: Callable[..., Any]
    build_operator_attack_slice: Callable[..., Any]
    canonical_sha256: Callable[..., Any]
    classify_repair_escalation: Callable[..., Any]
    validate_requirement_environment: Callable[..., Any]


@dataclass(frozen=True)
class OperatorSearchResult:
    environment: RequirementEnvironment
    operator_composition: dict[str, Any]
    operator_plan: dict[str, Any] | None
    plan: dict[str, Any]
    result: dict[str, Any]
    operator_cegis: list[dict[str, Any]]
    operator_repair_decision: dict[str, Any] | None


def run_operator_search(host: GenerationHost, *,
    atomic_only_retrieval: bool,
    environment: RequirementEnvironment,
    evaluate: EvaluateCandidate,
    job: CanonicalWorkflowJob,
    operator_composition: dict[str, Any],
    operator_plan: dict[str, Any] | None,
    operator_search_environment: dict[str, Any],
    plan: dict[str, Any],
    result: dict[str, Any],
    workflow_id: str,
    _ports: Dependencies,
    host_contract: Mapping[str, Any] | None = None,
) -> OperatorSearchResult:
    operator_cegis: list[dict[str, Any]] = []

    def is_security_counterexample(
        candidate_result: Mapping[str, Any],
    ) -> bool:
        return any(
            isinstance(row, Mapping)
            and row.get("trace_quantifier") == "all-traces"
            and str(row.get("status", ""))
            in {"counterexample", "falsified"}
            for row in candidate_result.get("proofs", [])
            if isinstance(candidate_result.get("proofs"), list)
        )

    if operator_plan is not None:
        blocked_candidate_ids: list[str] = []
        counterexample_constraints: list[dict[str, Any]] = []
        max_operator_cegis_rounds = 4
        while True:
            accepted_candidate_id = str(
                operator_composition.get("search", {}).get(
                    "accepted_candidate_id", ""
                )
            )
            round_record: dict[str, Any] = {
                "round_index": len(operator_cegis),
                "candidate_id": accepted_candidate_id,
                "composition_sha256": operator_composition.get(
                    "composition_sha256"
                ),
                "evaluation_run_id": result.get(
                    "evaluation_run_id"
                ),
                "verification_status": result.get("status"),
                "executability_proved": result.get(
                    "executability_proved"
                )
                is True,
                "security_goal_proved": result.get(
                    "security_goal_proved"
                )
                is True,
                "failed_proofs": [
                    {
                        "lemma": row.get("lemma"),
                        "status": row.get("status"),
                        "attack_trace_sha256": (
                            _ports.canonical_sha256(row["attack_trace"])
                            if isinstance(
                                row.get("attack_trace"), Mapping
                            )
                            else None
                        ),
                    }
                    for row in result.get("proofs", [])
                    if isinstance(row, Mapping)
                    and row.get("status") != "verified"
                ],
                "authority": (
                    "verifier_result_no_proof_inferred_by_search"
                ),
            }
            operator_cegis.append(round_record)
            if not is_security_counterexample(result):
                break
            if getattr(job, "task_mode", "synthesize_new") == "model_existing":
                disposition = "preserve_attack" if result.get("semantic_fidelity_passed") is True else "needs_fidelity_review"
                round_record["terminal_reason"] = disposition
                result = {**result, "repair_disposition": disposition}
                return OperatorSearchResult(environment, operator_composition, operator_plan, plan, result,
                    operator_cegis, {"action": disposition, "authority": "existing_protocol_attack_not_redesign_permission"})
            if not getattr(job, "document_contract", None):
                round_record["terminal_reason"] = "needs_authorized_revision"
                result = {**result, "repair_disposition": "needs_authorized_revision"}
                return OperatorSearchResult(environment, operator_composition, operator_plan, plan, result,
                    operator_cegis, {"action": "needs_authorized_revision", "authority": "synthesis_mode_is_not_blanket_design_permission"})
            if not job.operator_cegis_enabled:
                round_record["terminal_reason"] = "operator_cegis_disabled"
                break
            if len(operator_cegis) >= max_operator_cegis_rounds:
                round_record["terminal_reason"] = (
                    "bounded_operator_cegis_budget_exhausted"
                )
                break
            try:
                failed_targets = [
                    row["lemma"] for row in result.get("proofs", [])
                    if isinstance(row, Mapping) and row.get("status") == "falsified"
                    and isinstance(row.get("lemma"), str)
                ]
                if not accepted_candidate_id or not failed_targets:
                    raise _ports.AttackCausalityError("missing candidate or falsified target proof")
                attack_slices = [
                    _ports.build_operator_attack_slice(
                        operator_composition=operator_composition,
                        verification_result=result,
                        lemma=target,
                    ) for target in failed_targets
                ]
            except _ports.AttackCausalityError as exc:
                round_record["terminal_reason"] = "operator_counterexample_evidence_invalid"
                round_record["attack_slice_error"] = str(exc)
                break
            round_record["attack_slices"] = attack_slices
            blocking_constraint = {
                "kind": "exclude_candidate_graph",
                "candidate_id": accepted_candidate_id,
                "source": "tamarin_counterexample",
                "claim": (
                    "conservative_candidate_exclusion_not_root_cause"
                ),
                "failed_proof_sha256": _ports.canonical_sha256(
                    round_record["failed_proofs"]
                ),
                "attack_slice_sha256s": [row["analysis_sha256"] for row in attack_slices],
            }
            round_record["blocking_constraint"] = blocking_constraint
            blocked_candidate_ids.append(accepted_candidate_id)
            counterexample_constraints.append(blocking_constraint)
            feedback_retrieval = host._build_workflow_retrieval(job, phase="repair",
                natural_language=job.natural_language, atomic_only=atomic_only_retrieval,
                excluded_family_ids=job.excluded_family_ids,
                requirement_environment=environment.normalized, plan=plan,
                search_root=operator_search_environment,
                related_step_ids=sorted({action["step_id"] for sliced in attack_slices for action in sliced["actions"]}))
            next_composition = host._search_workflow_candidate(
                job, operator_search_environment, retrieval=feedback_retrieval,
                synthesis_constraints={
                    **deepcopy(job.synthesis_constraints),
                    "blocked_candidate_ids": blocked_candidate_ids,
                    "counterexample_constraints": (
                        counterexample_constraints
                    ),
                },
            )
            if next_composition.get("supported") is not True:
                round_record["next_search"] = {
                    "supported": False,
                    "diagnostics": deepcopy(
                        next_composition.get("diagnostics", [])
                    ),
                    "search": deepcopy(
                        next_composition.get("search", {})
                    ),
                }
                break
            next_environment = _ports.validate_requirement_environment(
                next_composition[
                    "augmented_requirement_environment"
                ]
            )
            try:
                round_record["design_authority_check"] = validate_design_repair(plan,
                    next_composition["semantic_action_plan"], environment, next_environment,
                    job=job, host_contract=host_contract)
            except RepairAuthorityError as exc:
                round_record.update(terminal_reason="needs_authorized_revision", diagnostic=exc.to_data())
                result = {**result, "repair_disposition": "needs_authorized_revision"}
                break
            operator_composition = next_composition
            environment = next_environment
            operator_plan = deepcopy(
                operator_composition["semantic_action_plan"]
            )
            plan = deepcopy(operator_plan)
            host._update_workflow_job(
                workflow_id,
                requirement_environment=deepcopy(
                    dict(environment.normalized)
                ),
                semantic_action_checkpoint=(
                    _ports._make_semantic_action_checkpoint(
                        plan,
                        environment.normalized,
                        source_text=job.natural_language,
                    )
                ),
                result={
                    **dict(job.result or {}),
                    "operator_cegis": deepcopy(operator_cegis),
                    "current_node": "operator_cegis_reverification",
                    "accepted": False,
                    "terminal_reason": (
                        "verifying the next blocked-graph alternative"
                    ),
                },
            )
            result = evaluate(plan, environment, operator_composition)
    operator_repair_decision: dict[str, Any] | None = None
    if operator_plan is not None and result.get("status") not in {
        "verified",
        "semantic_fidelity_required",
    }:
        # An operator-authored plan carries exact per-action origins.
        # Once closed deterministic repairs are exhausted, a free-form
        # action patch would invalidate that mapping.  Roll back to
        # operator selection instead of spending model calls on an
        # unauditable low-level mutation.
        diagnostic = result.get("diagnostic")
        operator_repair_decision = _ports.classify_repair_escalation(
            [
                {
                    "code": (
                        str(diagnostic.get("code"))
                        if isinstance(diagnostic, Mapping)
                        else f"verifier.{result.get('status', 'rejected')}"
                    ),
                    "diagnostic_count": 1,
                    "requires_sketch_rollback": True,
                }
            ]
        )
        operator_repair_decision.update(
            {
                "failed_operator_ids": list(
                    operator_composition.get("operator_ids", [])
                ),
                "failure_status": result.get("status"),
                "authority": (
                    "host_fail_closed_operator_selection_rollback"
                ),
            }
        )

    return OperatorSearchResult(environment, operator_composition, operator_plan, plan, result, operator_cegis, operator_repair_decision)
