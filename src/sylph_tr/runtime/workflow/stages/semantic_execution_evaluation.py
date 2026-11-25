"""Extracted execution stage. No executors, stores or trust roots are owned here."""
from __future__ import annotations
from copy import deepcopy
from dataclasses import dataclass
import threading
from typing import Any, Callable, Mapping, Protocol
from sylph_tr.requirements.semantic_action_environment import RequirementEnvironment
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob
from sylph_tr.runtime.workflow.stages.semantic_execution_ports import VerificationHost

class Dependencies(Protocol):
    SemanticActionPipelineConfig: Callable[..., Any]
    resolve_tamarin_binary: Callable[..., Any]


@dataclass
class EvaluationState:
    index: int = 0


def evaluate_candidate(host: VerificationHost, job: CanonicalWorkflowJob, workflow_id: str,
                       candidate: Mapping[str, Any], *, environment: RequirementEnvironment,
                       operator_composition: Mapping[str, Any], direct_signature_goal: bool,
                       source_admission: Mapping[str, Any], repair_attempts: list[dict[str, Any]],
                       state: EvaluationState, cancel_event: threading.Event,
                       _ports: Dependencies) -> dict[str, Any]:
    state.index += 1
    evaluation_run_id = (
        f"{workflow_id}-evaluation-{state.index:03d}"
    )
    host._update_workflow_job(
        workflow_id,
        result={
            # Preserve workflow context, never another candidate's compiled
            # artifacts, proofs, fidelity or host execution receipt while a
            # new candidate is being checked. Earlier evidence remains in its
            # own immutable run and the repair audit records.
            **{name: deepcopy(job.result[name]) for name in (
                'requirement_stage', 'requirement_semantic_plan', 'requirement_elaboration',
                'requirement_semantic_plan_attempts', 'cross_layer_feedback',
                'semantic_action_global_repairs', 'rag_isolation', 'retrieval',
                'operator_composition', 'operator_cegis', 'repair_policy') if name in (job.result or {})},
            "current_node": "host_elaboration_and_tamarin",
            "semantic_action_plan": dict(candidate),
            "semantic_action_repairs": list(repair_attempts),
            "accepted": False,
            "semantic_fidelity_passed": False,
            "executability_proved": False,
            "security_goal_proved": False,
            "terminal_reason": "running deterministic checks",
        },
    )
    evaluated = host._run_bound_semantic_pipeline(job,
        run_id=evaluation_run_id,
        requirement_environment=environment.normalized,
        semantic_action_plan=candidate,
        # Direct actions have no operator-origin envelope. The
        # UI compatibility marker is not a failed composition.
        operator_composition=operator_composition if job.executable_operator_mode else None,
        document_contract=job.document_contract,
        source_text=job.natural_language,
        cancelled=cancel_event.is_set,
        config=_ports.SemanticActionPipelineConfig(
            tamarin=_ports.resolve_tamarin_binary(host.tamarin),
            artifact_dir=host.artifacts_root / "semantic-action-workflows",
            rule_seal_timeout_seconds=job.rule_seal_timeout_seconds,
            static_timeout_seconds=job.static_timeout_seconds,
            proof_timeout_seconds=job.proof_timeout_seconds,
        ),
    )
    if direct_signature_goal:
        from sylph_tr.acceptance.signature_common_goal_review import review_signature_goal_candidate
        common_review = review_signature_goal_candidate(
            signature_goal=job.signature_goal,
            requirement_environment=environment.normalized,
            semantic_action_plan=candidate,
            evaluator="unsigned_common_goal_admission/1",
            operator_composition=None,
        )
        evaluated["common_goal_review"] = common_review
        if common_review["passed"] is not True and (
            evaluated.get("status") in {"verified", "semantic_fidelity_required"}
            or evaluated.get("accepted") is True
        ):
            evaluated.update(status="signature_goal_fidelity_rejected", accepted=False,
                semantic_fidelity_passed=False, security_goal_proved=False)
    return {
        **evaluated,
        "source_admission": source_admission,
        "evaluation_run_id": evaluation_run_id,
    }
