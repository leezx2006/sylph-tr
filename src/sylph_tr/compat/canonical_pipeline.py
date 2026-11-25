"""Single fail-closed Online + verifier-conditioned RAG + Tamarin pipeline.

This module is the only supported entry point for proposed-method benchmark
runs and direct UI generation.  Callers provide model and retrieval adapters;
they do not reimplement generation, rendering, endpoint evaluation, or success
classification.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.generation.direct_tamarin_generator import (
    DirectModel,
    RequiredActionSpec,
    run_direct_generation,
)
from sylph_tr.generation.online_constraint_engine import ProofBackedConstraintEngine
from sylph_tr.rag.verifier_conditioned_rag import RetrievalScope
from sylph_tr.rag.verifier_conditioned_rag import VerifierConditionedRag
from sylph_tr.verification.checker import CheckConfig, CheckStatus, check_file

from sylph_tr.acceptance.paper_b_security_endpoint import SECURITY_INTERFACE_VERSION
from sylph_tr.acceptance.paper_b_security_endpoint import evaluate_paper_b_security_endpoint
from sylph_tr.acceptance.paper_b_security_endpoint import paper_b_property_bundle
from sylph_tr.execution.budget import (
    ExecutionBudget, execution_budget_scope, current_budget_reports, check_execution_deadline,
)


FidelityEvidenceProvider = Callable[
    [str, Mapping[str, Any]], Mapping[str, Any] | None
]


def _sealed_result(body: Mapping[str, Any]) -> dict[str, Any]:
    """Attach a deterministic digest to every terminal canonical result."""

    material = {**body, "execution_budgets": current_budget_reports()}
    from sylph_tr.acceptance.strict_verdict import finalize_result_acceptance
    return finalize_result_acceptance({**material, "result_sha256": canonical_sha256(material)})


@dataclass(frozen=True, slots=True)
class CanonicalPipelineConfig:
    tamarin: str
    artifact_dir: Path
    static_timeout_seconds: float = 120.0
    proof_timeout_seconds: float = 120.0
    max_model_calls: int = 24
    max_rejected_proposals: int = 8
    benchmark_mode: bool = False
    max_wall_seconds: float = 600.0
    max_tamarin_calls: int = 12


def _pipeline_budget(function):
    @wraps(function)
    def scoped(**kwargs):
        config = kwargs["config"]
        budget = ExecutionBudget(str(kwargs["run_id"]), config.max_wall_seconds,
                                 config.max_model_calls, config.max_tamarin_calls)
        with execution_budget_scope(budget):
            return function(**kwargs)
    return scoped


@_pipeline_budget
def run_canonical_pipeline(
    *,
    run_id: str,
    theory_name: str,
    natural_language_requirement: str,
    task: Mapping[str, Any],
    required_actions: Sequence[RequiredActionSpec],
    model: DirectModel,
    engine: ProofBackedConstraintEngine,
    retriever: VerifierConditionedRag,
    retrieval_scope: RetrievalScope,
    config: CanonicalPipelineConfig,
    fidelity_evidence_provider: FidelityEvidenceProvider | None = None,
    trusted_semantic_fidelity_evaluators: Mapping[str, str | bytes] | None = None,
    cancelled: Callable[[], bool] | None = None,
    on_progress: Callable[[Mapping[str, Any]], None] | None = None,
    on_retrieval: Callable[[Mapping[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Run every authoritative stage and expose exactly one success predicate."""

    if retriever is None:
        raise ValueError("canonical pipeline requires verifier-conditioned RAG")
    if config.benchmark_mode and not retrieval_scope.benchmark_isolation_required:
        raise ValueError("benchmark canonical pipeline requires fail-closed RAG isolation")
    bundle = paper_b_property_bundle(task)
    if (
        not bundle.get("passed")
        or bundle.get("security_interface_version") != SECURITY_INTERFACE_VERSION
    ):
        return _sealed_result({
            "schema_version": "sylph-tr.canonical-pipeline-result/1.0",
            "run_id": run_id,
            "status": "invalid_security_contract",
            "accepted": False,
            "executability_proved": False,
            "security_goal_proved": False,
            "semantic_fidelity_passed": False,
            "property_bundle": bundle,
            "error": "canonical pipeline requires the signed v2 security interface",
        })
    generation = run_direct_generation(
        theory_name=theory_name,
        natural_language_requirement=natural_language_requirement,
        required_actions=required_actions,
        model=model,
        engine=engine,
        max_model_calls=config.max_model_calls,
        max_rejected_proposals=config.max_rejected_proposals,
        cancelled=cancelled,
        on_progress=on_progress,
        retriever=retriever,
        retrieval_scope=retrieval_scope,
        on_retrieval=on_retrieval,
    )
    generation_data = generation.to_data()
    if generation.status != "completed" or generation.rendered is None:
        return _sealed_result({
            "schema_version": "sylph-tr.canonical-pipeline-result/1.0",
            "run_id": run_id,
            "status": "generation_failed",
            "accepted": False,
            "executability_proved": False,
            "security_goal_proved": False,
            "semantic_fidelity_passed": False,
            "generation": generation_data,
            "rag_isolation": retrieval_scope.to_data(),
        })
    source = str(generation.rendered["source"])
    config.artifact_dir.mkdir(parents=True, exist_ok=True)
    candidate_path = config.artifact_dir / f"{run_id}.spthy"
    candidate_path.write_text(source, encoding="utf-8", newline="\n")
    static = check_file(
        candidate_path,
        CheckConfig(
            tamarin=config.tamarin,
            timeout_seconds=config.static_timeout_seconds,
            cancelled=cancelled,
        ),
    )
    static_data = asdict(static)
    check_execution_deadline()
    fidelity_evidence = (
        fidelity_evidence_provider(source, bundle)
        if fidelity_evidence_provider is not None and not (cancelled and cancelled())
        else None
    )
    endpoint = evaluate_paper_b_security_endpoint(
        source,
        task,
        output_path=config.artifact_dir / f"{run_id}.proof.spthy",
        tamarin=config.tamarin,
        timeout_seconds=config.proof_timeout_seconds,
        semantic_fidelity_evidence=fidelity_evidence,
        trusted_semantic_fidelity_evaluators=trusted_semantic_fidelity_evaluators,
        cancelled=cancelled,
    )
    check_execution_deadline()
    triple = {
        "executability_proved": endpoint.get("executability_proved") is True,
        "security_goal_proved": endpoint.get("security_goal_proved") is True,
        "semantic_fidelity_passed": endpoint.get("semantic_fidelity_passed") is True,
    }
    accepted = (
        static.status == CheckStatus.PASSED.value
        and all(triple.values())
        and endpoint.get("primary_endpoint_passed") is True
    )
    if (cancelled and cancelled()) or static.status == CheckStatus.CANCELLED.value or endpoint.get("status") == "cancelled":
        accepted = False
        status = "cancelled"
    elif accepted:
        status = "verified"
    elif static.status != CheckStatus.PASSED.value:
        status = "static_rejected"
    elif endpoint.get("proof_endpoint_passed") is True and not triple["semantic_fidelity_passed"]:
        status = "semantic_fidelity_required"
    else:
        status = str(endpoint.get("status", "verification_failed"))
    return _sealed_result({
        "schema_version": "sylph-tr.canonical-pipeline-result/1.0",
        "run_id": run_id,
        "status": status,
        "accepted": accepted,
        **triple,
        "generation": generation_data,
        "candidate_path": str(candidate_path),
        "candidate_sha256": generation.rendered["source_sha256"],
        "static_check": static_data,
        "security_endpoint": endpoint,
        "rag_isolation": retrieval_scope.to_data(),
        "success_definition": (
            "generation completed AND static Tamarin accepted AND executability proved "
            "AND every security goal proved AND trusted semantic fidelity passed"
        ),
    })


__all__ = ["CanonicalPipelineConfig", "FidelityEvidenceProvider", "run_canonical_pipeline"]
