"""Benchmark case loading and staged evaluation for Sylph-TR."""

from .pipeline import (
    BenchmarkCaseResult,
    BenchmarkPipeline,
    BenchmarkRunSummary,
    StageOutcome,
    StageResult,
)
from .schema import (
    ActionFact,
    BenchmarkCase,
    CaseValidationError,
    ProofObligation,
    VariantDefinition,
    expand_case_variants,
    load_cases,
)
from .repair_assurance import (
    build_conservative_relevance_range,
    build_counterfactual_repair_evidence,
    build_semantic_preservation_certificate,
)
from .canonical_pipeline import CanonicalPipelineConfig, run_canonical_pipeline
from .semantic_v3_workflow import SemanticV3WorkflowConfig, run_semantic_v3_workflow
from .semantic_action_pipeline import (
    REQUIRED_SEMANTIC_FIDELITY_CHECKS,
    SEMANTIC_ACTION_PIPELINE_RESULT_VERSION,
    SEMANTIC_FIDELITY_REPORT_VERSION,
    SEMANTIC_FIDELITY_SIGNATURE_ALGORITHM,
    SemanticActionPipelineConfig,
    make_semantic_action_fidelity_evidence,
    run_semantic_action_pipeline,
    semantic_action_fidelity_binding,
    semantic_action_fidelity_binding_for_candidate,
    validate_semantic_action_fidelity_evidence,
)
from .signature_operator_fidelity import (
    SIGNATURE_OPERATOR_FIDELITY_REVIEW_VERSION,
    review_signature_operator_fidelity,
)
from .signature_operator_pilot import build_signature_operator_pilot_cases

__all__ = [
    "BenchmarkCase",
    "BenchmarkCaseResult",
    "BenchmarkPipeline",
    "BenchmarkRunSummary",
    "CanonicalPipelineConfig",
    "build_conservative_relevance_range",
    "build_counterfactual_repair_evidence",
    "build_semantic_preservation_certificate",
    "CaseValidationError",
    "ActionFact",
    "ProofObligation",
    "VariantDefinition",
    "expand_case_variants",
    "StageOutcome",
    "StageResult",
    "load_cases",
    "run_canonical_pipeline",
    "SemanticV3WorkflowConfig",
    "run_semantic_v3_workflow",
    "SEMANTIC_ACTION_PIPELINE_RESULT_VERSION",
    "SEMANTIC_FIDELITY_REPORT_VERSION",
    "SEMANTIC_FIDELITY_SIGNATURE_ALGORITHM",
    "REQUIRED_SEMANTIC_FIDELITY_CHECKS",
    "SemanticActionPipelineConfig",
    "make_semantic_action_fidelity_evidence",
    "run_semantic_action_pipeline",
    "semantic_action_fidelity_binding",
    "semantic_action_fidelity_binding_for_candidate",
    "SIGNATURE_OPERATOR_FIDELITY_REVIEW_VERSION",
    "review_signature_operator_fidelity",
    "build_signature_operator_pilot_cases",
    "validate_semantic_action_fidelity_evidence",
]
