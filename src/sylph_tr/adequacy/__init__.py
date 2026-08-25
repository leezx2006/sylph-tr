"""Compatibility exports for contract-relative semantic adequacy.

New production integrations must import :mod:`sylph_tr.adequacy.public`.  This
root module intentionally preserves the development artifact's historical
imports; research-only code belongs behind :mod:`sylph_tr.adequacy.research`
and pre-NativeFragment paths behind :mod:`sylph_tr.adequacy.legacy`.
"""

from .api import (
    NATIVE_CERTIFICATION_API_VERSION,
    certify_native_candidate,
    verify_native_certification,
)

from .certificate import assess_semantic_adequacy
from .contracts import (
    CONTRACT_SCHEMA_VERSION,
    contract_sha256,
    requirement_contract,
    validate_requirement_contract,
)
from .mutations import (
    MUTATION_OPERATORS,
    SemanticMutationError,
    apply_semantic_mutation,
    generate_semantic_mutants,
)
from .pilot import semantic_drift_pilot_cases
from .gate import (
    build_semantic_adequacy_gate,
    build_tamarin_source_adequacy_gate,
    build_native_fragment_adequacy_gate,
    guarded_acceptance,
)
from .expressivity import audit_protocol_dsl_expressivity
from .extended import semantic_drift_extended_cases
from .annotation import (
    ANNOTATION_SCHEMA_VERSION,
    CONTRACT_COMPONENTS,
    FAMILY_TEMPLATE_SCHEMA_VERSION,
    AnnotationWorkflowError,
    adjudicate_annotations,
    annotation_agreement,
    make_blind_annotation_packet,
    make_family_annotation_template,
    submit_blind_annotation,
    validate_annotation_submission,
    validate_blind_annotation_packet,
    validate_family_annotation_template,
    validate_oracle_evidence,
)
from .source_certificate import (
    SOURCE_CERTIFICATE_SCHEMA_VERSION,
    SOURCE_OBLIGATION_KINDS,
    assess_tamarin_source_adequacy,
)
from .native_observation import (
    NATIVE_CERTIFICATE_SCHEMA_VERSION,
    NATIVE_OBSERVATION_SCHEMA_VERSION,
    assess_native_tamarin_adequacy,
    observe_native_tamarin,
)
from .native_frontend import (
    NATIVE_FRAGMENT_OBSERVATION_VERSION,
    observe_native_fragment,
)
from .native_obligations import (
    NATIVE_OBLIGATION_CERTIFICATE_VERSION,
    SUPPORTED_OBLIGATIONS as NATIVE_FRAGMENT_OBLIGATION_KINDS,
    assess_native_fragment_adequacy,
)
from .tamarin_attestation import (
    TAMARIN_ATTESTATION_SCHEMA_VERSION,
    build_tamarin_frontend_attestation,
    validate_tamarin_frontend_attestation,
)
from .verified_bridge import (
    FORMAL_BRIDGE_SCHEMA_VERSION,
    PROOF_EVIDENCE_SCHEMA_VERSION,
    assess_verified_tamarin_bridge,
    build_tamarin_proof_evidence,
    lean_proof_manifest_sha256,
)
from .formula_pattern import (
    FORMULA_PATTERN_SCHEMA_VERSION,
    match_formula_pattern,
)
from .theorem_registry import (
    THEOREM_REGISTRY_SCHEMA_VERSION,
    load_theorem_registry,
)
from .firewall import (
    FIREWALL_CERTIFICATE_SCHEMA_VERSION,
    FIREWALL_SCHEMA_VERSION,
    certify_tamarin_specification,
    render_firewall_audit_markdown,
    verify_firewall_certificate,
)
from .factorial import (
    FACTORIAL_CELLS,
    FACTORIAL_SCHEMA_VERSION,
    run_tamarin_drift_factorial,
    verify_tamarin_drift_factorial,
)
from .workflow_bridge import (
    WORKFLOW_BRIDGE_SCHEMA_VERSION,
    certify_generation_workflow,
    verify_generation_workflow_bridge,
)
from .experiment import (
    EXPERIMENT_DESIGN_SCHEMA_VERSION,
    SEMANTIC_FEEDBACK_CONDITIONS,
    build_semantic_feedback_experiment,
    validate_semantic_feedback_experiment,
)
from .results import (
    RESULT_ANALYSIS_SCHEMA_VERSION,
    RESULT_SET_SCHEMA_VERSION,
    analyze_semantic_feedback_results,
    build_semantic_feedback_result_set,
    validate_semantic_feedback_results,
)

__all__ = [
    "CONTRACT_SCHEMA_VERSION",
    "NATIVE_CERTIFICATION_API_VERSION",
    "ANNOTATION_SCHEMA_VERSION",
    "CONTRACT_COMPONENTS",
    "FAMILY_TEMPLATE_SCHEMA_VERSION",
    "MUTATION_OPERATORS",
    "SOURCE_CERTIFICATE_SCHEMA_VERSION",
    "SOURCE_OBLIGATION_KINDS",
    "NATIVE_CERTIFICATE_SCHEMA_VERSION",
    "NATIVE_OBSERVATION_SCHEMA_VERSION",
    "NATIVE_FRAGMENT_OBSERVATION_VERSION",
    "NATIVE_OBLIGATION_CERTIFICATE_VERSION",
    "NATIVE_FRAGMENT_OBLIGATION_KINDS",
    "TAMARIN_ATTESTATION_SCHEMA_VERSION",
    "FORMAL_BRIDGE_SCHEMA_VERSION",
    "PROOF_EVIDENCE_SCHEMA_VERSION",
    "FORMULA_PATTERN_SCHEMA_VERSION",
    "THEOREM_REGISTRY_SCHEMA_VERSION",
    "FIREWALL_CERTIFICATE_SCHEMA_VERSION",
    "FIREWALL_SCHEMA_VERSION",
    "FACTORIAL_CELLS",
    "FACTORIAL_SCHEMA_VERSION",
    "EXPERIMENT_DESIGN_SCHEMA_VERSION",
    "RESULT_ANALYSIS_SCHEMA_VERSION",
    "RESULT_SET_SCHEMA_VERSION",
    "SEMANTIC_FEEDBACK_CONDITIONS",
    "AnnotationWorkflowError",
    "SemanticMutationError",
    "apply_semantic_mutation",
    "audit_protocol_dsl_expressivity",
    "assess_semantic_adequacy",
    "analyze_semantic_feedback_results",
    "assess_tamarin_source_adequacy",
    "assess_native_tamarin_adequacy",
    "assess_native_fragment_adequacy",
    "build_tamarin_frontend_attestation",
    "adjudicate_annotations",
    "annotation_agreement",
    "contract_sha256",
    "build_semantic_adequacy_gate",
    "build_tamarin_source_adequacy_gate",
    "build_native_fragment_adequacy_gate",
    "assess_verified_tamarin_bridge",
    "build_tamarin_proof_evidence",
    "lean_proof_manifest_sha256",
    "load_theorem_registry",
    "match_formula_pattern",
    "observe_native_tamarin",
    "observe_native_fragment",
    "validate_tamarin_frontend_attestation",
    "certify_tamarin_specification",
    "certify_native_candidate",
    "render_firewall_audit_markdown",
    "verify_firewall_certificate",
    "run_tamarin_drift_factorial",
    "verify_tamarin_drift_factorial",
    "WORKFLOW_BRIDGE_SCHEMA_VERSION",
    "certify_generation_workflow",
    "verify_generation_workflow_bridge",
    "verify_native_certification",
    "build_semantic_feedback_experiment",
    "build_semantic_feedback_result_set",
    "generate_semantic_mutants",
    "guarded_acceptance",
    "make_blind_annotation_packet",
    "make_family_annotation_template",
    "requirement_contract",
    "semantic_drift_pilot_cases",
    "semantic_drift_extended_cases",
    "submit_blind_annotation",
    "validate_annotation_submission",
    "validate_blind_annotation_packet",
    "validate_family_annotation_template",
    "validate_oracle_evidence",
    "validate_requirement_contract",
    "validate_semantic_feedback_experiment",
    "validate_semantic_feedback_results",
]
