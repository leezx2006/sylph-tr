"""Persisted workflow data and public serialization, independent of HTTP execution.

The HTTP adapter re-exports these names for existing callers. No model provider,
proof worker, catalog loader, or service is started by this module. Public
workflow views still pass through the existing strict-verdict authority.
"""

from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass, field
from typing import Any, Mapping

from sylph_tr.acceptance.strict_verdict import guarded_public_dict
from sylph_tr.acceptance.workflow_projection import project_generation_pipeline
from sylph_tr.acceptance.workflow_projection import workflow_acceptance
from sylph_tr.obligations import SEARCH_ABLATION_SCHEMA_VERSION
from sylph_tr.hashing import canonical_sha256


DEFAULT_CODEX_REASONING_EFFORT = "low"
GENERATION_PROMPT_VERSION = "phase4-typed-dsl-patch/2.0"


def _canonical_kernel_projection(result):
    """Public outcome only; numeric witnesses and host execution paths stay local."""
    report = result.get("canonical_kernel_check")
    if not isinstance(report, Mapping):
        return None
    fields = ("schema_version", "profile", "status", "passed", "applicable", "binding",
              "static_kernel", "source_target", "formal_reflection", "kernel_authority",
              "full_refinement_proved", "protocol_security_proved",
              "natural_language_fidelity_proved")
    public = {key: deepcopy(report[key]) for key in fields if key in report}
    trace = report.get("trace_refinement")
    if isinstance(trace, Mapping):
        # Include the theorem domain and remaining duties with the outcome;
        # exposing a bare success flag would hide its conditional scope.
        trace_fields = ("schema_version", "profile", "scope", "checked", "passed",
                        "kernel_checked", "all_traces_correspond", "proof_form",
                        "closed_proof_artifact", "witness_sha256", "coverage",
                        "preconditions", "official_Tamarin_refinement",
                        "source_DSL_refinement", "protocol_security_proved",
                        "discharged_blockers", "remaining")
        public["trace_refinement"] = {key: deepcopy(trace[key]) for key in trace_fields if key in trace}
        registration = trace.get("registration_provenance")
        if isinstance(registration, Mapping):
            registration_fields = ("schema_version", "kernel_checked", "registration_count",
                                   "witness_sha256", "scope", "typed_key_feature_discharged",
                                   "discharged_blockers")
            public["trace_refinement"]["registration_provenance"] = {
                key: deepcopy(registration[key]) for key in registration_fields if key in registration}
    bidirectional = report.get("bidirectional_refinement")
    if isinstance(bidirectional, Mapping):
        fields = ("schema_version", "profile", "checked", "passed", "kernel_checked",
                  "layers", "message_theory_equivalence", "attacker_deduction_equivalence",
                  "direction", "theorem", "witness_sha256", "coverage", "contract",
                  "registration_policies", "registration_policy_equivalence", "shared_registration_origin",
                  "actual_bytes_binding", "full_compiler_correctness_proved",
                  "protocol_security_proved", "discharged_blockers", "remaining")
        public["bidirectional_refinement"] = {
            key: deepcopy(bidirectional[key]) for key in fields if key in bidirectional}
    # Tool errors may embed commands, host paths and full Lean output. Keep
    # these in the local signed report; a public status is not a debug log.
    messages = {
        "passed": "The declared static kernel checks passed.",
        "rejected": "The candidate failed an independent kernel obligation.",
        "unsupported": "The candidate requires semantics outside this kernel profile.",
        "dependency_unavailable": "The configured kernel could not complete the check.",
        "cancelled": "The kernel check was cancelled.",
    }
    status = report.get("status")
    if not isinstance(status, str):
        status = "invalid_report"
    public["diagnostics"] = ([{
        "code": "canonical_kernel." + (status if status in messages else "invalid_report"),
        "message": messages.get(status, "No valid kernel check result is available."),
    }] if report.get("diagnostics") else [])
    return public


def _retrieval_delivery_projection(result):
    """Keep retrieval preparation separate from actual provider wire evidence."""
    rows = []
    for context in result.get('retrieval_search_audit', []):
        if context.get('prompt_context') is None:
            continue
        binding = context.get('binding', {})
        packet = context.get('retrieval', {})
        calls, unbound_calls = [], []
        for record in result.get('model_call_records', []):
            delivered = record.get('canonical_guidance_delivery')
            if (isinstance(delivered, Mapping) and delivered.get('candidate_id') == binding.get('candidate_id')
                    and delivered.get('retrieval_packet_sha256') == packet.get('retrieval_sha256')):
                projected = {'model_call_id': record.get('model_call_id', record.get('call_id')),
                    'provider': record.get('provider', 'deepseek'), **deepcopy(delivered)}
                bound = (delivered.get('phase') == binding.get('phase')
                    and delivered.get('prepared_context_sha256') == context.get('delivery', {}).get('prompt_context_sha256')
                    and delivered.get('retrieval_context_bound') is True
                    and delivered.get('prepared_context_matches_actual') is True
                    and delivered.get('actual_context_sha256') == canonical_sha256(delivered.get('prompt_context'))
                    and delivered.get('actual_context_sha256') == context.get('delivery', {}).get('prompt_context_sha256'))
                projected['binding_status'] = 'verified' if bound else 'mismatch'
                (calls if bound else unbound_calls).append(projected)
        rows.append({'phase': binding.get('phase'), 'availability': deepcopy(context.get('availability')),
            'channels': deepcopy(packet.get('channels', {})),
            'preparation': deepcopy(context.get('delivery')),
            'prepared_prompt_context': deepcopy(context['prompt_context']),
            'delivery_state': 'binding_mismatch' if unbound_calls else 'sent_to_provider' if any(c['status'] == 'sent_to_provider' for c in calls)
                else 'request_attempted' if any(c['status'] == 'request_attempted' for c in calls) else 'not_sent',
            'model_calls': calls, 'unbound_model_calls': unbound_calls})
    return rows


def generation_workflow_beam_width(
    *, reasoning_mode: str, search_ablation: str
) -> int:
    """Return the effective candidate width for the workflow contract."""

    if search_ablation == "single_generation":
        return 1
    return 3 if reasoning_mode in {"vost_cot", "verifier_guided_search"} else 1



@dataclass
class BenchmarkJob:
    job_id: str
    state: str
    created_at: str
    updated_at: str
    include_variants: bool
    timeout_seconds: int
    jobs: int
    mode: str = "self_test"
    case_id: str | None = None
    candidate_filename: str | None = None
    return_code: int | None = None
    error: str | None = None
    summary: dict[str, Any] | None = None
    results: list[dict[str, Any]] | None = None

    def public_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "job_id": self.job_id,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "mode": self.mode,
            "case_id": self.case_id,
            "candidate_filename": self.candidate_filename,
            "options": {
                "include_variants": self.include_variants,
                "timeout_seconds": self.timeout_seconds,
                "jobs": self.jobs,
            },
            "return_code": self.return_code,
            "error": self.error,
            "summary": self.summary,
            "results": self.results,
        }


@dataclass
class TypedDslWorkflowPayload:
    workflow_id: str
    state: str
    created_at: str
    updated_at: str
    input_packet: dict[str, Any]
    max_rounds: int
    timeout_seconds: int
    model: str
    reasoning_mode: str
    extra_instruction: str
    provider: str = "deepseek"
    reasoning_effort: str = DEFAULT_CODEX_REASONING_EFFORT
    retrieval_mode: str = "hybrid"
    model_call_budget: int = 12
    tamarin_call_budget: int = 12
    search_ablation: str = "full_verifier_guided_search"
    obligation_guidance_enabled: bool = True
    prompt_version: str = GENERATION_PROMPT_VERSION
    retry_of: str | None = None
    result: dict[str, Any] | None = None
    error: str | None = None

    @guarded_public_dict
    def public_dict(self) -> dict[str, Any]:
        result = self.result or {}
        accepted = workflow_acceptance(result, self.input_packet)
        payload = {
            "schema_version": "1.0",
            "workflow_id": self.workflow_id,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "options": {
                "max_rounds": self.max_rounds,
                "timeout_seconds": self.timeout_seconds,
                "provider": self.provider,
                "model": self.model,
                "reasoning_effort": self.reasoning_effort,
                "reasoning_mode": self.reasoning_mode,
                "extra_instruction": self.extra_instruction,
                "retrieval_mode": self.retrieval_mode,
                "model_call_budget": self.model_call_budget,
                "tamarin_call_budget": self.tamarin_call_budget,
                "search_ablation": self.search_ablation,
                "beam_width": generation_workflow_beam_width(
                    reasoning_mode=self.reasoning_mode,
                    search_ablation=self.search_ablation,
                ),
                "obligation_guidance_enabled": self.obligation_guidance_enabled,
                "prompt_version": self.prompt_version,
                "search_ablation_schema_version": SEARCH_ABLATION_SCHEMA_VERSION,
            },
            "retry_of": self.retry_of,
            "input": self.input_packet,
            "current_node": result.get("current_node", "initialize"),
            "route": result.get("route", "requirement_analysis"),
            "accepted": accepted,
            "remaining_budget": result.get("remaining_budget", self.max_rounds),
            "round_index": result.get("round_index", 0),
            "terminal_reason": result.get("terminal_reason", ""),
            "graph_hash": result.get("graph_hash"),
            "required_obligations": result.get("required_obligations", []),
            "constraint_report": result.get("constraint_report"),
            "constraint_history": result.get("constraint_history", []),
            "retrieval": result.get("retrieval"),
            "retrieval_history": result.get("retrieval_history", []),
            "attempt": result.get("attempt"),
            "attempt_ids": result.get("attempt_ids", []),
            "history": result.get("history", []),
            "feedback": result.get("feedback", []),
            "model_spthy": result.get("model_spthy"),
            "confirmed_ir": result.get("confirmed_ir"),
            "bound_ir": result.get("bound_ir"),
            "ir_validation": result.get("ir_validation"),
            "requirement_analysis": result.get("requirement_analysis"),
            "requirement_validation": result.get("requirement_validation"),
            "retrieval_plan": result.get("retrieval_plan", []),
            "tamarin_plan": result.get("tamarin_plan"),
            "tamarin_plan_validation": result.get("tamarin_plan_validation"),
            "repair_diagnosis": result.get("repair_diagnosis"),
            "repair_history": result.get("repair_history", []),
            "generation_pipeline": result.get("generation_pipeline"),
            "codegen_units": result.get("codegen_units", []),
            "codegen_validation": result.get("codegen_validation"),
            "property_ast": result.get("property_ast"),
            "property_ast_validation": result.get("property_ast_validation"),
            "variable_origin_analysis": result.get("variable_origin_analysis"),
            "protocol_intent": result.get("protocol_intent"),
            "protocol_intent_validation": result.get("protocol_intent_validation"),
            "protocol_intent_sha256": (
                result.get("protocol_intent_validation", {}).get("protocol_intent_sha256")
                if isinstance(result.get("protocol_intent_validation"), Mapping)
                else None
            ),
            "ambiguities": (
                result.get("protocol_intent", {}).get("ambiguities", [])
                if isinstance(result.get("protocol_intent"), Mapping)
                else []
            ),
            "protocol_dsl": result.get("protocol_dsl"),
            "protocol_dsl_sha256": (
                result.get("dsl_validation", {}).get("protocol_dsl_sha256")
                if isinstance(result.get("dsl_validation"), Mapping)
                else None
            ),
            "transitions": (
                result.get("protocol_dsl", {}).get("transitions", [])
                if isinstance(result.get("protocol_dsl"), Mapping)
                else []
            ),
            "dsl_schema_version": (
                result.get("protocol_dsl", {}).get("schema_version")
                if isinstance(result.get("protocol_dsl"), Mapping)
                else None
            ),
            "dsl_validation": result.get("dsl_validation"),
            "knowledge_flow": result.get("knowledge_flow"),
            "state_lifecycle": result.get("state_lifecycle"),
            "scoped_ir": result.get("scoped_ir"),
            "local_derivability": result.get("local_derivability"),
            "rule_seal_report": result.get("rule_seal_report"),
            "compiler_report": result.get("compiler_report"),
            "model_sha256": (
                result.get("compiler_report", {}).get("model_sha256")
                if isinstance(result.get("compiler_report"), Mapping)
                else None
            ),
            "rule_ast": result.get("rule_ast"),
            "rag_evidence": result.get("rag_evidence"),
            "cegis": result.get("cegis"),
            "model_calls": result.get("model_calls", 0),
            "model_usage": result.get("model_usage", []),
            "model_call_records": result.get("model_call_records", []),
            "model_call_evidence_schema_version": result.get(
                "model_call_evidence_schema_version"
            ),
            "model_call_evidence_root_sha256": result.get(
                "model_call_evidence_root_sha256"
            ),
            "model_usage_summary": result.get("model_usage_summary", {
                "call_count": 0, "usage_record_count": 0,
                "prompt_tokens": 0, "completion_tokens": 0,
                "total_tokens": 0, "cached_tokens": 0,
            }),
            "tamarin_call_usage": result.get("tamarin_call_usage", 0),
            "execution_events": result.get("execution_events", []),
            "artifact_bindings": result.get("artifact_bindings", {}),
            "artifact_bindings_sha256": result.get("artifact_bindings_sha256"),
            "certificate_evidence_chain": result.get(
                "certificate_evidence_chain"
            ),
            "certificate_evidence_chain_sha256": result.get(
                "certificate_evidence_chain_sha256"
            ),
            "proof_state": result.get("proof_state"),
            "search_config": result.get("search_config"),
            "search_tree": result.get("search_tree", []),
            "search_dag": result.get("search_dag"),
            "verification_cache": result.get("verification_cache", {}),
            "search_frontier": [
                {
                    "source_sha256": item.get("source_sha256"),
                    "score": item.get("score"),
                    "proof_state": item.get("proof_state"),
                    "patch_signature": item.get("patch_signature"),
                }
                for item in result.get("search_frontier", [])
                if isinstance(item, Mapping)
            ],
            "failed_patch_signatures": result.get("failed_patch_signatures", []),
            "duplicate_candidates": result.get("duplicate_candidates", []),
            "search_metrics": result.get("search_metrics", {}),
            "patch_request_count": result.get("patch_request_count", 0),
            "patch_attempt_events": result.get("patch_attempt_events", []),
            "verification": result.get("verification"),
            "structured_failure": result.get("structured_failure"),
            "search_state": result.get("search_state"),
            "strict_acceptance": result.get("strict_acceptance"),
            "targeted_verification": result.get("targeted_verification"),
            "obligation_certificate": (
                result.get("attempt", {}).get("certification")
                if isinstance(result.get("attempt"), Mapping)
                else None
            ),
            "certificate_semantics": {
                "proved": [
                    "Tamarin lemmas reported verified by the bound checker run",
                    "internal obligation closure over the bound artifacts",
                ] if accepted else [],
                "checked": [
                    "typed DSL schema, knowledge flow, and lifecycle constraints",
                    "deterministic compiler/source/report hash bindings",
                ],
                "assumed": [
                    "the structured interpretation reflects the user's intended natural-language meaning",
                    "the declared threat model and compromise exceptions are complete",
                ],
                "not_established": [
                    "absolute correctness of arbitrary natural-language interpretation",
                    "security outside the modeled traces, equations, and adversary assumptions",
                ],
                "anchor_boundary": "O_anchor binds bytes and structured artifacts; it is not a proof of natural-language semantics.",
            },
            "error": self.error,
        }
        payload["pipeline"] = project_generation_pipeline(
            workflow_id=self.workflow_id,
            state=self.state,
            input_packet=self.input_packet,
            result=result,
            error=self.error,
        )
        payload["acceptance_status"] = payload["pipeline"]["acceptance_status"]
        payload["needs_revalidation"] = payload["pipeline"]["needs_revalidation"]
        if self.state == "succeeded" and not accepted:
            # Preserve the historical record; only the public view loses its
            # obsolete success label when current evidence cannot certify it.
            payload["state"] = payload["pipeline"]["state"]
        payload["artifact_hashes"] = dict(payload["pipeline"].get("artifacts", {}))
        return payload


@dataclass
class OnlineWorkflowPayload:
    workflow_id: str
    state: str
    created_at: str
    updated_at: str
    theory_name: str
    natural_language: str
    required_actions: list[dict[str, Any]]
    security_properties: list[str]
    max_model_calls: int
    max_rejected_proposals: int
    timeout_seconds: int
    provider: str
    model: str
    reasoning_effort: str
    rag_enabled: bool
    benchmark_mode: bool
    evaluation_case_id: str
    retrieval_excluded_source_sha256: list[str]
    result: dict[str, Any] | None = None
    error: str | None = None

    @guarded_public_dict
    def public_dict(self) -> dict[str, Any]:
        result = dict(self.result or {})
        generation = (
            dict(result.get("generation", {}))
            if isinstance(result.get("generation"), Mapping)
            else result
        )
        return {
            "schema_version": "sylph-tr.direct-generation-workflow/1.0",
            "workflow_id": self.workflow_id,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "input": {
                "theory_name": self.theory_name,
                "natural_language": self.natural_language,
                "required_actions": list(self.required_actions),
                "security_properties": list(self.security_properties),
            },
            "options": {
                "max_model_calls": self.max_model_calls,
                "max_rejected_proposals": self.max_rejected_proposals,
                "timeout_seconds": self.timeout_seconds,
                "provider": self.provider,
                "model": self.model,
                "reasoning_effort": self.reasoning_effort,
                "rag_enabled": self.rag_enabled,
                "benchmark_mode": self.benchmark_mode,
                "evaluation_case_id": self.evaluation_case_id,
                "retrieval_excluded_source_sha256": list(
                    self.retrieval_excluded_source_sha256
                ),
            },
            "status": result.get("status"),
            "current_state": generation.get("state"),
            "trace": generation.get("trace", []),
            "metrics": generation.get("metrics", {
                "model_calls": 0,
                "accepted_proposals": 0,
                "rejected_proposals": 0,
                "lean_checks": 0,
            }),
            "rendered": generation.get("rendered"),
            "result_sha256": result.get("result_sha256"),
            "accepted": result.get("accepted") is True,
            "executability_proved": result.get("executability_proved") is True,
            "security_goal_proved": result.get("security_goal_proved") is True,
            "semantic_fidelity_passed": result.get("semantic_fidelity_passed") is True,
            "security_endpoint": result.get("security_endpoint"),
            "model_call_records": result.get("model_call_records", []),
            "model_call_evidence_root_sha256": result.get(
                "model_call_evidence_root_sha256"
            ),
            "model_usage_summary": result.get("model_usage_summary", {
                "call_count": 0,
                "usage_record_count": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "cached_tokens": 0,
            }),
            "error": self.error or result.get("error"),
            "proof_policy": {
                "kernel": "Lean 4",
                "lean_checked_operations": ["SealRule", "Finish", "stable branch rejection"],
                "contract_owner": "host",
                "raw_tamarin_from_model_allowed": False,
                "retrieval_authority": "advisory_only",
                "retrieval_can_bypass_checker": False,
                "benchmark_isolation": (
                    "required: evaluation_case_id plus exact excluded source hashes"
                    if self.benchmark_mode
                    else "not a benchmark run"
                ),
                "semantic_fidelity": "required independent trusted signature",
            },
        }


@dataclass
class SketchWorkflowPayload:
    workflow_id: str
    state: str
    created_at: str
    updated_at: str
    sketch_id: str
    completion: dict[str, Any]
    timeout_seconds: int
    retry_of: str | None = None
    result: dict[str, Any] | None = None
    error: str | None = None

    @guarded_public_dict
    def public_dict(self) -> dict[str, Any]:
        result = dict(self.result or {})
        return {
            "schema_version": "sylph-tr.sketch-workflow/1.0",
            "workflow_id": self.workflow_id,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "input": {
                "sketch_id": self.sketch_id,
                "completion": dict(self.completion),
            },
            "options": {"timeout_seconds": self.timeout_seconds},
            "retry_of": self.retry_of,
            "current_node": result.get("current_node", "instantiate_sketch"),
            "accepted": result.get("accepted") is True,
            "proof_accepted": result.get("proof_accepted") is True,
            "executability_proved": result.get("executability_proved") is True,
            "security_goal_proved": result.get("security_goal_proved") is True,
            "semantic_fidelity_passed": result.get("semantic_fidelity_passed") is True,
            "acceptance_scope": result.get(
                "acceptance_scope", "explicit_structured_sketch_contract"
            ),
            "selection_evidence": result.get("selection_evidence"),
            "sketch": result.get("sketch"),
            "completion_validation": result.get("completion_validation"),
            "instance_sha256": result.get("instance_sha256"),
            "protocol_dsl": result.get("protocol_dsl"),
            "protocol_dsl_sha256": result.get("protocol_dsl_sha256"),
            "dsl_validation": result.get("dsl_validation"),
            "scoped_ir": result.get("scoped_ir"),
            "local_derivability": result.get("local_derivability"),
            "rule_seal_report": result.get("rule_seal_report"),
            "property_ast": result.get("property_ast"),
            "model_spthy": result.get("model_spthy"),
            "model_sha256": result.get("model_sha256"),
            "compiler_report": result.get("compiler_report"),
            "verification": result.get("verification"),
            "security_endpoint": result.get("security_endpoint"),
            "certificate_semantics": result.get("certificate_semantics"),
            "terminal_reason": result.get("terminal_reason", ""),
            "error": self.error,
        }


@dataclass
class SemanticActionWorkflowPayload:
    """Canonical host-elaborated workflow; the model supplies only semantic actions."""

    workflow_id: str
    state: str
    created_at: str
    updated_at: str
    natural_language: str
    requirement_environment: dict[str, Any]
    provider: str
    model: str
    reasoning_effort: str
    model_timeout_seconds: int
    rule_seal_timeout_seconds: int
    static_timeout_seconds: int
    proof_timeout_seconds: int
    benchmark_mode: bool
    excluded_family_ids: list[str]
    synthesis_constraints: dict[str, Any] = field(default_factory=dict)
    signature_goal: dict[str, Any] | None = None
    signature_goal_mode: bool = False
    task_mode: str = "synthesize_new"
    document_contract: dict[str, Any] | None = None
    clarification_id: str | None = None
    repair_policy: dict[str, Any] = field(default_factory=dict)
    fixed_semantic_action_plan: dict[str, Any] | None = None
    executable_operator_mode: bool = True
    operator_cegis_enabled: bool = True
    text_rag_enabled: bool = True
    retrieval_scope: str = "public_and_atomic"
    candidate_generation: dict[str, Any] = field(default_factory=lambda: {"provider": "compiler"})
    candidate_requirement_plan: dict[str, Any] | None = None
    requirement_checkpoint: dict[str, Any] | None = None
    semantic_action_checkpoint: dict[str, Any] | None = None
    retry_of: str | None = None
    result: dict[str, Any] | None = None
    error: str | None = None

    @property
    def fidelity_review_available(self) -> bool:
        result = self.result or {}
        return self.state == "awaiting_fidelity" or (
            self.task_mode == "model_existing"
            and self.state == "rejected" and result.get("analysis_complete") is True
            and result.get("attack_found") is True
        )

    @guarded_public_dict
    def public_dict(self) -> dict[str, Any]:
        result = dict(self.result or {})
        return {
            "schema_version": "sylph-tr.semantic-action-workflow/1.0",
            "workflow_id": self.workflow_id,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "input": {
                "natural_language": self.natural_language,
                "requirement_environment": deepcopy(self.requirement_environment),
                "signature_goal": deepcopy(self.signature_goal),
                "document_contract": deepcopy(self.document_contract),
                "clarification_id": self.clarification_id,
                "fixed_semantic_action_plan": deepcopy(self.fixed_semantic_action_plan),
                "requirement_checkpoint": deepcopy(self.requirement_checkpoint),
                "candidate_requirement_plan": deepcopy(self.candidate_requirement_plan),
                "semantic_action_checkpoint": deepcopy(
                    self.semantic_action_checkpoint
                ),
            },
            "options": {
                "provider": self.provider,
                "model": self.model,
                "reasoning_effort": self.reasoning_effort,
                "model_timeout_seconds": self.model_timeout_seconds,
                "rule_seal_timeout_seconds": self.rule_seal_timeout_seconds,
                "static_timeout_seconds": self.static_timeout_seconds,
                "proof_timeout_seconds": self.proof_timeout_seconds,
                "benchmark_mode": self.benchmark_mode,
                "excluded_family_ids": list(self.excluded_family_ids),
                "synthesis_constraints": deepcopy(self.synthesis_constraints),
                "signature_goal_mode": self.signature_goal_mode,
                "task_mode": self.task_mode,
                "executable_operator_mode": self.executable_operator_mode,
                "operator_cegis_enabled": self.operator_cegis_enabled,
                "repair_policy": deepcopy(self.repair_policy),
                "text_rag_enabled": self.text_rag_enabled,
                "retrieval_scope": self.retrieval_scope,
                "candidate_generation": deepcopy(self.candidate_generation),
                "model_output_authority": (
                    "none_frozen_model" if self.fixed_semantic_action_plan is not None else
                    "closed_signature_goal_only" if self.signature_goal_mode else "semantic_actions_only"
                ),
            },
            "retry_of": self.retry_of,
            "current_node": result.get("current_node", result.get("status", "queued")),
            "accepted": result.get("accepted") is True,
            "semantic_fidelity_passed": result.get("semantic_fidelity_passed") is True,
            "executability_proved": result.get("executability_proved") is True,
            "security_goal_proved": result.get("security_goal_proved") is True,
            "strict_endpoint": (
                "semantic_fidelity_passed AND executability_proved AND security_goal_proved"
            ),
            "requirement_stage": result.get("requirement_stage"),
            "legacy_semantics_review": deepcopy(result.get('legacy_semantics_review')),
            "common_goal_review": deepcopy(result.get("common_goal_review")),
            "source_admission": deepcopy(result.get("source_admission")),
            "document_contract_check": deepcopy(result.get("document_contract_check")),
            "repair_policy": deepcopy(result.get("repair_policy")),
            "experimental_features": deepcopy(result.get("experimental_features", [])),
            "certification_blockers": deepcopy(result.get("certification_blockers", [])),
            "canonical_kernel_check": _canonical_kernel_projection(result),
            "analysis_complete": result.get("analysis_complete") is True,
            "attack_found": result.get("attack_found") is True,
            "proof_outcome_counts": deepcopy(result.get("proof_outcome_counts", {})),
            "unresolved_lemmas": deepcopy(result.get("unresolved_lemmas", [])),
            "fidelity_review_available": self.fidelity_review_available,
            "evaluation_run_id": result.get("evaluation_run_id", result.get("run_id")),
            "fidelity_review_lineage": deepcopy(result.get("fidelity_review_lineage")),
            "semantic_action_plan": result.get("semantic_action_plan"),
            "lora_generation": deepcopy(result.get("lora_generation")),
            "candidate_evidence_manifest": deepcopy(result.get("candidate_evidence_manifest")),
            "requirement_semantic_plan": result.get("requirement_semantic_plan"),
            "requirement_elaboration": result.get("requirement_elaboration"),
            "source_compiler_lineage": result.get("source_compiler_lineage"),
            "semantic_action_repairs": result.get("semantic_action_repairs", []),
            "repair_statistics": deepcopy(result.get("repair_statistics")),
            "semantic_action_global_repairs": result.get(
                "semantic_action_global_repairs", []
            ),
            "cross_layer_feedback": result.get("cross_layer_feedback", []),
            "diagnostic": result.get("diagnostic"),
            "repair_scope": result.get("repair_scope"),
            "typed_action_ir": result.get("typed_action_ir"),
            "rule_seal_report": result.get("rule_seal_report"),
            "static_check": result.get("static_check"),
            "proofs": result.get("proofs", []),
            "verifier_configuration": result.get("verifier_configuration"),
            "semantic_fidelity": result.get("semantic_fidelity"),
            "rag_isolation": result.get("rag_isolation"),
            "retrieval_delivery": _retrieval_delivery_projection(result),
            "retrieval": result.get("retrieval"),
            "operator_composition": result.get("operator_composition"),
            "search_budget": deepcopy(result.get("search_budget")),
            "operator_cegis": result.get("operator_cegis", []),
            "operator_repair_decision": result.get("operator_repair_decision"),
            "checkpoint_migration": result.get("checkpoint_migration"),
            "model_sha256": result.get("model_sha256"),
            "model_call_records": result.get("model_call_records", []),
            "model_usage_summary": result.get(
                "model_usage_summary",
                {
                    "call_count": 0,
                    "usage_record_count": 0,
                    "prompt_tokens": 0,
                    "completion_tokens": 0,
                    "total_tokens": 0,
                    "cached_tokens": 0,
                },
            ),
            "result_sha256": result.get("result_sha256"),
            "terminal_reason": result.get("terminal_reason", result.get("status", "")),
            "error": self.error or result.get("error"),
        }


@dataclass
class SemanticV3WorkflowPayload:
    workflow_id: str
    state: str
    created_at: str
    updated_at: str
    pilot_id: str
    natural_language: str
    provider: str
    model: str
    reasoning_effort: str
    model_timeout_seconds: int
    rule_seal_timeout_seconds: int
    static_timeout_seconds: int
    proof_timeout_seconds: int
    blind_benchmark: bool
    excluded_family_ids: list[str]
    online_feedback_enabled: bool = True
    counterexample_repair_enabled: bool = True
    retry_of: str | None = None
    result: dict[str, Any] | None = None
    error: str | None = None

    @guarded_public_dict
    def public_dict(self) -> dict[str, Any]:
        result = dict(self.result or {})
        return {
            "schema_version": "sylph-tr.semantic-v3-workflow/1.0",
            "workflow_id": self.workflow_id,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "input": {
                "pilot_id": self.pilot_id,
                "natural_language": self.natural_language,
            },
            "options": {
                "provider": self.provider,
                "model": self.model,
                "reasoning_effort": self.reasoning_effort,
                "model_timeout_seconds": self.model_timeout_seconds,
                "rule_seal_timeout_seconds": self.rule_seal_timeout_seconds,
                "static_timeout_seconds": self.static_timeout_seconds,
                "proof_timeout_seconds": self.proof_timeout_seconds,
                "blind_benchmark": self.blind_benchmark,
                "cross_family_rag": True,
                "excluded_family_ids": list(self.excluded_family_ids),
                "online_feedback_enabled": self.online_feedback_enabled,
                "counterexample_repair_enabled": self.counterexample_repair_enabled,
            },
            "retry_of": self.retry_of,
            "current_node": result.get("current_node", result.get("status", "queued")),
            "accepted": result.get("accepted") is True,
            "semantic_fidelity_passed": result.get("semantic_fidelity_passed") is True,
            "executability_proved": result.get("executability_proved") is True,
            "security_goal_proved": result.get("security_goal_proved") is True,
            "strict_endpoint": result.get(
                "strict_endpoint",
                "semantic_fidelity_passed AND executability_proved AND security_goal_proved",
            ),
            "selection": result.get("selection"),
            "semantic_decision": result.get("semantic_decision"),
            "compiled": result.get("compiled"),
            "semantic_fidelity": result.get("semantic_fidelity"),
            "rule_seal_report": result.get("rule_seal_report"),
            "static_check": result.get("static_check"),
            "proof_queue": result.get("proof_queue"),
            "proof_endpoint": result.get("proof_endpoint"),
            "counterexample_repair": result.get("counterexample_repair"),
            "rag_isolation": result.get("rag_isolation"),
            "model_call_records": result.get("model_call_records", []),
            "model_usage_summary": result.get("model_usage_summary", {
                "call_count": 0,
                "usage_record_count": 0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "cached_tokens": 0,
            }),
            "result_sha256": result.get("result_sha256"),
            "terminal_reason": result.get("terminal_reason", result.get("error", "")),
            "error": self.error or result.get("error"),
        }


@dataclass
class CanonicalWorkflowJob:
    """One persisted workflow identity with a typed execution-mode payload."""

    workflow_kind: str
    payload: TypedDslWorkflowPayload | OnlineWorkflowPayload | SketchWorkflowPayload | SemanticActionWorkflowPayload | SemanticV3WorkflowPayload

    def __getattr__(self, name: str) -> Any:
        return getattr(self.payload, name)

    def public_dict(self) -> dict[str, Any]:
        body = self.payload.public_dict()
        workflow_id = str(body["workflow_id"])
        return {
            **body,
            "workflow_kind": self.workflow_kind,
            "canonical_endpoint": f"/api/generation-workflows/{workflow_id}",
            "canonical_schema_version": "sylph-tr.canonical-workflow/1.0",
        }


# Compatibility construction names. Runtime storage uses CanonicalWorkflowJob only.
GenerationWorkflowJob = TypedDslWorkflowPayload
DirectGenerationWorkflowJob = OnlineWorkflowPayload


@dataclass
class GenerationRequest:
    request_id: str
    state: str
    created_at: str
    updated_at: str
    natural_language: str
    threat_model: str
    security_goals: list[str]
    modeling_notes: str
    source_sha256: str
    input_sha256: str
    prompt_bundle: dict[str, Any]
    agent_result: dict[str, Any] | None = None
    error: str | None = None

    def public_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "request_id": self.request_id,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "input": {
                "natural_language": self.natural_language,
                "threat_model": self.threat_model,
                "security_goals": self.security_goals,
                "modeling_notes": self.modeling_notes,
            },
            "source_sha256": self.source_sha256,
            "input_sha256": self.input_sha256,
            "prompt_bundle": self.prompt_bundle,
            "agent_result": self.agent_result,
            "error": self.error,
        }
