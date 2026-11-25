"""Shared deterministic failure vocabulary; no search or proof authority."""
from typing import Any

FAILURE_TAXONOMY_VERSION = "sylph-tr.verifier-failure-taxonomy/2.0"

TAMARIN_FAILURE_TYPES: dict[str, dict[str, Any]] = {
    "TAMARIN_PARSE_ERROR": {
        "trigger_conditions": ["syntax_wellformed.syntax_ok=false", "checker_status=parse_error"],
        "auto_repair_allowed": False, "repair_templates": [],
        "rerun_gates": [5, 6, 7, 8], "terminal_policy": "terminate_candidate",
    },
    "UNBOUND_VARIABLE": {
        "trigger_conditions": ["static_constraint=source.rule_variable_binding", "origin_status=unbound"],
        "auto_repair_allowed": True,
        "repair_templates": ["rule.bind_fresh_variable.v1", "rule.bind_input_variable.v1", "rule.bind_from_state_fact.v1", "rule.bind_persistent_fact.v1"],
        "rerun_gates": [3, 4, 5, 6, 7, 8], "terminal_policy": "registered_template_only",
    },
    "VARIABLE_ORIGIN_VIOLATION": {
        "trigger_conditions": ["origin_analysis.failure_code", "static_constraint=variable_origin"],
        "auto_repair_allowed": True,
        "repair_templates": ["rule.bind_fresh_variable.v1", "rule.bind_input_variable.v1", "rule.bind_from_state_fact.v1", "rule.bind_persistent_fact.v1"],
        "rerun_gates": [3, 4, 5, 6, 7, 8], "terminal_policy": "registered_template_or_upstream_regeneration",
    },
    "ACTION_ARITY_MISMATCH": {
        "trigger_conditions": ["static_constraint=action_arity", "checker_obligation=action_fact_mismatch"],
        "auto_repair_allowed": True, "repair_templates": ["rule.correct_fact_arity.v1"],
        "rerun_gates": [2, 4, 5, 6, 7, 8], "terminal_policy": "registered_template_only",
    },
    "UNKNOWN_EVENT": {
        "trigger_conditions": ["static_constraint=unknown_event", "property_event_not_in_action_table"],
        "auto_repair_allowed": True,
        "repair_templates": ["lemma.recompile_from_property_ast.v1", "lemma.correct_action_mapping.v1"],
        "rerun_gates": [2, 4, 5, 6, 7, 8], "terminal_policy": "registered_template_only",
    },
    "INVALID_STATE_TRANSITION": {
        "trigger_conditions": ["state_lifecycle.violation", "static_constraint=invalid_state_transition"],
        "auto_repair_allowed": True,
        "repair_templates": ["rule.restore_linear_state_flow.v1", "rule.restore_state_argument.v1"],
        "rerun_gates": [3, 4, 5, 6, 7, 8], "terminal_policy": "registered_template_or_upstream_regeneration",
    },
    "KNOWLEDGE_FLOW_VIOLATION": {
        "trigger_conditions": ["knowledge_flow.violation", "static_constraint=knowledge_flow"],
        "auto_repair_allowed": True,
        "repair_templates": ["rule.bind_input_variable.v1", "rule.bind_from_state_fact.v1", "rule.bind_persistent_fact.v1"],
        "rerun_gates": [3, 4, 5, 6, 7, 8], "terminal_policy": "registered_template_or_upstream_regeneration",
    },
    "LEMMA_FALSIFIED": {
        "trigger_conditions": ["property_obligation.observed=falsified", "lemma_status=counterexample"],
        "auto_repair_allowed": True,
        "repair_templates": [
            "rule.bind_fresh_variable.v1", "rule.bind_input_variable.v1",
            "rule.bind_from_state_fact.v1", "rule.bind_persistent_fact.v1",
            "rule.correct_fact_arity.v1", "rule.restore_linear_state_flow.v1",
            "rule.restore_state_argument.v1",
        ],
        "rerun_gates": [2, 3, 4, 5, 6, 7, 8],
        "terminal_policy": "registered_protocol_repair_or_falsified",
    },
    "LEMMA_TIMEOUT": {
        "trigger_conditions": ["property_obligation.observed=timeout", "property_stage.outcome=timeout"],
        "auto_repair_allowed": False, "repair_templates": [],
        "rerun_gates": [7, 8], "terminal_policy": "terminate_candidate",
    },
    "TAMARIN_WELLFORMEDNESS_ERROR": {
        "trigger_conditions": ["syntax_wellformed.wellformed_ok=false"],
        "auto_repair_allowed": False, "repair_templates": [],
        "rerun_gates": [5, 6, 7, 8], "terminal_policy": "terminate_candidate",
    },
    "TOOL_FAILURE": {
        "trigger_conditions": ["checker_process_failed", "nonzero_return_without_semantic_failure"],
        "auto_repair_allowed": False, "repair_templates": [],
        "rerun_gates": [6, 7, 8], "terminal_policy": "terminate_workflow",
    },
    "EVIDENCE_HASH_MISMATCH": {
        "trigger_conditions": ["artifact_binding_check=false", "evidence_hash_check=false"],
        "auto_repair_allowed": False, "repair_templates": [],
        "rerun_gates": [8], "terminal_policy": "terminate_workflow",
    },
}
