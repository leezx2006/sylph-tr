"""Production verifier-search contracts and deterministic failure taxonomy.

This module deliberately contains no model policy.  It turns trusted checker
output into bounded machine-readable observations, projects the complete
search state, and defines the final fail-closed acceptance gate.  Tamarin and
the obligation runtime remain the only proof authorities.
"""

from __future__ import annotations

from datetime import datetime, timezone
import re
from typing import Any, Mapping, Sequence

from sylph_tr.constraints import make_verifier_constraint
from sylph_tr.hashing import canonical_sha256, text_sha256


SEARCH_SCHEMA_VERSION = "sylph-tr.verifier-search-state/1.0"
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

FAILURE_TAXONOMY: dict[str, dict[str, Any]] = {
    "parse_error": {"stage": "syntax", "repairable": True},
    "well_formedness_error": {"stage": "wellformedness", "repairable": True},
    "unbound_variable": {"stage": "static", "repairable": True},
    "illegal_state_lifecycle": {"stage": "static", "repairable": True},
    "missing_source": {"stage": "static", "repairable": True},
    "missing_message_rule": {"stage": "semantic", "repairable": True},
    "missing_honest_trace": {"stage": "executability", "repairable": True},
    "executability_failure": {"stage": "executability", "repairable": True},
    "authentication_failure": {"stage": "property", "repairable": True},
    "secrecy_failure": {"stage": "property", "repairable": True},
    "action_fact_mismatch": {"stage": "static", "repairable": True},
    "lemma_mismatch": {"stage": "property", "repairable": True},
    "hash_binding_failure": {"stage": "audit", "repairable": False},
    "timeout": {"stage": "runtime", "repairable": False},
    "tool_error": {"stage": "runtime", "repairable": False},
    "unsupported_equational_theory": {"stage": "wellformedness", "repairable": False},
}

_FAILURE_MESSAGES = {
    "parse_error": "Tamarin rejected the candidate syntax.",
    "well_formedness_error": "Tamarin rejected the candidate as not well formed.",
    "unbound_variable": "A variable has no valid origin in the current rule scope.",
    "illegal_state_lifecycle": "A state fact violates its declared lifecycle.",
    "missing_source": "A required source fact or producer is missing.",
    "missing_message_rule": "The protocol message mapping has no corresponding rule.",
    "missing_honest_trace": "No verified honest execution trace is available.",
    "executability_failure": "The executability proof obligation failed.",
    "authentication_failure": "An authentication proof obligation failed.",
    "secrecy_failure": "A secrecy proof obligation failed.",
    "action_fact_mismatch": "An action fact does not match its frozen signature.",
    "lemma_mismatch": "A generated lemma does not match its proof obligation.",
    "hash_binding_failure": "Artifact provenance or hash binding failed.",
    "timeout": "Tamarin did not return a conclusive result within the budget.",
    "tool_error": "Tamarin or its execution environment failed before producing a classified verification result.",
    "unsupported_equational_theory": "The selected equational theory is unsupported.",
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _stage_rows(report: Mapping[str, Any] | None) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    results = report.get("results", []) if isinstance(report, Mapping) else []
    if not isinstance(results, list):
        return rows
    for result in results:
        if not isinstance(result, Mapping):
            continue
        stages = result.get("stages", [])
        if isinstance(stages, list):
            rows.extend(dict(row) for row in stages if isinstance(row, Mapping))
    return rows


def _text(report: Mapping[str, Any] | None, static_report: Mapping[str, Any] | None,
          feedback: Sequence[Mapping[str, Any]]) -> str:
    values: list[str] = []
    report_stages = _stage_rows(report)
    report_is_explicit_success = bool(
        isinstance(report, Mapping)
        and report.get("return_code") == 0
        and report_stages
        and all(
            str(row.get("outcome", "unknown")).lower() == "passed"
            for row in report_stages
        )
    )
    for container_index, container in enumerate((report or {}, static_report or {})):
        # Tamarin stdout normally embeds the complete analyzed theory. Searching
        # that text for words such as "secrecy", "exists-trace", or
        # "equational theory" classifies declarations as failures. Only a
        # static gate's bounded stdout is diagnostic evidence here.
        keys = (
            ("message", "stderr", "diagnostic")
            if container_index == 0
            else ("message", "stderr", "stdout", "diagnostic")
        )
        # Successful Tamarin stderr still contains the theory name.  Names such
        # as ``SharedKeySecretTransfer`` previously triggered the substring
        # heuristic for ``secret`` and turned a fully verified report into a
        # false LEMMA_FALSIFIED classification.  Once the checker explicitly
        # reports return_code=0 and every stage passed, its free-form diagnostic
        # text is not failure evidence; structured stage rows remain available
        # below for all non-success cases.
        if container_index != 0 or not report_is_explicit_success:
            for key in keys:
                values.append(str(container.get(key, "")))
        violations = container.get("violations", [])
        if isinstance(violations, list):
            values.extend(str(row) for row in violations)
    for row in _stage_rows(report):
        if str(row.get("outcome", "unknown")).lower() in {
            "failed", "error", "timeout", "timed_out",
        }:
            values.extend(
                str(row.get(key, "")) for key in ("name", "diagnostic")
            )
            # Do not stringify the complete details object.  It commonly
            # contains the action-signature table for the whole theory, so a
            # passing ``Secret`` action would otherwise be classified as a
            # secrecy failure when an unrelated authentication lemma fails.
            details = row.get("details")
            if isinstance(details, Mapping):
                for obligation in details.get("obligations", []):
                    if not isinstance(obligation, Mapping):
                        continue
                    if str(obligation.get("observed", "")).lower() not in {
                        "failed", "falsified", "counterexample",
                    }:
                        continue
                    values.extend(
                        str(obligation.get(key, ""))
                        for key in ("id", "lemma", "category", "observed", "diagnostic")
                    )
    for row in feedback:
        if not isinstance(row, Mapping):
            continue
        values.extend(
            str(row.get(key, "")) for key in ("code", "verdict", "message")
        )
        facts = row.get("facts")
        if isinstance(facts, Mapping):
            values.extend(
                str(facts.get(key, ""))
                for key in ("message", "stderr", "return_code")
            )
    return " ".join(values).lower()


def classify_verifier_failure(
    report: Mapping[str, Any] | None,
    *,
    static_report: Mapping[str, Any] | None = None,
    obligation_status: Mapping[str, Any] | None = None,
    feedback: Sequence[Mapping[str, Any]] = (),
) -> dict[str, Any]:
    """Classify checker output into the finite production failure taxonomy."""

    combined = _text(report, static_report, feedback)
    codes: list[str] = []

    def add(code: str, *needles: str) -> None:
        if any(needle in combined for needle in needles):
            codes.append(code)

    add("timeout", "timed out", "timeout", "return_code': 124", '"return_code": 124')
    add(
        "parse_error",
        "parse error",
        "parser error",
        "unexpected token",
        "unexpected ",
        "syntax error",
    )
    add("well_formedness_error", "wellformed", "well-formed", "well formed")
    add("unbound_variable", "unbound variable", "free variable", "unknown_variable_origin", "variable not bound")
    add("illegal_state_lifecycle", "state_lifecycle", "dropped_state", "illegal state", "state fact lifecycle")
    add("missing_source", "missing source", "no source", "source not found")
    add("missing_message_rule", "missing message rule", "message coverage", "missing_message")
    add(
        "missing_honest_trace",
        "missing honest trace",
        "unreachable_honest_trace",
        "unreachable honest trace",
    )
    add(
        "executability_failure",
        "executability failure",
        "executability failed",
        "not executable",
        "reachability failure",
    )
    failure_suffix = r"[^\n;]{0,32}\b(?:failure|failed|falsified|counterexample)\b"
    if re.search(
        r"\b(?:authentication|agreement|aliveness|injective)\b" + failure_suffix,
        combined,
    ):
        codes.append("authentication_failure")
    if re.search(
        r"\b(?:secrecy|secret|confidentiality|confidential)\b" + failure_suffix,
        combined,
    ):
        codes.append("secrecy_failure")
    add("action_fact_mismatch", "action fact", "action-fact", "action_coverage", "action arity")
    add("lemma_mismatch", "lemma mismatch", "property mapping", "property_falsification")
    add("hash_binding_failure", "hash binding", "hash-binding", "source_binding", "digest mismatch", "hash mismatch")
    add("tool_error", "tool error", "no space left on device", "disk quota exceeded")
    add("unsupported_equational_theory", "unsupported equational", "equational theory", "equation is not supported")

    for row in _stage_rows(report):
        outcome = str(row.get("outcome", "unknown")).lower()
        if outcome not in {"failed", "error", "timeout", "timed_out"}:
            continue
        name = str(row.get("name", "")).lower()
        details = row.get("details")
        details = details if isinstance(details, Mapping) else {}
        if name == "syntax_wellformed":
            if details.get("syntax_ok") is False:
                codes.append("parse_error")
            if details.get("wellformed_ok") is False:
                codes.append("well_formedness_error")
        elif name == "executability":
            codes.append("executability_failure")
        elif name == "property_verification":
            obligations = details.get("obligations", [])
            for obligation in obligations if isinstance(obligations, list) else []:
                if not isinstance(obligation, Mapping):
                    continue
                category = str(obligation.get("category", "")).lower()
                observed = str(obligation.get("observed", "")).lower()
                if observed not in {"failed", "falsified", "counterexample"}:
                    continue
                if any(token in category for token in ("auth", "agreement", "aliveness")):
                    codes.append("authentication_failure")
                if "secret" in category or "confidential" in category:
                    codes.append("secrecy_failure")
                codes.append("lemma_mismatch")

    status = obligation_status if isinstance(obligation_status, Mapping) else {}
    for obligation, detail in status.items():
        if not isinstance(detail, Mapping) or detail.get("status") == "closed":
            continue
        kind = str(detail.get("kind", "")).lower()
        key = str(obligation).lower()
        observed = str(detail.get("observed", "")).lower()
        if observed not in {"failed", "falsified", "counterexample"}:
            continue
        if "auth" in kind or any(token in key for token in ("auth", "agree", "alive")):
            codes.append("authentication_failure")
        if "secrecy" in kind or "secret" in key:
            codes.append("secrecy_failure")
        if key.startswith("lemma:") and "execut" not in key:
            codes.append("lemma_mismatch")

    return_code = report.get("return_code") if isinstance(report, Mapping) else None
    if return_code not in {None, 0} and not codes:
        # A nonzero result without a recognized verifier diagnostic is an
        # execution/tool failure.  Do not disguise infrastructure failures
        # (for example ENOSPC) as a protocol well-formedness defect.
        codes.append("tool_error")
    if isinstance(static_report, Mapping) and static_report.get("passed") is False and not codes:
        codes.append("well_formedness_error")

    unique = sorted(set(codes))
    failure_types: set[str] = set()
    legacy_to_types: dict[str, tuple[str, ...]] = {
        "parse_error": ("TAMARIN_PARSE_ERROR",),
        "well_formedness_error": ("TAMARIN_WELLFORMEDNESS_ERROR",),
        "unbound_variable": ("UNBOUND_VARIABLE",),
        "illegal_state_lifecycle": ("INVALID_STATE_TRANSITION",),
        "missing_source": ("KNOWLEDGE_FLOW_VIOLATION",),
        "action_fact_mismatch": ("ACTION_ARITY_MISMATCH",),
        "lemma_mismatch": ("LEMMA_FALSIFIED",),
        "authentication_failure": ("LEMMA_FALSIFIED",),
        "secrecy_failure": ("LEMMA_FALSIFIED",),
        "executability_failure": ("LEMMA_FALSIFIED",),
        "missing_honest_trace": ("LEMMA_FALSIFIED",),
        "timeout": ("LEMMA_TIMEOUT",),
        "hash_binding_failure": ("EVIDENCE_HASH_MISMATCH",),
        "tool_error": ("TOOL_FAILURE",),
        "unsupported_equational_theory": ("TOOL_FAILURE",),
    }
    for code in unique:
        failure_types.update(legacy_to_types.get(code, ()))

    source_locations: list[dict[str, Any]] = []
    structured_rows = []
    for container in (static_report or {},):
        rows = container.get("violations", []) if isinstance(container, Mapping) else []
        structured_rows.extend(row for row in rows if isinstance(row, Mapping))
    structured_rows.extend(row for row in feedback if isinstance(row, Mapping))
    for row in structured_rows:
        code = str(row.get("constraint_id") or row.get("code") or "").lower()
        facts = row.get("facts") if isinstance(row.get("facts"), Mapping) else {}
        direct_types = [row.get("failure_type"), facts.get("failure_type")]
        if isinstance(facts.get("failure_types"), list):
            direct_types.extend(facts["failure_types"])
        for failure_type in direct_types:
            if isinstance(failure_type, str) and failure_type in TAMARIN_FAILURE_TYPES:
                failure_types.add(failure_type)
        for failure_type in TAMARIN_FAILURE_TYPES:
            if code == failure_type.lower() or code.endswith("." + failure_type.lower()):
                failure_types.add(failure_type)
        target = row.get("target") or row.get("path") or facts.get("path")
        if target is not None:
            source_locations.append({
                "kind": "dsl_or_source_node",
                "target": str(target),
                "constraint_id": code,
            })
        if "origin" in code:
            failure_types.add("VARIABLE_ORIGIN_VIOLATION")
        if (
            "unbound" in code
            or "rule_variable_binding" in code
            or "missing_fresh" in code
            or "fresh.missing" in code
        ):
            failure_types.add("UNBOUND_VARIABLE")
        if "knowledge" in code:
            failure_types.add("KNOWLEDGE_FLOW_VIOLATION")
        if "state" in code or "lifecycle" in code:
            failure_types.add("INVALID_STATE_TRANSITION")
        if "arity" in code or "action_shape" in code:
            failure_types.add("ACTION_ARITY_MISMATCH")
        if "unknown_event" in code or "action_missing" in code or "lemma.actions" in code:
            failure_types.add("UNKNOWN_EVENT")
        if "hash" in code or "source_binding" in code or "evidence" in code and "mismatch" in code:
            failure_types.add("EVIDENCE_HASH_MISMATCH")

    failed_stage_rows: list[dict[str, Any]] = []
    stage_obligations: list[str] = []
    for row in _stage_rows(report):
        outcome = str(row.get("outcome", "unknown")).lower()
        if outcome == "passed":
            continue
        name = str(row.get("name", "unknown"))
        details = row.get("details") if isinstance(row.get("details"), Mapping) else {}
        stage_evidence = {"name": name, "outcome": outcome, "obligations": []}
        if name == "syntax_wellformed":
            if details.get("syntax_ok") is False:
                failure_types.add("TAMARIN_PARSE_ERROR")
            if details.get("wellformed_ok") is False:
                failure_types.add("TAMARIN_WELLFORMEDNESS_ERROR")
        for obligation in details.get("obligations", []) if isinstance(details.get("obligations"), list) else []:
            if not isinstance(obligation, Mapping):
                continue
            observed = str(obligation.get("observed", "unknown")).lower()
            obligation_row = {
                key: obligation.get(key)
                for key in ("id", "lemma", "category", "observed", "source_location", "dsl_node")
                if obligation.get(key) is not None
            }
            stage_evidence["obligations"].append(obligation_row)
            obligation_id = obligation.get("id") or obligation.get("lemma")
            if obligation_id is not None and observed not in {
                "verified", "passed", "true", "discharged"
            }:
                obligation_text = str(obligation_id)
                stage_obligations.append(
                    obligation_text
                    if obligation_text.startswith("lemma:")
                    else f"lemma:{obligation_text}"
                )
            target = obligation.get("dsl_node") or obligation.get("source_location") or obligation.get("lemma")
            if target is not None:
                source_locations.append({"kind": "tamarin_obligation", "target": str(target), "stage": name})
            if observed in {"timeout", "timed_out", "unknown"} and outcome in {"timeout", "timed_out"}:
                failure_types.add("LEMMA_TIMEOUT")
            elif observed in {"failed", "falsified", "counterexample"}:
                failure_types.add("LEMMA_FALSIFIED")
            obligation_code = str(obligation.get("code", "")).lower()
            if "unknown_event" in obligation_code or "unknown_action" in obligation_code:
                failure_types.add("UNKNOWN_EVENT")
            if "arity" in obligation_code:
                failure_types.add("ACTION_ARITY_MISMATCH")
        if outcome in {"timeout", "timed_out"} and name == "property_verification":
            failure_types.add("LEMMA_TIMEOUT")
        failed_stage_rows.append(stage_evidence)

    if return_code not in {None, 0} and not failure_types:
        failure_types.add("TOOL_FAILURE")
    ordered_types = [name for name in TAMARIN_FAILURE_TYPES if name in failure_types]
    evidence_ref = "verification_report:" + canonical_sha256(report or {})
    raw_stderr = str((report or {}).get("stderr", ""))
    raw_stdout = str((report or {}).get("stdout", ""))
    raw_evidence = {
        "verification_report_sha256": canonical_sha256(report or {}),
        "stderr_sha256": text_sha256(raw_stderr),
        "stdout_sha256": text_sha256(raw_stdout),
        "stderr": raw_stderr,
        "stdout": raw_stdout,
        "stderr_tail": raw_stderr[-8_000:],
        "stdout_tail": raw_stdout[-8_000:],
    }
    diagnostics = {
        "return_code": return_code,
        "failed_stages": failed_stage_rows,
        "source_locations": list({canonical_sha256(row): row for row in source_locations}.values()),
        "verification_report_sha256": raw_evidence["verification_report_sha256"],
    }
    related_obligations = list(dict.fromkeys([
        *stage_obligations,
        *[
            str(obligation)
            for obligation, detail in status.items()
            if isinstance(detail, Mapping) and detail.get("status") != "closed"
        ],
    ]))
    failure_records = []
    for failure_type in ordered_types:
        policy = TAMARIN_FAILURE_TYPES[failure_type]
        locations = list(diagnostics["source_locations"])
        matching_legacy_codes = [
            code for code in unique
            if failure_type in legacy_to_types.get(code, ())
        ]
        failure_records.append({
            "failure_type": failure_type,
            "trigger_conditions": list(policy["trigger_conditions"]),
            "observed_triggers": {
                "legacy_failure_codes": matching_legacy_codes,
                "failed_stages": [row["name"] for row in failed_stage_rows],
                "constraint_ids": sorted({
                    str(row.get("constraint_id") or row.get("code"))
                    for row in structured_rows
                    if row.get("constraint_id") or row.get("code")
                }),
            },
            "locations": locations,
            "related_obligations": list(related_obligations),
            "auto_repair_allowed": bool(policy["auto_repair_allowed"]),
            "repair_templates": list(policy["repair_templates"]),
            "rerun_gates": list(policy["rerun_gates"]),
            "terminal_policy": policy["terminal_policy"],
            "must_terminate": str(policy["terminal_policy"]).startswith("terminate_"),
            "evidence_refs": [evidence_ref],
        })
    legacy_constraints = [
        make_verifier_constraint(
            code,
            _FAILURE_MESSAGES.get(code, "Verifier failure."),
            source="tamarin",
            phase="tamarin_failure_classification",
            severity=(
                "fatal"
                if any(
                    record["must_terminate"]
                    for record in failure_records
                    if code in record["observed_triggers"]["legacy_failure_codes"]
                )
                else "error"
            ),
            related_obligations=related_obligations,
            evidence_refs=[evidence_ref],
            repair_templates=sorted({
                template
                for record in failure_records
                if code in record["observed_triggers"]["legacy_failure_codes"]
                for template in record["repair_templates"]
            }),
            actual=code,
        )
        for code in unique
    ]
    stable_constraints = [
        make_verifier_constraint(
            "tamarin_failure." + record["failure_type"].lower(),
            record["failure_type"].replace("_", " ").title(),
            source="tamarin",
            phase="tamarin_failure_classification",
            severity=("fatal" if record["must_terminate"] else "error"),
            target=(record["locations"][0]["target"] if record["locations"] else None),
            related_obligations=related_obligations,
            evidence_refs=[evidence_ref],
            repair_templates=record["repair_templates"],
            actual=record["failure_type"],
            facts={
                "auto_repair_allowed": record["auto_repair_allowed"],
                "rerun_gates": record["rerun_gates"],
                "terminal_policy": record["terminal_policy"],
            },
        )
        for record in failure_records
    ]
    constraints = [*legacy_constraints, *stable_constraints]
    repair_templates = sorted({template for record in failure_records for template in record["repair_templates"]})
    termination_policies = sorted({record["terminal_policy"] for record in failure_records if record["must_terminate"]})
    return {
        "schema_version": FAILURE_TAXONOMY_VERSION,
        "failure_types": ordered_types,
        "failures": failure_records,
        "failure_codes": unique,
        "constraints": constraints,
        "diagnostics": diagnostics,
        "raw_output_evidence": raw_evidence,
        "repair_templates": repair_templates,
        "repairable": bool(failure_records) and all(record["auto_repair_allowed"] for record in failure_records),
        "must_terminate": bool(termination_policies),
        "termination_policies": termination_policies,
        "classification_sha256": canonical_sha256({"types": ordered_types, "failures": failure_records, "diagnostics": diagnostics}),
    }


def verifier_failure_model_context(
    classification: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Project a classification without raw checker text for model consumers."""

    source = classification if isinstance(classification, Mapping) else {}
    failures = []
    for raw in source.get("failures", []):
        if not isinstance(raw, Mapping):
            continue
        failures.append({
            key: raw.get(key)
            for key in (
                "failure_type",
                "trigger_conditions",
                "observed_triggers",
                "locations",
                "related_obligations",
                "auto_repair_allowed",
                "repair_templates",
                "rerun_gates",
                "terminal_policy",
                "must_terminate",
                "evidence_refs",
            )
        })
    diagnostics = source.get("diagnostics", {})
    diagnostics = diagnostics if isinstance(diagnostics, Mapping) else {}
    return {
        "schema_version": source.get("schema_version", FAILURE_TAXONOMY_VERSION),
        "failure_types": [
            str(item) for item in source.get("failure_types", [])
            if isinstance(item, str)
        ],
        "failures": failures,
        "failure_codes": [
            str(item) for item in source.get("failure_codes", [])
            if isinstance(item, str)
        ],
        "constraints": [
            dict(item) for item in source.get("constraints", [])
            if isinstance(item, Mapping)
        ],
        "diagnostics": {
            key: diagnostics.get(key)
            for key in (
                "return_code",
                "failed_stages",
                "source_locations",
                "verification_report_sha256",
            )
        },
        "allowed_repair_templates": [
            str(item) for item in source.get("repair_templates", [])
            if isinstance(item, str)
        ],
        "repairable": bool(source.get("repairable")),
        "must_terminate": bool(source.get("must_terminate")),
        "termination_policies": [
            str(item) for item in source.get("termination_policies", [])
            if isinstance(item, str)
        ],
        "classification_sha256": source.get("classification_sha256"),
    }


def checker_identity(report: Mapping[str, Any] | None) -> dict[str, Any]:
    checker = report.get("checker", {}) if isinstance(report, Mapping) else {}
    if not isinstance(checker, Mapping):
        checker = {}
    return {
        "tamarin_job_id": (report or {}).get("tamarin_job_id"),
        "tamarin_version": (report or {}).get("tamarin_version") or checker.get("version"),
        "tamarin_return_code": (report or {}).get("return_code"),
        "verification_report_sha256": canonical_sha256(report or {}),
    }


def build_search_state(
    state: Mapping[str, Any],
    *,
    started_at: str | None = None,
    elapsed_seconds: float | None = None,
) -> dict[str, Any]:
    """Project one LangGraph/search snapshot into the stable phase-four schema."""

    proof = state.get("proof_state", {})
    if not isinstance(proof, Mapping):
        proof = {}
    verification = state.get("verification", proof.get("verification_report", {}))
    if not isinstance(verification, Mapping):
        verification = {}
    retrieval = state.get("retrieval", {})
    if not isinstance(retrieval, Mapping):
        retrieval = {}
    graph = retrieval.get("graph", {}) if isinstance(retrieval.get("graph"), Mapping) else {}
    classification = classify_verifier_failure(
        verification,
        static_report=state.get("constraint_report") if isinstance(state.get("constraint_report"), Mapping) else proof.get("static_report"),
        obligation_status=proof.get("obligation_status") if isinstance(proof.get("obligation_status"), Mapping) else {},
        feedback=[row for row in state.get("feedback", []) if isinstance(row, Mapping)],
    )
    usage = state.get("model_usage_summary", {})
    if not isinstance(usage, Mapping):
        usage = {}
    if not usage:
        rows = [row for row in state.get("model_usage", []) if isinstance(row, Mapping)]
        usage = {
            "prompt_tokens": sum(int(row.get("prompt_tokens") or 0) for row in rows),
            "completion_tokens": sum(int(row.get("completion_tokens") or 0) for row in rows),
            "total_tokens": sum(int(row.get("total_tokens") or 0) for row in rows),
        }
    candidate_id = proof.get("node_id") or state.get("candidate_id")
    source = str(state.get("model_spthy", proof.get("source", "")))
    projected = {
        "schema_version": SEARCH_SCHEMA_VERSION,
        "workflow_id": state.get("workflow_id"),
        "candidate_id": candidate_id,
        "parent_candidate_id": proof.get("parent_id") or state.get("parent_candidate_id"),
        "source_sha256": text_sha256(source) if source else proof.get("source_sha256"),
        "requirement_ir": state.get("requirement_analysis") or state.get("confirmed_ir") or {},
        "protocol_state_machine": state.get("protocol_dsl") or state.get("protocol_state_machine") or {},
        "obligation_graph": state.get("required_obligations") or state.get("obligation_graph") or {},
        "obligation_graph_hash": state.get("graph_hash") or state.get("obligation_graph_hash"),
        "obligation_status": proof.get("obligation_status", {}),
        **checker_identity(verification),
        "proof_state": dict(proof),
        "failure_codes": classification["failure_codes"],
        "constraints": classification["constraints"],
        "diagnostics": classification["diagnostics"],
        "retrieved_evidence": retrieval.get("hits", []),
        "graphrag_paths": graph.get("selected_paths", []),
        "retrieval_sha256": canonical_sha256(retrieval),
        "applied_patch": state.get("applied_patch") or {},
        "patch_signature": state.get("patch_signature"),
        "rejected_patch_signatures": state.get("failed_patch_signatures", []),
        "search_depth": int(proof.get("depth", state.get("round_index", 0)) or 0),
        "model_calls": int(state.get("model_calls", 0) or 0),
        "tamarin_calls": int(state.get("tamarin_calls", state.get("verification_cache", {}).get("full_calls", 0)) or 0),
        "token_cost": dict(usage),
        "elapsed_seconds": round(float(elapsed_seconds or state.get("elapsed_seconds", 0) or 0), 6),
        "started_at": started_at or state.get("started_at"),
        "updated_at": _utc_now(),
    }
    projected["state_sha256"] = canonical_sha256(projected)
    return projected


def strict_acceptance_report(state: Mapping[str, Any]) -> dict[str, Any]:
    """Evaluate the non-bypassable phase-four acceptance conditions."""

    verification = state.get("verification", {})
    if not isinstance(verification, Mapping):
        verification = {}
    proof = state.get("proof_state", {})
    if not isinstance(proof, Mapping):
        proof = {}
    status = proof.get("obligation_status", {})
    if not isinstance(status, Mapping):
        status = {}
    stages = {str(row.get("name")): row for row in _stage_rows(verification)}
    static = state.get("constraint_report", {})
    if not isinstance(static, Mapping):
        static = {}
    required = [str(row.get("id")) for row in state.get("required_obligations", []) if isinstance(row, Mapping) and row.get("id")]
    closure_complete = bool(required) and all(
        isinstance(status.get(item), Mapping) and status[item].get("status") == "closed"
        for item in required
    )
    honest = stages.get("executability", stages.get("reachability", {}))
    properties = stages.get("property_verification", {})
    syntax = stages.get("syntax_wellformed", stages.get("syntax", {}))
    model_records = [row for row in state.get("model_call_records", []) if isinstance(row, Mapping) and row.get("provider_called") is not False]
    model_chain = (
        bool(state.get("model_call_evidence_root_sha256"))
        and all(row.get("evidence_chain_sha256") for row in model_records)
        if model_records
        else int(state.get("model_calls", 0) or 0) == 0
    )
    hash_chain = bool(model_chain and state.get("certificate_evidence_chain_sha256"))
    source = str(state.get("model_spthy", ""))
    attempt = state.get("attempt", {})
    if not isinstance(attempt, Mapping):
        attempt = {}
    artifact_bindings = state.get("artifact_bindings", {})
    if not isinstance(artifact_bindings, Mapping):
        artifact_bindings = {}
    checks = {
        "syntax_passed": syntax.get("outcome") == "passed",
        "wellformedness_passed": bool(static.get("passed")) and syntax.get("outcome") == "passed",
        "honest_trace_passed": honest.get("outcome") == "passed",
        "message_coverage_or_simulation_passed": isinstance(status.get("O_cov"), Mapping) and status["O_cov"].get("status") == "closed" and isinstance(status.get("O_sim"), Mapping) and status["O_sim"].get("status") == "closed",
        "security_properties_passed": properties.get("outcome") == "passed" and isinstance(status.get("O_pres_snd"), Mapping) and status["O_pres_snd"].get("status") == "closed",
        "obligation_closure_complete": closure_complete,
        "real_tamarin_success": verification.get("return_code") == 0 and bool((verification.get("checker") or {}).get("version")),
        "tamarin_version_recorded": bool(verification.get("tamarin_version") or (verification.get("checker") or {}).get("version")),
        "certificate_source_bound": bool(source) and artifact_bindings.get("model_sha256") == text_sha256(source) and attempt.get("artifacts", {}).get("model_sha256") == text_sha256(source),
        "complete_hash_chain": hash_chain,
    }
    return {
        "schema_version": "sylph-tr.strict-acceptance/1.0",
        "passed": all(checks.values()),
        "checks": checks,
        "required_obligations": required,
        "report_sha256": canonical_sha256(checks),
    }


__all__ = [
    "FAILURE_TAXONOMY",
    "FAILURE_TAXONOMY_VERSION",
    "TAMARIN_FAILURE_TYPES",
    "SEARCH_SCHEMA_VERSION",
    "build_search_state",
    "checker_identity",
    "classify_verifier_failure",
    "strict_acceptance_report",
    "verifier_failure_model_context",
]
