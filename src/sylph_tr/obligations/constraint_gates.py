"""Layered, non-bypassable constraint-gate reports for candidate acceptance."""

from __future__ import annotations

import re
from typing import Any, Mapping, Sequence

from sylph_tr.constraints import make_verifier_constraint, normalize_verifier_constraints
from sylph_tr.generation import (
    classify_verifier_failure,
    protocol_generation_schema,
    validate_json_schema,
    verifier_failure_model_context,
)
from sylph_tr.hashing import canonical_sha256, text_sha256


GATE_ORDER = (
    "gate_1_json_schema",
    "gate_2_dsl_types_references",
    "gate_3_origin_scope_knowledge",
    "gate_4_lifecycle_action_arity",
    "gate_5_deterministic_compilation",
    "gate_6_tamarin_syntax_wellformedness",
    "gate_7_security_liveness_properties",
    "gate_8_obligation_evidence_provenance",
)


def _candidate_hash(candidate: Mapping[str, Any]) -> str:
    source = candidate.get("model_spthy")
    if isinstance(source, str) and source:
        return text_sha256(source)
    return canonical_sha256(candidate)


def _gate(
    gate_id: str,
    *,
    candidate_hash: str,
    constraints_checked: Sequence[str],
    violations: Sequence[Mapping[str, Any]],
    evidence: Sequence[object],
) -> dict[str, Any]:
    default_obligation = {
        GATE_ORDER[0]: "O_anchor",
        GATE_ORDER[1]: "O_sim",
        GATE_ORDER[2]: "O_sim",
        GATE_ORDER[3]: "O_sim",
        GATE_ORDER[4]: "O_proof",
        GATE_ORDER[5]: "O_proof",
        GATE_ORDER[6]: "O_pres_snd",
        GATE_ORDER[7]: "C_bind",
    }[gate_id]
    bound_violations = [
        {
            **dict(row),
            "obligation_id": row.get("obligation_id") or default_obligation,
            "related_obligations": list(row.get("related_obligations") or [default_obligation]),
        }
        for row in violations
    ]
    normalized = normalize_verifier_constraints(
        bound_violations, source=gate_id, phase=gate_id
    )
    return {
        "schema_version": "sylph-tr.constraint-gate/1.0",
        "gate_id": gate_id,
        "passed": not normalized,
        "constraints_checked": list(constraints_checked),
        "violations": normalized,
        "evidence": list(evidence),
        "candidate_hash": candidate_hash,
    }


def _failure(
    code: str,
    message: str,
    *,
    gate_id: str,
    target: str | None = None,
    expected: Any = None,
    actual: Any = None,
    obligations: Sequence[str] = (),
) -> dict[str, Any]:
    return make_verifier_constraint(
        code,
        message,
        source=gate_id,
        phase=gate_id,
        target=target,
        expected=expected,
        actual=actual,
        related_obligations=obligations,
    )


def _code(row: Mapping[str, Any]) -> str:
    return str(row.get("constraint_id") or row.get("code") or "constraint.invalid")


def _belongs_to_gate(code: str, gate: int) -> bool:
    lowered = code.lower()
    gate3 = (
        "knowledge", "variable", "scope", "origin", "receive.",
        "key.owner", "key_ownership", "unknown_term", "derivation",
    )
    gate4 = (
        "state", "lifecycle", "action", "arity", "honest_trace",
        "transition", "event_order", "witness",
    )
    if gate == 3:
        return any(token in lowered for token in gate3)
    if gate == 4:
        return any(token in lowered for token in gate4)
    return not _belongs_to_gate(code, 3) and not _belongs_to_gate(code, 4)


def build_static_constraint_gates(
    candidate: Mapping[str, Any],
    static_report: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Build Gates 1-5 from backend-owned static and compile reports."""

    digest = _candidate_hash(candidate)
    protocol_dsl = candidate.get("protocol_dsl")
    typed = isinstance(protocol_dsl, Mapping) and bool(protocol_dsl)
    if typed:
        schema_report = validate_json_schema(
            {
                "protocol_intent": candidate.get("protocol_intent"),
                "protocol_dsl": protocol_dsl,
            },
            protocol_generation_schema(),
        )
        gate1_violations = schema_report["violations"]
        gate1_evidence = [{"kind": "local_json_schema", "report_sha256": canonical_sha256(schema_report)}]
    else:
        validations = [
            candidate.get("requirement_validation"), candidate.get("ir_validation"),
            candidate.get("tamarin_plan_validation"),
        ]
        gate1_violations = []
        for name, validation in zip(("requirement", "protocol_ir", "tamarin_plan"), validations):
            if isinstance(validation, Mapping) and validation.get("passed") is False:
                rows = [row for row in validation.get("violations", []) if isinstance(row, Mapping)]
                gate1_violations.extend(rows or [_failure(
                    f"gate1.{name}.schema", f"{name} schema validation failed",
                    gate_id=GATE_ORDER[0], target=name,
                )])
        gate1_evidence = [{"kind": "legacy_structured_validations", "report_sha256": canonical_sha256(validations)}]

    dsl_report = candidate.get("dsl_validation")
    dsl_report = dsl_report if isinstance(dsl_report, Mapping) else static_report.get("dsl_validation", {})
    dsl_rows = [
        row for row in dsl_report.get("violations", []) if isinstance(row, Mapping)
    ] if isinstance(dsl_report, Mapping) else []
    if not typed:
        dsl_rows = [
            row for row in static_report.get("violations", [])
            if isinstance(row, Mapping)
            and not _code(row).startswith(("source.", "codegen.", "dsl.compile"))
        ]
    gate2_rows = [row for row in dsl_rows if _belongs_to_gate(_code(row), 2)]
    gate3_rows = [row for row in dsl_rows if _belongs_to_gate(_code(row), 3)]
    gate4_rows = [row for row in dsl_rows if _belongs_to_gate(_code(row), 4)]

    origin = static_report.get("variable_origin_analysis", {})
    if isinstance(origin, Mapping) and origin.get("passed") is False and not gate3_rows:
        gate3_rows.append(_failure(
            "gate3.origin.analysis_failed", "variable origin, scope, or knowledge-flow analysis failed",
            gate_id=GATE_ORDER[2], obligations=("O_sim",),
        ))
    lifecycle = static_report.get("state_lifecycle", {})
    if isinstance(lifecycle, Mapping) and lifecycle.get("passed") is False and not gate4_rows:
        gate4_rows.append(_failure(
            "gate4.lifecycle.analysis_failed", "state lifecycle analysis failed",
            gate_id=GATE_ORDER[3], obligations=("O_sim",),
        ))

    compile_rows = [
        row for row in static_report.get("violations", [])
        if isinstance(row, Mapping)
        and _code(row).startswith(("source.", "codegen.", "dsl.compile", "dsl.source_binding"))
    ]
    compiler = candidate.get("compiler_report")
    compiler = compiler if isinstance(compiler, Mapping) else static_report.get("compiler_report", {})
    if typed and (not isinstance(compiler, Mapping) or compiler.get("passed") is not True):
        compile_rows.append(_failure(
            "gate5.compiler.not_passed", "deterministic DSL-to-Tamarin compilation did not pass",
            gate_id=GATE_ORDER[4], target="compiler_report", expected=True,
            actual=compiler.get("passed") if isinstance(compiler, Mapping) else None,
            obligations=("O_proof",),
        ))

    evidence_base = {"static_report_sha256": canonical_sha256(static_report)}
    return [
        _gate(GATE_ORDER[0], candidate_hash=digest, constraints_checked=("json_parse", "required_fields", "enum_values", "identifier_patterns", "additional_properties"), violations=gate1_violations, evidence=gate1_evidence),
        _gate(GATE_ORDER[1], candidate_hash=digest, constraints_checked=("term_kinds", "term_types", "declared_references", "property_kinds"), violations=gate2_rows, evidence=[{"kind": "dsl_validation", **evidence_base}]),
        _gate(GATE_ORDER[2], candidate_hash=digest, constraints_checked=("variable_origin", "variable_scope", "knowledge_constructability", "key_ownership"), violations=gate3_rows, evidence=[{"kind": "origin_and_knowledge_analysis", "report_sha256": canonical_sha256(origin)}]),
        _gate(GATE_ORDER[3], candidate_hash=digest, constraints_checked=("state_producer_consumer", "linear_state_lifecycle", "action_arity", "event_binding"), violations=gate4_rows, evidence=[{"kind": "lifecycle_and_action_analysis", "report_sha256": canonical_sha256({"lifecycle": lifecycle, "dsl": dsl_report})}]),
        _gate(GATE_ORDER[4], candidate_hash=digest, constraints_checked=("deterministic_compile", "source_reproduction", "compiler_hash_binding"), violations=compile_rows, evidence=[{"kind": "compiler_report", "report_sha256": canonical_sha256(compiler if isinstance(compiler, Mapping) else {})}]),
    ]


def _stage_map(verification: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    stages: dict[str, Mapping[str, Any]] = {}
    for result in verification.get("results", []):
        if not isinstance(result, Mapping):
            continue
        for stage in result.get("stages", []):
            if isinstance(stage, Mapping) and isinstance(stage.get("name"), str):
                stages[str(stage["name"])] = stage
    return stages


def append_tamarin_constraint_gates(
    gates: Sequence[Mapping[str, Any]],
    candidate: Mapping[str, Any],
    verification: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Append Gates 6-7 from a trusted Tamarin report."""

    digest = _candidate_hash(candidate)
    stages = _stage_map(verification)
    syntax = stages.get("syntax_wellformed", stages.get("syntax", {}))
    executable = stages.get("executability", stages.get("reachability", {}))
    properties = stages.get("property_verification", {})
    normalized_failure = classify_verifier_failure(verification)
    failure_context = verifier_failure_model_context(normalized_failure)
    constraint_by_type = {
        str(constraint.get("actual")): constraint
        for constraint in normalized_failure.get("constraints", [])
        if isinstance(constraint, Mapping)
    }
    gate7_types = {"LEMMA_FALSIFIED", "LEMMA_TIMEOUT"}
    syntax_rows = []
    if syntax.get("outcome") != "passed":
        syntax_rows.append(_failure(
            "gate6.tamarin.syntax_wellformedness", "Tamarin syntax and wellformedness must pass",
            gate_id=GATE_ORDER[5], expected="passed", actual=syntax.get("outcome"),
            obligations=("O_proof",),
        ))
    syntax_rows.extend(
        dict(constraint_by_type[failure_type])
        for failure_type in failure_context["failure_types"]
        if failure_type not in gate7_types and failure_type in constraint_by_type
    )
    property_rows = []
    if verification.get("return_code") != 0:
        property_rows.append(_failure(
            "gate7.tamarin.nonzero", "Tamarin must complete successfully before properties can pass",
            gate_id=GATE_ORDER[6], expected=0, actual=verification.get("return_code"),
            obligations=("O_proof",),
        ))
    if executable.get("outcome") != "passed":
        property_rows.append(_failure(
            "gate7.tamarin.executability", "honest-trace executability must be verified",
            gate_id=GATE_ORDER[6], expected="passed", actual=executable.get("outcome"),
            obligations=("O_live_theta",),
        ))
    if properties.get("outcome") != "passed":
        property_rows.append(_failure(
            "gate7.tamarin.properties", "all required safety and liveness properties must be verified",
            gate_id=GATE_ORDER[6], expected="passed", actual=properties.get("outcome"),
            obligations=("O_pres_snd",),
        ))
    property_rows.extend(
        dict(constraint_by_type[failure_type])
        for failure_type in failure_context["failure_types"]
        if failure_type in gate7_types and failure_type in constraint_by_type
    )
    evidence = {
        "kind": "tamarin_verification",
        "report_sha256": canonical_sha256(verification),
        "return_code": verification.get("return_code"),
        "checker": verification.get("checker"),
    }
    return [
        *[dict(row) for row in gates],
        _gate(GATE_ORDER[5], candidate_hash=digest, constraints_checked=("tamarin_syntax", "tamarin_wellformedness", "action_fact_consistency", *[f"tamarin_failure.{item.lower()}" for item in failure_context["failure_types"] if item not in gate7_types]), violations=syntax_rows, evidence=[evidence, failure_context, dict(syntax)]),
        _gate(GATE_ORDER[6], candidate_hash=digest, constraints_checked=("honest_trace_executability", "safety_lemmas", "liveness_lemmas", "required_property_outcomes", *[f"tamarin_failure.{item.lower()}" for item in failure_context["failure_types"] if item in gate7_types]), violations=property_rows, evidence=[evidence, failure_context, dict(executable), dict(properties)]),
    ]


def append_evidence_constraint_gate(
    gates: Sequence[Mapping[str, Any]],
    candidate: Mapping[str, Any],
    *,
    service_accepted: bool,
    strict_acceptance: Mapping[str, Any],
    artifact_bindings: Mapping[str, Any],
    certificate_evidence_chain: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Append Gate 8 and bind acceptance to obligation/provenance evidence."""

    checks = strict_acceptance.get("checks", {})
    checks = checks if isinstance(checks, Mapping) else {}
    required_checks = (
        "obligation_closure_complete", "certificate_source_bound",
        "complete_hash_chain", "real_tamarin_success", "tamarin_version_recorded",
    )
    rows = []
    if not service_accepted:
        rows.append(_failure(
            "gate8.obligation.closure", "obligation service did not certify the required closure",
            gate_id=GATE_ORDER[7], expected=True, actual=False, obligations=("C_sys",),
        ))
    for name in required_checks:
        if checks.get(name) is not True:
            rows.append(_failure(
                f"gate8.{name}", f"required evidence binding check failed: {name}",
                gate_id=GATE_ORDER[7], target=name, expected=True, actual=checks.get(name),
                obligations=("C_bind",) if "bound" in name or "chain" in name else ("C_sys",),
            ))
    repair_evidence: dict[str, Any] | None = None
    typed_patch = candidate.get("typed_patch")
    if isinstance(typed_patch, Mapping) and typed_patch.get("repair_decision_sha256"):
        decision = candidate.get("repair_decision")
        decision_hash = (
            canonical_sha256({
                "template_id": decision.get("template_id"),
                "target": decision.get("target"),
                "arguments": decision.get("arguments"),
            })
            if isinstance(decision, Mapping)
            else None
        )
        candidate_hash = _candidate_hash(candidate)
        raw_required_gates = typed_patch.get("required_revalidation_gates")
        required_gates = sorted({
            int(gate) for gate in typed_patch.get("required_revalidation_gates", [])
            if isinstance(gate, int) and 1 <= gate <= 8
        })
        gate_rows = {
            index + 1: row
            for index, gate_id in enumerate(GATE_ORDER[:7])
            for row in gates
            if isinstance(row, Mapping) and row.get("gate_id") == gate_id
        }
        incomplete = [
            gate for gate in required_gates
            if gate < 8 and (
                gate not in gate_rows
                or gate_rows[gate].get("passed") is not True
                or not gate_rows[gate].get("evidence")
            )
        ]
        if decision_hash != typed_patch.get("repair_decision_sha256"):
            rows.append(_failure(
                "gate8.repair.decision_hash", "repair decision hash binding failed",
                gate_id=GATE_ORDER[7], expected=typed_patch.get("repair_decision_sha256"),
                actual=decision_hash, obligations=("C_bind",),
            ))
        if (
            not isinstance(raw_required_gates, list)
            or raw_required_gates != required_gates
            or not {5, 6, 7, 8}.issubset(required_gates)
        ):
            rows.append(_failure(
                "gate8.repair.revalidation_plan", "repair rerun plan is missing or malformed",
                gate_id=GATE_ORDER[7], expected="sorted gate list containing 5, 6, 7, and 8",
                actual=raw_required_gates, obligations=("C_bind", "C_sys"),
            ))
        if candidate_hash != typed_patch.get("candidate_hash") or candidate_hash != typed_patch.get("compiled_child_source_sha256"):
            rows.append(_failure(
                "gate8.repair.candidate_hash", "repaired source does not match its compiled candidate hash",
                gate_id=GATE_ORDER[7], expected=candidate_hash,
                actual={
                    "candidate_hash": typed_patch.get("candidate_hash"),
                    "compiled_child_source_sha256": typed_patch.get("compiled_child_source_sha256"),
                },
                obligations=("C_bind",),
            ))
        if incomplete:
            rows.append(_failure(
                "gate8.repair.revalidation", "not all affected repair gates passed with evidence",
                gate_id=GATE_ORDER[7], expected=required_gates,
                actual=sorted(gate_rows), obligations=("C_bind", "C_sys"),
            ))
        compiler_checks = typed_patch.get("compiler_checks")
        if (
            not isinstance(compiler_checks, Mapping)
            or compiler_checks.get("template_registered") is not True
            or compiler_checks.get("target_exists") is not True
            or compiler_checks.get("dynamic_arguments_valid") is not True
            or compiler_checks.get("protected_semantics_passed") is not True
            or compiler_checks.get("introduced_origin_or_lifecycle_violation_count") != 0
        ):
            rows.append(_failure(
                "gate8.repair.compiler_checks", "repair compiler safety checks are missing or failed",
                gate_id=GATE_ORDER[7], expected=True, actual=compiler_checks,
                obligations=("C_bind",),
            ))
        expected_protected = {
            "protocol_ir_sha256": canonical_sha256(candidate.get("confirmed_ir", {})),
            "tamarin_plan_sha256": canonical_sha256(candidate.get("tamarin_plan", {})),
            "property_ast_sha256": (
                canonical_sha256(candidate.get("property_ast"))
                if isinstance(candidate.get("property_ast"), Mapping) and candidate.get("property_ast")
                else None
            ),
        }
        protected = typed_patch.get("protected_artifacts")
        if not isinstance(protected, Mapping) or dict(protected) != expected_protected:
            rows.append(_failure(
                "gate8.repair.protected_artifacts", "repair is not bound to the final protected artifacts",
                gate_id=GATE_ORDER[7], expected=expected_protected,
                actual=dict(protected) if isinstance(protected, Mapping) else protected,
                obligations=("C_bind",),
            ))
        repair_evidence = {
            "kind": "repair_revalidation",
            "decision_sha256": decision_hash,
            "candidate_hash": candidate_hash,
            "required_gates": required_gates,
            "completed_gate_ids": sorted(gate_rows),
            "protected_artifacts": dict(protected) if isinstance(protected, Mapping) else protected,
        }
    return [
        *[dict(row) for row in gates],
        _gate(
            GATE_ORDER[7], candidate_hash=_candidate_hash(candidate),
            constraints_checked=("obligation_closure", "artifact_source_binding", "model_call_provenance", "verification_report_binding", "certificate_hash_chain"),
            violations=rows,
            evidence=[
                {"kind": "strict_acceptance", "report_sha256": canonical_sha256(strict_acceptance), "checks": dict(checks)},
                {"kind": "artifact_bindings", "report_sha256": canonical_sha256(artifact_bindings)},
                {"kind": "certificate_evidence_chain", "report_sha256": canonical_sha256(certificate_evidence_chain)},
                *([repair_evidence] if repair_evidence is not None else []),
            ],
        ),
    ]


def layered_constraint_summary(gates: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Fail closed unless all eight ordered hard gates are present and pass."""

    by_id = {str(row.get("gate_id")): row for row in gates if isinstance(row, Mapping)}
    missing = [gate_id for gate_id in GATE_ORDER if gate_id not in by_id]
    failed = [gate_id for gate_id in GATE_ORDER if gate_id in by_id and by_id[gate_id].get("passed") is not True]
    malformed = [
        gate_id for gate_id in GATE_ORDER
        if gate_id in by_id and (
            not isinstance(by_id[gate_id].get("constraints_checked"), list)
            or not by_id[gate_id].get("constraints_checked")
            or not isinstance(by_id[gate_id].get("violations"), list)
            or not isinstance(by_id[gate_id].get("evidence"), list)
            or not by_id[gate_id].get("evidence")
            or not isinstance(by_id[gate_id].get("candidate_hash"), str)
            or re.fullmatch(r"[0-9a-f]{64}", str(by_id[gate_id].get("candidate_hash"))) is None
            or by_id[gate_id].get("passed") != (not by_id[gate_id].get("violations"))
        )
    ]
    candidate_hashes = {
        str(row.get("candidate_hash")) for row in by_id.values() if row.get("candidate_hash")
    }
    hash_consistent = len(candidate_hashes) == 1
    return {
        "schema_version": "sylph-tr.layered-constraint-gates/1.0",
        "passed": not missing and not failed and not malformed and hash_consistent,
        "all_hard_constraints_passed": not missing and not failed and not malformed,
        "all_required_validation_obligations_passed": not missing and not failed and not malformed,
        "candidate_hash_consistent": hash_consistent,
        "candidate_hash": next(iter(candidate_hashes), None) if hash_consistent else None,
        "gate_order": list(GATE_ORDER),
        "missing_gates": missing,
        "failed_gates": failed,
        "malformed_gates": malformed,
        "gates": [dict(by_id[gate_id]) for gate_id in GATE_ORDER if gate_id in by_id],
        "report_sha256": canonical_sha256([by_id.get(gate_id) for gate_id in GATE_ORDER]),
    }


__all__ = [
    "GATE_ORDER",
    "append_evidence_constraint_gate",
    "append_tamarin_constraint_gates",
    "build_static_constraint_gates",
    "layered_constraint_summary",
]
