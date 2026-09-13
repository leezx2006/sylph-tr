"""Existing staged and verifier-guided generation strategies.

Functions operate on the single host runtime supplied by the facade; this
module owns no executor, locks, task dictionaries, or trust roots. Dependencies
are explicit immutable host ports. No runtime import of the HTTP facade.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import time
from typing import Any, Mapping, Sequence
from sylph_tr.generation import DEFAULT_OBLIGATIONS, SearchBudget


@dataclass(frozen=True)
class Dependencies:
    """Host callbacks, type identities and policy values used by this service."""
    ConstrainedRepairDecisionEngine: Any
    DEFAULT_OBLIGATIONS: Any
    DeepSeekIntegrationError: Any
    VerifierGuidedTestTimeSearch: Any
    WEB_TAMARIN_EXTRA_ARGS: Any
    _canonical_hash: Any
    _sha256_text: Any
    _static_feedback: Any
    _tamarin_feedback_from_report: Any
    apply_typed_patch: Any
    build_repair_diagnosis: Any
    build_search_state: Any
    build_vost_proof_state: Any
    candidate_score: Any
    classify_verifier_failure: Any
    derive_tamarin_plan: Any
    generation_constraint_report: Any
    obligation_status_from_report: Any
    patch_signature: Any
    repair_decision_system_prompt: Any
    source_sha256: Any
    tamarin_plan_source_report: Any
    validate_codegen_units: Any
    validate_tamarin_plan: Any
    validate_typed_patch: Any
    verifier_cache_fingerprint: Any
    verifier_failure_model_context: Any


def _two_stage_deepseek_result(
    self,
    *,
    input_packet: Mapping[str, Any],
    retrieval_context: Mapping[str, Any],
    model: str,
    temperature: float,
    max_tokens: int,
    timeout_seconds: int,
    extra_instruction: str,
    existing_ir: Any = None,
    previous_model: str | None = None,
    enforce_source_gate: bool,
    _ports: Dependencies,
) -> dict[str, Any]:
    protocol_ir, ir_validation, ir_calls = self._validated_protocol_ir(
        input_packet=input_packet,
        retrieval_context=retrieval_context,
        model=model,
        temperature=temperature,
        max_tokens=max_tokens,
        timeout_seconds=timeout_seconds,
        extra_instruction=extra_instruction,
        existing_ir=existing_ir,
    )
    tamarin_plan = _ports.derive_tamarin_plan(protocol_ir)
    plan_validation = _ports.validate_tamarin_plan(tamarin_plan, protocol_ir)
    if not plan_validation["passed"]:
        raise _ports.DeepSeekIntegrationError(
            "Backend-derived TamarinPlan failed deterministic validation: "
            + ", ".join(
                str(item.get("code"))
                for item in plan_validation["violations"][:8]
            ),
            debug={"tamarin_plan_validation": plan_validation},
        )
    constraint_feedback: Sequence[Mapping[str, Any]] = ()
    code_calls = 0
    latest_model = previous_model
    latest_units: list[dict[str, Any]] = []
    latest_property_ast: dict[str, Any] | None = None
    latest_codegen_validation: dict[str, Any] | None = None
    latest_payload: dict[str, Any] | None = None
    latest_gate: dict[str, Any] | None = None
    attempts = 3 if enforce_source_gate else 1
    for _attempt in range(attempts):
        code_calls += 1
        response = self._call_generation_chat(
            messages=self._tamarin_prompt_messages(
                input_packet=input_packet,
                protocol_ir=protocol_ir,
                ir_validation=ir_validation,
                retrieval_context=retrieval_context,
                extra_instruction=extra_instruction,
                tamarin_plan=tamarin_plan,
                tamarin_plan_validation=plan_validation,
                previous_model=latest_model,
                previous_codegen_units=latest_units,
                previous_property_ast=latest_property_ast,
                constraint_feedback=constraint_feedback,
            ),
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
        )
        parsed = self._extract_deepseek_result(response)
        rendered, latest_units, latest_codegen_validation = (
            self._deterministic_codegen_candidate(
                parsed,
                protocol_ir=protocol_ir,
                tamarin_plan=tamarin_plan,
            )
        )
        latest_property_ast = latest_codegen_validation.get("property_ast")
        if rendered is None:
            constraint_feedback = latest_codegen_validation["violations"]
            continue
        parsed = dict(parsed)
        parsed["model_spthy"] = rendered
        parsed["codegen_units"] = latest_units
        parsed["codegen_validation"] = latest_codegen_validation
        parsed["property_ast"] = latest_property_ast
        parsed["property_ast_validation"] = latest_codegen_validation[
            "property_ast_validation"
        ]
        parsed["confirmed_ir"] = protocol_ir
        parsed["ir_validation"] = ir_validation
        latest_payload = self._parse_generation_agent_result(parsed)
        latest_model = latest_payload["model_spthy"]
        latest_gate = _ports.generation_constraint_report(
            source=latest_model,
            confirmed_ir=protocol_ir,
            input_packet=input_packet,
        )
        if latest_gate["passed"] or not enforce_source_gate:
            break
        constraint_feedback = latest_gate["violations"]

    if latest_payload is None or latest_gate is None:
        raise _ports.DeepSeekIntegrationError(
            "two-stage deterministic codegen produced no valid typed candidate",
            debug={
                "confirmed_ir": protocol_ir,
                "tamarin_plan": tamarin_plan,
                "codegen_validation": latest_codegen_validation,
            },
        )
    if enforce_source_gate and not latest_gate["passed"]:
        codes = ", ".join(
            str(item.get("code")) for item in latest_gate["violations"][:8]
        )
        raise _ports.DeepSeekIntegrationError(
            "Tamarin source failed the two-stage static constraint gate after three attempts"
            + (f": {codes}" if codes else ""),
            debug={
                "model_spthy": latest_model,
                "confirmed_ir": protocol_ir,
                "ir_validation": ir_validation,
                "tamarin_plan": tamarin_plan,
                "tamarin_plan_validation": plan_validation,
                "codegen_units": latest_units,
                "codegen_validation": latest_codegen_validation,
                "source_constraint_report": latest_gate,
            },
        )
    latest_payload.update(
        {
            "tamarin_plan": tamarin_plan,
            "tamarin_plan_validation": plan_validation,
            "codegen_units": latest_units,
            "codegen_validation": latest_codegen_validation,
            "property_ast": latest_property_ast,
            "property_ast_validation": latest_codegen_validation[
                "property_ast_validation"
            ],
        }
    )
    latest_payload["generation_pipeline"] = {
        "schema_version": "1.0",
        "mode": "two_stage",
        "stages": [
            {
                "name": "protocol_interpretation",
                "status": "validated",
                "model_calls": ir_calls,
                "protocol_ir_sha256": ir_validation["protocol_ir_sha256"],
                "input_packet_sha256": ir_validation["input_packet_sha256"],
            },
            {
                "name": "deterministic_planning",
                "status": "validated",
                "model_calls": 0,
                "tamarin_plan_sha256": plan_validation["tamarin_plan_sha256"],
            },
            {
                "name": "tamarin_codegen",
                "status": "constraint_passed" if latest_gate["passed"] else "generated",
                "model_calls": code_calls,
                "source_sha256": latest_gate["source_sha256"],
                "renderer": "typed-ast-deterministic-v1",
                "codegen_units_sha256": latest_codegen_validation[
                    "codegen_units_sha256"
                ],
            },
        ],
        "ir_reused": ir_calls == 0,
        "source_constraint_report": latest_gate,
        "tamarin_plan": tamarin_plan,
        "tamarin_plan_validation": plan_validation,
        "codegen_units": latest_units,
        "codegen_validation": latest_codegen_validation,
    }
    return latest_payload


def _structured_cot_deepseek_result(
    self,
    *,
    input_packet: Mapping[str, Any],
    retrieval_context: Mapping[str, Any],
    model: str,
    temperature: float,
    max_tokens: int,
    timeout_seconds: int,
    extra_instruction: str,
    required_obligations: Sequence[str] = DEFAULT_OBLIGATIONS,
    existing_analysis: Any = None,
    existing_ir: Any = None,
    existing_plan: Any = None,
    repair_diagnosis: Mapping[str, Any] | None = None,
    previous_model: str | None = None,
    enforce_source_gate: bool,
    _ports: Dependencies,
) -> dict[str, Any]:
    obligation_ids = list(dict.fromkeys(required_obligations)) or list(_ports.DEFAULT_OBLIGATIONS)
    analysis, analysis_validation, analysis_calls = self._validated_requirement_analysis(
        input_packet=input_packet,
        required_obligations=obligation_ids,
        model=model,
        temperature=temperature,
        max_tokens=max_tokens,
        timeout_seconds=timeout_seconds,
        extra_instruction=extra_instruction,
        existing_analysis=existing_analysis,
    )
    planned_context = self._planned_retrieval_context(
        requirement_analysis=analysis,
        base_context=retrieval_context,
    )
    protocol_ir, ir_validation, ir_calls = self._validated_protocol_ir(
        input_packet=input_packet,
        retrieval_context=planned_context,
        model=model,
        temperature=temperature,
        max_tokens=max_tokens,
        timeout_seconds=timeout_seconds,
        extra_instruction=extra_instruction,
        existing_ir=existing_ir,
    )
    tamarin_plan, plan_validation, plan_calls = self._validated_tamarin_plan(
        input_packet=input_packet,
        requirement_analysis=analysis,
        protocol_ir=protocol_ir,
        retrieval_context=planned_context,
        required_obligations=obligation_ids,
        model=model,
        temperature=temperature,
        max_tokens=max_tokens,
        timeout_seconds=timeout_seconds,
        extra_instruction=extra_instruction,
        existing_plan=existing_plan,
    )

    constraint_feedback: Sequence[Mapping[str, Any]] = ()
    code_calls = 0
    latest_model = previous_model
    latest_units: list[dict[str, Any]] = []
    latest_property_ast: dict[str, Any] | None = None
    latest_codegen_validation: dict[str, Any] | None = None
    latest_payload: dict[str, Any] | None = None
    latest_gate: dict[str, Any] | None = None
    attempts = 3 if enforce_source_gate else 1
    for _attempt in range(attempts):
        code_calls += 1
        response = self._call_generation_chat(
            messages=self._tamarin_prompt_messages(
                input_packet=input_packet,
                protocol_ir=protocol_ir,
                ir_validation=ir_validation,
                retrieval_context=planned_context,
                extra_instruction=extra_instruction,
                requirement_analysis=analysis,
                tamarin_plan=tamarin_plan,
                tamarin_plan_validation=plan_validation,
                repair_diagnosis=repair_diagnosis,
                previous_model=latest_model,
                previous_codegen_units=latest_units,
                previous_property_ast=latest_property_ast,
                constraint_feedback=constraint_feedback,
            ),
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
        )
        parsed = self._extract_deepseek_result(response)
        rendered, latest_units, latest_codegen_validation = (
            self._deterministic_codegen_candidate(
                parsed,
                protocol_ir=protocol_ir,
                tamarin_plan=tamarin_plan,
            )
        )
        latest_property_ast = latest_codegen_validation.get("property_ast")
        if rendered is None:
            constraint_feedback = latest_codegen_validation["violations"]
            continue
        parsed = dict(parsed)
        parsed["model_spthy"] = rendered
        parsed["codegen_units"] = latest_units
        parsed["codegen_validation"] = latest_codegen_validation
        parsed["property_ast"] = latest_property_ast
        parsed["property_ast_validation"] = latest_codegen_validation[
            "property_ast_validation"
        ]
        parsed["confirmed_ir"] = protocol_ir
        parsed["ir_validation"] = ir_validation
        latest_payload = self._parse_generation_agent_result(parsed)
        latest_model = latest_payload["model_spthy"]
        ir_gate = _ports.generation_constraint_report(
            source=latest_model,
            confirmed_ir=protocol_ir,
            input_packet=input_packet,
        )
        plan_gate = _ports.tamarin_plan_source_report(latest_model, tamarin_plan)
        latest_gate = {
            "schema_version": "1.0",
            "passed": bool(ir_gate["passed"] and plan_gate["passed"]),
            "violations": [*ir_gate["violations"], *plan_gate["violations"]],
            "source_sha256": ir_gate["source_sha256"],
            "protocol_ir_report": ir_gate,
            "tamarin_plan_report": plan_gate,
        }
        if latest_gate["passed"] or not enforce_source_gate:
            break
        constraint_feedback = latest_gate["violations"]

    if latest_payload is None or latest_gate is None:
        raise _ports.DeepSeekIntegrationError(
            "structured CoT deterministic codegen produced no valid typed candidate",
            debug={
                "requirement_analysis": analysis,
                "confirmed_ir": protocol_ir,
                "tamarin_plan": tamarin_plan,
                "codegen_validation": latest_codegen_validation,
            },
        )
    if enforce_source_gate and not latest_gate["passed"]:
        raise _ports.DeepSeekIntegrationError(
            "Tamarin source failed the structured CoT constraint gates after three attempts: "
            + ", ".join(str(item.get("code")) for item in latest_gate["violations"][:8]),
            debug={
                "model_spthy": latest_model,
                "requirement_analysis": analysis,
                "requirement_validation": analysis_validation,
                "confirmed_ir": protocol_ir,
                "ir_validation": ir_validation,
                "tamarin_plan": tamarin_plan,
                "tamarin_plan_validation": plan_validation,
                "codegen_units": latest_units,
                "codegen_validation": latest_codegen_validation,
                "source_constraint_report": latest_gate,
            },
        )
    latest_payload.update(
        {
            "requirement_analysis": analysis,
            "requirement_validation": analysis_validation,
            "retrieval_plan": list(analysis.get("retrieval_plan", [])),
            "confirmed_ir": protocol_ir,
            "ir_validation": ir_validation,
            "tamarin_plan": tamarin_plan,
            "tamarin_plan_validation": plan_validation,
            "codegen_units": latest_units,
            "codegen_validation": latest_codegen_validation,
            "property_ast": latest_property_ast,
            "property_ast_validation": latest_codegen_validation[
                "property_ast_validation"
            ],
            "repair_diagnosis": dict(repair_diagnosis or {}),
        }
    )
    latest_payload["generation_pipeline"] = {
        "schema_version": "1.0",
        "mode": "structured_cot",
        "reasoning_policy": "inspectable structured artifacts; no private free-form chain-of-thought persisted",
        "stages": [
            {
                "name": "requirement_analysis",
                "status": "validated",
                "model_calls": analysis_calls,
                "requirement_analysis_sha256": analysis_validation["requirement_analysis_sha256"],
            },
            {
                "name": "planned_retrieval",
                "status": "completed",
                "model_calls": 0,
                "query_count": len(planned_context.get("planned_queries", [])),
                "hit_count": len(planned_context.get("hits", [])),
                "corpus_hash": planned_context.get("corpus_hash"),
            },
            {
                "name": "protocol_interpretation",
                "status": "validated",
                "model_calls": ir_calls,
                "protocol_ir_sha256": ir_validation["protocol_ir_sha256"],
            },
            {
                "name": "tamarin_planning",
                "status": "validated",
                "model_calls": plan_calls,
                "tamarin_plan_sha256": plan_validation["tamarin_plan_sha256"],
            },
            {
                "name": "tamarin_codegen",
                "status": "constraint_passed" if latest_gate["passed"] else "generated",
                "model_calls": code_calls,
                "source_sha256": latest_gate["source_sha256"],
                "renderer": "typed-ast-deterministic-v1",
                "codegen_units_sha256": latest_codegen_validation[
                    "codegen_units_sha256"
                ],
            },
        ],
        "artifacts_reused": {
            "requirement_analysis": analysis_calls == 0,
            "protocol_ir": ir_calls == 0,
            "tamarin_plan": plan_calls == 0,
        },
        "source_constraint_report": latest_gate,
        "planned_retrieval": {
            **{
                key: value
                for key, value in planned_context.items()
                if key != "hits"
            },
            "hits": [
                {
                    key: value
                    for key, value in hit.items()
                    if key != "text"
                }
                for hit in planned_context.get("hits", [])
                if isinstance(hit, Mapping)
            ],
        },
    }
    return latest_payload


def _vost_cot_deepseek_result(
    self,
    *,
    input_packet: Mapping[str, Any],
    retrieval_context: Mapping[str, Any],
    model: str,
    temperature: float,
    max_tokens: int,
    timeout_seconds: int,
    extra_instruction: str,
    required_obligations: Sequence[str] = DEFAULT_OBLIGATIONS,
    existing_analysis: Any = None,
    existing_ir: Any = None,
    existing_plan: Any = None,
    repair_diagnosis: Mapping[str, Any] | None = None,
    previous_model: str | None = None,
    parent_codegen_units: Sequence[Mapping[str, Any]] = (),
    property_ast: Mapping[str, Any] | None = None,
    machine_diagnostics: Mapping[str, Any] | None = None,
    proof_state: Mapping[str, Any] | None = None,
    failed_patch_signatures: Sequence[str] = (),
    candidate_count: int = 3,
    enforce_source_gate: bool,
    _ports: Dependencies,
) -> dict[str, Any]:
    """Generate a verifier-rankable beam of hash-bound candidate transitions."""

    beam_width = max(1, min(4, int(candidate_count)))
    obligation_ids = list(dict.fromkeys(required_obligations)) or list(_ports.DEFAULT_OBLIGATIONS)
    analysis, analysis_validation, analysis_calls = self._validated_requirement_analysis(
        input_packet=input_packet,
        required_obligations=obligation_ids,
        model=model,
        temperature=temperature,
        max_tokens=max_tokens,
        timeout_seconds=timeout_seconds,
        extra_instruction=extra_instruction,
        existing_analysis=existing_analysis,
    )
    planned_context = self._planned_retrieval_context(
        requirement_analysis=analysis,
        base_context=retrieval_context,
    )
    protocol_ir, ir_validation, ir_calls = self._validated_protocol_ir(
        input_packet=input_packet,
        retrieval_context=planned_context,
        model=model,
        temperature=temperature,
        max_tokens=max_tokens,
        timeout_seconds=timeout_seconds,
        extra_instruction=extra_instruction,
        existing_ir=existing_ir,
    )
    tamarin_plan, plan_validation, plan_calls = self._validated_tamarin_plan(
        input_packet=input_packet,
        requirement_analysis=analysis,
        protocol_ir=protocol_ir,
        retrieval_context=planned_context,
        required_obligations=obligation_ids,
        model=model,
        temperature=temperature,
        max_tokens=max_tokens,
        timeout_seconds=timeout_seconds,
        extra_instruction=extra_instruction,
        existing_plan=existing_plan,
    )

    state = dict(proof_state or {})
    allowed_patch_obligations = [
        item for item in state.get("open_obligations", []) if isinstance(item, str)
    ] or obligation_ids
    candidates: list[dict[str, Any]] = []
    patch_failures: list[dict[str, Any]] = []
    seen_sources: set[str] = set()
    for index in range(1, beam_width + 1):
        codegen_units: list[dict[str, Any]] = []
        codegen_validation: dict[str, Any] | None = None
        if previous_model:
            if parent_codegen_units:
                engine = _ports.ConstrainedRepairDecisionEngine()
                parent_node = {
                    **state,
                    "source": previous_model,
                    "codegen_units": [dict(item) for item in parent_codegen_units],
                    "property_ast": dict(property_ast or {}),
                    "target_obligation": allowed_patch_obligations[0],
                }
                strategy = {
                    1: "minimal_diagnostic_repair",
                    2: "retrieved_analogous_repair",
                    3: "binding_and_lifecycle_repair",
                    4: "property_mapping_repair",
                }.get(index, "minimal_diagnostic_repair")
                prepared = engine.prepare(
                    parent_node=parent_node,
                    protocol_ir=protocol_ir,
                    tamarin_plan=tamarin_plan,
                    property_ast=property_ast,
                    machine_diagnostics=dict(machine_diagnostics or {}),
                    target_obligation=allowed_patch_obligations[0],
                    frozen_lemmas=[
                        str(row.get("name"))
                        for row in tamarin_plan.get("lemmas", [])
                        if isinstance(row, Mapping) and isinstance(row.get("name"), str)
                    ],
                    strategy=strategy,
                )
                disposition = prepared.get("system_disposition")
                if isinstance(disposition, Mapping):
                    patch_failures.append(
                        {
                            "candidate_index": index,
                            "violations": [
                                {
                                    "code": str(code),
                                    "message": str(disposition.get("message", "No safe registered repair is available.")),
                                }
                                for code in disposition.get("reason_codes", [])
                            ] or [{
                                "code": "repair.template.ineligible",
                                "message": str(disposition.get("message", "No safe registered repair is available.")),
                            }],
                            "system_disposition": dict(disposition),
                        }
                    )
                    continue
                proposal = prepared.get("automatic_decision")
                if not isinstance(proposal, Mapping):
                    response = self._call_generation_chat(
                        messages=[
                            {"role": "system", "content": _ports.repair_decision_system_prompt()},
                            {
                                "role": "user",
                                "content": json.dumps(
                                    {
                                        "decision_schema": prepared.get("decision_schema"),
                                        "available_templates": prepared.get("available_templates", []),
                                        "failure_normalization": prepared.get("failure_normalization", {}),
                                        "strategy": strategy,
                                        "rule": "Return only template_id, target, arguments.slot, and justification from the dynamic schema.",
                                    },
                                    ensure_ascii=False,
                                    indent=2,
                                ),
                            },
                        ],
                        model=model,
                        temperature=max(float(temperature), 0.1),
                        max_tokens=min(max_tokens, 4_000),
                        timeout_seconds=timeout_seconds,
                        response_schema=(
                            prepared.get("decision_schema")
                            if isinstance(prepared.get("decision_schema"), Mapping)
                            else None
                        ),
                        schema_name="sylph_tr_repair_decision",
                    )
                    parsed = self._extract_deepseek_result(response)
                    proposal = (
                        parsed.get("repair_decision")
                        if isinstance(parsed.get("repair_decision"), Mapping)
                        else parsed
                    )
                decision_report = engine.validate_decision(proposal, prepared)
                if not decision_report["passed"]:
                    patch_failures.append(
                        {
                            "candidate_index": index,
                            "violations": decision_report.get("violations", [])
                            or [{"code": "repair.decision.invalid", "message": "Repair decision validation failed."}],
                        }
                    )
                    continue
                try:
                    typed_patch = engine.compile_repair_decision(
                        proposal,
                        prepared,
                        parent_node,
                        protocol_ir,
                        tamarin_plan,
                        property_ast,
                        dict(machine_diagnostics or {}),
                    )
                    diff_report = engine.diff_invariant_report(
                        decision=proposal,
                        patch=typed_patch,
                        parent_node=parent_node,
                        protocol_ir=protocol_ir,
                        tamarin_plan=tamarin_plan,
                        property_ast=property_ast,
                        frozen_lemmas=[
                            str(row.get("name"))
                            for row in tamarin_plan.get("lemmas", [])
                            if isinstance(row, Mapping) and isinstance(row.get("name"), str)
                        ],
                    )
                except (TypeError, ValueError) as exc:
                    patch_failures.append(
                        {"candidate_index": index, "violations": [{"code": "repair.compile.failed", "message": str(exc)}]}
                    )
                    continue
                if not diff_report["passed"]:
                    patch_failures.append(
                        {"candidate_index": index, "violations": diff_report["violations"]}
                    )
                    continue
                patch_report = _ports.validate_typed_patch(
                    typed_patch,
                    base_source=previous_model,
                    allowed_obligations=allowed_patch_obligations,
                )
                candidate_source = _ports.apply_typed_patch(previous_model, typed_patch)
                codegen_units = [dict(item) for item in parent_codegen_units]
                for change in typed_patch.get("changes", []):
                    if not isinstance(change, Mapping) or not isinstance(change.get("unit_ast"), Mapping):
                        continue
                    for unit_index, unit in enumerate(codegen_units):
                        if unit.get("name") == change.get("target_name"):
                            codegen_units[unit_index] = dict(change["unit_ast"])
                            break
                codegen_validation = _ports.validate_codegen_units(
                    codegen_units,
                    protocol_ir,
                    tamarin_plan,
                )
                parsed = {
                    "explanation": str(proposal.get("justification", "registered template repair")),
                    "diagnostics": [],
                    "assumptions": [],
                    "repair_decision": dict(proposal),
                    "repair_audit": {
                        "template_id": proposal.get("template_id"),
                        "decision_validation": decision_report,
                        "diff_invariant_report": diff_report,
                        "required_revalidation_gates": typed_patch.get("required_revalidation_gates", []),
                        "candidate_hash": typed_patch.get("candidate_hash"),
                    },
                }
            else:
                patch_failures.append(
                    {
                        "candidate_index": index,
                        "violations": [{
                            "code": "repair.parent_ast.required",
                            "message": "Repair is rejected because the parent AST is unavailable; free-form model patches are forbidden.",
                        }],
                    }
                )
                continue
        else:
            diversity = (
                f"VOST beam candidate {index}/{beam_width}. Construct an independent, minimal "
                "theory from the frozen plan. Vary only implementation choices, never semantics. "
                + extra_instruction
            )
            response = self._call_generation_chat(
                messages=self._tamarin_prompt_messages(
                    input_packet=input_packet,
                    protocol_ir=protocol_ir,
                    ir_validation=ir_validation,
                    retrieval_context=planned_context,
                    extra_instruction=diversity,
                    requirement_analysis=analysis,
                    tamarin_plan=tamarin_plan,
                    tamarin_plan_validation=plan_validation,
                ),
                model=model,
                temperature=max(float(temperature), 0.2 if beam_width > 1 else 0.0),
                max_tokens=max_tokens,
                timeout_seconds=timeout_seconds,
            )
            parsed = self._extract_deepseek_result(response)
            candidate_source, codegen_units, codegen_validation = (
                self._deterministic_codegen_candidate(
                    parsed,
                    protocol_ir=protocol_ir,
                    tamarin_plan=tamarin_plan,
                )
            )
            if candidate_source is None:
                patch_failures.append(
                    {
                        "candidate_index": index,
                        "violations": codegen_validation["violations"],
                    }
                )
                continue
            typed_patch = {
                "schema_version": "1.0",
                "target_obligation": (
                    "O_sim" if "O_sim" in obligation_ids else obligation_ids[0]
                ),
                "base_source_sha256": None,
                "changes": [
                    {
                        "operation": "initialize_theory",
                        "target_name": str(protocol_ir.get("theory_name", "Theory")),
                        "content": candidate_source,
                    }
                ],
                "expected_effects": ["create a frozen-IR protocol skeleton and mapped lemmas"],
            }
            patch_report = _ports.validate_typed_patch(
                typed_patch,
                base_source=None,
                allowed_obligations=obligation_ids,
            )
            if not patch_report["passed"]:
                patch_failures.append(
                    {"candidate_index": index, "violations": patch_report["violations"]}
                )
                continue

        digest = _ports._sha256_text(candidate_source)
        if digest in seen_sources:
            continue
        seen_sources.add(digest)
        ir_gate = _ports.generation_constraint_report(
            source=candidate_source,
            confirmed_ir=protocol_ir,
            input_packet=input_packet,
        )
        plan_gate = _ports.tamarin_plan_source_report(candidate_source, tamarin_plan)
        source_report = {
            "schema_version": "1.0",
            "passed": bool(ir_gate["passed"] and plan_gate["passed"]),
            "violations": [*ir_gate["violations"], *plan_gate["violations"]],
            "source_sha256": digest,
            "protocol_ir_report": ir_gate,
            "tamarin_plan_report": plan_gate,
        }
        payload = {
            "model_spthy": candidate_source,
            "confirmed_ir": protocol_ir,
            "ir_validation": ir_validation,
            "explanation": str(parsed.get("explanation", "VOST typed transition")),
            "diagnostics": list(parsed.get("diagnostics", [])),
            "assumptions": list(parsed.get("assumptions", [])),
            "codegen_units": codegen_units,
            "codegen_validation": codegen_validation,
            "property_ast": (
                codegen_validation.get("property_ast")
                if isinstance(codegen_validation, Mapping)
                else None
            ),
            "property_ast_validation": (
                codegen_validation.get("property_ast_validation")
                if isinstance(codegen_validation, Mapping)
                else None
            ),
            "typed_patch": typed_patch,
            "patch_validation": patch_report,
            "patch_signature": _ports.patch_signature(typed_patch),
            "repair_decision": (
                dict(parsed.get("repair_decision"))
                if isinstance(parsed.get("repair_decision"), Mapping)
                else None
            ),
            "repair_audit": (
                dict(parsed.get("repair_audit"))
                if isinstance(parsed.get("repair_audit"), Mapping)
                else None
            ),
            "repair_strategy": {
                1: "minimal_diagnostic_repair",
                2: "retrieved_analogous_repair",
                3: "structural_alternative",
                4: "conservative_binding_repair",
            }.get(index, "diverse_local_repair"),
            "source_constraint_report": source_report,
            "source_sha256": digest,
            "score": list(
                _ports.candidate_score(
                    source=candidate_source,
                    static_report=source_report,
                )
            ),
        }
        candidates.append(payload)

    if not candidates:
        failure_details = [
            {
                "candidate_index": failure.get("candidate_index"),
                "violations": [
                    {
                        key: violation.get(key)
                        for key in ("code", "path", "message", "facts")
                        if key in violation
                    }
                    for violation in failure.get("violations", [])[:8]
                    if isinstance(violation, Mapping)
                ],
            }
            for failure in patch_failures[:4]
        ]
        failure_codes = list(
            dict.fromkeys(
                str(violation.get("code", "unknown"))
                for failure in patch_failures
                for violation in failure.get("violations", [])
                if isinstance(violation, Mapping)
            )
        )
        raise _ports.DeepSeekIntegrationError(
            "VOST-CoT produced no valid typed candidate transition"
            + (f": {', '.join(failure_codes[:12])}" if failure_codes else "")
            + "; details="
            + json.dumps(failure_details, ensure_ascii=False, separators=(",", ":")),
            debug={
                "patch_failures": patch_failures,
                "failure_details": failure_details,
            },
        )
    candidates.sort(key=lambda item: tuple(item["score"]), reverse=True)
    selected = next(
        (item for item in candidates if item["source_constraint_report"]["passed"]),
        candidates[0],
    )
    if enforce_source_gate and not selected["source_constraint_report"]["passed"]:
        raise _ports.DeepSeekIntegrationError(
            "VOST-CoT beam contained no candidate passing the static gates",
            debug={
                "candidate_reports": [item["source_constraint_report"] for item in candidates],
                "patch_failures": patch_failures,
            },
        )
    result = {
        **selected,
        "requirement_analysis": analysis,
        "requirement_validation": analysis_validation,
        "retrieval_plan": list(analysis.get("retrieval_plan", [])),
        "tamarin_plan": tamarin_plan,
        "tamarin_plan_validation": plan_validation,
        "repair_diagnosis": dict(repair_diagnosis or {}),
        "candidates": candidates,
    }
    result["generation_pipeline"] = {
        "schema_version": "3.0",
        "mode": "vost_cot",
        "reasoning_policy": "verifier-guided obligation search over typed, hash-bound deltas",
        "model_calls": analysis_calls + ir_calls + plan_calls + beam_width,
        "stages": [
            {"name": "semantic_contract", "status": "validated", "model_calls": analysis_calls},
            {"name": "proof_state_retrieval", "status": "completed", "model_calls": 0},
            {"name": "protocol_interpretation", "status": "validated", "model_calls": ir_calls},
            {"name": "typed_plan", "status": "validated", "model_calls": plan_calls},
            {
                "name": "beam_transition",
                "status": "candidate_pool_ready",
                "model_calls": beam_width,
                "candidate_count": len(candidates),
                "beam_width": beam_width,
                "renderer": "typed-ast-deterministic-v1",
            },
            {
                "name": "verifier_selection",
                "status": "pending" if not enforce_source_gate else "static_only",
                "model_calls": 0,
            },
        ],
        "search": {
            "algorithm": "persistent_and_or_dag",
            "beam_width": beam_width,
            "parent_source_sha256": _ports._sha256_text(previous_model) if previous_model else None,
            "failed_patch_signatures": len(failed_patch_signatures),
            "patch_failures": patch_failures,
            "typed_ast_repairs": bool(previous_model),
            "candidate_summaries": [
                {
                    "source_sha256": item["source_sha256"],
                    "patch_signature": item["patch_signature"],
                    "static_passed": item["source_constraint_report"]["passed"],
                    "score": item["score"],
                    "repair_strategy": item["repair_strategy"],
                }
                for item in candidates
            ],
        },
        "source_constraint_report": selected["source_constraint_report"],
        "planned_retrieval": {
            key: value for key, value in planned_context.items() if key != "hits"
        },
    }
    return result


def _vost_tamarin_in_loop_result(
    self,
    *,
    request_id: str,
    input_packet: Mapping[str, Any],
    retrieval_context: Mapping[str, Any],
    model: str,
    temperature: float,
    max_tokens: int,
    timeout_seconds: int,
    verification_timeout_seconds: int,
    extra_instruction: str,
    candidate_count: int = 3,
    max_repair_rounds: int = 1,
    required_obligations: Sequence[str] = DEFAULT_OBLIGATIONS,
    enforce_verification: bool = True,
    verifier_fingerprint_override: str | None = None,
    _ports: Dependencies,
) -> dict[str, Any]:
    """Run a bounded VOST generate/check/repair loop using real Tamarin.

        The asynchronous obligation workflow already performs this loop.  This
        method gives the synchronous ``deepseek-run`` VOST route the same
        fail-closed semantics and verifier-based candidate ranking.
        """

    existing_analysis: Any = None
    existing_ir: Any = None
    existing_plan: Any = None
    previous_model: str | None = None
    current_proof: dict[str, Any] | None = None
    repair_diagnosis: dict[str, Any] | None = None
    failed_patch_signatures: list[str] = []
    frozen_property_ast: dict[str, Any] | None = None
    frozen_property_validation: dict[str, Any] | None = None
    all_candidates: list[dict[str, Any]] = []
    verification_rounds: list[dict[str, Any]] = []
    verifier_calls = 0
    verifier_cache_hits = 0
    last_generation: dict[str, Any] | None = None
    selected: dict[str, Any] | None = None
    verifier_key = verifier_fingerprint_override or _ports.verifier_cache_fingerprint(
        self.tamarin,
        timeout_seconds=verification_timeout_seconds,
        extra_args=_ports.WEB_TAMARIN_EXTRA_ARGS,
        scope="inline-full",
    )
    store = getattr(self, "_vost_store", None)

    for round_index in range(max_repair_rounds + 1):
        previous_failure_context = _ports.verifier_failure_model_context(
            selected.get("structured_failure", {})
            if isinstance(selected, Mapping)
            else {}
        )
        generated = self._vost_cot_deepseek_result(
            input_packet=input_packet,
            retrieval_context=retrieval_context,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            required_obligations=required_obligations,
            existing_analysis=existing_analysis,
            existing_ir=existing_ir,
            existing_plan=existing_plan,
            repair_diagnosis=repair_diagnosis,
            previous_model=previous_model,
            proof_state=current_proof,
            failed_patch_signatures=failed_patch_signatures,
            parent_codegen_units=(
                [
                    dict(item)
                    for item in last_generation.get("codegen_units", [])
                    if isinstance(item, Mapping)
                ]
                if isinstance(last_generation, Mapping)
                else []
            ),
            property_ast=(
                last_generation.get("property_ast")
                if isinstance(last_generation, Mapping)
                and isinstance(last_generation.get("property_ast"), Mapping)
                else None
            ),
            machine_diagnostics=(previous_failure_context if selected else None),
            candidate_count=candidate_count,
            enforce_source_gate=False,
        )
        last_generation = generated
        existing_analysis = generated.get("requirement_analysis")
        existing_ir = generated.get("confirmed_ir")
        existing_plan = generated.get("tamarin_plan")
        evaluated: list[dict[str, Any]] = []

        for candidate_index, raw_candidate in enumerate(
            generated.get("candidates", []), start=1
        ):
            if not isinstance(raw_candidate, Mapping):
                continue
            candidate = dict(raw_candidate)
            static_report = candidate.get("source_constraint_report", {})
            if not isinstance(static_report, Mapping):
                static_report = {"passed": False, "violations": []}
            if frozen_property_ast and not isinstance(
                candidate.get("property_ast"), Mapping
            ):
                candidate["property_ast"] = frozen_property_ast
                candidate["property_ast_validation"] = frozen_property_validation
            if isinstance(candidate.get("property_ast"), Mapping):
                frozen_property_ast = dict(candidate["property_ast"])
            if isinstance(candidate.get("property_ast_validation"), Mapping):
                frozen_property_validation = dict(
                    candidate["property_ast_validation"]
                )

            verification: dict[str, Any] | None = None
            cache_hit = False
            if static_report.get("passed"):
                digest = str(
                    candidate.get("source_sha256")
                    or _ports.source_sha256(str(candidate.get("model_spthy", "")))
                )
                cached = (
                    store.get_cached_verification(
                        source_sha256=digest,
                        verifier_key=verifier_key,
                    )
                    if store is not None
                    else None
                )
                if cached is not None:
                    verification = dict(cached)
                    cache_hit = True
                    verifier_cache_hits += 1
                else:
                    try:
                        verification = dict(
                            self._workflow_verifier(
                                str(candidate["model_spthy"]),
                                workflow_id=(
                                    f"inline-{request_id}-r{round_index + 1}"
                                    f"-c{candidate_index}"
                                ),
                                timeout_seconds=verification_timeout_seconds,
                            )
                        )
                    except Exception as exc:
                        verification = {
                            "return_code": 2,
                            "message": f"{type(exc).__name__}: {exc}",
                            "summary": {},
                            "results": [],
                            "stdout": "",
                            "stderr": str(exc)[-4_000:],
                            "checker": {
                                "name": "tamarin-prover",
                                "scope": "full_regression",
                                "status": "tool_error",
                            },
                        }
                    verifier_calls += 1
                    if (
                        store is not None
                        and verification.get("return_code") == 0
                    ):
                        store.put_cached_verification(
                            source_sha256=digest,
                            verifier_key=verifier_key,
                            report=verification,
                        )

            feedback = (
                _ports._tamarin_feedback_from_report(
                    verification,
                    static_report=static_report,
                )
                if verification is not None
                else _ports._static_feedback(static_report)
            )
            score = _ports.candidate_score(
                source=str(candidate.get("model_spthy", "")),
                static_report=static_report,
                verification=verification,
            )
            obligation_status = _ports.obligation_status_from_report(
                verification,
                static_report=static_report,
                feedback=feedback,
            )
            structured_failure = _ports.classify_verifier_failure(
                verification,
                static_report=static_report,
                obligation_status=obligation_status,
                feedback=feedback,
            )
            node = _ports.build_vost_proof_state(
                node_id=_ports._canonical_hash(
                    {
                        "request_id": request_id,
                        "round": round_index + 1,
                        "candidate": candidate_index,
                        "source_sha256": candidate.get("source_sha256"),
                        "verification": verification.get("return_code")
                        if verification
                        else None,
                    }
                )[:24],
                parent_id=(
                    str(current_proof.get("node_id"))
                    if isinstance(current_proof, Mapping)
                    and current_proof.get("node_id")
                    else None
                ),
                protocol_ir_sha256=(
                    generated.get("ir_validation", {}).get(
                        "protocol_ir_sha256"
                    )
                    if isinstance(generated.get("ir_validation"), Mapping)
                    else None
                ),
                source=str(candidate.get("model_spthy", "")),
                static_report=static_report,
                verification=verification,
                feedback=feedback,
                depth=round_index + 1,
            )
            node["obligation_status"] = obligation_status
            node["property_ast_frozen"] = bool(frozen_property_ast)
            closed = bool(
                static_report.get("passed")
                and verification is not None
                and verification.get("return_code") == 0
                and not feedback
            )
            candidate.update(
                {
                    "tamarin_verification": verification,
                    "tamarin_feedback": feedback,
                    "verification_cache_hit": cache_hit,
                    "proof_state": node,
                    "structured_failure": structured_failure,
                    "score": list(score),
                    "verified_closed": closed,
                }
            )
            evaluated.append(candidate)
            all_candidates.append(candidate)

        if not evaluated:
            raise _ports.DeepSeekIntegrationError(
                "Tamarin-in-the-loop produced no assessable VOST candidate",
                debug={"round": round_index + 1},
            )
        evaluated.sort(
            key=lambda item: tuple(item.get("score", [])), reverse=True
        )
        round_selected = evaluated[0]
        global_ranked = sorted(
            all_candidates,
            key=lambda item: tuple(item.get("score", [])),
            reverse=True,
        )
        selected = global_ranked[0]
        verification_rounds.append(
            {
                "round": round_index + 1,
                "kind": "initial" if round_index == 0 else "repair",
                "candidate_count": len(evaluated),
                "selected_source_sha256": round_selected.get("source_sha256"),
                "selected_score": round_selected.get("score"),
                "selected_verified": round_selected.get("verified_closed"),
                "candidates": [
                    {
                        "source_sha256": item.get("source_sha256"),
                        "patch_signature": item.get("patch_signature"),
                        "static_passed": item.get(
                            "source_constraint_report", {}
                        ).get("passed"),
                        "tamarin_return_code": (
                            item.get("tamarin_verification") or {}
                        ).get("return_code"),
                        "feedback_codes": [
                            feedback_item.get("code")
                            for feedback_item in item.get(
                                "tamarin_feedback", []
                            )
                            if isinstance(feedback_item, Mapping)
                        ],
                        "score": item.get("score"),
                    }
                    for item in evaluated
                ],
            }
        )
        if selected.get("verified_closed"):
            break
        if (
            isinstance(selected.get("tamarin_verification"), Mapping)
            and selected.get("structured_failure", {}).get("must_terminate")
        ):
            break
        if round_index >= max_repair_rounds:
            break

        repair_parent = round_selected
        if isinstance(repair_parent.get("property_ast"), Mapping):
            frozen_property_ast = dict(repair_parent["property_ast"])
        if isinstance(
            repair_parent.get("property_ast_validation"), Mapping
        ):
            frozen_property_validation = dict(
                repair_parent["property_ast_validation"]
            )
        current_proof = dict(repair_parent["proof_state"])
        previous_model = str(repair_parent["model_spthy"])
        failed_signature = repair_parent.get("patch_signature")
        if isinstance(failed_signature, str):
            failed_patch_signatures.append(failed_signature)
        plan_validation = generated.get("tamarin_plan_validation", {})
        repair_diagnosis = _ports.build_repair_diagnosis(
            repair_parent.get("tamarin_feedback", []),
            protocol_ir_sha256=(
                generated.get("ir_validation", {}).get("protocol_ir_sha256")
                if isinstance(generated.get("ir_validation"), Mapping)
                else None
            ),
            tamarin_plan_sha256=(
                plan_validation.get("tamarin_plan_sha256")
                if isinstance(plan_validation, Mapping)
                else None
            ),
        )
        repair_diagnosis["allowed_changes"] = [
            "replace_rule AST nodes directly connected to failed Tamarin obligations"
        ]
        repair_diagnosis["must_preserve"] = {
            **dict(repair_diagnosis.get("must_preserve", {})),
            "property_ast": True,
            "compiled_lemmas": True,
            "tamarin_plan_rule_set": True,
        }

    if selected is None or last_generation is None:
        raise _ports.DeepSeekIntegrationError(
            "Tamarin-in-the-loop produced no selected candidate"
        )
    if enforce_verification and not selected.get("verified_closed"):
        raise _ports.DeepSeekIntegrationError(
            "Tamarin-in-the-loop exhausted its repair budget without a verified candidate",
            debug={
                "verification_rounds": verification_rounds,
                "best_source_sha256": selected.get("source_sha256"),
                "best_feedback": selected.get("tamarin_feedback", []),
            },
        )

    pipeline = dict(last_generation.get("generation_pipeline", {}))
    stages = [
        dict(item)
        for item in pipeline.get("stages", [])
        if isinstance(item, Mapping) and item.get("name") != "verifier_selection"
    ]
    stages.append(
        {
            "name": "verifier_selection",
            "status": (
                "verified_closed"
                if selected.get("verified_closed")
                else "repair_budget_exhausted"
            ),
            "model_calls": 0,
            "tamarin_calls": verifier_calls,
            "cache_hits": verifier_cache_hits,
            "repair_rounds_used": max(0, len(verification_rounds) - 1),
        }
    )
    pipeline.update(
        {
            "schema_version": "4.0",
            "mode": "vost_cot_tamarin_in_loop",
            "stages": stages,
            "tamarin_in_loop": {
                "enabled": True,
                "fail_closed": enforce_verification,
                "verification_timeout_seconds": verification_timeout_seconds,
                "candidate_count": candidate_count,
                "max_repair_rounds": max_repair_rounds,
                "verifier_calls": verifier_calls,
                "cache_hits": verifier_cache_hits,
                "rounds": verification_rounds,
            },
        }
    )
    return {
        **last_generation,
        **selected,
        "candidates": sorted(
            all_candidates,
            key=lambda item: tuple(item.get("score", [])),
            reverse=True,
        ),
        "tamarin_verification": selected.get("tamarin_verification"),
        "tamarin_feedback": selected.get("tamarin_feedback", []),
        "verification_rounds": verification_rounds,
        "repair_diagnosis": dict(repair_diagnosis or {}),
        "generation_pipeline": pipeline,
    }


def _verifier_guided_test_time_search_result(
    self,
    *,
    request_id: str,
    input_packet: Mapping[str, Any],
    retrieval_context: Mapping[str, Any],
    model: str,
    temperature: float,
    max_tokens: int,
    timeout_seconds: int,
    extra_instruction: str,
    budget: SearchBudget,
    _ports: Dependencies,
) -> dict[str, Any]:
    """Run true verifier-guided beam search after typed deterministic bootstrap.

        Bootstrap uses the existing ProtocolIR/Plan/PropertyAST pipeline: the
        model never emits a complete theory and the backend renders the source.
        Every search expansion after that is a constrained repair decision;
        only the backend compiles an accepted decision into a schema-2 patch.
        """

    search_started = time.monotonic()
    evidence_workflow_id = str(
        getattr(self._model_call_context, "workflow_id", f"vgt-{request_id}")
    )
    bootstrap = self._vost_cot_deepseek_result(
        input_packet=input_packet,
        retrieval_context=retrieval_context,
        model=model,
        temperature=temperature,
        max_tokens=max_tokens,
        timeout_seconds=timeout_seconds,
        extra_instruction=extra_instruction,
        candidate_count=1,
        enforce_source_gate=True,
    )
    protocol_ir = bootstrap.get("confirmed_ir", {})
    tamarin_plan = bootstrap.get("tamarin_plan", {})
    if not isinstance(protocol_ir, Mapping) or not isinstance(tamarin_plan, Mapping):
        raise _ports.DeepSeekIntegrationError(
            "verifier-guided search bootstrap did not produce bound Protocol IR and Tamarin Plan"
        )
    initial_source = str(bootstrap.get("model_spthy", ""))
    if not initial_source.strip():
        raise _ports.DeepSeekIntegrationError("verifier-guided search bootstrap produced no source")
    required_lemmas = [
        f"lemma:{row.get('name')}"
        for row in tamarin_plan.get("lemmas", [])
        if isinstance(row, Mapping) and isinstance(row.get("name"), str)
    ]
    if not required_lemmas:
        raise _ports.DeepSeekIntegrationError(
            "verifier-guided search requires at least one planned lemma"
        )
    frozen_lemmas = [item.split(":", 1)[1] for item in required_lemmas]

    def propose_decision(search_request: Mapping[str, Any]) -> Mapping[str, Any]:
        prompt = dict(search_request)
        proof = search_request.get("proof_state", {})
        self._model_call_context.workflow_id = evidence_workflow_id
        self._model_call_context.node = "verifier_search_patch"
        self._model_call_context.purpose = "failure_guided_constrained_patch"
        self._model_call_context.round_index = (
            int(proof.get("depth", 0)) + 1 if isinstance(proof, Mapping) else 1
        )
        self._model_call_context.retrieval_payload = dict(
            search_request.get("retrieval_context", {})
            if isinstance(search_request.get("retrieval_context"), Mapping)
            else {}
        )
        self._model_call_context.source_text = str(
            input_packet.get("natural_language", "")
        )
        response = self._call_generation_chat(
            messages=[
                {
                    "role": "system",
                    "content": _ports.repair_decision_system_prompt(),
                },
                {
                    "role": "user",
                    "content": json.dumps(prompt, ensure_ascii=False, indent=2),
                },
            ],
            model=model,
            temperature=max(float(temperature), 0.1),
            max_tokens=min(max_tokens, 8_000),
            timeout_seconds=max(
                1,
                min(
                    timeout_seconds,
                    int(search_request.get("remaining_wall_seconds", timeout_seconds)),
                ),
            ),
            response_schema=(
                prompt.get("decision_schema")
                if isinstance(prompt.get("decision_schema"), Mapping)
                else None
            ),
            schema_name="sylph_tr_repair_decision",
        )
        parsed = self._extract_deepseek_result(response)
        return {
            "repair_decision": (
                parsed.get("repair_decision")
                if isinstance(parsed.get("repair_decision"), Mapping)
                else parsed
            ),
            "_usage": (
                dict(response.get("usage", {}))
                if isinstance(response.get("usage"), Mapping)
                else {}
            ),
        }

    def verify(source: str, *, timeout_seconds: int) -> Mapping[str, Any]:
        return self._workflow_verifier(
            source,
            workflow_id=f"vgt-search-{request_id}",
            timeout_seconds=timeout_seconds,
        )

    def static_check(source: str) -> Mapping[str, Any]:
        ir_report = _ports.generation_constraint_report(
            source=source,
            confirmed_ir=protocol_ir,
            input_packet=input_packet,
        )
        return ir_report

    def semantic_check(source: str) -> Mapping[str, Any]:
        plan_report = _ports.tamarin_plan_source_report(source, tamarin_plan)
        return {
            **plan_report,
            "constraint_count": 1 if plan_report.get("passed") else 0,
        }

    def feedback_retrieve(search_request: Mapping[str, Any]) -> Mapping[str, Any]:
        failure_codes = [
            str(code) for code in search_request.get("failure_codes", [])
            if isinstance(code, str)
        ]
        feedback = [
            {
                "obligation_id": str(obligation),
                "verdict": "failed",
                "code": code,
                "facts": {
                    "diagnostics": search_request.get("diagnostics", {}),
                    "source_sha256": search_request.get("source_sha256"),
                },
            }
            for obligation in search_request.get("unsatisfied_obligations", ["Tamarin_check"])
            for code in (failure_codes or ["well_formedness_error"])
        ][:32]
        return self._workflow_retriever(
            {
                **dict(search_request),
                "feedback": feedback,
                "proof_state": search_request.get("proof_state", {}),
            }
        )

    search = _ports.VerifierGuidedTestTimeSearch(
        proposer=propose_decision,
        verifier=verify,
        static_checker=static_check,
        semantic_checker=semantic_check,
        store=self._vost_store,
        verifier_fingerprint=_ports.verifier_cache_fingerprint(
            self.tamarin,
            timeout_seconds=budget.per_tamarin_timeout,
            extra_args=_ports.WEB_TAMARIN_EXTRA_ARGS,
            scope="test-time-search-full",
        ),
        trajectory_retriever=lambda request: self._vost_store.search_trajectories(
            " ".join(str(item) for item in request.get("failure_codes", [])),
            obligation_ids=[str(request.get("target_obligation"))],
            failure_codes=[str(item) for item in request.get("failure_codes", [])],
            top_k=4,
        ),
        feedback_retriever=feedback_retrieve,
        budget=budget,
    )
    search_result = search.run(
        workflow_id=f"vgt-{request_id}",
        protocol_ir=protocol_ir,
        tamarin_plan=tamarin_plan,
        initial_source=initial_source,
        initial_codegen_units=[
            dict(item) for item in bootstrap.get("codegen_units", [])
            if isinstance(item, Mapping)
        ],
        property_ast=(
            dict(bootstrap["property_ast"])
            if isinstance(bootstrap.get("property_ast"), Mapping)
            else None
        ),
        required_obligations=required_lemmas,
        frozen_lemmas=frozen_lemmas,
        initial_model_calls=int(
            bootstrap.get("generation_pipeline", {}).get("model_calls", 0)
        ),
        initial_wall_seconds=time.monotonic() - search_started,
        search_context={
            "input_packet": dict(input_packet),
            "requirement_analysis": dict(bootstrap.get("requirement_analysis", {})),
            "protocol_dsl": dict(bootstrap.get("protocol_dsl", {})),
            "protocol_state_machine": dict(bootstrap.get("protocol_dsl", {})),
            "required_obligations": [
                {"id": item} for item in required_lemmas
            ],
            "obligation_graph_hash": self.obligations.graph.graph_hash,
            "security_properties": list(input_packet.get("security_goals", [])),
            "protocol_family": bootstrap.get("requirement_analysis", {}).get("protocol_family")
            if isinstance(bootstrap.get("requirement_analysis"), Mapping)
            else None,
            "protocol_semantic_graph": bootstrap.get("rag_evidence", {}).get("protocol_semantic_graph", {})
            if isinstance(bootstrap.get("rag_evidence"), Mapping)
            else {},
            "knowledge_flow": dict(bootstrap.get("knowledge_flow", {})),
            "state_lifecycle": dict(bootstrap.get("state_lifecycle", {})),
            "model_call_records": list(bootstrap.get("model_call_records", [])),
            "model_call_evidence_root_sha256": bootstrap.get("model_call_evidence_root_sha256"),
        },
    )
    best = search_result["best_candidate"]
    result = {
        **bootstrap,
        "model_spthy": best["source"],
        "tamarin_verification": best["verification_report"],
        "proof_state": best,
        "test_time_search": search_result,
        "search_state": search_result.get("search_state", {}),
        "verification_rounds": search_result["search_dag"].get("verifier_calls", []),
        "tamarin_feedback": [
            {
                "obligation_id": str(best.get("open_obligations", ["Tamarin_check"])[0])
                if best.get("open_obligations") else "Tamarin_check",
                "verdict": "failed",
                "code": str(code),
                "facts": dict(best.get("diagnostics", {})),
            }
            for code in best.get("structured_failure", {}).get("failure_codes", [])
        ],
    }
    ledger_snapshot = self._model_ledger_snapshot(evidence_workflow_id)
    result.update(ledger_snapshot)
    result["search_state"] = _ports.build_search_state(
        {
            **dict(search_result.get("search_state", {})),
            **result,
            "workflow_id": f"vgt-{request_id}",
            "verification": best["verification_report"],
            "proof_state": best,
            "retrieval": best.get("retrieval_feedback", {}),
            "tamarin_calls": search_result["consumed_budget"]["tamarin_calls"],
            "elapsed_seconds": search_result["consumed_budget"]["wall_seconds"],
        },
        elapsed_seconds=search_result["consumed_budget"]["wall_seconds"],
    )
    result["generation_pipeline"] = {
        "schema_version": "5.0",
        "mode": "verifier_guided_test_time_search",
        "bootstrap": "typed_ast_deterministic_renderer",
        "llm_self_score": False,
        "verified_success": search_result["verified_success"],
        "terminal_reason": search_result["terminal_reason"],
        "consumed_budget": search_result["consumed_budget"],
        "stages": [
            *bootstrap.get("generation_pipeline", {}).get("stages", []),
            {
                "name": "verifier_guided_beam_search",
                "status": search_result["terminal_reason"],
                "model_calls": search_result["consumed_budget"]["model_calls"],
                "tamarin_calls": search_result["consumed_budget"]["tamarin_calls"],
            },
        ],
    }
    if not search_result["verified_success"]:
        result["diagnostics"] = [
            *[
                str(item)
                for item in bootstrap.get("diagnostics", [])
                if isinstance(item, str)
            ],
            "verifier_guided_search_not_verified",
            f"terminal_reason={search_result['terminal_reason']}",
            "The returned best candidate is an auditable search result, not a verified model.",
        ]
    return result
