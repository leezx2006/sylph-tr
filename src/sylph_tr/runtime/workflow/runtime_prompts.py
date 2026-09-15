"""Structured generation prompts and validation of model-level representations.

Functions operate on the single host runtime supplied by the facade; this
module owns no executor, locks, task dictionaries, or trust roots. Dependencies
are explicit immutable host ports. No runtime import of the HTTP facade.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
from typing import Any, Mapping, Sequence
from sylph_tr.runtime.storage.workflow_models import GenerationRequest


@dataclass(frozen=True)
class Dependencies:
    """Host callbacks, type identities and policy values used by this service."""
    DeepSeekIntegrationError: Any
    _sha256_text: Any
    compile_property_ast: Any
    deterministic_codegen_contract: Any
    normalize_property_ast_event_aliases: Any
    normalize_requirement_local_endpoint: Any
    protocol_ir_contract: Any
    render_deterministic_theory: Any
    requirement_analysis_contract: Any
    source_sha256: Any
    tamarin_plan_contract: Any
    typed_ast_patch_contract: Any
    validate_codegen_units: Any
    validate_protocol_ir: Any
    validate_requirement_analysis: Any
    validate_tamarin_plan: Any


def _deepseek_prompt_messages(
    self,
    request: GenerationRequest,
    *,
    extra_instruction: str,
    _ports: Dependencies,
) -> list[dict[str, str]]:
    return [
        {
            "role": "system",
                "content": (
                "You are Sylph-TR's formal-methods code-generation agent. "
                "Translate natural-language security-protocol requirements "
                "into Tamarin Prover .spthy code. Return only a JSON object "
                "with keys model_spthy, confirmed_ir, explanation, "
                "diagnostics, and assumptions. Do not wrap the JSON in "
                "Markdown. Do not claim that Tamarin has proved anything; "
                "verification is performed by the backend after generation."
            ),
        },
        {
            "role": "user",
            "content": json.dumps(
                {
                    "prompt_bundle": request.prompt_bundle,
                    "extra_instruction": extra_instruction,
                },
                ensure_ascii=False,
                indent=2,
            ),
        },
    ]


def _protocol_ir_prompt_messages(
    self,
    *,
    input_packet: Mapping[str, Any],
    retrieval_context: Mapping[str, Any],
    extra_instruction: str,
    previous_ir: Mapping[str, Any] | None = None,
    validation_feedback: Sequence[Mapping[str, Any]] = (),
    _ports: Dependencies,
) -> list[dict[str, str]]:
    return [
        {
            "role": "system",
            "content": (
                "You are stage 1 of a two-stage Tamarin generator. Interpret the "
                "natural-language protocol as Protocol IR. Do not emit Tamarin code. "
                "Copy every security goal exactly, preserve message order and identity/key "
                "bindings, declare fixed action-fact arities, and include only cryptographic "
                "builtins actually required. Return one JSON object with keys protocol_ir, "
                "diagnostics, and assumptions. The backend validates this IR and refuses to "
                "run stage 2 when any constraint fails. When validation_feedback is non-empty, "
                "you are repairing the previous IR: change it and resolve every reported code "
                "instead of repeating the same object."
            ),
        },
        {
            "role": "user",
            "content": json.dumps(
                {
                    "stage": "protocol_interpretation",
                    "input_packet": dict(input_packet),
                    "protocol_ir_contract": _ports.protocol_ir_contract(input_packet),
                    "retrieval_context": dict(retrieval_context),
                    "previous_protocol_ir": dict(previous_ir) if previous_ir else None,
                    "validation_feedback": [dict(item) for item in validation_feedback],
                    "repair_directive": (
                        "For ir.state_fact_unproducible, either remove the state from input_state "
                        "when the role can receive directly, add it to an earlier output_state, "
                        "or set initially_available=true so stage 2 must generate a setup rule. "
                        "For ir.message_action_coverage, add an ordered local/network message transition "
                        "for every security-relevant honest action, or remove an action that is not part "
                        "of the required honest witness; never repeat an uncovered action. "
                        "If a later plan would need an undeclared long-term/shared/private/public key store, "
                        "declare it now as persistent=true and initially_available=true; list those exact "
                        "facts in message input_state when read."
                        if validation_feedback
                        else "No repair: construct a fresh IR."
                    ),
                    "extra_instruction": extra_instruction,
                    "rules": [
                        "Return no model_spthy and no Markdown.",
                        "Use ordered contiguous message steps starting at one.",
                        "messages represents every ordered protocol transition, including local accept/commit steps; for a local step set sender and receiver to the same role.",
                        "Every message and property action must reference action_facts.",
                        "Every input_state, output_state, and action entry is a bare declared symbol such as AliceState or Accept, never AliceState(x) or Accept(x).",
                        "Declare every protocol state fact in state_facts and bind input_state/output_state to message steps.",
                        "state_facts includes every setup and long-term storage fact used by generated rules (for example Ltk, Pk, or SharedKey), not only linear session facts.",
                        "For key-based crypto, persistent key facts are initially_available=true so stage 2 creates their setup rules; protocol messages that read them list them in input_state.",
                        "A consumed non-initial state fact must be produced by an earlier message step.",
                        "Never invent a role-presence input state merely to let a role receive In(...); use no input_state unless an earlier transition produced it.",
                        "Example lifecycle: step 1 output_state=[AliceWaiting], step 2 input_state=[] for Bob reception, step 3 input_state=[AliceWaiting] for Alice acceptance.",
                        "Copy input security goals byte-for-byte into both security_properties and goal_lemma_map.",
                        "witness_lemma_map must exactly cover parameter_classes.",
                    ],
                },
                ensure_ascii=False,
                indent=2,
            ),
        },
    ]


def _requirement_analysis_prompt_messages(
    self,
    *,
    input_packet: Mapping[str, Any],
    required_obligations: Sequence[str],
    extra_instruction: str,
    previous_analysis: Mapping[str, Any] | None = None,
    validation_feedback: Sequence[Mapping[str, Any]] = (),
    _ports: Dependencies,
) -> list[dict[str, str]]:
    return [
        {
            "role": "system",
            "content": (
                "You are the inspectable planning stage of a Tamarin generator. "
                "Return a concise requirement_analysis JSON artifact and focused retrieval "
                "plan, not private chain-of-thought, prose reasoning, or Tamarin code. "
                "Copy security goals exactly, preserve message order and security bindings, "
                "make assumptions explicit, and resolve every blocking ambiguity. The backend "
                "deterministically validates the artifact. Return one JSON object with keys "
                "requirement_analysis, diagnostics, and assumptions. The nested requirement_analysis "
                "must itself contain schema_version and retrieval_plan exactly as shown by contract."
            ),
        },
        {
            "role": "user",
            "content": json.dumps(
                {
                    "stage": "requirement_analysis",
                    "input_packet": dict(input_packet),
                    "required_obligations": list(required_obligations),
                    "contract": _ports.requirement_analysis_contract(input_packet),
                    "previous_requirement_analysis": (
                        dict(previous_analysis) if previous_analysis else None
                    ),
                    "validation_feedback": [dict(item) for item in validation_feedback],
                    "extra_instruction": extra_instruction,
                    "rules": [
                        "Return JSON only and do not emit model_spthy.",
                        "ordered_steps includes network sends and security-relevant local accept/commit events.",
                        "For a local accept/commit event, sender and receiver MUST both equal the acting role; never use null.",
                        "Every security goal is copied byte-for-byte from input_packet.",
                        "Use 2..8 focused retrieval queries and only listed obligation IDs.",
                        "Do not expose hidden chain-of-thought; record only concise decisions and ambiguities.",
                    ],
                },
                ensure_ascii=False,
                indent=2,
            ),
        },
    ]


def _validated_requirement_analysis(
    self,
    *,
    input_packet: Mapping[str, Any],
    required_obligations: Sequence[str],
    model: str,
    temperature: float,
    max_tokens: int,
    timeout_seconds: int,
    extra_instruction: str,
    existing_analysis: Any = None,
    _ports: Dependencies,
) -> tuple[dict[str, Any], dict[str, Any], int]:
    if isinstance(existing_analysis, Mapping):
        report = _ports.validate_requirement_analysis(
            existing_analysis,
            input_packet,
            allowed_obligations=required_obligations,
        )
        if report["passed"]:
            return dict(report["requirement_analysis"]), report, 0
    previous: Mapping[str, Any] | None = None
    feedback: Sequence[Mapping[str, Any]] = ()
    last_report: dict[str, Any] | None = None
    for attempt in range(1, 4):
        response = self._call_generation_chat(
            messages=self._requirement_analysis_prompt_messages(
                input_packet=input_packet,
                required_obligations=required_obligations,
                extra_instruction=extra_instruction,
                previous_analysis=previous,
                validation_feedback=feedback,
            ),
            model=model,
            temperature=temperature,
            max_tokens=min(max_tokens, 6_000),
            timeout_seconds=timeout_seconds,
        )
        parsed = self._extract_deepseek_result(response)
        candidate = parsed.get("requirement_analysis")
        if isinstance(candidate, Mapping):
            candidate = dict(candidate)
            if "schema_version" not in candidate and isinstance(
                parsed.get("schema_version"), str
            ):
                candidate["schema_version"] = parsed["schema_version"]
            if "retrieval_plan" not in candidate and isinstance(
                parsed.get("retrieval_plan"), list
            ):
                candidate["retrieval_plan"] = parsed["retrieval_plan"]
            candidate, normalizations = _ports.normalize_requirement_local_endpoint(candidate)
        else:
            normalizations = []
        report = _ports.validate_requirement_analysis(
            candidate,
            input_packet,
            allowed_obligations=required_obligations,
        )
        report["normalizations"] = normalizations
        last_report = report
        if report["passed"]:
            return dict(report["requirement_analysis"]), report, attempt
        previous = candidate if isinstance(candidate, Mapping) else None
        feedback = report["violations"]
    raise _ports.DeepSeekIntegrationError(
        "Requirement analysis failed deterministic validation after three attempts: "
        + json.dumps(
            (last_report or {}).get("violations", [])[:8],
            ensure_ascii=False,
            separators=(",", ":"),
        ),
        debug={
            "failed_stage": "requirement_analysis",
            "requirement_validation": dict(last_report or {}),
            "model_calls": 3,
        },
    )


def _tamarin_plan_prompt_messages(
    self,
    *,
    input_packet: Mapping[str, Any],
    requirement_analysis: Mapping[str, Any],
    protocol_ir: Mapping[str, Any],
    retrieval_context: Mapping[str, Any],
    required_obligations: Sequence[str],
    extra_instruction: str,
    previous_plan: Mapping[str, Any] | None = None,
    validation_feedback: Sequence[Mapping[str, Any]] = (),
    _ports: Dependencies,
) -> list[dict[str, str]]:
    return [
        {
            "role": "system",
            "content": (
                "You are the rule-planning stage of a structured Tamarin generator. "
                "Convert the validated Protocol IR into a complete rule/lemma TamarinPlan. "
                "Do not emit Tamarin source or private chain-of-thought. Every IR transition "
                "must be covered exactly once, symbol tables must be copied exactly, witness "
                "and goal lemmas must be total, and every required leaf obligation must name "
                "its future trusted evidence source. Return one JSON object with key tamarin_plan."
            ),
        },
        {
            "role": "user",
            "content": json.dumps(
                {
                    "stage": "tamarin_planning",
                    "input_packet": dict(input_packet),
                    "requirement_analysis": dict(requirement_analysis),
                    "protocol_ir": dict(protocol_ir),
                    "retrieval_context": dict(retrieval_context),
                    "required_obligations": list(required_obligations),
                    "contract": _ports.tamarin_plan_contract(protocol_ir, required_obligations),
                    "previous_tamarin_plan": dict(previous_plan) if previous_plan else None,
                    "validation_feedback": [dict(item) for item in validation_feedback],
                    "extra_instruction": extra_instruction,
                    "rules": [
                        "Return JSON only and do not emit model_spthy.",
                        "Plan rule names that stage codegen must use verbatim.",
                        "Each covers_steps value appears exactly once across rules.",
                        "Setup, key-registration, reveal, and helper rules use covers_steps=[]; only a rule implementing an exact Protocol IR transition may claim its step number.",
                        "consumes_state, produces_state, emits_actions, and lemma uses_actions contain bare declared names only, such as AliceState or Accept, never Fr(...), In(...), Out(...), !Fact(...), or Accept(...).",
                        "Put fresh variables in fresh_values and network traffic in network_inputs/network_outputs, not in state fields.",
                        "For every covered step, copy that message's input_state, output_state, and action into the corresponding plan fields.",
                        "Plan exactly all witness and goal lemma names from Protocol IR.",
                        "A witness lemma uses every honest_trace_action.",
                        "LLM candidates never count as trusted evidence in obligation_map.",
                    ],
                },
                ensure_ascii=False,
                indent=2,
            ),
        },
    ]


def _validated_tamarin_plan(
    self,
    *,
    input_packet: Mapping[str, Any],
    requirement_analysis: Mapping[str, Any],
    protocol_ir: Mapping[str, Any],
    retrieval_context: Mapping[str, Any],
    required_obligations: Sequence[str],
    model: str,
    temperature: float,
    max_tokens: int,
    timeout_seconds: int,
    extra_instruction: str,
    existing_plan: Any = None,
    _ports: Dependencies,
) -> tuple[dict[str, Any], dict[str, Any], int]:
    if isinstance(existing_plan, Mapping):
        report = _ports.validate_tamarin_plan(
            existing_plan,
            protocol_ir,
            required_obligations=required_obligations,
        )
        if report["passed"]:
            return dict(report["tamarin_plan"]), report, 0
    previous: Mapping[str, Any] | None = None
    feedback: Sequence[Mapping[str, Any]] = ()
    last_report: dict[str, Any] | None = None
    for attempt in range(1, 4):
        response = self._call_generation_chat(
            messages=self._tamarin_plan_prompt_messages(
                input_packet=input_packet,
                requirement_analysis=requirement_analysis,
                protocol_ir=protocol_ir,
                retrieval_context=retrieval_context,
                required_obligations=required_obligations,
                extra_instruction=extra_instruction,
                previous_plan=previous,
                validation_feedback=feedback,
            ),
            model=model,
            temperature=temperature,
            max_tokens=min(max_tokens, 8_000),
            timeout_seconds=timeout_seconds,
        )
        parsed = self._extract_deepseek_result(response)
        candidate = parsed.get("tamarin_plan")
        report = _ports.validate_tamarin_plan(
            candidate,
            protocol_ir,
            required_obligations=required_obligations,
        )
        last_report = report
        if report["passed"]:
            return dict(report["tamarin_plan"]), report, attempt
        previous = candidate if isinstance(candidate, Mapping) else None
        feedback = report["violations"]
    raise _ports.DeepSeekIntegrationError(
        "TamarinPlan failed deterministic validation after three attempts: "
        + json.dumps(
            (last_report or {}).get("violations", [])[:8],
            ensure_ascii=False,
            separators=(",", ":"),
        ),
        debug={
            "failed_stage": "tamarin_plan",
            "tamarin_plan_validation": dict(last_report or {}),
        },
    )


def _validated_protocol_ir(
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
    _ports: Dependencies,
) -> tuple[dict[str, Any], dict[str, Any], int]:
    if isinstance(existing_ir, Mapping):
        existing_report = _ports.validate_protocol_ir(existing_ir, input_packet)
        if existing_report["passed"]:
            return dict(existing_report["protocol_ir"]), existing_report, 0

    previous_ir: Mapping[str, Any] | None = None
    feedback: Sequence[Mapping[str, Any]] = ()
    last_report: dict[str, Any] | None = None
    for attempt in range(1, 4):
        response = self._call_generation_chat(
            messages=self._protocol_ir_prompt_messages(
                input_packet=input_packet,
                retrieval_context=retrieval_context,
                extra_instruction=extra_instruction,
                previous_ir=previous_ir,
                validation_feedback=feedback,
            ),
            model=model,
            temperature=temperature,
            max_tokens=min(max_tokens, 8_000),
            timeout_seconds=timeout_seconds,
        )
        parsed = self._extract_deepseek_result(response)
        candidate = parsed.get("protocol_ir")
        report = _ports.validate_protocol_ir(candidate, input_packet)
        last_report = report
        if report["passed"]:
            return dict(report["protocol_ir"]), report, attempt
        previous_ir = candidate if isinstance(candidate, Mapping) else None
        feedback = report["violations"]
    codes = ", ".join(
        str(item.get("code")) for item in (last_report or {}).get("violations", [])[:8]
    )
    raise _ports.DeepSeekIntegrationError(
        "Protocol IR failed deterministic validation after three attempts"
        + (
            ": "
            + json.dumps(
                (last_report or {}).get("violations", [])[:8],
                ensure_ascii=False,
                separators=(",", ":"),
            )
            if codes
            else ""
        ),
        debug={
            "failed_stage": "protocol_ir",
            "ir_validation": dict(last_report or {}),
        },
    )


def _tamarin_prompt_messages(
    self,
    *,
    input_packet: Mapping[str, Any],
    protocol_ir: Mapping[str, Any],
    ir_validation: Mapping[str, Any],
    retrieval_context: Mapping[str, Any],
    extra_instruction: str,
    requirement_analysis: Mapping[str, Any] | None = None,
    tamarin_plan: Mapping[str, Any] | None = None,
    tamarin_plan_validation: Mapping[str, Any] | None = None,
    repair_diagnosis: Mapping[str, Any] | None = None,
    previous_model: str | None = None,
    previous_codegen_units: Sequence[Mapping[str, Any]] = (),
    previous_property_ast: Mapping[str, Any] | None = None,
    constraint_feedback: Sequence[Mapping[str, Any]] = (),
    _ports: Dependencies,
) -> list[dict[str, str]]:
    if not isinstance(tamarin_plan, Mapping):
        raise ValueError("deterministic codegen requires a validated TamarinPlan")
    return [
        {
            "role": "system",
            "content": (
                "You fill bounded typed rule AST units and a PropertyAST document for a validated Tamarin generator. "
                "The backend owns and deterministically renders the theory name, begin/end, "
                "builtins, functions, rule/lemma names, all lemma formulas, quantifiers, attacker-knowledge facts, "
                "unit ordering, punctuation, and layout. Return one JSON object with codegen_units, property_ast, "
                "explanation, diagnostics, and assumptions; model_spthy, lemma FormulaAST, or any complete Tamarin "
                "theory is forbidden. Supply exactly one typed rule AST for every frozen rule and one PropertyAST "
                "entry for every frozen lemma. Do not reinterpret, omit, reorder, or invent roles, messages, "
                "goals, facts, compromises, builtins, rules, or lemmas. When feedback is present, repair "
                "the previous rule units or PropertyAST without changing the frozen skeleton."
            ),
        },
        {
            "role": "user",
            "content": json.dumps(
                {
                    "stage": "tamarin_codegen",
                    "input_packet_sha256": ir_validation.get("input_packet_sha256"),
                    "protocol_ir_sha256": ir_validation.get("protocol_ir_sha256"),
                    "protocol_ir": dict(protocol_ir),
                    "requirement_analysis": (
                        dict(requirement_analysis) if requirement_analysis else None
                    ),
                    "tamarin_plan": dict(tamarin_plan) if tamarin_plan else None,
                    "tamarin_plan_sha256": (
                        tamarin_plan_validation.get("tamarin_plan_sha256")
                        if tamarin_plan_validation
                        else None
                    ),
                    "repair_diagnosis": (
                        dict(repair_diagnosis) if repair_diagnosis else None
                    ),
                    "retrieval_context": dict(retrieval_context),
                    "previous_source_sha256": (
                        _ports._sha256_text(previous_model) if previous_model else None
                    ),
                    "previous_codegen_units": [
                        dict(item)
                        for item in previous_codegen_units
                        if item.get("kind") == "rule"
                    ],
                    "previous_property_ast": (
                        dict(previous_property_ast)
                        if isinstance(previous_property_ast, Mapping)
                        else None
                    ),
                    "constraint_feedback": [dict(item) for item in constraint_feedback],
                    "deterministic_codegen_contract": _ports.deterministic_codegen_contract(
                        protocol_ir, tamarin_plan
                    ),
                    "required_witness_actions": list(
                        protocol_ir.get("honest_trace_actions", [])
                    ),
                    "repair_directive": (
                        "Repair previous_codegen_units and/or previous_property_ast to resolve every "
                        "constraint_feedback item. Change only rule fact arguments, let-binding terms, "
                        "and PropertyAST fields. Keep every rule and lemma name fixed and return both artifacts."
                        if constraint_feedback
                        else "Fill every typed rule and every PropertyAST entry in the frozen deterministic skeleton."
                    ),
                    "extra_instruction": extra_instruction,
                    "output_contract": {
                        "codegen_units": "exact typed rule AST list; no lemma units and no source text",
                        "property_ast": {
                            "schema_version": "1.0",
                            "properties": (
                                "list containing exactly one concrete property instance for each "
                                "name in deterministic_codegen_contract.property_ast.expected_lemmas"
                            ),
                        },
                        "explanation": "short rationale",
                        "diagnostics": ["known limitation"],
                        "assumptions": ["explicit assumption"],
                    },
                    "rules": [
                        "Never return model_spthy, Markdown, a theory declaration, begin, or end.",
                        "codegen_units contains rule units only; never return a kind=lemma unit.",
                        "property_ast is the output document itself and has exactly two top-level fields: schema_version and properties. Do not copy the property contract wrapper fields expected_lemmas, declared_actions, document, event_shape, property_shapes, or backend_owned into property_ast.",
                        "Fill exactly the planned rule names and exactly one PropertyAST entry per planned lemma.",
                        "Use the declared action_facts with their exact arities.",
                        "Use exactly the declared state_facts with their exact arity and persistence; never invent state facts.",
                        "Tamarin has no action/state/persistent declaration syntax: do not emit declaration lines; encode persistence only with !Fact(args) in rule premises and conclusions.",
                        "Every fresh ~x used by a rule must occur in Fr(~x) in that same rule, and every other rule variable must be bound by a premise or let expression.",
                        "Fill setup rules already fixed by the plan and never consume an unproduced linear fact.",
                        "For each PropertyAST event, use declared action names, exact arities, and unprefixed semantic variable identifiers.",
                        "For secrecy, identify the secret_event and secret_variable; never write K, quantifiers, timepoints, or a logical formula yourself.",
                        "For correspondence/agreement, shared variable names encode the intended data binding between trigger and witness.",
                        "For reachability, event list order is chronological when ordered=true; the backend creates timepoints and < constraints.",
                        "Repair constraint_feedback minimally when previous_codegen_units are supplied.",
                        "Use every planned rule name and lemma name verbatim.",
                        "Respect repair_diagnosis.allowed_changes and preserve every must_preserve binding.",
                    ],
                },
                ensure_ascii=False,
                indent=2,
            ),
        },
    ]


def _deterministic_codegen_candidate(
    self,
    parsed: Mapping[str, Any],
    *,
    protocol_ir: Mapping[str, Any],
    tamarin_plan: Mapping[str, Any],
    _ports: Dependencies,
) -> tuple[str | None, list[dict[str, Any]], dict[str, Any]]:
    raw_units = parsed.get("codegen_units")
    expected_lemmas = [
        str(row.get("name"))
        for row in tamarin_plan.get("lemmas", [])
        if isinstance(row, Mapping) and isinstance(row.get("name"), str)
    ]
    normalized_property_ast, property_normalizations = (
        _ports.normalize_property_ast_event_aliases(
            parsed.get("property_ast"), protocol_ir
        )
    )
    property_report = _ports.compile_property_ast(
        normalized_property_ast,
        protocol_ir,
        expected_lemmas=expected_lemmas,
    )
    property_report["normalizations"] = property_normalizations
    supply_violations: list[dict[str, Any]] = []
    if not isinstance(raw_units, list):
        model_rule_units: list[dict[str, Any]] = []
    else:
        model_rule_units = [
            dict(item)
            for item in raw_units
            if isinstance(item, Mapping) and item.get("kind") == "rule"
        ]
        for index, item in enumerate(raw_units):
            if not isinstance(item, Mapping) or item.get("kind") != "rule":
                supply_violations.append(
                    {
                        "code": "codegen.property.rules_only",
                        "path": f"codegen_units[{index}]",
                        "message": "the model may supply rule units only; lemma units are compiled from PropertyAST",
                        "facts": {"observed_kind": item.get("kind") if isinstance(item, Mapping) else None},
                    }
                )
    compiled_lemmas = [
        dict(item)
        for item in property_report.get("lemma_units", [])
        if isinstance(item, Mapping)
    ]
    report = _ports.validate_codegen_units(
        [*model_rule_units, *compiled_lemmas], protocol_ir, tamarin_plan
    )
    report["violations"] = [
        *property_report.get("violations", []),
        *supply_violations,
        *report.get("violations", []),
    ]
    report["passed"] = bool(
        property_report.get("passed")
        and not supply_violations
        and not report["violations"]
    )
    report["property_ast"] = property_report.get("property_ast")
    report["property_ast_validation"] = {
        key: value
        for key, value in property_report.items()
        if key not in {"lemma_units", "rendered_lemmas"}
    }
    public_report = {
        key: value for key, value in report.items() if key != "rendered_units"
    }
    units = [
        dict(item)
        for item in report.get("codegen_units", [])
        if isinstance(item, Mapping)
    ]
    if not report["passed"]:
        return None, units, public_report
    source = _ports.render_deterministic_theory(protocol_ir, tamarin_plan, units)
    return source, units, public_report


def _vost_patch_prompt_messages(
    self,
    *,
    input_packet: Mapping[str, Any],
    protocol_ir: Mapping[str, Any],
    tamarin_plan: Mapping[str, Any],
    parent_source: str,
    proof_state: Mapping[str, Any],
    repair_diagnosis: Mapping[str, Any] | None,
    retrieval_context: Mapping[str, Any],
    failed_patch_signatures: Sequence[str],
    candidate_index: int,
    extra_instruction: str,
    _ports: Dependencies,
) -> list[dict[str, str]]:
    open_obligations = [
        item
        for item in proof_state.get("open_obligations", [])
        if isinstance(item, str)
    ]
    if not open_obligations and repair_diagnosis:
        open_obligations = [
            item
            for item in repair_diagnosis.get("failed_obligations", [])
            if isinstance(item, str)
        ]
    target = open_obligations[0] if open_obligations else "Tamarin_check"
    property_ast_frozen = bool(proof_state.get("property_ast_frozen"))
    strategies = {
        1: "minimal_diagnostic_repair",
        2: "retrieved_analogous_repair",
        3: "structural_alternative",
        4: "conservative_binding_repair",
    }
    repair_strategy = strategies.get(candidate_index, "diverse_local_repair")
    return [
        {
            "role": "system",
            "content": (
                "You are VOST-CoT's local Tamarin patch synthesizer. Return one JSON "
                "object with typed_patch, diagnostics, assumptions, and explanation. "
                "typed_patch must use schema_version 2.0 and unit_ast objects; source text "
                "inside patch changes is forbidden. Do not regenerate the whole theory. "
                "The backend deterministically renders the AST, applies the hash-bound delta, "
                "and Tamarin—not you—judges it."
            ),
        },
        {
            "role": "user",
            "content": json.dumps(
                {
                    "stage": "vost_local_patch",
                    "candidate_index": candidate_index,
                    "repair_strategy": repair_strategy,
                    "input_packet": dict(input_packet),
                    "protocol_ir": dict(protocol_ir),
                    "tamarin_plan": dict(tamarin_plan),
                    "proof_state": dict(proof_state),
                    "repair_diagnosis": dict(repair_diagnosis or {}),
                    "retrieval_context": dict(retrieval_context),
                    "parent_model_spthy": parent_source,
                    "typed_ast_patch_contract": _ports.typed_ast_patch_contract(
                        base_source_sha256=_ports.source_sha256(parent_source),
                        obligation_id=target,
                    ),
                    "property_ast_frozen": property_ast_frozen,
                    "allowed_obligations": open_obligations or [target],
                    "failed_patch_signatures": list(failed_patch_signatures)[-32:],
                    "extra_instruction": extra_instruction,
                    "rules": [
                        "Return a schema 2.0 typed_patch JSON, not model_spthy or Markdown.",
                        (
                            "Use 1..4 replace_rule AST changes."
                            if property_ast_frozen
                            else "Use 1..4 replace/insert rule, lemma, source_lemma, or restriction AST changes."
                        ),
                        "Never put Tamarin source in changes[].content; provide changes[].unit_ast.",
                        "Use structured facts and structured lemma formulas; terms alone remain scalar strings.",
                        "base_source_sha256 must exactly match the supplied contract.",
                        "Do not change the theory name, builtins, message order, action/state signatures, or goal map.",
                        "Prefer a different local repair from failed transitions and other beam candidates.",
                        "For retrieved regressed/no_progress trajectories, treat the patch as an anti-pattern.",
                        (
                            "PropertyAST and every compiled lemma are frozen: use replace_rule only; "
                            "never modify, insert, or weaken a lemma/restriction and never insert a new rule."
                            if property_ast_frozen
                            else "Keep security-property semantics unchanged during repair."
                        ),
                    ],
                },
                ensure_ascii=False,
                indent=2,
            ),
        },
    ]
