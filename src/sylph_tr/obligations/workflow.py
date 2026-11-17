"""Executable LangGraph loop for obligation-guided Tamarin generation.

The mathematical hypergraph remains the certificate kernel.  LangGraph only
orchestrates candidate generation, trusted checking, evidence recording, and
bounded repair.  LLM output is never accepted as evidence.
"""

from __future__ import annotations

import json
import re
import time
from datetime import datetime, timezone
from typing import Any, Callable, Literal, Mapping, Sequence, TypedDict

from langgraph.graph import END, START, StateGraph

from sylph_tr.constraints import make_verifier_constraint, normalize_verifier_constraints
from sylph_tr.generation import (
    VostSearchStore,
    VERIFIER_FAILURE_TAXONOMY_VERSION,
    analyze_theory_variable_origins,
    build_repair_diagnosis,
    candidate_score,
    obligation_status_from_report,
    proof_state as build_proof_state,
    source_sha256,
    tamarin_plan_source_report,
    compile_protocol_dsl,
    apply_dsl_repair,
    enumerate_dsl_repairs,
    protocol_ir_projection,
    validate_requirement_analysis,
    validate_protocol_intent,
    build_search_state,
    classify_verifier_failure,
    strict_acceptance_report,
    verifier_failure_model_context,
    allowed_repair_templates_for_failures,
    build_generation_constraint_set,
    extract_known_protocol_symbols,
    protocol_dsl_contract,
    protocol_intent_from_requirement_analysis,
    score_generation_soft_constraints,
    search_state_key,
)
from sylph_tr.hashing import canonical_sha256, text_sha256

from .langgraph_adapter import route_after_audit
from .runtime import ObligationService
from .constraint_gates import (
    append_evidence_constraint_gate,
    append_tamarin_constraint_gates,
    build_static_constraint_gates,
    layered_constraint_summary,
)


Generator = Callable[[Mapping[str, Any]], Mapping[str, Any]]
Verifier = Callable[[str], Mapping[str, Any]]
TargetedVerifier = Callable[[str, list[str]], Mapping[str, Any]]
Retriever = Callable[[Mapping[str, Any]], Mapping[str, Any]]
RequirementAnalyzer = Callable[[Mapping[str, Any]], Mapping[str, Any]]
PaperACertifier = Callable[[Mapping[str, Any]], Mapping[str, Any]]
WorkflowRoute = Literal["accept", "retry_or_repair", "reject"]
ConstraintRoute = Literal["check", "retry_or_repair", "reject"]
GenerateRoute = Literal["constraint_gate", "retry_or_repair", "reject"]

SEARCH_ABLATION_SCHEMA_VERSION = "2.0"
SEARCH_ABLATIONS = frozenset(
    {
        "single_generation",
        "naive_retry",
        "rag_retry",
        "no_candidate_dedup",
        "no_transposition_table",
        "no_verification_cache",
        "no_trajectory_retrieval",
        "full_verifier_guided_search",
        "full_search_no_graphrag",
    }
)
DUPLICATE_CATEGORIES = frozenset(
    {
        "model_generation_duplicate",
        "ast_equivalent_duplicate",
        "search_state_duplicate",
    }
)

_DIVERSIFICATION_AXES = (
    "message_flow_structure",
    "state_lifecycle_structure",
    "event_parameter_binding",
    "role_knowledge_flow",
)


class GenerationWorkflowState(TypedDict, total=False):
    workflow_id: str
    input_packet: dict[str, Any]
    max_rounds: int
    remaining_budget: int
    round_index: int
    current_node: str
    route: str
    accepted: bool
    terminal_reason: str
    feedback: list[dict[str, Any]]
    history: list[dict[str, Any]]
    model_spthy: str
    confirmed_ir: Any
    bound_ir: dict[str, Any]
    explanation: str
    diagnostics: list[str]
    assumptions: list[str]
    verification: dict[str, Any]
    attempt: dict[str, Any]
    attempt_ids: list[str]
    graph_hash: str
    required_obligations: list[dict[str, Any]]
    constraint_report: dict[str, Any]
    constraint_history: list[dict[str, Any]]
    retrieval: dict[str, Any]
    retrieval_history: list[dict[str, Any]]
    ir_validation: dict[str, Any]
    requirement_analysis: dict[str, Any]
    requirement_validation: dict[str, Any]
    retrieval_plan: list[dict[str, Any]]
    tamarin_plan: dict[str, Any]
    tamarin_plan_validation: dict[str, Any]
    repair_diagnosis: dict[str, Any]
    repair_history: list[dict[str, Any]]
    generation_pipeline: dict[str, Any]
    candidate_pool: list[dict[str, Any]]
    search_frontier: list[dict[str, Any]]
    search_tree: list[dict[str, Any]]
    proof_state: dict[str, Any]
    failed_patch_signatures: list[str]
    duplicate_candidates: list[dict[str, Any]]
    candidate_verification_events: list[dict[str, Any]]
    search_metrics: dict[str, Any]
    search_config: dict[str, Any]
    search_dag: dict[str, Any]
    verification_cache: dict[str, Any]
    targeted_verification: dict[str, Any]
    codegen_units: list[dict[str, Any]]
    codegen_validation: dict[str, Any]
    property_ast: dict[str, Any]
    property_ast_validation: dict[str, Any]
    variable_origin_analysis: dict[str, Any]
    protocol_intent: dict[str, Any]
    protocol_intent_validation: dict[str, Any]
    protocol_dsl: dict[str, Any]
    dsl_validation: dict[str, Any]
    knowledge_flow: dict[str, Any]
    state_lifecycle: dict[str, Any]
    compiler_report: dict[str, Any]
    rule_ast: dict[str, Any]
    typed_patch: dict[str, Any]
    patch_validation: dict[str, Any]
    patch_signature: str
    repair_decision: dict[str, Any]
    repair_audit: dict[str, Any]
    rag_evidence: dict[str, Any]
    cegis: dict[str, Any]
    model_calls: int
    model_usage: list[dict[str, Any]]
    model_call_records: list[dict[str, Any]]
    model_call_evidence_schema_version: str
    model_call_evidence_root_sha256: str
    certificate_evidence_chain: dict[str, Any]
    certificate_evidence_chain_sha256: str
    execution_events: list[dict[str, Any]]
    artifact_bindings: dict[str, Any]
    artifact_bindings_sha256: str
    search_state: dict[str, Any]
    strict_acceptance: dict[str, Any]
    structured_failure: dict[str, Any]
    constraints: list[dict[str, Any]]
    generation_constraints: dict[str, Any]
    constraint_gates: list[dict[str, Any]]
    layered_constraint_report: dict[str, Any]
    paper_a_certification: dict[str, Any]
    tamarin_calls: int


def _canonical_hash(value: Any) -> str:
    return canonical_sha256(value)


def _text_hash(value: str) -> str:
    return text_sha256(value)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _model_safe_feedback(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Keep verifier identifiers and bounded facts, never raw checker prose."""

    safe_fact_keys = {
        "failure_type", "failure_types", "constraint_code", "constraint_id",
        "return_code", "stage", "outcome", "observed", "lemma", "category",
        "steps", "path", "target", "failed_stages", "source_locations",
        "verification_report_sha256", "stderr_sha256", "stdout_sha256",
        "rerun_gates", "repair_templates", "terminal_policy",
    }
    projected: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        facts = row.get("facts") if isinstance(row.get("facts"), Mapping) else {}
        item = {
            key: row.get(key)
            for key in (
                "obligation_id", "verdict", "code", "constraint_id",
                "failure_type", "category", "severity", "target",
                "evidence_refs",
            )
            if row.get(key) is not None
        }
        item["facts"] = {
            key: facts.get(key) for key in safe_fact_keys
            if facts.get(key) is not None
        }
        projected.append(item)
    return projected


def _artifact_hashes(state: Mapping[str, Any]) -> dict[str, str]:
    fields = (
        "input_packet", "requirement_analysis", "retrieval", "protocol_intent",
        "protocol_dsl", "tamarin_plan", "rule_ast", "property_ast",
        "constraint_report", "verification", "attempt",
    )
    hashes: dict[str, str] = {}
    for field in fields:
        value = state.get(field)
        if isinstance(value, Mapping) and value:
            hashes[field] = _canonical_hash(value)
    source = state.get("model_spthy")
    if isinstance(source, str) and source:
        hashes["model_spthy"] = _text_hash(source)
    return hashes


def _stage_map(report: Mapping[str, Any]) -> dict[str, Mapping[str, Any]]:
    results = report.get("results")
    if not isinstance(results, list) or not results or not isinstance(results[0], Mapping):
        return {}
    stages = results[0].get("stages")
    if not isinstance(stages, list):
        return {}
    return {
        str(stage.get("name")): stage
        for stage in stages
        if isinstance(stage, Mapping) and isinstance(stage.get("name"), str)
    }


def _verification_stage_passed(
    report: Mapping[str, Any], stage_name: str
) -> bool | None:
    """Return a real checker stage observation across every reported result."""

    observed: list[bool] = []
    results = report.get("results")
    if not isinstance(results, list):
        return None
    for result in results:
        if not isinstance(result, Mapping):
            continue
        stages = result.get("stages")
        if not isinstance(stages, list):
            continue
        for stage in stages:
            if (
                isinstance(stage, Mapping)
                and stage.get("name") == stage_name
            ):
                observed.append(stage.get("outcome") == "passed")
    return all(observed) if observed else None


def _paper_a_passed(certification: Mapping[str, Any] | None) -> bool:
    return bool(
        certification is None
        or (
            certification.get("accepted") is True
            and certification.get("decision") == "pass"
        )
    )


def _paper_a_hash(certification: Mapping[str, Any] | None) -> str | None:
    if not isinstance(certification, Mapping):
        return None
    value = certification.get("certification_sha256")
    return value if isinstance(value, str) else None


def _paper_a_failure_codes(
    certification: Mapping[str, Any] | None,
) -> list[str]:
    """Return bounded opaque codes safe for the Paper-B repair loop."""

    codes: list[str] = []

    def collect(value: Any) -> None:
        if isinstance(value, Mapping):
            code = value.get("code")
            if isinstance(code, str) and code:
                codes.append(code)
            for key in ("diagnostics", "results", "certificate", "gate"):
                collect(value.get(key))
        elif isinstance(value, list):
            for item in value:
                collect(item)

    collect(certification)
    return list(dict.fromkeys(codes))[:32] or ["paper_a.certification_failed"]


def _obligations(stage: Mapping[str, Any] | None) -> list[Mapping[str, Any]]:
    if not isinstance(stage, Mapping):
        return []
    details = stage.get("details")
    if not isinstance(details, Mapping):
        return []
    items = details.get("obligations")
    return [item for item in items if isinstance(item, Mapping)] if isinstance(items, list) else []


def _lemma_body(source: str, lemma: str, *, exists_trace: bool) -> str | None:
    quantifier = r"exists-trace\s*" if exists_trace else r"(?!exists-trace)"
    pattern = re.compile(
        rf"(?is)\blemma\s+{re.escape(lemma)}\b(?:\s*\[[^\]]*\])?\s*:\s*"
        rf"{quantifier}\s*\"(?P<body>.*?)\""
    )
    match = pattern.search(source)
    return match.group("body") if match else None


def _normalized_ir(raw: Any, input_packet: Mapping[str, Any]) -> dict[str, Any]:
    interpretation = raw if isinstance(raw, Mapping) else {"raw": raw}
    return {
        "source_packet": dict(input_packet),
        "source_packet_sha256": _canonical_hash(input_packet),
        "interpretation": dict(interpretation),
    }


def _rule_action_names(source: str) -> set[str]:
    names: set[str] = set()
    for match in re.finditer(r"(?s)--\s*\[(?P<actions>.*?)\]\s*->", source):
        names.update(
            fact.group(1)
            for fact in re.finditer(r"\b([A-Z][A-Za-z0-9_]*)\s*\(", match.group("actions"))
        )
    return names


def _fact_calls(source: str) -> list[tuple[str, int, bool]]:
    """Extract fact name/arity/persistence while respecting nested terms."""

    calls: list[tuple[str, int, bool]] = []
    pattern = re.compile(r"(?P<persistent>!)?\b(?P<name>[A-Z][A-Za-z0-9_]*)\s*\(")
    for match in pattern.finditer(source):
        start = match.end()
        depth = 1
        commas = 0
        has_content = False
        index = start
        while index < len(source) and depth:
            char = source[index]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            elif char == "," and depth == 1:
                commas += 1
            elif depth == 1 and not char.isspace():
                has_content = True
            index += 1
        if depth == 0:
            calls.append(
                (
                    match.group("name"),
                    commas + 1 if has_content else 0,
                    bool(match.group("persistent")),
                )
            )
    return calls


def _timed_fact_calls(formula: str) -> list[tuple[str, str]]:
    """Return action-fact calls and explicit Tamarin timepoint variables.

    A regular expression such as ``Fact([^)]*)`` stops at the first nested
    crypto term (for example ``Sign(B, sign(m, sk))``) and therefore reports
    a false negative.  This scanner balances parentheses before checking the
    ``@ #i`` suffix.
    """

    calls: list[tuple[str, str]] = []
    pattern = re.compile(r"\b(?P<name>[A-Z][A-Za-z0-9_]*)\s*\(")
    for match in pattern.finditer(formula):
        depth = 1
        index = match.end()
        while index < len(formula) and depth:
            if formula[index] == "(":
                depth += 1
            elif formula[index] == ")":
                depth -= 1
            index += 1
        if depth:
            continue
        timepoint = re.match(
            r"\s*@\s*#?(?P<name>[A-Za-z][A-Za-z0-9_]*)",
            formula[index:],
        )
        if timepoint:
            calls.append((match.group("name"), timepoint.group("name")))
    return calls


def _timed_fact_names(formula: str) -> set[str]:
    return {name for name, _timepoint in _timed_fact_calls(formula)}


def _rule_unbound_variables(source: str) -> dict[str, list[str]]:
    """Conservatively detect variables used outside a rule's premises.

    This is a fast pre-Tamarin guard for common LLM mistakes.  Public-sort
    variables (``$A``) are intentionally exempt because Tamarin permits them
    without ``Fr``; the real derivation checker remains authoritative.
    """

    rule_pattern = re.compile(
        r"(?ims)^\s*rule\s+(?P<name>[A-Za-z][A-Za-z0-9_]*)"
        r"(?:\s*\[[^\]]*\])?\s*:\s*(?P<body>.*?)"
        r"(?=^\s*(?:rule|lemma|restriction|equations|end)\b|\Z)"
    )
    shape = re.compile(
        r"(?s)\[(?P<premises>.*?)\]\s*--\s*\[(?P<actions>.*?)\]\s*->\s*"
        r"\[(?P<conclusions>.*?)\]"
    )
    token = re.compile(r"(?<![A-Za-z0-9_'])[$~]?[A-Za-z][A-Za-z0-9_]*")

    def variables(text: str) -> set[str]:
        found: set[str] = set()
        for item in token.finditer(text):
            value = item.group(0)
            if value.startswith("$"):
                continue
            suffix = text[item.end() :]
            if re.match(r"\s*\(", suffix):
                continue
            if value in {"let", "in", "true", "false"}:
                continue
            found.add(value)
        return found

    violations: dict[str, list[str]] = {}
    for rule in rule_pattern.finditer(source):
        body = rule.group("body")
        parts = shape.search(body)
        if not parts:
            continue
        bound = variables(parts.group("premises"))
        let_block = re.search(r"(?ims)^\s*let\s+(?P<bindings>.*?)^\s*in\s*$", body)
        if let_block:
            bound.update(
                match.group("name")
                for match in re.finditer(
                    r"(?m)^\s*(?P<name>[A-Za-z][A-Za-z0-9_]*)\s*=",
                    let_block.group("bindings"),
                )
            )
        used = variables(parts.group("actions") + " " + parts.group("conclusions"))
        unbound = sorted(used - bound)
        if unbound:
            violations[rule.group("name")] = unbound
    return violations


def _rule_state_fact_signatures(
    source: str,
    *,
    action_names: set[str],
) -> dict[str, dict[str, set[Any]]]:
    signatures: dict[str, dict[str, set[Any]]] = {}
    rule_pattern = re.compile(
        r"(?ims)^\s*rule\s+[A-Za-z][A-Za-z0-9_]*(?:\s*\[[^\]]*\])?\s*:\s*"
        r"(?P<body>.*?)(?=^\s*(?:rule|lemma|restriction|equations|end)\b|\Z)"
    )
    reserved = {"Fr", "In", "Out"}
    for rule in rule_pattern.finditer(source):
        body = re.sub(r"(?s)--\s*\[.*?\]\s*->", " --> ", rule.group("body"))
        for name, arity, persistent in _fact_calls(body):
            if name in reserved or name in action_names:
                continue
            entry = signatures.setdefault(name, {"arities": set(), "persistent": set()})
            entry["arities"].add(arity)
            entry["persistent"].add(persistent)
    return signatures


def generation_constraint_report(
    *,
    source: str,
    confirmed_ir: Any,
    input_packet: Mapping[str, Any],
) -> dict[str, Any]:
    """Check the hard, generation-time contract before invoking Tamarin.

    This gate does not certify proofs.  It rejects candidates that cannot even
    instantiate the obligation interface required for trusted checking.
    """

    violations: list[dict[str, Any]] = []

    def reject(
        code: str,
        obligation_id: str,
        message: str,
        **facts: Any,
    ) -> None:
        violations.append(
            make_verifier_constraint(
                code,
                message,
                source="constraint_gate",
                target=facts.get("path"),
                expected=facts.get("expected"),
                actual=facts.get("actual", facts.get("observed")),
                allowed_values=facts.get("allowed_values"),
                related_obligations=[obligation_id],
                facts=facts,
            )
        )

    if "```" in source:
        reject(
            "source.markdown_fence",
            "O_proof",
            "model_spthy must contain raw Tamarin source without Markdown fences",
        )
    if not re.search(r"(?im)^\s*theory\s+[A-Za-z][A-Za-z0-9_]*\s*$", source):
        reject("source.theory", "O_proof", "a theory declaration is required")
    if not re.search(r"(?im)^\s*begin\s*$", source) or not re.search(
        r"(?im)^\s*end\s*$", source
    ):
        reject("source.boundary", "O_proof", "theory begin/end boundaries are required")
    if re.search(r"(?im)^\s*all-traces\b", source):
        reject(
            "lemma.all_traces_keyword",
            "O_proof",
            "ordinary universal Tamarin lemmas must not use an all-traces keyword",
        )

    if not isinstance(confirmed_ir, Mapping):
        reject("ir.object", "O_anchor", "confirmed_ir must be a JSON object")
        ir: Mapping[str, Any] = {}
    else:
        ir = confirmed_ir

    bare_action = re.compile(r"^[A-Z][A-Za-z0-9_]*$")
    honest_actions = ir.get("honest_trace_actions")
    if not isinstance(honest_actions, list) or not honest_actions:
        reject(
            "ir.honest_actions",
            "O_cov",
            "honest_trace_actions must be a non-empty list of bare action-fact names",
        )
        action_names: list[str] = []
    else:
        action_names = [item for item in honest_actions if isinstance(item, str)]
        invalid_actions = [
            item
            for item in honest_actions
            if not isinstance(item, str) or not bare_action.fullmatch(item)
        ]
        if invalid_actions or len(action_names) != len(set(action_names)):
            reject(
                "ir.action_name",
                "O_cov",
                "actions must be unique bare fact names such as Send, Accept, or Complete",
                invalid_actions=invalid_actions,
            )

    rule_actions = _rule_action_names(source)
    missing_rule_actions = sorted(set(action_names) - rule_actions)
    if missing_rule_actions:
        reject(
            "source.rule_action_coverage",
            "O_cov",
            "every honest trace action must occur on a rule action label",
            missing_actions=missing_rule_actions,
            observed_rule_actions=sorted(rule_actions),
        )

    state_facts = ir.get("state_facts", [])
    declared_state: dict[str, tuple[int, bool]] = {}
    if isinstance(state_facts, list):
        for fact in state_facts:
            if (
                isinstance(fact, Mapping)
                and isinstance(fact.get("name"), str)
                and isinstance(fact.get("arity"), int)
                and isinstance(fact.get("persistent", False), bool)
            ):
                declared_state[fact["name"]] = (
                    fact["arity"],
                    fact.get("persistent", False),
                )
    observed_state = _rule_state_fact_signatures(
        source,
        action_names=rule_actions,
    )
    undeclared_state = sorted(set(observed_state) - set(declared_state))
    missing_state = sorted(set(declared_state) - set(observed_state))
    mismatched_state = {
        name: {
            "expected_arity": declared_state[name][0],
            "observed_arities": sorted(observed_state[name]["arities"]),
            "expected_persistent": declared_state[name][1],
            "observed_persistent": sorted(observed_state[name]["persistent"]),
        }
        for name in sorted(set(declared_state) & set(observed_state))
        if observed_state[name]["arities"] != {declared_state[name][0]}
        or observed_state[name]["persistent"] != {declared_state[name][1]}
    }
    if undeclared_state or missing_state or mismatched_state:
        reject(
            "source.state_fact_symbol_table",
            "O_sim",
            "rule state facts must exactly match the validated IR symbol table",
            undeclared_state_facts=undeclared_state,
            unused_declared_state_facts=missing_state,
            mismatched_state_facts=mismatched_state,
        )

    unbound_rule_variables = _rule_unbound_variables(source)
    if unbound_rule_variables:
        reject(
            "source.rule_variable_binding",
            "O_sim",
            "every non-public rule variable used by an action or conclusion must be bound by a premise",
            rules=unbound_rule_variables,
        )

    messages = ir.get("messages")
    if not isinstance(messages, list) or not messages:
        reject("ir.messages", "O_sim", "messages must contain at least one IR transition")
    else:
        invalid_messages = []
        for index, message in enumerate(messages):
            if not isinstance(message, Mapping):
                invalid_messages.append(index)
                continue
            action = message.get("action")
            if (
                not isinstance(message.get("sender"), str)
                or not isinstance(message.get("receiver"), str)
                or not isinstance(action, str)
                or action not in action_names
            ):
                invalid_messages.append(index)
        if invalid_messages:
            reject(
                "ir.message_mapping",
                "O_sim",
                "each message needs sender, receiver, and an action from honest_trace_actions",
                invalid_indices=invalid_messages,
            )

    classes = ir.get("parameter_classes")
    witness_map = ir.get("witness_lemma_map")
    if not isinstance(classes, list) or not classes or not all(
        isinstance(item, str) and item for item in classes
    ):
        reject(
            "ir.parameter_classes",
            "O_live_theta",
            "parameter_classes must be a non-empty list",
        )
        parameter_classes: list[str] = []
    else:
        parameter_classes = classes
    if not isinstance(witness_map, Mapping):
        reject(
            "ir.witness_map",
            "O_live_theta",
            "witness_lemma_map must map every parameter class to a lemma",
        )
        witnesses: Mapping[str, Any] = {}
    else:
        witnesses = witness_map

    witness_bodies: dict[str, str] = {}
    for parameter_class in parameter_classes:
        lemma = witnesses.get(parameter_class)
        body = (
            _lemma_body(source, lemma, exists_trace=True)
            if isinstance(lemma, str)
            else None
        )
        if body is None:
            reject(
                "source.witness_lemma",
                "O_live_theta",
                "each parameter class needs a declared exists-trace witness lemma",
                parameter_class=parameter_class,
                lemma=lemma,
            )
        else:
            witness_bodies[parameter_class] = body

    for action in action_names:
        uncovered = [
            parameter_class
            for parameter_class, body in witness_bodies.items()
            if action not in _timed_fact_names(body)
        ]
        if uncovered:
            reject(
                "source.witness_action_timepoint",
                "O_cov",
                "every witness must contain each honest action with an @ timepoint",
                action=action,
                uncovered_parameter_classes=uncovered,
            )

    ordered_transition_actions = [
        message.get("action")
        for message in messages
        if isinstance(message, Mapping) and isinstance(message.get("action"), str)
    ] if isinstance(messages, list) else []
    distinct_transition_actions = list(dict.fromkeys(ordered_transition_actions))
    for parameter_class, body in witness_bodies.items():
        calls = [
            (name, timepoint)
            for name, timepoint in _timed_fact_calls(body)
            if name in distinct_transition_actions
        ]
        timepoints_by_action = {
            action: next((timepoint for name, timepoint in calls if name == action), None)
            for action in distinct_transition_actions
        }
        observed = [value for value in timepoints_by_action.values() if value]
        if (
            len(distinct_transition_actions) > 1
            and len(observed) == len(distinct_transition_actions)
            and len(set(observed)) != len(observed)
        ):
            reject(
                "source.witness_distinct_timepoints",
                "O_live_theta",
                "distinct honest actions in a witness must not be forced onto the same trace node",
                parameter_class=parameter_class,
                action_timepoints=timepoints_by_action,
            )

    goals = input_packet.get("security_goals")
    required_goals = [item for item in goals if isinstance(item, str)] if isinstance(goals, list) else []
    mappings = ir.get("goal_lemma_map")
    mapped: dict[str, str] = {}
    duplicate_goals: list[str] = []
    if isinstance(mappings, list):
        for mapping in mappings:
            if not isinstance(mapping, Mapping):
                continue
            goal = mapping.get("goal")
            lemma = mapping.get("lemma")
            if isinstance(goal, str) and isinstance(lemma, str):
                if goal in mapped:
                    duplicate_goals.append(goal)
                mapped[goal] = lemma
    else:
        reject(
            "ir.goal_map",
            "O_pres_snd",
            "goal_lemma_map must be a list mapping exact goals to lemmas",
        )
    missing_goals = [goal for goal in required_goals if goal not in mapped]
    extra_goals = [goal for goal in mapped if goal not in required_goals]
    if missing_goals or extra_goals or duplicate_goals:
        reject(
            "ir.goal_bijection",
            "O_pres_snd",
            "goal_lemma_map must map every exact input goal once and only once",
            missing_goals=missing_goals,
            extra_goals=extra_goals,
            duplicate_goals=duplicate_goals,
        )
    for goal in required_goals:
        lemma = mapped.get(goal)
        if not lemma:
            continue
        exists_body = _lemma_body(source, lemma, exists_trace=True)
        universal_body = _lemma_body(source, lemma, exists_trace=False)
        body = exists_body if exists_body is not None else universal_body
        if body is None:
            reject(
                "source.goal_lemma",
                "O_pres_snd",
                "each exact goal must map to a declared Tamarin lemma",
                goal=goal,
                lemma=lemma,
            )
        else:
            declared_goal_actions = {
                item.get("name")
                for item in ir.get("action_facts", [])
                if isinstance(item, Mapping) and isinstance(item.get("name"), str)
            }
            has_timed_anchor = bool(_timed_fact_names(body) & declared_goal_actions)
            if not declared_goal_actions or has_timed_anchor:
                continue
            reject(
                "source.goal_timepoint",
                "O_pres_snd",
                "mapped goal lemmas must refer to action facts at explicit timepoints",
                goal=goal,
                lemma=lemma,
            )

    violations = normalize_verifier_constraints(
        violations, source="constraint_gate", phase="static_validation"
    )
    required_generation_obligations = [
        "O_anchor",
        "O_sim",
        "O_cov",
        "O_live_theta",
        "O_pres_snd",
        "O_proof",
    ]
    failed_obligations = sorted(
        {
            item["obligation_id"]
            for item in violations
            if item["obligation_id"] in required_generation_obligations
        }
    )
    satisfied_obligations = [
        item for item in required_generation_obligations if item not in failed_obligations
    ]
    return {
        "schema_version": "1.0",
        "passed": not violations,
        "closed": not violations,
        "required_generation_obligations": required_generation_obligations,
        "satisfied_generation_obligations": satisfied_obligations,
        "failed_generation_obligations": failed_obligations,
        "checked_constraints": [
            "raw_theory",
            "bare_action_names",
            "rule_action_coverage",
            "state_fact_symbol_table",
            "message_action_mapping",
            "parameter_witness_totality",
            "witness_action_timepoints",
            "exact_goal_lemma_bijection",
            "goal_lemma_timepoints",
        ],
        "violations": violations,
        "source_sha256": _text_hash(source),
        "ir_sha256": _canonical_hash(confirmed_ir),
    }


def dsl_generation_constraint_report(
    *,
    source: str,
    protocol_intent: Any,
    protocol_dsl: Any,
    input_packet: Mapping[str, Any],
) -> dict[str, Any]:
    """Recompile the typed DSL and bind every downstream artifact before Tamarin.

    This is deliberately independent from model-supplied validation flags.  A
    candidate only passes when the backend can validate and byte-for-byte
    reproduce its source from the canonical DSL.
    """

    violations: list[dict[str, Any]] = []
    intent_report = validate_protocol_intent(protocol_intent, input_packet)
    if not intent_report["passed"]:
        violations.extend(
            {
                **dict(item),
                "code": "intent." + str(item.get("code", "invalid")),
                "constraint_id": "intent." + str(item.get("code", "invalid")),
                "source": "protocol_intent",
                "obligation_id": "O_anchor",
                "related_obligations": ["O_anchor"],
            }
            for item in intent_report.get("violations", [])
            if isinstance(item, Mapping)
        )
    try:
        compiled = compile_protocol_dsl(protocol_dsl)
    except (TypeError, ValueError, KeyError) as exc:
        compiled = {}
        violations.append(
            {
                "code": "dsl.compile_failed",
                "path": "protocol_dsl",
                "message": str(exc),
                "facts": {},
                "obligation_id": "O_sim",
            }
        )
    if compiled and compiled.get("model_spthy") != source:
        violations.append(
            {
                "code": "dsl.source_binding",
                "path": "model_spthy",
                "message": "source is not the byte-deterministic compilation of protocol_dsl",
                "facts": {
                    "expected_sha256": compiled.get("model_sha256"),
                    "observed_sha256": _text_hash(source),
                },
                "obligation_id": "O_proof",
            }
        )
    if compiled:
        projection = protocol_ir_projection(compiled["protocol_dsl"], compiled)
        legacy = generation_constraint_report(
            source=source,
            confirmed_ir=projection,
            input_packet=input_packet,
        )
        violations.extend(
            dict(item)
            for item in legacy.get("violations", [])
            if isinstance(item, Mapping)
        )
    violations = normalize_verifier_constraints(
        violations, source="constraint_gate", phase="static_validation"
    )
    required = ["O_anchor", "O_sim", "O_cov", "O_live_theta", "O_pres_snd", "O_proof"]
    failed = sorted(
        {
            str(item.get("obligation_id"))
            for item in violations
            if item.get("obligation_id") in required
        }
    )
    return {
        "schema_version": "dsl-1.0",
        "passed": not violations,
        "closed": not violations,
        "required_generation_obligations": required,
        "satisfied_generation_obligations": [item for item in required if item not in failed],
        "failed_generation_obligations": failed,
        "checked_constraints": [
            "protocol_intent_exact_goal_binding",
            "typed_dsl_validation",
            "knowledge_flow",
            "state_lifecycle",
            "byte_deterministic_recompile",
            "action_property_binding",
            "source_hash_binding",
        ],
        "violations": violations,
        "source_sha256": _text_hash(source),
        "protocol_intent_sha256": intent_report.get("protocol_intent_sha256"),
        "protocol_dsl_sha256": compiled.get("protocol_dsl_sha256"),
        "compiler_report": compiled.get("compiler_report", {}),
        "dsl_validation": compiled.get("dsl_validation", {}),
        "knowledge_flow": compiled.get("knowledge_flow", {}),
        "state_lifecycle": compiled.get("state_lifecycle", {}),
        "compatibility_ir": (
            protocol_ir_projection(compiled["protocol_dsl"], compiled)
            if compiled
            else {}
        ),
    }


def _evaluation(
    obligation_id: str,
    *,
    source: str,
    bound_ir: Mapping[str, Any],
    report: Mapping[str, Any],
    input_packet: Mapping[str, Any],
) -> dict[str, Any]:
    stages = _stage_map(report)
    syntax = stages.get("syntax_wellformed")
    executable = _obligations(stages.get("executability"))
    properties = _obligations(stages.get("property_verification"))
    verified_exec = {
        str(item.get("lemma"))
        for item in executable
        if item.get("observed") == "verified"
    }
    verified_properties = {
        str(item.get("lemma"))
        for item in properties
        if item.get("observed") == "verified"
    }
    all_proofs = executable + properties
    syntax_details = syntax.get("details") if isinstance(syntax, Mapping) else None
    action_arities = (
        syntax_details.get("action_arities", {})
        if isinstance(syntax_details, Mapping)
        else {}
    )
    interpretation = bound_ir.get("interpretation")
    ir = interpretation if isinstance(interpretation, Mapping) else {}
    assumptions: list[str] = []
    verdict = "unknown"
    facts: dict[str, Any] = {}

    if obligation_id == "O_anchor":
        expected = _canonical_hash(input_packet)
        actual = bound_ir.get("source_packet_sha256")
        verdict = "discharged" if actual == expected and bound_ir.get("source_packet") == dict(input_packet) else "failed"
        assumptions = [
            "The user-supplied natural-language requirements are the semantic trust anchor; "
            "this check proves exact provenance, not correctness of the user's prose."
        ]
        facts = {"expected_source_packet_sha256": expected, "actual": actual}

    elif obligation_id == "O_runtime":
        structured = bool(stages) and isinstance(report.get("checker"), Mapping)
        verdict = "discharged" if structured else "unknown"
        facts = {"stage_names": sorted(stages), "checker": report.get("checker")}

    elif obligation_id == "O_provenance":
        verdict = "discharged"
        facts = {
            "source_sha256": _text_hash(str(input_packet.get("natural_language", ""))),
            "ir_sha256": _canonical_hash(bound_ir),
            "model_sha256": _text_hash(source),
            "report_sha256": _canonical_hash(report),
        }

    elif obligation_id == "O_proof":
        syntax_ok = isinstance(syntax, Mapping) and syntax.get("outcome") == "passed"
        complete = bool(all_proofs) and all(item.get("observed") == "verified" for item in all_proofs)
        verdict = "discharged" if syntax_ok and complete else ("failed" if all_proofs else "unknown")
        facts = {"syntax_ok": syntax_ok, "proofs": [dict(item) for item in all_proofs]}

    elif obligation_id == "O_live_theta":
        classes = ir.get("parameter_classes")
        witness_map = ir.get("witness_lemma_map")
        valid_classes = isinstance(classes, list) and bool(classes) and all(isinstance(item, str) and item for item in classes)
        valid_map = isinstance(witness_map, Mapping)
        missing = []
        if valid_classes and valid_map:
            for parameter_class in classes:
                lemma = witness_map.get(parameter_class)
                if not isinstance(lemma, str) or lemma not in verified_exec or _lemma_body(source, lemma, exists_trace=True) is None:
                    missing.append(parameter_class)
        verdict = "discharged" if valid_classes and valid_map and not missing else ("failed" if executable else "unknown")
        facts = {"parameter_classes": classes, "witness_lemma_map": witness_map, "missing": missing}

    elif obligation_id == "O_cov":
        actions = ir.get("honest_trace_actions")
        witness_map = ir.get("witness_lemma_map")
        witness_bodies = []
        if isinstance(witness_map, Mapping):
            for lemma in witness_map.values():
                if isinstance(lemma, str) and lemma in verified_exec:
                    body = _lemma_body(source, lemma, exists_trace=True)
                    if body is not None:
                        witness_bodies.append(body)
        missing_actions = []
        if isinstance(actions, list) and actions:
            for action in actions:
                if (
                    not isinstance(action, str)
                    or action not in action_arities
                    or not any(re.search(rf"\b{re.escape(action)}\s*\(", body) for body in witness_bodies)
                ):
                    missing_actions.append(action)
        verdict = "discharged" if isinstance(actions, list) and bool(actions) and witness_bodies and not missing_actions else ("failed" if executable else "unknown")
        facts = {"honest_trace_actions": actions, "missing_actions": missing_actions}

    elif obligation_id == "O_pres_snd":
        goals = input_packet.get("security_goals")
        mappings = ir.get("goal_lemma_map")
        mapped: dict[str, str] = {}
        if isinstance(mappings, list):
            for item in mappings:
                if isinstance(item, Mapping) and isinstance(item.get("goal"), str) and isinstance(item.get("lemma"), str):
                    mapped[item["goal"]] = item["lemma"]
        required = [goal for goal in goals if isinstance(goal, str)] if isinstance(goals, list) else []
        verified_goal_lemmas = verified_exec | verified_properties
        missing = [goal for goal in required if mapped.get(goal) not in verified_goal_lemmas]
        bodies_ok = all(
            _lemma_body(source, mapped[goal], exists_trace=False) is not None
            or _lemma_body(source, mapped[goal], exists_trace=True) is not None
            for goal in required
            if goal in mapped
        )
        verdict = "discharged" if required and not missing and bodies_ok else ("failed" if properties else "unknown")
        assumptions = [
            "Property preservation is conditional on the confirmed IR mapping each exact user goal "
            "to the intended Tamarin lemma formula."
        ]
        facts = {"goal_lemma_map": mapped, "missing_goals": missing, "lemma_bodies_present": bodies_ok}

    elif obligation_id == "O_sim":
        messages = ir.get("messages")
        actions = ir.get("honest_trace_actions")
        mapped_actions = []
        if isinstance(messages, list):
            mapped_actions = [
                item.get("action")
                for item in messages
                if isinstance(item, Mapping) and isinstance(item.get("action"), str)
            ]
        action_set = set(actions) if isinstance(actions, list) else set()
        valid = bool(messages) and len(mapped_actions) == len(messages) and set(mapped_actions).issubset(action_set)
        verdict = "discharged" if valid else "unknown"
        assumptions = [
            "Trace simulation is checked over the finite confirmed-IR action abstraction alpha; "
            "it is not a completeness proof for unrestricted natural-language semantics."
        ]
        facts = {"message_count": len(messages) if isinstance(messages, list) else 0, "mapped_actions": mapped_actions}

    return {
        "obligation_id": obligation_id,
        "verdict": verdict,
        "facts": facts,
        "assumptions": assumptions,
    }


class ObligationGuidedLangGraph:
    """Compiled StateGraph executing a bounded generate/check/audit/repair loop."""

    def __init__(
        self,
        *,
        service: ObligationService,
        checker_token: str,
        generator: Generator,
        verifier: Verifier,
        targeted_verifier: TargetedVerifier | None = None,
        retriever: Retriever | None = None,
        requirement_analyzer: RequirementAnalyzer | None = None,
        beam_width: int = 1,
        search_store: VostSearchStore | None = None,
        verifier_key: str = "tamarin-full-v1",
        event_sink: Callable[[Mapping[str, Any]], None] | None = None,
        require_typed_dsl: bool = False,
        search_ablation: str = "full_verifier_guided_search",
        obligation_guidance_enabled: bool = True,
        paper_a_certifier: PaperACertifier | None = None,
        paper_a_feedback_enabled: bool = False,
    ) -> None:
        if not checker_token:
            raise ValueError("a trusted workflow checker token is required")
        self.service = service
        self.checker_token = checker_token
        self.generator = generator
        self.verifier = verifier
        self.targeted_verifier = targeted_verifier
        self.retriever = retriever
        self.requirement_analyzer = requirement_analyzer
        if isinstance(beam_width, bool) or not 1 <= int(beam_width) <= 4:
            raise ValueError("beam_width must be an integer between 1 and 4")
        self.beam_width = int(beam_width)
        self.search_store = search_store
        self.verifier_key = str(verifier_key).strip() or "tamarin-full-v1"
        self.event_sink = event_sink
        self.require_typed_dsl = bool(require_typed_dsl)
        if search_ablation not in SEARCH_ABLATIONS:
            raise ValueError("unknown verifier-search ablation")
        self.search_ablation = search_ablation
        self.candidate_dedup_enabled = search_ablation != "no_candidate_dedup"
        self.transposition_table_enabled = search_ablation != "no_transposition_table"
        self.verification_cache_enabled = search_ablation != "no_verification_cache"
        self.trajectory_retrieval_enabled = search_ablation != "no_trajectory_retrieval"
        self.obligation_guidance_enabled = bool(obligation_guidance_enabled)
        self.paper_a_certifier = paper_a_certifier
        self.paper_a_feedback_enabled = bool(paper_a_feedback_enabled)
        self.graph = self._compile()

    def _instrument(
        self,
        node_name: str,
        handler: Callable[[GenerationWorkflowState], dict[str, Any]],
    ) -> Callable[[GenerationWorkflowState], dict[str, Any]]:
        def wrapped(state: GenerationWorkflowState) -> dict[str, Any]:
            started_at = _utc_now()
            started_clock = time.monotonic()
            input_hashes = _artifact_hashes(state)
            try:
                update = dict(handler(state))
            except Exception as exc:
                event = {
                    "node": node_name,
                    "started_at": started_at,
                    "ended_at": _utc_now(),
                    "input_artifact_hashes": input_hashes,
                    "output_artifact_hashes": {},
                    "status": "failed",
                    "route_reason": f"{type(exc).__name__}: {exc}",
                }
                if self.event_sink:
                    self.event_sink(event)
                if self.search_store and state.get("workflow_id"):
                    projected = build_search_state(
                        state,
                        started_at=started_at,
                        elapsed_seconds=time.monotonic() - started_clock,
                    )
                    self.search_store.record_checkpoint(
                        str(state["workflow_id"]), projected,
                        status="failed", terminal_reason=event["route_reason"],
                    )
                raise
            merged = {**dict(state), **update}
            event = {
                "node": node_name,
                "started_at": started_at,
                "ended_at": _utc_now(),
                "input_artifact_hashes": input_hashes,
                "output_artifact_hashes": _artifact_hashes(merged),
                "status": "completed",
                "route_reason": str(update.get("route", "next")),
            }
            events = [*list(state.get("execution_events", [])), event]
            update["execution_events"] = events
            projected = build_search_state(
                merged,
                started_at=started_at,
                elapsed_seconds=time.monotonic() - started_clock,
            )
            update["search_state"] = projected
            if self.search_store and state.get("workflow_id"):
                self.search_store.record_checkpoint(
                    str(state["workflow_id"]), projected, status="running"
                )
            if self.event_sink:
                self.event_sink(event)
            return update

        return wrapped

    def _compile(self):
        builder = StateGraph(GenerationWorkflowState)
        builder.add_node("requirement_analysis", self._instrument("requirement_analysis", self._requirement_analysis_node))
        builder.add_node("retrieve", self._instrument("retrieve", self._retrieve_node))
        builder.add_node("generate", self._instrument("generate", self._generate_node))
        builder.add_node("constraint_gate", self._instrument("constraint_gate", self._constraint_gate_node))
        builder.add_node("check", self._instrument("check", self._check_node))
        builder.add_node("audit", self._instrument("audit", self._audit_node))
        builder.add_node("repair", self._instrument("repair", self._repair_node))
        builder.add_edge(START, "requirement_analysis")
        builder.add_edge("requirement_analysis", "retrieve")
        builder.add_edge("retrieve", "generate")
        builder.add_conditional_edges(
            "generate",
            self._generate_route,
            {
                "constraint_gate": "constraint_gate",
                "retry_or_repair": "repair",
                "reject": END,
            },
        )
        builder.add_conditional_edges(
            "constraint_gate",
            self._constraint_gate_route,
            {
                "check": "check",
                "retry_or_repair": "repair",
                "reject": END,
            },
        )
        builder.add_edge("check", "audit")
        builder.add_conditional_edges(
            "audit",
            self._audit_route,
            {
                "accept": END,
                "retry_or_repair": "repair",
                "reject": END,
            },
        )
        builder.add_edge("repair", "retrieve")
        return builder.compile()

    def _required_context(self) -> list[dict[str, Any]]:
        closure = self.service.graph.reverse_closure(["C_sys"])
        result = []
        for obligation_id in closure.required:
            if self.service.graph.is_leaf(obligation_id):
                node = self.service.graph.node(obligation_id)
                result.append(
                    {
                        "id": node.obligation_id,
                        "claim": node.claim,
                        "description": node.description,
                    }
                )
        return result

    def _retrieval_request(
        self, state: GenerationWorkflowState, *, round_index: int
    ) -> dict[str, Any]:
        proof_state = {
            key: value for key, value in dict(state.get("proof_state", {})).items()
            if key not in {"structured_failure", "verification_report", "raw_output_evidence"}
        }
        structured_failure = state.get("structured_failure")
        if not isinstance(structured_failure, Mapping):
            structured_failure = classify_verifier_failure(
                state.get("verification") if isinstance(state.get("verification"), Mapping) else {},
                static_report=state.get("constraint_report") if isinstance(state.get("constraint_report"), Mapping) else {},
                obligation_status=proof_state.get("obligation_status") if isinstance(proof_state.get("obligation_status"), Mapping) else {},
                feedback=[row for row in state.get("feedback", []) if isinstance(row, Mapping)],
            )
        failure_context = verifier_failure_model_context(structured_failure)
        safe_feedback = _model_safe_feedback(
            [row for row in state.get("feedback", []) if isinstance(row, Mapping)]
        )
        request = {
            "workflow_id": state["workflow_id"],
            "round_index": round_index,
            "input_packet": state["input_packet"],
            "required_obligations": state.get("required_obligations") or self._required_context(),
            "feedback": safe_feedback,
            "proof_state": proof_state,
            "failure_types": failure_context["failure_types"],
            "failures": failure_context["failures"],
            "failure_codes": failure_context["failure_codes"],
            "constraints": failure_context["constraints"],
            "tamarin_diagnostics": failure_context["diagnostics"],
            "previous_verification": failure_context,
            "allowed_repair_templates": failure_context["allowed_repair_templates"],
            "termination_policies": failure_context["termination_policies"],
            "unsatisfied_obligations": [
                key for key, value in proof_state.get("obligation_status", {}).items()
                if isinstance(value, Mapping) and value.get("status") != "closed"
            ],
            "previous_feedback": safe_feedback,
            "source_sha256": text_sha256(str(state.get("model_spthy", ""))) if state.get("model_spthy") else None,
            "failed_patch_signatures": list(state.get("failed_patch_signatures", [])),
            "search_config": dict(state.get("search_config", {})),
            "requirement_analysis": dict(state.get("requirement_analysis", {})),
            "requirement_validation": dict(state.get("requirement_validation", {})),
            "retrieval_plan": list(state.get("retrieval_plan", [])),
            "protocol_dsl_sha256": state.get("dsl_validation", {}).get("protocol_dsl_sha256"),
            "protocol_semantic_graph": state.get("rag_evidence", {}).get("protocol_semantic_graph", {}),
            "protocol_semantic_graph_hash": state.get("rag_evidence", {}).get("protocol_semantic_graph_hash"),
            "knowledge_flow": dict(state.get("knowledge_flow", {})),
            "state_lifecycle": dict(state.get("state_lifecycle", {})),
            "protocol_family": state.get("requirement_analysis", {}).get("protocol_family") if isinstance(state.get("requirement_analysis"), Mapping) else None,
            "security_properties": list(state.get("input_packet", {}).get("security_goals", [])) if isinstance(state.get("input_packet"), Mapping) else [],
        }
        if self.search_ablation == "naive_retry" and round_index > 1:
            request.update(
                feedback=[], failure_codes=[], tamarin_diagnostics={},
                failure_types=[], failures=[], allowed_repair_templates=[],
                termination_policies=[],
                unsatisfied_obligations=[], previous_feedback=[],
                proof_state={}, failed_patch_signatures=[],
            )
        return request

    def _requirement_analysis_node(
        self, state: GenerationWorkflowState
    ) -> dict[str, Any]:
        if self.requirement_analyzer is None:
            return {
                "current_node": "requirement_analysis",
                "route": "retrieve",
            }
        result = dict(
            self.requirement_analyzer(
                {
                    "workflow_id": state["workflow_id"],
                    "input_packet": state["input_packet"],
                    "required_obligations": state.get("required_obligations", []),
                    "previous_requirement_analysis": state.get("requirement_analysis"),
                }
            )
        )
        analysis = result.get("requirement_analysis")
        validation = result.get("requirement_validation")
        if not isinstance(analysis, Mapping):
            raise ValueError("requirement analyzer returned no requirement_analysis")
        if not isinstance(validation, Mapping) or validation.get("passed") is not True:
            raise ValueError("requirement analysis failed deterministic validation")
        return {
            "current_node": "requirement_analysis",
            "route": "retrieve",
            "requirement_analysis": dict(analysis),
            "requirement_validation": dict(validation),
            "retrieval_plan": list(analysis.get("retrieval_plan", [])),
            "model_calls": int(state.get("model_calls", 0) or 0)
            + int(result.get("model_calls", 0) or 0),
        }

    def _retrieve_node(self, state: GenerationWorkflowState) -> dict[str, Any]:
        round_index = int(state.get("round_index", 0)) + 1
        retrieval_request = self._retrieval_request(
            state,
            round_index=round_index,
        )
        retrieval = dict(self.retriever(retrieval_request)) if self.retriever else {
            "schema_version": "1.0",
            "retriever": "disabled",
            "obligation_ids": [],
            "routed": [],
            "hits": [],
        }
        retrieval_history = list(state.get("retrieval_history", []))
        retrieval_history.append(
            {
                "round": round_index,
                "query_sha256": retrieval.get("query_sha256"),
                "corpus_hash": retrieval.get("corpus_hash"),
                "obligation_ids": retrieval.get("obligation_ids", []),
                "hits": retrieval.get("hits", []),
            }
        )
        return {
            "current_node": "retrieve",
            "retrieval": retrieval,
            "retrieval_history": retrieval_history,
            "route": "generate",
        }

    def _generate_node(self, state: GenerationWorkflowState) -> dict[str, Any]:
        round_index = int(state.get("round_index", 0)) + 1
        retrieval_request = self._retrieval_request(state, round_index=round_index)
        required_rows = retrieval_request.get("required_obligations", [])
        required_ids = [
            str(row.get("id") or row.get("obligation_id"))
            for row in required_rows
            if isinstance(row, Mapping) and (row.get("id") or row.get("obligation_id"))
        ]
        required_ids.extend(
            str(row) for row in required_rows if isinstance(row, str)
        )
        previous_failures = [
            dict(row)
            for row in state.get("constraint_report", {}).get("violations", [])
            if isinstance(row, Mapping)
        ]
        previous_failures.extend(
            dict(row) for row in state.get("constraints", []) if isinstance(row, Mapping)
        )
        allowed_templates = allowed_repair_templates_for_failures(previous_failures)
        prior_sources: set[str] = set()
        prior_dsl_hashes: set[str] = set()
        parent_source_sha256 = (
            source_sha256(str(state.get("model_spthy")))
            if isinstance(state.get("model_spthy"), str)
            and str(state.get("model_spthy")).strip()
            else None
        )
        if parent_source_sha256 is not None:
            prior_sources.add(parent_source_sha256)
        # Only generation/check candidates establish candidate history.  The
        # persistent DAG also contains audit/closure nodes that deliberately
        # reuse their checked candidate's source; treating those nodes as new
        # candidates would inflate duplicate metrics and forbidden-source
        # evidence.
        prior_rows = list(state.get("search_tree", []))
        for row in prior_rows:
            if not isinstance(row, Mapping):
                continue
            if isinstance(row.get("source_sha256"), str):
                prior_sources.add(str(row["source_sha256"]))
            if isinstance(row.get("protocol_dsl_sha256"), str):
                prior_dsl_hashes.add(str(row["protocol_dsl_sha256"]))
        current_dsl_hash = (
            state.get("dsl_validation", {}).get("protocol_dsl_sha256")
            if isinstance(state.get("dsl_validation"), Mapping)
            else None
        )
        if isinstance(current_dsl_hash, str):
            prior_dsl_hashes.add(current_dsl_hash)
        forbidden_sources = (
            prior_sources if self.candidate_dedup_enabled else set()
        )
        cegis_state = (
            dict(state.get("cegis", {}))
            if isinstance(state.get("cegis"), Mapping)
            else {}
        )
        tried_strategies = [
            str(item)
            for item in cegis_state.get("tried_repair_templates", [])
            if isinstance(item, str)
        ]
        strategy_pool = list(allowed_templates) or list(_DIVERSIFICATION_AXES)
        selected_strategy = next(
            (item for item in strategy_pool if item not in tried_strategies),
            strategy_pool[(round_index - 1) % len(strategy_pool)],
        )
        current_intent = (
            dict(state["protocol_intent"])
            if isinstance(state.get("protocol_intent"), Mapping) and state.get("protocol_intent")
            else protocol_intent_from_requirement_analysis(
                state.get("requirement_analysis", {}), state["input_packet"]
            )
        )
        generation_constraints = build_generation_constraint_set(
            user_requirements=state["input_packet"],
            protocol_intent=current_intent,
            dsl_contract=protocol_dsl_contract(),
            retrieval_context=(state.get("retrieval") if isinstance(state.get("retrieval"), Mapping) else {}),
            obligation_graph=self.service.graph,
            required_obligations=required_ids,
            known_symbols=extract_known_protocol_symbols(
                protocol_intent=current_intent,
                protocol_dsl=(state.get("protocol_dsl") if isinstance(state.get("protocol_dsl"), Mapping) else None),
                requirement_analysis=(state.get("requirement_analysis") if isinstance(state.get("requirement_analysis"), Mapping) else None),
            ),
            previous_failures=previous_failures,
            allowed_repair_templates=allowed_templates,
        )
        structured_patch_mode = bool(
            round_index > 1
            and isinstance(state.get("protocol_dsl"), Mapping)
            and state.get("protocol_dsl")
            and retrieval_request.get("feedback")
        )
        request = {
            **retrieval_request,
            "generation_constraints": generation_constraints,
            "output_contract": {
                **(
                    {
                        "protocol_dsl_patch": (
                            "base-hash-bound typed DSL operations only; the backend applies the patch"
                        )
                    }
                    if structured_patch_mode
                    else {
                        "protocol_intent": "semantic interpretation with explicit assumptions and ambiguities",
                        "protocol_dsl": "typed protocol state-machine DSL schema 1.0",
                    }
                ),
                "forbidden": [
                    "model_spthy", "source", "RuleAST", "PropertyAST",
                    "lemma formulas", "free-form patches", "certificates",
                    *(
                        ["complete protocol_intent", "complete protocol_dsl"]
                        if structured_patch_mode
                        else []
                    ),
                ],
            },
            "hard_constraint_gate": {
                "policy": "The backend validates the DSL and deterministically owns every Tamarin artifact.",
                "constraints": generation_constraints["hard_constraints"],
            },
            "instructions": [
                (
                    "Propose a ProtocolDslPatch only; do not regenerate the complete DSL."
                    if structured_patch_mode
                    else "Propose ProtocolIntent and typed protocol DSL only."
                ),
                "Do not emit Tamarin syntax, ASTs, lemma formulas, patches, or certificates.",
                "Repair only the failed obligations from feedback and preserve already verified behavior.",
                "Produce a structural transition that does not match any forbidden source or repair signature.",
                "Return JSON only.",
            ],
            "diversification": {
                "schema_version": "1.0",
                "selected_strategy": selected_strategy,
                "allowed_repair_templates": list(allowed_templates),
                "tried_repair_templates": tried_strategies,
                "forbidden_source_sha256": sorted(forbidden_sources),
                "forbidden_patch_signatures": sorted(
                    str(item)
                    for item in state.get("failed_patch_signatures", [])
                    if self.candidate_dedup_enabled and isinstance(item, str)
                ),
                "required_structural_delta": {
                    "protocol_dsl_ast_changed": True,
                    "property_ast_must_be_preserved": True,
                    "explain_changed_rules_or_transitions": True,
                },
            },
            "generation_mode": (
                "structured_protocol_dsl_patch"
                if structured_patch_mode
                else "full_typed_protocol_dsl"
            ),
        }
        retrieval = dict(state.get("retrieval", {}))
        request["retrieval_context"] = retrieval
        request["confirmed_ir"] = state.get("confirmed_ir")
        request["requirement_analysis"] = state.get("requirement_analysis")
        request["tamarin_plan"] = state.get("tamarin_plan")
        request["repair_diagnosis"] = state.get("repair_diagnosis")
        request["previous_model_spthy"] = state.get("model_spthy")
        request["previous_codegen_units"] = state.get("codegen_units", [])
        request["property_ast"] = state.get("property_ast", {})
        request["property_ast_validation"] = state.get("property_ast_validation", {})
        request["protocol_intent"] = state.get("protocol_intent", {})
        request["protocol_dsl"] = state.get("protocol_dsl", {})
        request["dsl_validation"] = state.get("dsl_validation", {})
        request["cegis"] = state.get("cegis", {})
        if round_index > 1 and self.search_ablation in {"naive_retry", "rag_retry"}:
            request["feedback"] = []
            request["previous_feedback"] = []
            request["repair_diagnosis"] = {}
            request["previous_verification"] = {}
            request["failed_patch_signatures"] = []
            if self.search_ablation == "naive_retry":
                request["previous_model_spthy"] = None
                request["previous_codegen_units"] = []
        pending_machine = (
            cegis_state.get("pending_candidate")
            if isinstance(cegis_state, Mapping)
            else None
        )
        if isinstance(pending_machine, Mapping):
            result = dict(pending_machine)
            result["cegis"] = {
                **dict(cegis_state),
                "pending_candidate": None,
                "last_generation_source": "machine_repair",
            }
        else:
            result = dict(self.generator(request))
        generation_failure = result.get("generation_failure")
        if isinstance(generation_failure, Mapping):
            remaining_budget = max(
                0,
                int(state.get("max_rounds", 1)) - round_index,
            )
            retryable = generation_failure.get("retryable") is True
            route = (
                "retry_or_repair"
                if retryable and remaining_budget > 0
                else "reject"
            )
            failure_code = str(
                generation_failure.get("code")
                or "protocol_dsl_patch.classified_generation_failure"
            )
            patch_events = [
                dict(row)
                for row in result.get("patch_attempt_events", [])
                if isinstance(row, Mapping)
            ]
            failed_signatures = list(state.get("failed_patch_signatures", []))
            failed_signatures.extend(
                str(signature)
                for row in patch_events
                for signature in (
                    row.get("operation_signature"),
                    row.get("ast_diff_signature"),
                )
                if isinstance(signature, str) and signature
            )
            failure_feedback = {
                "obligation_id": "Candidate_repair",
                "verdict": "failed",
                "code": failure_code,
                "failure_type": "PATCH_GENERATION_FAILURE",
                "facts": {
                    "category": generation_failure.get("category"),
                    "patch_attempt_count": generation_failure.get(
                        "patch_attempt_count", len(patch_events)
                    ),
                    "next_repair_template": generation_failure.get(
                        "next_repair_template"
                    ),
                    "tried_repair_templates": generation_failure.get(
                        "tried_repair_templates", []
                    ),
                    "retryable": retryable,
                    "branch_action": (
                        "continue_search"
                        if route == "retry_or_repair"
                        else "terminate_with_classified_reason"
                    ),
                },
                "assumptions": [],
            }
            updated_cegis = (
                dict(result.get("cegis", {}))
                if isinstance(result.get("cegis"), Mapping)
                else dict(cegis_state)
            )
            updated_cegis["last_patch_generation_failure"] = dict(
                generation_failure
            )
            return {
                "round_index": round_index,
                "remaining_budget": remaining_budget,
                "current_node": "generate",
                "route": route,
                "accepted": False,
                "terminal_reason": failure_code if route == "reject" else "",
                "feedback": [
                    *[
                        dict(row)
                        for row in state.get("feedback", [])
                        if isinstance(row, Mapping)
                    ],
                    failure_feedback,
                ],
                "failed_patch_signatures": list(
                    dict.fromkeys(failed_signatures)
                )[-128:],
                "duplicate_candidates": [
                    dict(row)
                    for row in state.get("duplicate_candidates", [])
                    if isinstance(row, Mapping)
                ][-128:],
                "search_metrics": dict(state.get("search_metrics", {})),
                "candidate_pool": [],
                "cegis": updated_cegis,
                "generation_pipeline": (
                    dict(result.get("generation_pipeline", {}))
                    if isinstance(result.get("generation_pipeline"), Mapping)
                    else dict(state.get("generation_pipeline", {}))
                ),
                "model_calls": int(state.get("model_calls", 0) or 0)
                + int(result.get("model_calls", 0) or 0),
                "model_usage": [
                    *list(state.get("model_usage", [])),
                    *list(result.get("model_usage", [])),
                ],
                "model_call_records": list(
                    result.get(
                        "model_call_records",
                        state.get("model_call_records", []),
                    )
                ),
                "model_call_evidence_schema_version": str(
                    result.get(
                        "model_call_evidence_schema_version",
                        state.get("model_call_evidence_schema_version", ""),
                    )
                ),
                "model_call_evidence_root_sha256": str(
                    result.get(
                        "model_call_evidence_root_sha256",
                        state.get("model_call_evidence_root_sha256", ""),
                    )
                ),
            }
        raw_candidates = result.get("candidates")
        candidates = (
            [dict(item) for item in raw_candidates if isinstance(item, Mapping)]
            if isinstance(raw_candidates, list)
            else [dict(result)]
        )
        blacklist = (
            set(state.get("failed_patch_signatures", []))
            if self.candidate_dedup_enabled
            else set()
        )
        unique: list[dict[str, Any]] = []
        seen_sources: set[str] = set()
        seen_dsl_hashes: set[str] = set()
        duplicate_events: list[dict[str, Any]] = []
        search_metrics = dict(state.get("search_metrics", {}))
        search_metrics.setdefault("candidate_generation_count", 0)
        search_metrics.setdefault("candidate_admitted_count", 0)
        search_metrics.setdefault("candidate_state_evaluation_count", 0)
        for category in DUPLICATE_CATEGORIES:
            search_metrics.setdefault(f"{category}_count", 0)
        for candidate_index, candidate in enumerate(candidates, start=1):
            model = candidate.get("model_spthy")
            signature = candidate.get("patch_signature")
            if not isinstance(model, str) or not model.strip():
                continue
            search_metrics["candidate_generation_count"] = (
                int(search_metrics["candidate_generation_count"]) + 1
            )
            digest = source_sha256(model)
            dsl_hash = (
                candidate.get("dsl_validation", {}).get("protocol_dsl_sha256")
                if isinstance(candidate.get("dsl_validation"), Mapping)
                else None
            )
            if not isinstance(signature, str):
                signature = _canonical_hash(
                    {
                        "schema_version": "typed-dsl-candidate-transition/1.0",
                        "parent_source_sha256": parent_source_sha256,
                        "candidate_source_sha256": digest,
                        "protocol_dsl_sha256": (
                            candidate.get("dsl_validation", {}).get(
                                "protocol_dsl_sha256"
                            )
                            if isinstance(candidate.get("dsl_validation"), Mapping)
                            else None
                        ),
                        "selected_strategy": selected_strategy,
                    }
                )
                candidate["patch_signature"] = signature
            candidate_event_id = _canonical_hash(
                {
                    "schema_version": "candidate-event/1.0",
                    "workflow_id": state.get("workflow_id"),
                    "round": round_index,
                    "candidate_index": candidate_index,
                    "source_sha256": digest,
                    "patch_signature": signature,
                }
            )[:24]
            candidate["candidate_event_id"] = candidate_event_id
            duplicate_reason: str | None = None
            duplicate_category: str | None = None
            if digest in seen_sources:
                duplicate_reason = "same_generation_batch"
                duplicate_category = "model_generation_duplicate"
            elif digest in prior_sources:
                duplicate_reason = "previously_rejected_source"
                duplicate_category = "model_generation_duplicate"
            elif isinstance(dsl_hash, str) and dsl_hash in seen_dsl_hashes:
                duplicate_reason = "same_generation_ast"
                duplicate_category = "ast_equivalent_duplicate"
            elif isinstance(dsl_hash, str) and dsl_hash in prior_dsl_hashes:
                duplicate_reason = "previously_rejected_ast"
                duplicate_category = "ast_equivalent_duplicate"
            elif signature in blacklist:
                duplicate_reason = "rejected_patch_signature"
                duplicate_category = "ast_equivalent_duplicate"
            if duplicate_reason is not None:
                duplicate_events.append(
                    {
                        "schema_version": "duplicate-candidate-event/1.0",
                        "candidate_event_id": candidate_event_id,
                        "round": round_index,
                        "source_sha256": digest,
                        "protocol_dsl_sha256": dsl_hash,
                        "patch_signature": signature,
                        "category": duplicate_category,
                        "reason": duplicate_reason,
                        "selected_strategy": selected_strategy,
                        "action": (
                            "discarded"
                            if self.candidate_dedup_enabled
                            else "allowed_by_ablation"
                        ),
                    }
                )
                search_metrics[f"{duplicate_category}_count"] = (
                    int(search_metrics[f"{duplicate_category}_count"]) + 1
                )
                if self.candidate_dedup_enabled:
                    continue
            seen_sources.add(digest)
            if isinstance(dsl_hash, str):
                seen_dsl_hashes.add(dsl_hash)
            candidate["source_sha256"] = digest
            unique.append(candidate)
        search_metrics["candidate_admitted_count"] = (
            int(search_metrics["candidate_admitted_count"]) + len(unique)
        )
        if not unique:
            if duplicate_events:
                failed_signatures = list(state.get("failed_patch_signatures", []))
                failed_signatures.extend(
                    str(row["patch_signature"])
                    for row in duplicate_events
                    if row.get("patch_signature")
                )
                tried = list(dict.fromkeys([*tried_strategies, selected_strategy]))
                duplicate_history = [
                    *[
                        dict(row)
                        for row in state.get("duplicate_candidates", [])
                        if isinstance(row, Mapping)
                    ],
                    *duplicate_events,
                ][-128:]
                remaining_budget = max(
                    0,
                    int(state.get("max_rounds", 1)) - round_index,
                )
                route = "retry_or_repair" if remaining_budget > 0 else "reject"
                duplicate_feedback = {
                    "obligation_id": "Candidate_diversity",
                    "verdict": "failed",
                    "code": "duplicate_candidate",
                    "failure_type": "DUPLICATE_CANDIDATE",
                    "facts": {
                        "duplicate_count": len(duplicate_events),
                        "forbidden_source_sha256": sorted(
                            {row["source_sha256"] for row in duplicate_history}
                        ),
                        "forbidden_patch_signatures": sorted(
                            {row["patch_signature"] for row in duplicate_history}
                        ),
                        "failed_strategy": selected_strategy,
                        "next_strategy": next(
                            (
                                item
                                for item in strategy_pool
                                if item not in {*tried, selected_strategy}
                            ),
                            None,
                        ),
                    },
                    "assumptions": [],
                }
                updated_cegis = dict(result.get("cegis", cegis_state) or {})
                updated_cegis.update(
                    {
                        "tried_repair_templates": tried,
                        "duplicate_candidates": duplicate_history,
                        "last_duplicate_strategy": selected_strategy,
                    }
                )
                return {
                    "round_index": round_index,
                    "remaining_budget": remaining_budget,
                    "current_node": "generate",
                    "route": route,
                    "accepted": False,
                    "terminal_reason": (
                        "candidate diversification budget exhausted"
                        if route == "reject"
                        else ""
                    ),
                    "feedback": [
                        *[
                            dict(row)
                            for row in state.get("feedback", [])
                            if isinstance(row, Mapping)
                        ],
                        duplicate_feedback,
                    ],
                    "failed_patch_signatures": list(
                        dict.fromkeys(failed_signatures)
                    )[-128:],
                    "duplicate_candidates": duplicate_history,
                    "search_metrics": search_metrics,
                    "candidate_pool": [],
                    "cegis": updated_cegis,
                    "model_calls": int(state.get("model_calls", 0) or 0)
                    + int(result.get("model_calls", 0) or 0),
                    "model_usage": [
                        *list(state.get("model_usage", [])),
                        *list(result.get("model_usage", [])),
                    ],
                    "model_call_records": list(
                        result.get(
                            "model_call_records",
                            state.get("model_call_records", []),
                        )
                    ),
                    "model_call_evidence_schema_version": str(
                        result.get(
                            "model_call_evidence_schema_version",
                            state.get("model_call_evidence_schema_version", ""),
                        )
                    ),
                    "model_call_evidence_root_sha256": str(
                        result.get(
                            "model_call_evidence_root_sha256",
                            state.get("model_call_evidence_root_sha256", ""),
                        )
                    ),
                }
            raise ValueError("generator returned no model_spthy")
        primary = unique[0]
        replacement_analysis = result.get("requirement_analysis")
        replacement_validation = result.get("requirement_validation")
        if isinstance(replacement_analysis, Mapping) and replacement_analysis:
            allowed_obligations = [
                str(row["id"])
                for row in state.get("required_obligations", [])
                if isinstance(row, Mapping)
                and isinstance(row.get("id"), str)
            ]
            deterministic = (
                validate_requirement_analysis(
                    replacement_analysis,
                    state["input_packet"],
                    allowed_obligations=allowed_obligations,
                )
                if allowed_obligations
                else validate_requirement_analysis(
                    replacement_analysis,
                    state["input_packet"],
                )
            )
            if not (
                deterministic.get("passed") is True
                and isinstance(replacement_validation, Mapping)
                and replacement_validation.get("passed") is True
                and replacement_validation.get("requirement_analysis_sha256")
                == deterministic.get("requirement_analysis_sha256")
                and replacement_validation.get("input_packet_sha256")
                == deterministic.get("input_packet_sha256")
            ):
                raise ValueError("generator returned a drifted requirement analysis")
            final_analysis = dict(replacement_analysis)
            final_validation = dict(replacement_validation)
            final_retrieval_plan = list(final_analysis.get("retrieval_plan", []))
        else:
            final_analysis = dict(state.get("requirement_analysis", {}))
            final_validation = dict(state.get("requirement_validation", {}))
            final_retrieval_plan = list(state.get("retrieval_plan", []))

        def preserved_mapping(field: str) -> dict[str, Any]:
            candidate_value = primary.get(field, result.get(field))
            if isinstance(candidate_value, Mapping) and candidate_value:
                return dict(candidate_value)
            return dict(state.get(field, {}))

        def preserved_list(field: str) -> list[Any]:
            candidate_value = primary.get(field, result.get(field))
            if isinstance(candidate_value, list) and candidate_value:
                return list(candidate_value)
            return list(state.get(field, []))

        updated_cegis = dict(result.get("cegis", state.get("cegis", {})) or {})
        updated_cegis["tried_repair_templates"] = list(
            dict.fromkeys([*tried_strategies, selected_strategy])
        )[-128:]
        return {
            "round_index": round_index,
            "current_node": "generate",
            "model_spthy": primary["model_spthy"],
            "confirmed_ir": preserved_mapping("confirmed_ir"),
            "explanation": str(primary.get("explanation", result.get("explanation", ""))),
            "diagnostics": list(primary.get("diagnostics", result.get("diagnostics", []))),
            "assumptions": list(primary.get("assumptions", result.get("assumptions", []))),
            "ir_validation": preserved_mapping("ir_validation"),
            "requirement_analysis": final_analysis,
            "requirement_validation": final_validation,
            "retrieval_plan": final_retrieval_plan,
            "tamarin_plan": preserved_mapping("tamarin_plan"),
            "tamarin_plan_validation": preserved_mapping("tamarin_plan_validation"),
            "generation_pipeline": preserved_mapping("generation_pipeline"),
            "generation_constraints": generation_constraints,
            "codegen_units": preserved_list("codegen_units"),
            "codegen_validation": preserved_mapping("codegen_validation"),
            "property_ast": preserved_mapping("property_ast"),
            "property_ast_validation": preserved_mapping("property_ast_validation"),
            "protocol_intent": preserved_mapping("protocol_intent"),
            "protocol_intent_validation": preserved_mapping("protocol_intent_validation"),
            "protocol_dsl": preserved_mapping("protocol_dsl"),
            "dsl_validation": preserved_mapping("dsl_validation"),
            "knowledge_flow": preserved_mapping("knowledge_flow"),
            "state_lifecycle": preserved_mapping("state_lifecycle"),
            "compiler_report": preserved_mapping("compiler_report"),
            "rule_ast": preserved_mapping("rule_ast"),
            "typed_patch": preserved_mapping("typed_patch"),
            "patch_validation": preserved_mapping("patch_validation"),
            "patch_signature": str(
                primary.get("patch_signature", state.get("patch_signature", ""))
            ),
            "rag_evidence": preserved_mapping("rag_evidence"),
            "cegis": updated_cegis,
            "duplicate_candidates": [
                *[
                    dict(row)
                    for row in state.get("duplicate_candidates", [])
                    if isinstance(row, Mapping)
                ],
                *duplicate_events,
            ][-128:],
            "search_metrics": search_metrics,
            "model_calls": int(state.get("model_calls", 0) or 0)
            + int(result.get("model_calls", 0) or 0),
            "model_usage": [
                *list(state.get("model_usage", [])),
                *list(result.get("model_usage", [])),
            ],
            "model_call_records": list(
                result.get("model_call_records", state.get("model_call_records", []))
            ),
            "model_call_evidence_schema_version": str(
                result.get(
                    "model_call_evidence_schema_version",
                    state.get("model_call_evidence_schema_version", ""),
                )
            ),
            "model_call_evidence_root_sha256": str(
                result.get(
                    "model_call_evidence_root_sha256",
                    state.get("model_call_evidence_root_sha256", ""),
                )
            ),
            "candidate_pool": unique[: self.beam_width],
            "route": "constraint_gate",
        }

    def _constraint_gate_node(
        self, state: GenerationWorkflowState
    ) -> dict[str, Any]:
        evaluated: list[dict[str, Any]] = []
        for raw_candidate in state.get("candidate_pool", []):
            candidate = dict(raw_candidate)
            source = candidate["model_spthy"]
            confirmed_ir = candidate.get("confirmed_ir", state.get("confirmed_ir"))
            protocol_dsl = candidate.get("protocol_dsl", state.get("protocol_dsl"))
            protocol_intent = candidate.get("protocol_intent", state.get("protocol_intent"))
            dsl_path = isinstance(protocol_dsl, Mapping) and bool(protocol_dsl)
            report = (
                dsl_generation_constraint_report(
                    source=source,
                    protocol_intent=protocol_intent,
                    protocol_dsl=protocol_dsl,
                    input_packet=state["input_packet"],
                )
                if dsl_path
                else generation_constraint_report(
                    source=source,
                    confirmed_ir=confirmed_ir,
                    input_packet=state["input_packet"],
                )
            )
            if self.require_typed_dsl and not dsl_path:
                report = {
                    "schema_version": "typed-dsl-gate-1.0",
                    "passed": False,
                    "source_sha256": source_sha256(source),
                    "violations": [{
                        "code": "dsl.required",
                        "obligation_id": "O_sim",
                        "message": "production candidates must originate from the typed protocol DSL",
                        "facts": {"direct_source_rejected": True},
                    }],
                }
            tamarin_plan = candidate.get("tamarin_plan", state.get("tamarin_plan"))
            codegen_units = candidate.get("codegen_units", state.get("codegen_units"))
            codegen_validation = candidate.get("codegen_validation", state.get("codegen_validation"))
            property_validation = candidate.get("property_ast_validation", state.get("property_ast_validation"))
            deterministic_violations: list[dict[str, Any]] = []
            plan_report: dict[str, Any] | None = None
            if isinstance(tamarin_plan, Mapping) and tamarin_plan and not dsl_path:
                plan_report = tamarin_plan_source_report(source, tamarin_plan)
                deterministic_violations.extend(
                    {
                        **dict(item),
                        "obligation_id": str(item.get("obligation_id", "O_sim")),
                    }
                    for item in plan_report.get("violations", [])
                    if isinstance(item, Mapping)
                )
            for validation, prefix, obligation_id in (
                (state.get("requirement_validation"), "requirement", "O_anchor"),
                (candidate.get("ir_validation", state.get("ir_validation")), "protocol_ir", "O_sim"),
                (candidate.get("tamarin_plan_validation", state.get("tamarin_plan_validation")), "tamarin_plan", "O_sim"),
                (codegen_validation, "codegen", "O_sim"),
                (property_validation, "property_ast", "O_pres_snd"),
            ):
                if isinstance(validation, Mapping) and validation.get("passed") is False:
                    validation_rows = [
                        {
                            **dict(item),
                            "code": f"{prefix}.{item.get('code', 'invalid')}",
                            "obligation_id": str(item.get("obligation_id", obligation_id)),
                            "message": str(item.get("message", f"{prefix} validation failed")),
                            "facts": dict(item.get("facts", {})) if isinstance(item.get("facts"), Mapping) else {},
                        }
                        for item in validation.get("violations", [])
                        if isinstance(item, Mapping)
                    ]
                    deterministic_violations.extend(
                        validation_rows
                        or [
                            {
                                "code": f"{prefix}.invalid",
                                "obligation_id": obligation_id,
                                "message": f"{prefix} validation failed",
                                "facts": {},
                            }
                        ]
                    )
            origin_report: dict[str, Any] | None = None
            if (
                not dsl_path
                and
                isinstance(codegen_units, list)
                and codegen_units
                and isinstance(confirmed_ir, Mapping)
                and isinstance(tamarin_plan, Mapping)
            ):
                origin_report = analyze_theory_variable_origins(
                    [item for item in codegen_units if isinstance(item, Mapping)],
                    protocol_ir=confirmed_ir,
                    tamarin_plan=tamarin_plan,
                )
                deterministic_violations.extend(
                    {
                        "code": str(code),
                        "obligation_id": "O_sim",
                        "message": "variable-origin or state-lifecycle analysis failed",
                        "facts": {"failure_code": str(code)},
                    }
                    for code in origin_report.get("failure_codes", [])
                )
            if deterministic_violations:
                report = {
                    **report,
                    "passed": False,
                    "closed": False,
                    "violations": [*report.get("violations", []), *deterministic_violations],
                    "failed_generation_obligations": sorted(
                        set(report.get("failed_generation_obligations", []))
                        | {str(item.get("obligation_id", "O_sim")) for item in deterministic_violations}
                    ),
                }
            report["tamarin_plan_report"] = plan_report
            report["codegen_validation"] = codegen_validation
            report["property_ast_validation"] = property_validation
            report["variable_origin_analysis"] = origin_report
            if dsl_path:
                report["variable_origin_analysis"] = {
                    "schema_version": "dsl-1.0",
                    "source": "typed_dsl_knowledge_and_lifecycle",
                    "passed": bool(
                        report.get("knowledge_flow", {}).get("passed")
                        and report.get("state_lifecycle", {}).get("passed")
                    ),
                    "knowledge_flow": report.get("knowledge_flow", {}),
                    "state_lifecycle": report.get("state_lifecycle", {}),
                }
            structured_report = candidate.get("source_constraint_report")
            if isinstance(structured_report, Mapping):
                base_report = report
                report = {
                    **base_report,
                    "passed": bool(report["passed"] and structured_report.get("passed")),
                    "violations": [
                        *base_report.get("violations", []),
                        *[
                            item
                            for item in structured_report.get("violations", [])
                            if item not in base_report.get("violations", [])
                        ],
                    ],
                    "protocol_ir_report": base_report,
                    "planned_source_report": dict(structured_report),
                }
            gate_candidate = {
                **candidate,
                "requirement_validation": state.get("requirement_validation", {}),
                "ir_validation": candidate.get("ir_validation", state.get("ir_validation", {})),
                "tamarin_plan_validation": candidate.get("tamarin_plan_validation", state.get("tamarin_plan_validation", {})),
                "dsl_validation": candidate.get("dsl_validation", report.get("dsl_validation", state.get("dsl_validation", {}))),
                "compiler_report": candidate.get("compiler_report", report.get("compiler_report", state.get("compiler_report", {}))),
            }
            candidate["constraint_gates"] = build_static_constraint_gates(
                gate_candidate, report
            )
            failed_gate_violations = [
                dict(violation)
                for gate in candidate["constraint_gates"]
                if gate.get("passed") is not True
                for violation in gate.get("violations", [])
                if isinstance(violation, Mapping)
            ]
            if failed_gate_violations:
                existing = list(report.get("violations", []))
                report = {
                    **report,
                    "passed": False,
                    "closed": False,
                    "violations": [
                        *existing,
                        *[row for row in failed_gate_violations if row not in existing],
                    ],
                }
            report["constraint_gates"] = candidate["constraint_gates"]
            candidate["static_report"] = report
            candidate["soft_constraint_report"] = score_generation_soft_constraints(
                state.get("generation_constraints", {}),
                protocol_intent=(candidate.get("protocol_intent") if isinstance(candidate.get("protocol_intent"), Mapping) else state.get("protocol_intent")),
                protocol_dsl=(candidate.get("protocol_dsl") if isinstance(candidate.get("protocol_dsl"), Mapping) else state.get("protocol_dsl")),
            )
            candidate["score"] = list(
                candidate_score(source=source, static_report=report)
            )
            evaluated.append(candidate)
        if not evaluated:
            raise ValueError("constraint gate received no candidates")
        evaluated.sort(
            key=lambda item: (
                tuple(item["score"]),
                float(item.get("soft_constraint_report", {}).get("score", 0.0)),
            ),
            reverse=True,
        )
        passing = [item for item in evaluated if item["static_report"]["passed"]]
        selected = (passing or evaluated)[0]
        report = selected["static_report"]
        remaining_budget = max(
            0,
            int(state.get("max_rounds", 1)) - int(state.get("round_index", 0)),
        )
        if report["passed"] or not self.obligation_guidance_enabled:
            route: ConstraintRoute = "check"
            feedback: list[dict[str, Any]] = []
            terminal_reason = ""
        else:
            route = "retry_or_repair" if remaining_budget > 0 else "reject"
            feedback = [
                {
                    "obligation_id": item["obligation_id"],
                    "verdict": "failed",
                    "facts": {
                        "constraint_code": item["code"],
                        "message": item["message"],
                        **item["facts"],
                    },
                    "assumptions": [],
                }
                for item in report["violations"]
            ]
            terminal_reason = (
                "generation constraint budget exhausted before trusted checking"
                if route == "reject"
                else ""
            )
        constraint_history = list(state.get("constraint_history", []))
        constraint_history.append(
            {
                "round": state["round_index"],
                "passed": report["passed"],
                "route": route,
                "violations": report["violations"],
                "constraint_gates": report.get("constraint_gates", []),
            }
        )
        return {
            "current_node": "constraint_gate",
            "model_spthy": selected["model_spthy"],
            "confirmed_ir": selected.get("confirmed_ir", state.get("confirmed_ir", {})),
            "protocol_intent": selected.get("protocol_intent", state.get("protocol_intent", {})),
            "protocol_intent_validation": selected.get("protocol_intent_validation", state.get("protocol_intent_validation", {})),
            "protocol_dsl": selected.get("protocol_dsl", state.get("protocol_dsl", {})),
            "dsl_validation": selected.get("dsl_validation", state.get("dsl_validation", {})),
            "knowledge_flow": selected.get("knowledge_flow", state.get("knowledge_flow", {})),
            "state_lifecycle": selected.get("state_lifecycle", state.get("state_lifecycle", {})),
            "compiler_report": selected.get("compiler_report", state.get("compiler_report", {})),
            "rule_ast": selected.get("rule_ast", state.get("rule_ast", {})),
            "candidate_pool": (
                passing[: self.beam_width]
                if self.obligation_guidance_enabled
                else [selected]
            ),
            "constraint_report": report,
            "constraint_gates": list(selected.get("constraint_gates", [])),
            "typed_patch": dict(selected.get("typed_patch", {}) or {}),
            "patch_signature": str(selected.get("patch_signature", "")),
            "repair_decision": dict(selected.get("repair_decision", {}) or {}),
            "repair_audit": dict(selected.get("repair_audit", {}) or {}),
            "obligation_guidance_enabled": self.obligation_guidance_enabled,
            "constraint_history": constraint_history,
            "remaining_budget": remaining_budget,
            "route": route,
            "accepted": False,
            "feedback": feedback,
            "terminal_reason": terminal_reason,
        }

    def _check_node(self, state: GenerationWorkflowState) -> dict[str, Any]:
        evaluated: list[dict[str, Any]] = []
        parent_state = state.get("proof_state", {})
        parent_id = parent_state.get("node_id") if isinstance(parent_state, Mapping) else None
        depth = int(parent_state.get("depth", 0)) + 1 if isinstance(parent_state, Mapping) else 1
        tree = list(state.get("search_tree", []))
        duplicate_history = [
            dict(row)
            for row in state.get("duplicate_candidates", [])
            if isinstance(row, Mapping)
        ]
        verification_history = [
            dict(row)
            for row in state.get("candidate_verification_events", [])
            if isinstance(row, Mapping)
        ]
        search_metrics = dict(state.get("search_metrics", {}))
        search_metrics.setdefault("candidate_generation_count", 0)
        search_metrics.setdefault("candidate_admitted_count", 0)
        search_metrics.setdefault("candidate_state_evaluation_count", 0)
        for category in DUPLICATE_CATEGORIES:
            search_metrics.setdefault(f"{category}_count", 0)
        cache_stats = dict(state.get("verification_cache", {}))
        cache_stats.setdefault("hits", 0)
        cache_stats.setdefault("misses", 0)
        cache_stats.setdefault("targeted_calls", 0)
        cache_stats.setdefault("full_calls", 0)
        cache_stats.setdefault("full_skipped", 0)
        parent_obligation_status = (
            parent_state.get("obligation_status", {})
            if isinstance(parent_state, Mapping)
            and isinstance(parent_state.get("obligation_status"), Mapping)
            else {}
        )
        target_lemmas = sorted(
            obligation_id.split(":", 1)[1]
            for obligation_id, details in parent_obligation_status.items()
            if obligation_id.startswith("lemma:")
            and isinstance(details, Mapping)
            and details.get("status") == "open"
        )
        protocol_ir_sha256 = state.get("ir_validation", {}).get("protocol_ir_sha256")
        if self.search_store:
            self.search_store.register_workflow(
                state["workflow_id"],
                protocol_ir_sha256=protocol_ir_sha256,
                required_obligations=[
                    str(item.get("id"))
                    for item in state.get("required_obligations", [])
                    if isinstance(item, Mapping) and item.get("id")
                ],
            )
        for index, raw_candidate in enumerate(state.get("candidate_pool", []), start=1):
            candidate = dict(raw_candidate)
            digest = str(
                candidate.get("source_sha256")
                or source_sha256(candidate["model_spthy"])
            )
            cached = (
                self.search_store.get_cached_verification(
                    source_sha256=digest,
                    verifier_key=self.verifier_key,
                )
                if self.search_store and self.verification_cache_enabled
                else None
            )
            if cached is not None:
                report = dict(cached)
                targeted_report: dict[str, Any] = {}
                cache_hit = True
                cache_stats["hits"] = int(cache_stats["hits"]) + 1
            else:
                targeted_report = {}
                if self.targeted_verifier and target_lemmas:
                    targeted_report = dict(
                        self.targeted_verifier(
                            candidate["model_spthy"], target_lemmas
                        )
                    )
                    cache_stats["targeted_calls"] = int(cache_stats["targeted_calls"]) + 1
                if targeted_report and targeted_report.get("return_code") != 0:
                    report = targeted_report
                    cache_stats["full_skipped"] = int(cache_stats["full_skipped"]) + 1
                else:
                    report = dict(self.verifier(candidate["model_spthy"]))
                    cache_stats["full_calls"] = int(cache_stats["full_calls"]) + 1
                cache_hit = False
                cache_stats["misses"] = int(cache_stats["misses"]) + 1
                # Successful certificates are stable and safe to reuse. Failed
                # or timed-out attempts are deliberately re-run because prover
                # resource conditions and targeted repair context may change.
                if (
                    self.search_store
                    and self.verification_cache_enabled
                    and report.get("return_code") == 0
                ):
                    self.search_store.put_cached_verification(
                        source_sha256=digest,
                        verifier_key=self.verifier_key,
                        report=report,
                    )
            candidate_event_id = str(
                candidate.get("candidate_event_id")
                or _canonical_hash(
                    {
                        "schema_version": "candidate-verification-event/1.0",
                        "workflow_id": state["workflow_id"],
                        "round": state["round_index"],
                        "candidate": index,
                        "source_sha256": digest,
                    }
                )[:24]
            )
            verification_history.append(
                {
                    "schema_version": "candidate-verification-event/1.0",
                    "candidate_event_id": candidate_event_id,
                    "round": int(state["round_index"]),
                    "candidate_index": index,
                    "source_sha256": digest,
                    "parser_accepted": _verification_stage_passed(
                        report, "syntax_wellformed"
                    ),
                    "executability_passed": _verification_stage_passed(
                        report, "executability"
                    ),
                    "property_verification_passed": (
                        _verification_stage_passed(
                            report, "property_verification"
                        )
                    ),
                    "verification_cache_hit": cache_hit,
                    "return_code": report.get("return_code"),
                }
            )
            score = candidate_score(
                source=candidate["model_spthy"],
                static_report=candidate["static_report"],
                verification=report,
            )
            node_id = _canonical_hash(
                {
                    "workflow_id": state["workflow_id"],
                    "round": state["round_index"],
                    "candidate": index,
                    "parent": parent_id,
                    "source_sha256": digest,
                }
            )[:24]
            obligation_status = obligation_status_from_report(
                report,
                static_report=candidate["static_report"],
            )
            structured_failure = classify_verifier_failure(
                report,
                static_report=candidate["static_report"],
                obligation_status=obligation_status,
            )
            open_feedback = [
                {
                    "obligation_id": obligation_id,
                    "verdict": "failed",
                    "code": f"vost.verification.{details.get('observed', 'unknown')}",
                    "facts": {
                        "observed": details.get("observed"),
                        "kind": details.get("kind"),
                    },
                }
                for obligation_id, details in obligation_status.items()
                if isinstance(details, Mapping)
                and details.get("status") == "open"
                and (obligation_id.startswith("lemma:") or obligation_id == "Static_gate")
            ]
            if report.get("return_code") not in {0, None} and not open_feedback:
                open_feedback.append(
                    {
                        "obligation_id": "Tamarin_check",
                        "verdict": "failed",
                        "code": "vost.verification.nonzero",
                        "facts": {"return_code": report.get("return_code")},
                    }
                )
            node = build_proof_state(
                node_id=node_id,
                parent_id=parent_id,
                protocol_ir_sha256=protocol_ir_sha256,
                source=candidate["model_spthy"],
                static_report=candidate["static_report"],
                verification=report,
                feedback=open_feedback,
                depth=depth,
            )
            node["obligation_status"] = obligation_status
            node["structured_failure"] = structured_failure
            node["constraints"] = list(structured_failure.get("constraints", []))
            node["failure_codes"] = list(
                dict.fromkeys(
                    [
                        *[
                            str(code) for code in node.get("failure_codes", [])
                            if isinstance(code, str)
                        ],
                        *structured_failure["failure_codes"],
                    ]
                )
            )
            node["diagnostics"] = structured_failure["diagnostics"]
            node["tamarin_job_id"] = report.get("tamarin_job_id")
            node["tamarin_version"] = report.get("tamarin_version") or (
                report.get("checker", {}).get("version")
                if isinstance(report.get("checker"), Mapping)
                else None
            )
            node["verification_cache_hit"] = cache_hit
            node["property_ast_frozen"] = bool(candidate.get("property_ast"))
            node["protocol_dsl_sha256"] = (
                candidate.get("dsl_validation", {}).get("protocol_dsl_sha256")
                if isinstance(candidate.get("dsl_validation"), Mapping)
                else None
            )
            node["property_ast_sha256"] = (
                _canonical_hash(candidate.get("property_ast"))
                if isinstance(candidate.get("property_ast"), Mapping)
                else None
            )
            node["codegen_units"] = [
                dict(item)
                for item in candidate.get("codegen_units", [])
                if isinstance(item, Mapping)
            ]
            transposition_merged = False
            if self.search_store:
                persisted_id, transposition_merged = self.search_store.upsert_node(
                    workflow_id=state["workflow_id"],
                    proof_state=node,
                    source=candidate["model_spthy"],
                    obligation_status=obligation_status,
                    transposition_enabled=self.transposition_table_enabled,
                )
                node["node_id"] = persisted_id
                self.search_store.add_edge(
                    workflow_id=state["workflow_id"],
                    parent_id=(str(parent_id) if parent_id else None),
                    child_id=persisted_id,
                    patch=(
                        candidate.get("typed_patch")
                        if isinstance(candidate.get("typed_patch"), Mapping)
                        else None
                    ),
                    patch_signature=(
                        str(candidate.get("patch_signature"))
                        if candidate.get("patch_signature")
                        else None
                    ),
                    target_obligation=(
                        str(candidate.get("typed_patch", {}).get("target_obligation"))
                        if isinstance(candidate.get("typed_patch"), Mapping)
                        else None
                    ),
                    outcome=(
                        "verified"
                        if report.get("return_code") == 0 and not open_feedback
                        else "open"
                    ),
                    repair_audit=(
                        candidate.get("repair_audit")
                        if isinstance(candidate.get("repair_audit"), Mapping)
                        else None
                    ),
                )
                typed_patch = candidate.get("typed_patch")
                signature = candidate.get("patch_signature")
                if (
                    self.trajectory_retrieval_enabled
                    and parent_id
                    and isinstance(typed_patch, Mapping)
                    and isinstance(signature, str)
                ):
                    self.search_store.record_trajectory(
                        workflow_id=state["workflow_id"],
                        parent_node_id=str(parent_id),
                        child_node_id=persisted_id,
                        patch=typed_patch,
                        patch_signature=signature,
                        failure_codes=[
                            str(item)
                            for item in parent_state.get("failure_codes", [])
                            if isinstance(item, str)
                        ],
                        before_status=(
                            parent_state.get("obligation_status", {})
                            if isinstance(parent_state.get("obligation_status"), Mapping)
                            else {}
                        ),
                        after_status=obligation_status,
                        after_source=candidate["model_spthy"],
                    )
            search_metrics["candidate_state_evaluation_count"] = (
                int(search_metrics["candidate_state_evaluation_count"]) + 1
            )
            if transposition_merged:
                duplicate_history.append(
                    {
                        "schema_version": "duplicate-candidate-event/1.0",
                        "candidate_event_id": candidate.get("candidate_event_id"),
                        "round": state["round_index"],
                        "source_sha256": digest,
                        "protocol_dsl_sha256": node.get("protocol_dsl_sha256"),
                        "patch_signature": candidate.get("patch_signature"),
                        "category": "search_state_duplicate",
                        "reason": "transposition_table_merge",
                        "action": "merged",
                    }
                )
                search_metrics["search_state_duplicate_count"] = (
                    int(search_metrics["search_state_duplicate_count"]) + 1
                )
            candidate.update(
                {
                    "verification": report,
                    "targeted_verification": targeted_report,
                    "targeted_lemmas": target_lemmas,
                    "score": list(score),
                    "proof_state": node,
                    "constraint_gates": append_tamarin_constraint_gates(
                        candidate.get("constraint_gates", []), candidate, report
                    ),
                }
            )
            evaluated.append(candidate)
            tree.append(
                {
                    **node,
                    "round": state["round_index"],
                    "patch_signature": candidate.get("patch_signature"),
                    "selected": False,
                    "transposition_merged": transposition_merged,
                    "verification_cache_hit": cache_hit,
                }
            )

        # Unexpanded siblings remain eligible.  If a repair child regresses,
        # lexicographic verifier scoring naturally backtracks to a sibling.
        candidates = [*evaluated, *state.get("search_frontier", [])]
        if self.transposition_table_enabled:
            deduplicated: dict[str, dict[str, Any]] = {}
            recorded_search_duplicates = {
                str(row.get("candidate_event_id"))
                for row in duplicate_history
                if row.get("category") == "search_state_duplicate"
                and row.get("candidate_event_id")
            }
            for candidate in candidates:
                digest = str(
                    candidate.get("source_sha256")
                    or source_sha256(candidate["model_spthy"])
                )
                proof = (
                    candidate.get("proof_state", {})
                    if isinstance(candidate.get("proof_state"), Mapping)
                    else {}
                )
                logical_key = search_state_key(
                    protocol_ir_sha256=(
                        str(proof.get("protocol_ir_sha256"))
                        if proof.get("protocol_ir_sha256")
                        else None
                    ),
                    source_sha256=digest,
                    open_obligations=[
                        str(item) for item in proof.get("open_obligations", [])
                    ],
                )
                previous = deduplicated.get(logical_key)
                if previous is not None:
                    candidate_event_id = str(
                        candidate.get("candidate_event_id")
                        or _canonical_hash(
                            {
                                "schema_version": "candidate-event/1.0",
                                "workflow_id": state.get("workflow_id"),
                                "round": state.get("round_index"),
                                "logical_state_key": logical_key,
                            }
                        )[:24]
                    )
                    if candidate_event_id not in recorded_search_duplicates:
                        duplicate_history.append(
                            {
                                "schema_version": "duplicate-candidate-event/1.0",
                                "candidate_event_id": candidate_event_id,
                                "round": state.get("round_index"),
                                "source_sha256": digest,
                                "protocol_dsl_sha256": proof.get(
                                    "protocol_dsl_sha256"
                                ),
                                "patch_signature": candidate.get(
                                    "patch_signature"
                                ),
                                "category": "search_state_duplicate",
                                "reason": "frontier_state_merge",
                                "action": "merged",
                            }
                        )
                        recorded_search_duplicates.add(candidate_event_id)
                        search_metrics["search_state_duplicate_count"] = (
                            int(search_metrics["search_state_duplicate_count"])
                            + 1
                        )
                if previous is None or tuple(candidate.get("score", [])) > tuple(
                    previous.get("score", [])
                ):
                    deduplicated[logical_key] = candidate
            ranked = sorted(
                deduplicated.values(),
                key=lambda item: tuple(item.get("score", [])),
                reverse=True,
            )
        else:
            ranked = sorted(
                candidates,
                key=lambda item: tuple(item.get("score", [])),
                reverse=True,
            )
        selected = ranked[0]
        frontier = ranked[1 : self.beam_width]
        selected_id = selected.get("proof_state", {}).get("node_id")
        for node in tree:
            node["selected"] = node.get("node_id") == selected_id
        if self.search_store and isinstance(selected_id, str):
            self.search_store.mark_selected(state["workflow_id"], selected_id)
            search_dag = self.search_store.snapshot(state["workflow_id"])
        else:
            search_dag = {
                "schema_version": "1.0",
                "algorithm": "in_memory_and_or_dag",
                "nodes": tree,
                "edges": [],
            }
        return {
            "current_node": "check",
            "model_spthy": selected["model_spthy"],
            "confirmed_ir": selected.get("confirmed_ir", state.get("confirmed_ir", {})),
            "ir_validation": dict(selected.get("ir_validation", state.get("ir_validation", {})) or {}),
            "tamarin_plan": dict(selected.get("tamarin_plan", state.get("tamarin_plan", {})) or {}),
            "tamarin_plan_validation": dict(selected.get("tamarin_plan_validation", state.get("tamarin_plan_validation", {})) or {}),
            "protocol_intent": dict(selected.get("protocol_intent", state.get("protocol_intent", {})) or {}),
            "protocol_intent_validation": dict(selected.get("protocol_intent_validation", state.get("protocol_intent_validation", {})) or {}),
            "protocol_dsl": dict(selected.get("protocol_dsl", state.get("protocol_dsl", {})) or {}),
            "dsl_validation": dict(selected.get("dsl_validation", state.get("dsl_validation", {})) or {}),
            "knowledge_flow": dict(selected.get("knowledge_flow", state.get("knowledge_flow", {})) or {}),
            "state_lifecycle": dict(selected.get("state_lifecycle", state.get("state_lifecycle", {})) or {}),
            "compiler_report": dict(selected.get("compiler_report", state.get("compiler_report", {})) or {}),
            "rule_ast": dict(selected.get("rule_ast", state.get("rule_ast", {})) or {}),
            "rag_evidence": dict(selected.get("rag_evidence", state.get("rag_evidence", {})) or {}),
            "verification": selected["verification"],
            "constraint_report": selected["static_report"],
            "constraint_gates": list(selected.get("constraint_gates", [])),
            "typed_patch": dict(selected.get("typed_patch", state.get("typed_patch", {})) or {}),
            "patch_signature": str(selected.get("patch_signature", state.get("patch_signature", ""))),
            "repair_decision": dict(selected.get("repair_decision", state.get("repair_decision", {})) or {}),
            "repair_audit": dict(selected.get("repair_audit", state.get("repair_audit", {})) or {}),
            "candidate_pool": ranked[: self.beam_width],
            "search_frontier": frontier,
            "search_tree": tree,
            "search_dag": search_dag,
            "duplicate_candidates": duplicate_history[-128:],
            "candidate_verification_events": verification_history[-256:],
            "search_metrics": search_metrics,
            "proof_state": selected["proof_state"],
            "verification_cache": cache_stats,
            "targeted_verification": selected.get("targeted_verification", {}),
            "codegen_units": list(selected.get("codegen_units", state.get("codegen_units", []))),
            "codegen_validation": dict(selected.get("codegen_validation", state.get("codegen_validation", {})) or {}),
            "property_ast": dict(selected.get("property_ast", state.get("property_ast", {})) or {}),
            "property_ast_validation": dict(selected.get("property_ast_validation", state.get("property_ast_validation", {})) or {}),
            "variable_origin_analysis": dict(selected.get("static_report", {}).get("variable_origin_analysis") or {}),
            "structured_failure": dict(selected.get("proof_state", {}).get("structured_failure", {})),
            "constraints": list(selected.get("proof_state", {}).get("constraints", [])),
            "tamarin_calls": int(cache_stats.get("full_calls", 0)) + int(cache_stats.get("targeted_calls", 0)),
        }

    def _audit_node(self, state: GenerationWorkflowState) -> dict[str, Any]:
        model = state["model_spthy"]
        input_packet = state["input_packet"]
        bound_ir = _normalized_ir(state.get("confirmed_ir"), input_packet)
        artifacts = {
            "source_sha256": _text_hash(str(input_packet.get("natural_language", ""))),
            "ir_sha256": _canonical_hash(bound_ir),
            "model_sha256": _text_hash(model),
        }
        attempt = self.service.create_attempt(
            {
                "goal": "Obligation-guided LLM-to-Tamarin workflow",
                "root_obligation": "C_sys",
                "artifacts": artifacts,
            }
        )
        attempt_id = attempt["attempt_id"]
        report = state["verification"]
        paper_a_certification: dict[str, Any] | None = None
        if self.paper_a_certifier is not None:
            try:
                checked = self.paper_a_certifier(
                    {
                        "protocol_dsl": dict(state.get("protocol_dsl", {})),
                        "protocol_dsl_sha256": state.get("dsl_validation", {}).get(
                            "protocol_dsl_sha256"
                        ),
                        "model_spthy": model,
                        "model_spthy_sha256": artifacts["model_sha256"],
                        "verification": dict(report),
                        "requirement_text": str(
                            input_packet.get("natural_language", "")
                        ),
                    }
                )
                paper_a_certification = dict(checked)
            except Exception as exc:
                paper_a_certification = {
                    "schema_version": "sylph-tr.paper-a-native-certification/1.0",
                    "decision": "unknown",
                    "accepted": False,
                    "diagnostics": [
                        {
                            "code": "paper_a.certifier_failure",
                            "category": "unknown",
                            "exception_type": type(exc).__name__,
                        }
                    ],
                }
        paper_a_passed = _paper_a_passed(paper_a_certification)
        compiler_report = state.get("compiler_report", {})
        rag_evidence = state.get("rag_evidence", {})
        retrieval = state.get("retrieval", {})
        artifact_bindings = {
            "input_sha256": _canonical_hash(input_packet),
            "source_sha256": artifacts["source_sha256"],
            "requirement_analysis_sha256": (
                state.get("requirement_validation", {}).get("requirement_analysis_sha256")
            ),
            "protocol_intent_sha256": state.get("protocol_intent_validation", {}).get("protocol_intent_sha256"),
            "protocol_dsl_sha256": state.get("dsl_validation", {}).get("protocol_dsl_sha256"),
            "tamarin_plan_sha256": (
                state.get("tamarin_plan_validation", {}).get("tamarin_plan_sha256")
                or (compiler_report.get("plan_sha256") if isinstance(compiler_report, Mapping) else None)
            ),
            "rule_ast_sha256": compiler_report.get("rule_ast_sha256") if isinstance(compiler_report, Mapping) else None,
            "property_ast_sha256": compiler_report.get("property_ast_sha256") if isinstance(compiler_report, Mapping) else None,
            "model_sha256": artifacts["model_sha256"],
            "verification_report_sha256": _canonical_hash(report),
            "rag_corpus_hash": retrieval.get("corpus_hash") if isinstance(retrieval, Mapping) else None,
            "knowledge_graph_hash": (
                rag_evidence.get("knowledge_graph_hash")
                or (retrieval.get("graph_hash") if isinstance(retrieval, Mapping) else None)
                or (retrieval.get("graph", {}).get("graph_hash") if isinstance(retrieval, Mapping) and isinstance(retrieval.get("graph"), Mapping) else None)
            ) if isinstance(rag_evidence, Mapping) else None,
            "protocol_semantic_graph_hash": rag_evidence.get("protocol_semantic_graph_hash") if isinstance(rag_evidence, Mapping) else None,
            "obligation_graph_hash": attempt["graph_hash"],
            "model_call_evidence_root_sha256": state.get(
                "model_call_evidence_root_sha256"
            ),
            "paper_a_certification_sha256": _paper_a_hash(
                paper_a_certification
            ),
        }
        checker_metadata = report.get("checker")
        checker_command = (
            checker_metadata.get("command", "internal-structural-audit")
            if isinstance(checker_metadata, Mapping)
            else "internal-structural-audit"
        )
        evaluations = []
        leaf_ids = [
            obligation_id
            for obligation_id in self.service.graph.reverse_closure(["C_sys"]).required
            if self.service.graph.is_leaf(obligation_id)
        ]
        for obligation_id in leaf_ids:
            self.service.submit_candidate(
                attempt_id,
                {
                    "obligation_id": obligation_id,
                    "summary": f"round {state['round_index']} generated candidate",
                    "content": json.dumps(
                        {"model_sha256": artifacts["model_sha256"], "confirmed_ir": bound_ir},
                        ensure_ascii=False,
                    ),
                },
            )
            evaluation = _evaluation(
                obligation_id,
                source=model,
                bound_ir=bound_ir,
                report=report,
                input_packet=input_packet,
            )
            evaluations.append(evaluation)
            evidence_hashes = [_canonical_hash(evaluation)]
            for bound_hash in (
                artifact_bindings.get("verification_report_sha256"),
                artifact_bindings.get("model_call_evidence_root_sha256"),
            ):
                if isinstance(bound_hash, str) and re.fullmatch(r"[0-9a-f]{64}", bound_hash):
                    evidence_hashes.append(bound_hash)
            attempt, _ = self.service.record_evidence(
                attempt_id,
                {
                    "request_id": f"workflow-{state['workflow_id']}-{state['round_index']}-{obligation_id}",
                    "obligation_id": obligation_id,
                    "verdict": evaluation["verdict"],
                    "graph_hash": attempt["graph_hash"],
                    "artifacts": artifacts,
                    "checker": "sylph-tr-obligation-workflow",
                    "checker_version": "1.0",
                    "command": str(checker_command),
                    "evidence_sha256": evidence_hashes,
                    "assumptions": evaluation["assumptions"],
                },
                checker_token=self.checker_token,
            )
        remaining_budget = max(
            0,
            int(state.get("max_rounds", 1)) - int(state.get("round_index", 0)),
        )
        route = route_after_audit(
            {
                "accepted": attempt["accepted"],
                "remaining_budget": remaining_budget,
                "obligation_status": {
                    item["id"]: item["status"] for item in attempt["obligations"]
                },
            }
        )
        if route not in {"accept", "retry_or_repair", "reject"}:
            route = "retry_or_repair" if remaining_budget > 0 else "reject"
        workflow_failure = state.get("structured_failure", {})
        if isinstance(workflow_failure, Mapping) and any(
            policy in {"terminate_candidate", "terminate_workflow"}
            for policy in workflow_failure.get("termination_policies", [])
        ):
            route = "reject"
        unresolved = [
            item for item in evaluations if item["verdict"] != "discharged"
        ]
        if report.get("return_code") not in {0, None}:
            normalized_failure = classify_verifier_failure(
                report,
                static_report=state.get("constraint_report", {}),
                obligation_status=(
                    state.get("proof_state", {}).get("obligation_status", {})
                    if isinstance(state.get("proof_state"), Mapping)
                    else {}
                ),
            )
            failed_stages = list(
                normalized_failure.get("diagnostics", {}).get("failed_stages", [])
            )
            unresolved.insert(
                0,
                {
                    "obligation_id": "Tamarin_check",
                    "verdict": "failed",
                    "facts": {
                        "return_code": report.get("return_code"),
                        "failure_types": normalized_failure.get("failure_types", []),
                        "verification_report_sha256": normalized_failure.get("raw_output_evidence", {}).get("verification_report_sha256"),
                        "stderr_sha256": normalized_failure.get("raw_output_evidence", {}).get("stderr_sha256"),
                        "stdout_sha256": normalized_failure.get("raw_output_evidence", {}).get("stdout_sha256"),
                        "failed_stages": failed_stages,
                    },
                    "assumptions": [],
                },
            )
        if not paper_a_passed:
            failure_codes = _paper_a_failure_codes(paper_a_certification)
            unresolved.extend(
                {
                    "obligation_id": f"Paper_A:{index}",
                    "verdict": "failed",
                    "code": code,
                    "facts": {
                        "constraint_code": code,
                        "paper_a_certification_sha256": _paper_a_hash(
                            paper_a_certification
                        ),
                    },
                    "assumptions": [],
                }
                for index, code in enumerate(failure_codes, start=1)
            )
            route = (
                "retry_or_repair"
                if self.paper_a_feedback_enabled and remaining_budget > 0
                else "reject"
            )
        history = list(state.get("history", []))
        history.append(
            {
                "round": state["round_index"],
                "attempt_id": attempt_id,
                "route": route,
                "accepted": attempt["accepted"],
                "verification_return_code": report.get("return_code"),
                "evaluations": evaluations,
            }
        )
        attempt_ids = list(state.get("attempt_ids", [])) + [attempt_id]
        terminal_reason = ""
        if route == "accept":
            terminal_reason = "C_sys certified by the bound obligation closure"
        elif route == "reject":
            terminal_reason = (
                "Paper A certification rejected the Paper B candidate"
                if not paper_a_passed
                else "normalized verifier failure requires termination"
                if isinstance(workflow_failure, Mapping)
                and workflow_failure.get("must_terminate")
                else "repair budget exhausted before C_sys certification"
            )
        current_proof = state.get("proof_state", {})
        audit_status = obligation_status_from_report(
            report,
            static_report=state.get("constraint_report", {}),
            feedback=unresolved,
        )
        for evaluation in evaluations:
            obligation_id = str(evaluation.get("obligation_id", "unknown"))
            verdict = str(evaluation.get("verdict", "failed"))
            audit_status[obligation_id] = {
                "status": "closed" if verdict == "discharged" else "open",
                "observed": verdict,
                "kind": "closure_obligation",
            }
        audited_proof = build_proof_state(
            node_id=_canonical_hash(
                {
                    "workflow_id": state["workflow_id"],
                    "checked_node": current_proof.get("node_id"),
                    "round": state["round_index"],
                    "audit": audit_status,
                }
            )[:24],
            parent_id=(
                str(current_proof.get("node_id"))
                if current_proof.get("node_id") is not None
                else None
            ),
            protocol_ir_sha256=state.get("ir_validation", {}).get("protocol_ir_sha256"),
            source=model,
            static_report=state.get("constraint_report", {}),
            verification=report,
            feedback=unresolved,
            depth=int(current_proof.get("depth", state.get("round_index", 1))) + 1,
        )
        audited_proof["obligation_status"] = audit_status
        audited_proof["failure_codes"] = list(
            dict.fromkeys(
                [
                    str(item)
                    for item in current_proof.get("failure_codes", [])
                    if isinstance(item, str)
                ]
                + [
                    f"vost.audit.{item.get('obligation_id', 'unknown')}.{item.get('verdict', 'failed')}"
                    for item in unresolved
                    if isinstance(item, Mapping)
                ]
                + [
                    f"vost.lemma.{key.split(':', 1)[1]}.{details.get('observed', 'unknown')}"
                    for key, details in audit_status.items()
                    if key.startswith("lemma:")
                    and isinstance(details, Mapping)
                    and details.get("status") == "open"
                ]
            )
        )
        search_dag = state.get("search_dag", {})
        if self.search_store:
            persisted_id, merged = self.search_store.upsert_node(
                workflow_id=state["workflow_id"],
                proof_state=audited_proof,
                source=model,
                obligation_status=audit_status,
                selected=True,
                transposition_enabled=self.transposition_table_enabled,
            )
            audited_proof["node_id"] = persisted_id
            audited_proof["transposition_merged"] = merged
            current_id = (
                str(current_proof.get("node_id"))
                if current_proof.get("node_id")
                else None
            )
            if current_id != persisted_id:
                self.search_store.add_edge(
                    workflow_id=state["workflow_id"],
                    parent_id=current_id,
                    child_id=persisted_id,
                    patch=None,
                    patch_signature=None,
                    target_obligation="C_sys",
                    outcome="audit_closed" if route == "accept" else "audit_open",
                )
            self.search_store.mark_selected(state["workflow_id"], persisted_id)
            search_dag = self.search_store.snapshot(state["workflow_id"])
        artifact_bindings_sha256 = _canonical_hash(artifact_bindings)
        certificate_evidence_chain = {
            "schema_version": "sylph-tr.certificate-evidence-chain/1.0",
            "workflow_id": state["workflow_id"],
            "round": state["round_index"],
            "attempt_id": attempt_id,
            "graph_hash": attempt["graph_hash"],
            "artifact_bindings_sha256": artifact_bindings_sha256,
            "model_call_evidence_root_sha256": artifact_bindings.get(
                "model_call_evidence_root_sha256"
            ),
            "verification_report_sha256": artifact_bindings.get(
                "verification_report_sha256"
            ),
        }
        certificate_evidence_chain_sha256 = _canonical_hash(
            certificate_evidence_chain
        )
        strict_state = {
            **dict(state),
            "attempt": attempt,
            "artifact_bindings": artifact_bindings,
            "artifact_bindings_sha256": artifact_bindings_sha256,
            "certificate_evidence_chain": certificate_evidence_chain,
            "certificate_evidence_chain_sha256": certificate_evidence_chain_sha256,
            "proof_state": audited_proof,
            "model_spthy": model,
            "verification": report,
        }
        strict_acceptance = strict_acceptance_report(strict_state)
        service_accepted = bool(attempt.get("accepted"))
        constraint_gates = append_evidence_constraint_gate(
            state.get("constraint_gates", []),
            {
                "model_spthy": model,
                "confirmed_ir": state.get("confirmed_ir", {}),
                "tamarin_plan": state.get("tamarin_plan", {}),
                "property_ast": state.get("property_ast", {}),
                "typed_patch": state.get("typed_patch", {}),
                "repair_decision": state.get("repair_decision", {}),
                "repair_audit": state.get("repair_audit", {}),
            },
            service_accepted=service_accepted,
            strict_acceptance=strict_acceptance,
            artifact_bindings=artifact_bindings,
            certificate_evidence_chain=certificate_evidence_chain,
        )
        layered_constraint_report = layered_constraint_summary(constraint_gates)
        strict_accepted = bool(
            service_accepted
            and strict_acceptance["passed"]
            and layered_constraint_report["passed"]
            and paper_a_passed
        )
        failed_strict_checks = [
            key for key, passed in strict_acceptance["checks"].items() if not passed
        ]
        failed_layered_gates = list(layered_constraint_report["failed_gates"])
        if layered_constraint_report["missing_gates"]:
            failed_layered_gates.extend(
                "missing:" + gate_id
                for gate_id in layered_constraint_report["missing_gates"]
            )
        if service_accepted and not strict_accepted and paper_a_passed:
            hard_failures = {
                "real_tamarin_success", "tamarin_version_recorded",
                "certificate_source_bound", "complete_hash_chain",
            }
            route = (
                "reject"
                if hard_failures.intersection(failed_strict_checks)
                else ("retry_or_repair" if remaining_budget > 0 else "reject")
            )
            terminal_reason = (
                "strict acceptance gate rejected: "
                + ",".join([*failed_strict_checks, *failed_layered_gates])
                if route == "reject"
                else "strict acceptance gate requires another repair round"
            )
            unresolved.append(
                {
                    "obligation_id": "Strict_acceptance",
                    "verdict": "failed",
                    "code": "hash_binding_failure" if hard_failures.intersection(failed_strict_checks) else "lemma_mismatch",
                    "facts": {
                        "failed_checks": failed_strict_checks,
                        "failed_constraint_gates": failed_layered_gates,
                    },
                    "assumptions": [],
                }
            )
        attempt = {
            **dict(attempt),
            "accepted": strict_accepted,
            "service_closure_accepted": service_accepted,
            "strict_acceptance": strict_acceptance,
            "layered_constraint_report": layered_constraint_report,
            "paper_a_passed": paper_a_passed,
            "paper_a_certification_sha256": _paper_a_hash(
                paper_a_certification
            ),
        }
        audit_failure = classify_verifier_failure(
            report,
            static_report=state.get("constraint_report", {}),
            obligation_status=audit_status,
            feedback=[row for row in unresolved if isinstance(row, Mapping)],
        )
        return {
            "current_node": "audit",
            "bound_ir": bound_ir,
            "artifact_bindings": (
                artifact_bindings
                if isinstance(state.get("protocol_dsl"), Mapping) and state.get("protocol_dsl")
                else None
            ),
            "artifact_bindings_sha256": artifact_bindings_sha256,
            "certificate_evidence_chain": certificate_evidence_chain,
            "certificate_evidence_chain_sha256": certificate_evidence_chain_sha256,
            "strict_acceptance": strict_acceptance,
            "paper_a_certification": paper_a_certification,
            "structured_failure": audit_failure,
            "constraints": list(audit_failure.get("constraints", [])),
            "constraint_gates": constraint_gates,
            "layered_constraint_report": layered_constraint_report,
            "attempt": attempt,
            "attempt_ids": attempt_ids,
            "graph_hash": attempt["graph_hash"],
            "remaining_budget": remaining_budget,
            "route": route,
            "accepted": strict_accepted,
            "terminal_reason": terminal_reason,
            "feedback": unresolved,
            "history": history,
            "proof_state": audited_proof,
            "search_dag": search_dag,
        }

    def _repair_node(self, state: GenerationWorkflowState) -> dict[str, Any]:
        plan_validation = state.get("tamarin_plan_validation", {})
        diagnosis = build_repair_diagnosis(
            state.get("feedback", []),
            protocol_ir_sha256=state.get("ir_validation", {}).get("protocol_ir_sha256"),
            tamarin_plan_sha256=(
                plan_validation.get("tamarin_plan_sha256")
                if isinstance(plan_validation, Mapping)
                else None
            ),
        )
        repair_history = list(state.get("repair_history", []))
        repair_history.append(
            {"round": state.get("round_index"), "diagnosis": diagnosis}
        )
        failed_signatures = list(state.get("failed_patch_signatures", []))
        selected_source = source_sha256(state.get("model_spthy", ""))
        for candidate in state.get("candidate_pool", []):
            if candidate.get("source_sha256") != selected_source:
                continue
            signature = candidate.get("patch_signature")
            if (
                self.candidate_dedup_enabled
                and isinstance(signature, str)
                and signature not in failed_signatures
            ):
                failed_signatures.append(signature)
            break
        cegis = dict(state.get("cegis", {}))
        constraints = list(cegis.get("constraints", []))
        failure_payload = [
            dict(row)
            for row in state.get("constraint_report", {}).get("violations", [])
            if isinstance(row, Mapping)
        ]
        failure_signature = _canonical_hash(
            {
                "dsl": state.get("dsl_validation", {}).get("protocol_dsl_sha256"),
                "source": selected_source,
                "failures": failure_payload or state.get("feedback", []),
            }
        )
        if failure_signature not in constraints:
            constraints.append(failure_signature)
        enumeration: dict[str, Any] = {
            "schema_version": "1.0",
            "options": [],
            "terminal_reason": "template_coverage_missing",
        }
        pending_candidate: dict[str, Any] | None = None
        protocol_dsl = state.get("protocol_dsl")
        if isinstance(protocol_dsl, Mapping) and protocol_dsl:
            enumeration = enumerate_dsl_repairs(protocol_dsl, failure_payload)
            options = enumeration.get("options", [])
            if (
                isinstance(options, list)
                and len(options) == 1
                and isinstance(options[0], Mapping)
                and options[0].get("machine_unique") is True
            ):
                applied = apply_dsl_repair(protocol_dsl, options[0])
                compiled = applied.get("compiled")
                if isinstance(compiled, Mapping) and applied.get("strictly_shrunk") is True:
                    projection = protocol_ir_projection(
                        compiled["protocol_dsl"], compiled
                    )
                    passed = {
                        "schema_version": "dsl-1.0",
                        "passed": True,
                        "violations": [],
                        "source": "deterministic_protocol_dsl_compiler",
                    }
                    pending_candidate = {
                        **dict(compiled),
                        "protocol_intent": dict(state.get("protocol_intent", {})),
                        "protocol_intent_validation": dict(
                            state.get("protocol_intent_validation", {})
                        ),
                        "confirmed_ir": projection,
                        "ir_validation": {
                            **passed,
                            "protocol_ir_sha256": _canonical_hash(projection),
                            "projection_only": True,
                        },
                        "tamarin_plan_validation": passed,
                        "codegen_validation": passed,
                        "property_ast_validation": passed,
                        "rag_evidence": dict(state.get("rag_evidence", {})),
                        "model_calls": 0,
                        "generation_pipeline": {
                            "schema_version": "5.0",
                            "mode": "typed_protocol_dsl_machine_repair",
                            "repair_option_id": options[0]["option_id"],
                            "compiler_report": compiled["compiler_report"],
                        },
                    }
                    pending_candidate["candidates"] = [
                        {
                            key: value
                            for key, value in pending_candidate.items()
                            if key != "candidates"
                        }
                    ]
                    repair_history[-1]["machine_repair"] = {
                        "option_id": options[0]["option_id"],
                        "before_failure_codes": applied["before_failure_codes"],
                        "after_failure_codes": applied["after_failure_codes"],
                        "strictly_shrunk": applied["strictly_shrunk"],
                        "repair_sha256": applied["repair_sha256"],
                    }
                elif isinstance(compiled, Mapping):
                    enumeration["terminal_reason"] = "constraint_set_did_not_strictly_shrink"
        cegis.update(
            {
                "schema_version": "1.0",
                "constraints": constraints[-128:],
                "failed_signatures": list(
                    dict.fromkeys([*cegis.get("failed_signatures", []), failure_signature])
                )[-128:],
                "repair_options": enumeration.get("options", []),
                "terminal_reason": enumeration.get("terminal_reason"),
                "pending_candidate": pending_candidate,
                "history": [
                    *cegis.get("history", []),
                    {
                        "round": state.get("round_index"),
                        "failure_signature": failure_signature,
                        "option_ids": [
                            row.get("option_id")
                            for row in enumeration.get("options", [])
                            if isinstance(row, Mapping)
                        ],
                        "selected_option_id": (
                            enumeration.get("options", [{}])[0].get("option_id")
                            if pending_candidate
                            else None
                        ),
                        "model_called": False,
                    },
                ],
            }
        )
        return {
            "current_node": "repair",
            "route": "retry_or_repair",
            "repair_diagnosis": diagnosis,
            "repair_history": repair_history,
            "failed_patch_signatures": failed_signatures[-128:],
            "cegis": cegis,
        }

    @staticmethod
    def _generate_route(state: GenerationWorkflowState) -> GenerateRoute:
        route = state.get("route")
        if route == "retry_or_repair":
            return "retry_or_repair"
        if route == "reject":
            return "reject"
        return "constraint_gate"

    @staticmethod
    def _audit_route(state: GenerationWorkflowState) -> WorkflowRoute:
        route = state.get("route")
        if route == "accept":
            return "accept"
        if route == "retry_or_repair":
            return "retry_or_repair"
        return "reject"

    @staticmethod
    def _constraint_gate_route(
        state: GenerationWorkflowState,
    ) -> ConstraintRoute:
        route = state.get("route")
        if route == "check":
            return "check"
        if route == "retry_or_repair":
            return "retry_or_repair"
        return "reject"

    def _initial_state(
        self,
        *,
        workflow_id: str,
        input_packet: Mapping[str, Any],
        max_rounds: int,
    ) -> GenerationWorkflowState:
        required_context = self._required_context()
        if self.search_store:
            self.search_store.register_workflow(
                workflow_id,
                protocol_ir_sha256=None,
                required_obligations=[item["id"] for item in required_context],
            )
            initial_dag = self.search_store.snapshot(workflow_id)
        else:
            initial_dag = {
                "schema_version": "1.0",
                "algorithm": "in_memory_and_or_dag",
                "nodes": [],
                "edges": [],
            }
        return {
            "workflow_id": workflow_id,
            "input_packet": dict(input_packet),
            "max_rounds": max_rounds,
            "remaining_budget": max_rounds,
            "round_index": 0,
            "current_node": "initialize",
            "route": "requirement_analysis",
            "accepted": False,
            "terminal_reason": "",
            "feedback": [],
            "history": [],
            "attempt_ids": [],
            "graph_hash": self.service.graph.graph_hash,
            "required_obligations": required_context,
            "constraint_history": [],
            "retrieval": {},
            "retrieval_history": [],
            "requirement_analysis": {},
            "requirement_validation": {},
            "retrieval_plan": [],
            "tamarin_plan": {},
            "tamarin_plan_validation": {},
            "repair_diagnosis": {},
            "repair_history": [],
            "candidate_pool": [],
            "search_frontier": [],
            "search_tree": [],
            "proof_state": {
                "schema_version": "1.0",
                "node_id": None,
                "parent_id": None,
                "depth": 0,
                "phase": "semantic_contract",
                "open_obligations": [item["id"] for item in required_context],
                "failure_codes": [],
                "obligation_status": {
                    item["id"]: {
                        "status": "open",
                        "observed": "not_checked",
                        "kind": "closure_obligation",
                    }
                    for item in required_context
                },
            },
            "failed_patch_signatures": [],
            "duplicate_candidates": [],
            "candidate_verification_events": [],
            "search_metrics": {
                "schema_version": "search-metrics/2.0",
                "candidate_generation_count": 0,
                "candidate_admitted_count": 0,
                "candidate_state_evaluation_count": 0,
                "model_generation_duplicate_count": 0,
                "ast_equivalent_duplicate_count": 0,
                "search_state_duplicate_count": 0,
            },
            "search_config": {
                "schema_version": SEARCH_ABLATION_SCHEMA_VERSION,
                "algorithm": "persistent_and_or_dag" if self.search_store else "and_or_beam_search",
                "beam_width": self.beam_width,
                "max_depth": max_rounds,
                "backtracking": True,
                "candidate_dedup": self.candidate_dedup_enabled,
                "transposition_table": bool(
                    self.search_store and self.transposition_table_enabled
                ),
                "verification_cache": bool(
                    self.search_store and self.verification_cache_enabled
                ),
                "verification_cache_policy": "successful_certificates_only",
                "typed_ast_repairs": True,
                "trajectory_retrieval": bool(
                    self.search_store and self.trajectory_retrieval_enabled
                ),
                "targeted_then_full_verification": bool(self.targeted_verifier),
                "llm_self_score": False,
                "ablation": self.search_ablation,
            },
            "search_dag": initial_dag,
            "verification_cache": {
                "hits": 0,
                "misses": 0,
                "targeted_calls": 0,
                "full_calls": 0,
                "full_skipped": 0,
            },
            "codegen_units": [],
            "codegen_validation": {},
            "property_ast": {},
            "property_ast_validation": {},
            "variable_origin_analysis": {},
            "protocol_intent": {},
            "protocol_intent_validation": {},
            "protocol_dsl": {},
            "dsl_validation": {},
            "knowledge_flow": {},
            "state_lifecycle": {},
            "compiler_report": {},
            "rule_ast": {},
            "rag_evidence": {},
            "model_calls": 0,
            "model_usage": [],
            "model_call_records": [],
            "execution_events": [],
            "structured_failure": {
                "schema_version": VERIFIER_FAILURE_TAXONOMY_VERSION,
                "failure_types": [],
                "failures": [],
                "failure_codes": [],
                "constraints": [],
                "diagnostics": {},
                "raw_output_evidence": {},
                "repair_templates": [],
                "repairable": False,
                "must_terminate": False,
                "termination_policies": [],
            },
            "tamarin_calls": 0,
            "search_state": {},
            "strict_acceptance": {},
            "cegis": {
                "schema_version": "1.0",
                "constraints": [],
                "failed_signatures": [],
                "repair_options": [],
                "history": [],
            },
        }

    def stream(
        self,
        *,
        workflow_id: str,
        input_packet: Mapping[str, Any],
        max_rounds: int,
    ):
        initial = self._initial_state(
            workflow_id=workflow_id,
            input_packet=input_packet,
            max_rounds=max_rounds,
        )
        yield from self.graph.stream(
            initial,
            {"recursion_limit": max(12, max_rounds * 6 + 6)},
            stream_mode="values",
        )

    def invoke(
        self,
        *,
        workflow_id: str,
        input_packet: Mapping[str, Any],
        max_rounds: int,
    ) -> dict[str, Any]:
        final: dict[str, Any] | None = None
        for snapshot in self.stream(
            workflow_id=workflow_id,
            input_packet=input_packet,
            max_rounds=max_rounds,
        ):
            final = dict(snapshot)
        if final is None:  # pragma: no cover - compiled graph always emits START state
            raise RuntimeError("LangGraph produced no workflow state")
        final["search_state"] = build_search_state(final)
        if self.search_store:
            self.search_store.record_checkpoint(
                workflow_id,
                final["search_state"],
                status="accepted" if final.get("accepted") is True else "rejected",
                terminal_reason=str(final.get("terminal_reason", "")),
            )
        return final


__all__ = [
    "DUPLICATE_CATEGORIES",
    "GenerationWorkflowState",
    "ObligationGuidedLangGraph",
    "SEARCH_ABLATIONS",
    "SEARCH_ABLATION_SCHEMA_VERSION",
    "dsl_generation_constraint_report",
    "generation_constraint_report",
]
