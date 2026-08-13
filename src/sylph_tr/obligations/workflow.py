"""Executable LangGraph loop for obligation-guided Tamarin generation.

The mathematical hypergraph remains the certificate kernel.  LangGraph only
orchestrates candidate generation, trusted checking, evidence recording, and
bounded repair.  LLM output is never accepted as evidence.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Callable, Literal, Mapping, TypedDict

from langgraph.graph import END, START, StateGraph

from sylph_tr.generation import (
    VostSearchStore,
    build_repair_diagnosis,
    candidate_score,
    obligation_status_from_report,
    proof_state as build_proof_state,
    source_sha256,
)

from .langgraph_adapter import route_after_audit
from .runtime import ObligationService


Generator = Callable[[Mapping[str, Any]], Mapping[str, Any]]
Verifier = Callable[[str], Mapping[str, Any]]
TargetedVerifier = Callable[[str, list[str]], Mapping[str, Any]]
Retriever = Callable[[Mapping[str, Any]], Mapping[str, Any]]
WorkflowRoute = Literal["accept", "retry_or_repair", "reject"]
ConstraintRoute = Literal["check", "retry_or_repair", "reject"]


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
    search_config: dict[str, Any]
    search_dag: dict[str, Any]
    verification_cache: dict[str, Any]
    targeted_verification: dict[str, Any]


def _canonical_hash(value: Any) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _text_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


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
        parts = shape.search(rule.group("body"))
        if not parts:
            continue
        bound = variables(parts.group("premises"))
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
            {
                "code": code,
                "obligation_id": obligation_id,
                "message": message,
                "facts": facts,
            }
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
        beam_width: int = 1,
        search_store: VostSearchStore | None = None,
        verifier_key: str = "tamarin-full-v1",
    ) -> None:
        if not checker_token:
            raise ValueError("a trusted workflow checker token is required")
        self.service = service
        self.checker_token = checker_token
        self.generator = generator
        self.verifier = verifier
        self.targeted_verifier = targeted_verifier
        self.retriever = retriever
        if isinstance(beam_width, bool) or not 1 <= int(beam_width) <= 4:
            raise ValueError("beam_width must be an integer between 1 and 4")
        self.beam_width = int(beam_width)
        self.search_store = search_store
        self.verifier_key = str(verifier_key).strip() or "tamarin-full-v1"
        self.graph = self._compile()

    def _compile(self):
        builder = StateGraph(GenerationWorkflowState)
        builder.add_node("retrieve", self._retrieve_node)
        builder.add_node("generate", self._generate_node)
        builder.add_node("constraint_gate", self._constraint_gate_node)
        builder.add_node("check", self._check_node)
        builder.add_node("audit", self._audit_node)
        builder.add_node("repair", self._repair_node)
        builder.add_edge(START, "retrieve")
        builder.add_edge("retrieve", "generate")
        builder.add_edge("generate", "constraint_gate")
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
        return {
            "workflow_id": state["workflow_id"],
            "round_index": round_index,
            "input_packet": state["input_packet"],
            "required_obligations": state.get("required_obligations") or self._required_context(),
            "feedback": list(state.get("feedback", [])),
            "proof_state": dict(state.get("proof_state", {})),
            "failed_patch_signatures": list(state.get("failed_patch_signatures", [])),
            "search_config": dict(state.get("search_config", {})),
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
        request = {
            **self._retrieval_request(state, round_index=round_index),
            "output_contract": {
                "model_spthy": "complete Tamarin theory",
                "confirmed_ir": {
                    "messages": [{"sender": "string", "receiver": "string", "action": "Tamarin action fact"}],
                    "parameter_classes": ["non-empty class names"],
                    "witness_lemma_map": {"parameter class": "verified exists-trace lemma"},
                    "honest_trace_actions": ["action facts present in every complete witness"],
                    "goal_lemma_map": [{"goal": "exact security goal text", "lemma": "verified all-traces lemma"}],
                },
                "explanation": "short rationale",
                "diagnostics": ["known limitations"],
                "assumptions": ["explicit assumptions"],
            },
            "hard_constraint_gate": {
                "policy": "A candidate that violates any item is rejected before Tamarin.",
                "constraints": [
                    "raw complete theory with begin/end and no Markdown fences",
                    "bare unique action names shared by rules, messages, and honest_trace_actions",
                    "a total parameter-class to exists-trace witness mapping",
                    "every witness contains every honest action at an explicit @ timepoint",
                    "an exact one-to-one input-goal to declared-lemma mapping",
                    "mapped goal lemmas refer to action facts at explicit @ timepoints",
                ],
            },
            "instructions": [
                "Generate the smallest complete model satisfying every listed obligation.",
                "Copy each security goal exactly into confirmed_ir.goal_lemma_map.",
                "Each parameter class needs a verified exists-trace witness lemma.",
                "confirmed_ir action fields and honest_trace_actions contain bare fact names "
                "such as Send and Accept, never fact applications such as Send(A,B,n).",
                "Every honest_trace_action must occur inside every relevant witness formula.",
                "Every action fact in a lemma needs a timepoint, for example Send(x) @ i; "
                "quantify both message and timepoint variables (Ex x #i / All x #i).",
                "Action facts emitted by the same rule share one timepoint; never require a strict "
                "order between them. Split ordered events into state-linked rules.",
                "Check that each exists-trace witness is reachable from the generated rule premises.",
                "Use the exists-trace keyword only on witness lemmas; ordinary universal "
                "lemmas have no all-traces keyword in Tamarin syntax.",
                "Repair only the failed obligations from feedback and preserve already verified behavior.",
                "Return JSON only.",
            ],
        }
        retrieval = dict(state.get("retrieval", {}))
        request["retrieval_context"] = retrieval
        request["confirmed_ir"] = state.get("confirmed_ir")
        request["requirement_analysis"] = state.get("requirement_analysis")
        request["tamarin_plan"] = state.get("tamarin_plan")
        request["repair_diagnosis"] = state.get("repair_diagnosis")
        request["previous_model_spthy"] = state.get("model_spthy")
        result = dict(self.generator(request))
        raw_candidates = result.get("candidates")
        candidates = (
            [dict(item) for item in raw_candidates if isinstance(item, Mapping)]
            if isinstance(raw_candidates, list)
            else [dict(result)]
        )
        blacklist = set(state.get("failed_patch_signatures", []))
        unique: list[dict[str, Any]] = []
        seen_sources: set[str] = set()
        for candidate in candidates:
            model = candidate.get("model_spthy")
            signature = candidate.get("patch_signature")
            if not isinstance(model, str) or not model.strip():
                continue
            if isinstance(signature, str) and signature in blacklist:
                continue
            digest = source_sha256(model)
            if digest in seen_sources:
                continue
            seen_sources.add(digest)
            candidate["source_sha256"] = digest
            unique.append(candidate)
        if not unique:
            raise ValueError("generator returned no model_spthy")
        primary = unique[0]
        return {
            "round_index": round_index,
            "current_node": "generate",
            "model_spthy": primary["model_spthy"],
            "confirmed_ir": primary.get("confirmed_ir", result.get("confirmed_ir", {})),
            "explanation": str(primary.get("explanation", result.get("explanation", ""))),
            "diagnostics": list(primary.get("diagnostics", result.get("diagnostics", []))),
            "assumptions": list(primary.get("assumptions", result.get("assumptions", []))),
            "ir_validation": dict(primary.get("ir_validation", result.get("ir_validation", {}))),
            "requirement_analysis": dict(result.get("requirement_analysis", {})),
            "requirement_validation": dict(result.get("requirement_validation", {})),
            "retrieval_plan": list(result.get("retrieval_plan", [])),
            "tamarin_plan": dict(result.get("tamarin_plan", {})),
            "tamarin_plan_validation": dict(result.get("tamarin_plan_validation", {})),
            "generation_pipeline": dict(result.get("generation_pipeline", {})),
            "candidate_pool": unique[: self.beam_width],
        }

    def _constraint_gate_node(
        self, state: GenerationWorkflowState
    ) -> dict[str, Any]:
        evaluated: list[dict[str, Any]] = []
        for raw_candidate in state.get("candidate_pool", []):
            candidate = dict(raw_candidate)
            source = candidate["model_spthy"]
            confirmed_ir = candidate.get("confirmed_ir", state.get("confirmed_ir"))
            report = generation_constraint_report(
                source=source,
                confirmed_ir=confirmed_ir,
                input_packet=state["input_packet"],
            )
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
            candidate["static_report"] = report
            candidate["score"] = list(
                candidate_score(source=source, static_report=report)
            )
            evaluated.append(candidate)
        if not evaluated:
            raise ValueError("constraint gate received no candidates")
        evaluated.sort(key=lambda item: tuple(item["score"]), reverse=True)
        passing = [item for item in evaluated if item["static_report"]["passed"]]
        selected = (passing or evaluated)[0]
        report = selected["static_report"]
        remaining_budget = max(
            0,
            int(state.get("max_rounds", 1)) - int(state.get("round_index", 0)),
        )
        if report["passed"]:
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
            }
        )
        return {
            "current_node": "constraint_gate",
            "model_spthy": selected["model_spthy"],
            "confirmed_ir": selected.get("confirmed_ir", state.get("confirmed_ir", {})),
            "candidate_pool": passing[: self.beam_width],
            "constraint_report": report,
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
                if self.search_store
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
                if self.search_store and report.get("return_code") == 0:
                    self.search_store.put_cached_verification(
                        source_sha256=digest,
                        verifier_key=self.verifier_key,
                        report=report,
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
            node["verification_cache_hit"] = cache_hit
            transposition_merged = False
            if self.search_store:
                persisted_id, transposition_merged = self.search_store.upsert_node(
                    workflow_id=state["workflow_id"],
                    proof_state=node,
                    source=candidate["model_spthy"],
                    obligation_status=obligation_status,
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
                )
                typed_patch = candidate.get("typed_patch")
                signature = candidate.get("patch_signature")
                if parent_id and isinstance(typed_patch, Mapping) and isinstance(signature, str):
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
            candidate.update(
                {
                    "verification": report,
                    "targeted_verification": targeted_report,
                    "targeted_lemmas": target_lemmas,
                    "score": list(score),
                    "proof_state": node,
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
        deduplicated: dict[str, dict[str, Any]] = {}
        for candidate in candidates:
            digest = str(candidate.get("source_sha256") or source_sha256(candidate["model_spthy"]))
            previous = deduplicated.get(digest)
            if previous is None or tuple(candidate.get("score", [])) > tuple(previous.get("score", [])):
                deduplicated[digest] = candidate
        ranked = sorted(
            deduplicated.values(), key=lambda item: tuple(item.get("score", [])), reverse=True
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
            "verification": selected["verification"],
            "constraint_report": selected["static_report"],
            "candidate_pool": ranked[: self.beam_width],
            "search_frontier": frontier,
            "search_tree": tree,
            "search_dag": search_dag,
            "proof_state": selected["proof_state"],
            "verification_cache": cache_stats,
            "targeted_verification": selected.get("targeted_verification", {}),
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
                    "evidence_sha256": [_canonical_hash(evaluation)],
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
        unresolved = [
            item for item in evaluations if item["verdict"] != "discharged"
        ]
        if report.get("return_code") not in {0, None}:
            failed_stages = []
            for stage_name, stage in _stage_map(report).items():
                if stage.get("outcome") != "passed":
                    failed_stages.append(
                        {
                            "name": stage_name,
                            "outcome": stage.get("outcome"),
                            "diagnostic": stage.get("diagnostic"),
                            "details": stage.get("details"),
                        }
                    )
            unresolved.insert(
                0,
                {
                    "obligation_id": "Tamarin_check",
                    "verdict": "failed",
                    "facts": {
                        "return_code": report.get("return_code"),
                        "message": report.get("message"),
                        "stderr": str(report.get("stderr", ""))[-8_000:],
                        "stdout": str(report.get("stdout", ""))[-8_000:],
                        "failed_stages": failed_stages,
                    },
                    "assumptions": [],
                },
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
            terminal_reason = "repair budget exhausted before C_sys certification"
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
        return {
            "current_node": "audit",
            "bound_ir": bound_ir,
            "attempt": attempt,
            "attempt_ids": attempt_ids,
            "graph_hash": attempt["graph_hash"],
            "remaining_budget": remaining_budget,
            "route": route,
            "accepted": bool(attempt["accepted"]),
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
            if isinstance(signature, str) and signature not in failed_signatures:
                failed_signatures.append(signature)
            break
        return {
            "current_node": "repair",
            "route": "retry_or_repair",
            "repair_diagnosis": diagnosis,
            "repair_history": repair_history,
            "failed_patch_signatures": failed_signatures[-128:],
        }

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
            "route": "generate",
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
            "search_config": {
                "algorithm": "persistent_and_or_dag" if self.search_store else "and_or_beam_search",
                "beam_width": self.beam_width,
                "max_depth": max_rounds,
                "backtracking": True,
                "transposition_table": bool(self.search_store),
                "verification_cache": bool(self.search_store),
                "verification_cache_policy": "successful_certificates_only",
                "typed_ast_repairs": True,
                "trajectory_retrieval": bool(self.search_store),
                "targeted_then_full_verification": bool(self.targeted_verifier),
                "llm_self_score": False,
            },
            "search_dag": initial_dag,
            "verification_cache": {
                "hits": 0,
                "misses": 0,
                "targeted_calls": 0,
                "full_calls": 0,
                "full_skipped": 0,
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
        return final


__all__ = [
    "GenerationWorkflowState",
    "ObligationGuidedLangGraph",
    "generation_constraint_report",
]
