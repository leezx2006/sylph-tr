"""Inspectable, deterministic contracts for structured generation reasoning.

This module deliberately does not request or persist a model's private free-form
chain of thought.  It defines concise artifacts that can be validated and hash
bound: requirement analysis, retrieval planning, rule-level Tamarin planning,
and repair diagnoses.  LLM output remains a candidate until these checks and
the external Tamarin/obligation checkers accept it.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Any, Mapping, Sequence


IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
PURPOSES = frozenset(
    {"protocol_structure", "cryptography", "state_lifecycle", "security_property", "executability", "repair"}
)
PROPERTY_KINDS = frozenset(
    {"reachability", "secrecy", "authentication", "agreement", "injective-agreement", "custom"}
)
EVIDENCE_SOURCES = frozenset(
    {"protocol_ir_validator", "tamarin_plan_validator", "source_constraint_gate", "tamarin_prover"}
)
DEFAULT_OBLIGATIONS = (
    "O_sim",
    "O_live_theta",
    "O_pres_snd",
    "O_proof",
    "Tamarin_check",
)


def _canonical_hash(value: Any) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _violation(code: str, path: str, message: str, **facts: Any) -> dict[str, Any]:
    return {"code": code, "path": path, "message": message, "facts": facts}


def requirement_analysis_contract(input_packet: Mapping[str, Any]) -> dict[str, Any]:
    goals = input_packet.get("security_goals", [])
    exact_goals = [item for item in goals if isinstance(item, str)] if isinstance(goals, list) else []
    return {
        "schema_version": "1.0",
        "roles": ["Alice", "Bob"],
        "ordered_steps": [
            {
                "step": 1,
                "sender": "Alice",
                "receiver": "Bob",
                "summary": "what is sent or which local event happens",
                "security_bindings": ["identities/nonces/keys bound by this step"],
            }
        ],
        "fresh_values": [{"name": "nonce", "creator": "Alice"}],
        "security_goals": [
            {"goal": goal, "kind": "reachability|secrecy|authentication|agreement|injective-agreement|custom"}
            for goal in exact_goals
        ],
        "threat_assumptions": ["explicit attacker capability or compromise boundary"],
        "ambiguities": [
            {
                "severity": "blocking|non_blocking",
                "issue": "bounded description",
                "resolution": "explicit resolution; required for blocking ambiguity",
            }
        ],
        "modeling_decisions": ["concise externally auditable decision"],
        "retrieval_plan": [
            {
                "purpose": "protocol_structure|cryptography|state_lifecycle|security_property|executability|repair",
                "query": "one focused retrieval query",
                "obligation_ids": ["O_sim"],
            }
        ],
    }


def validate_requirement_analysis(
    raw: Any,
    input_packet: Mapping[str, Any],
    *,
    allowed_obligations: Sequence[str] = DEFAULT_OBLIGATIONS,
) -> dict[str, Any]:
    violations: list[dict[str, Any]] = []
    analysis: Mapping[str, Any] = raw if isinstance(raw, Mapping) else {}
    if not isinstance(raw, Mapping):
        violations.append(_violation("cot.requirements.object", "$", "requirement_analysis must be an object"))
    if analysis.get("schema_version") != "1.0":
        violations.append(_violation("cot.requirements.schema", "schema_version", "schema_version must equal 1.0"))

    roles = analysis.get("roles")
    role_names: list[str] = []
    if not isinstance(roles, list) or not roles:
        violations.append(_violation("cot.requirements.roles", "roles", "roles must be a non-empty list"))
    else:
        for index, role in enumerate(roles):
            if not isinstance(role, str) or not IDENTIFIER.fullmatch(role):
                violations.append(_violation("cot.requirements.role", f"roles[{index}]", "role must be an identifier"))
            else:
                role_names.append(role)
        duplicates = sorted(name for name, count in Counter(role_names).items() if count > 1)
        if duplicates:
            violations.append(_violation("cot.requirements.role_duplicate", "roles", "roles must be unique", duplicates=duplicates))

    steps = analysis.get("ordered_steps")
    if not isinstance(steps, list) or not steps:
        violations.append(_violation("cot.requirements.steps", "ordered_steps", "ordered_steps must be non-empty"))
    else:
        observed: list[int] = []
        for index, step in enumerate(steps):
            if not isinstance(step, Mapping):
                violations.append(_violation("cot.requirements.step", f"ordered_steps[{index}]", "step must be an object"))
                continue
            number = step.get("step")
            if isinstance(number, bool) or not isinstance(number, int):
                violations.append(_violation("cot.requirements.step_number", f"ordered_steps[{index}].step", "step must be an integer"))
            else:
                observed.append(number)
            for field in ("sender", "receiver"):
                if step.get(field) not in role_names:
                    violations.append(_violation("cot.requirements.step_role", f"ordered_steps[{index}].{field}", "endpoint must be a declared role", observed=step.get(field)))
            if not isinstance(step.get("summary"), str) or not step.get("summary", "").strip():
                violations.append(_violation("cot.requirements.step_summary", f"ordered_steps[{index}].summary", "summary must be non-empty"))
            bindings = step.get("security_bindings", [])
            if not isinstance(bindings, list) or any(not isinstance(item, str) or not item for item in bindings):
                violations.append(_violation("cot.requirements.bindings", f"ordered_steps[{index}].security_bindings", "security_bindings must be strings"))
        expected = list(range(1, len(steps) + 1))
        if observed != expected:
            violations.append(_violation("cot.requirements.step_order", "ordered_steps[*].step", "steps must be contiguous and ordered", expected=expected, observed=observed))

    fresh_values = analysis.get("fresh_values", [])
    if not isinstance(fresh_values, list):
        violations.append(_violation("cot.requirements.fresh_values", "fresh_values", "fresh_values must be a list"))
    else:
        for index, value in enumerate(fresh_values):
            if not isinstance(value, Mapping) or not isinstance(value.get("name"), str) or value.get("creator") not in role_names:
                violations.append(_violation("cot.requirements.fresh_value", f"fresh_values[{index}]", "fresh value needs a name and declared creator"))

    goals_raw = input_packet.get("security_goals", [])
    expected_goals = [item for item in goals_raw if isinstance(item, str)] if isinstance(goals_raw, list) else []
    security_goals = analysis.get("security_goals")
    observed_goals: list[str] = []
    if not isinstance(security_goals, list):
        violations.append(_violation("cot.requirements.goals", "security_goals", "security_goals must be a list"))
    else:
        for index, goal in enumerate(security_goals):
            if not isinstance(goal, Mapping) or not isinstance(goal.get("goal"), str):
                violations.append(_violation("cot.requirements.goal", f"security_goals[{index}]", "goal must be an object with exact goal text"))
                continue
            observed_goals.append(goal["goal"])
            if goal.get("kind") not in PROPERTY_KINDS:
                violations.append(_violation("cot.requirements.goal_kind", f"security_goals[{index}].kind", "unsupported property kind", observed=goal.get("kind")))
        if Counter(observed_goals) != Counter(expected_goals):
            violations.append(_violation("cot.requirements.goal_bijection", "security_goals", "analysis must copy every input goal exactly once", expected=expected_goals, observed=observed_goals))

    for field in ("threat_assumptions", "modeling_decisions"):
        values = analysis.get(field, [])
        if not isinstance(values, list) or any(not isinstance(item, str) or not item.strip() for item in values):
            violations.append(_violation(f"cot.requirements.{field}", field, f"{field} must be a string list"))

    ambiguities = analysis.get("ambiguities", [])
    if not isinstance(ambiguities, list):
        violations.append(_violation("cot.requirements.ambiguities", "ambiguities", "ambiguities must be a list"))
    else:
        for index, ambiguity in enumerate(ambiguities):
            if not isinstance(ambiguity, Mapping):
                violations.append(_violation("cot.requirements.ambiguity", f"ambiguities[{index}]", "ambiguity must be an object"))
                continue
            severity = ambiguity.get("severity")
            issue = ambiguity.get("issue")
            resolution = ambiguity.get("resolution")
            if severity not in {"blocking", "non_blocking"} or not isinstance(issue, str) or not issue.strip():
                violations.append(_violation("cot.requirements.ambiguity_shape", f"ambiguities[{index}]", "ambiguity needs severity and issue"))
            if severity == "blocking" and (not isinstance(resolution, str) or not resolution.strip()):
                violations.append(_violation("cot.requirements.blocking_ambiguity", f"ambiguities[{index}].resolution", "blocking ambiguity must be explicitly resolved before generation"))

    plan = analysis.get("retrieval_plan")
    allowed = set(allowed_obligations)
    if not isinstance(plan, list) or not 2 <= len(plan) <= 8:
        violations.append(_violation("cot.retrieval_plan.size", "retrieval_plan", "retrieval_plan must contain 2..8 focused queries"))
    else:
        for index, item in enumerate(plan):
            if not isinstance(item, Mapping):
                violations.append(_violation("cot.retrieval_plan.item", f"retrieval_plan[{index}]", "retrieval item must be an object"))
                continue
            if item.get("purpose") not in PURPOSES:
                violations.append(_violation("cot.retrieval_plan.purpose", f"retrieval_plan[{index}].purpose", "unsupported retrieval purpose", observed=item.get("purpose")))
            query = item.get("query")
            if not isinstance(query, str) or not 8 <= len(query.strip()) <= 2_000:
                violations.append(_violation("cot.retrieval_plan.query", f"retrieval_plan[{index}].query", "query must contain 8..2000 characters"))
            obligations = item.get("obligation_ids")
            if not isinstance(obligations, list) or not obligations or any(value not in allowed for value in obligations):
                violations.append(_violation("cot.retrieval_plan.obligations", f"retrieval_plan[{index}].obligation_ids", "obligation_ids must be non-empty allowed IDs", allowed=sorted(allowed)))

    normalized = json.loads(json.dumps(dict(analysis), ensure_ascii=False)) if isinstance(raw, Mapping) else {}
    return {
        "schema_version": "1.0",
        "passed": not violations,
        "violations": violations,
        "requirement_analysis": normalized,
        "requirement_analysis_sha256": _canonical_hash(normalized),
        "input_packet_sha256": _canonical_hash(dict(input_packet)),
    }


def tamarin_plan_contract(
    protocol_ir: Mapping[str, Any],
    required_obligations: Sequence[str] = DEFAULT_OBLIGATIONS,
) -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "theory_name": protocol_ir.get("theory_name"),
        "builtins": list(protocol_ir.get("builtins", [])),
        "action_facts": list(protocol_ir.get("action_facts", [])),
        "state_facts": list(protocol_ir.get("state_facts", [])),
        "rules": [
            {
                "name": "RuleName",
                "role": "declared role responsible for this transition",
                "covers_steps": [1],
                "consumes_state": [],
                "produces_state": [],
                "emits_actions": ["DeclaredAction"],
                "fresh_values": ["nonce"],
                "network_inputs": [],
                "network_outputs": ["symbolic payload"],
            }
        ],
        "lemmas": [
            {
                "name": "exact IR witness or goal lemma name",
                "kind": "exists-trace|security",
                "goal": "exact input goal or null for a witness-only lemma",
                "uses_actions": ["DeclaredAction"],
            }
        ],
        "obligation_map": [
            {
                "obligation_id": obligation,
                "evidence_source": "protocol_ir_validator|tamarin_plan_validator|source_constraint_gate|tamarin_prover",
                "plan_elements": ["rule or lemma name"],
            }
            for obligation in required_obligations
        ],
        "repair_policy": {
            "immutable": ["protocol_ir_sha256", "message_order", "goal_lemma_map"],
            "strategy": "minimal change restricted to failed obligations",
        },
    }


def validate_tamarin_plan(
    raw: Any,
    protocol_ir: Mapping[str, Any],
    *,
    required_obligations: Sequence[str] = DEFAULT_OBLIGATIONS,
) -> dict[str, Any]:
    violations: list[dict[str, Any]] = []
    normalized = json.loads(json.dumps(dict(raw), ensure_ascii=False)) if isinstance(raw, Mapping) else {}
    normalizations: list[dict[str, str]] = []

    def bare_symbol(value: Any, path: str) -> Any:
        if not isinstance(value, str):
            return value
        match = re.match(r"^\s*!?([A-Z][A-Za-z0-9_]*)\s*(?:\(|$)", value)
        if not match:
            return value
        symbol = match.group(1)
        if symbol != value:
            normalizations.append({"path": path, "from": value, "to": symbol})
        return symbol

    for rule_index, rule in enumerate(normalized.get("rules", [])):
        if not isinstance(rule, dict):
            continue
        for field in ("consumes_state", "produces_state", "emits_actions"):
            values = rule.get(field)
            if isinstance(values, list):
                converted = [
                    bare_symbol(value, f"rules[{rule_index}].{field}")
                    for value in values
                ]
                if field == "consumes_state":
                    converted = [value for value in converted if value not in {"Fr", "In"}]
                elif field == "produces_state":
                    converted = [value for value in converted if value != "Out"]
                rule[field] = converted
    for lemma_index, lemma in enumerate(normalized.get("lemmas", [])):
        if isinstance(lemma, dict) and isinstance(lemma.get("uses_actions"), list):
            lemma["uses_actions"] = [
                bare_symbol(value, f"lemmas[{lemma_index}].uses_actions")
                for value in lemma["uses_actions"]
            ]
    plan: Mapping[str, Any] = normalized
    if not isinstance(raw, Mapping):
        violations.append(_violation("cot.tamarin_plan.object", "$", "tamarin_plan must be an object"))
    if plan.get("schema_version") != "1.0":
        violations.append(_violation("cot.tamarin_plan.schema", "schema_version", "schema_version must equal 1.0"))
    if plan.get("theory_name") != protocol_ir.get("theory_name"):
        violations.append(_violation("cot.tamarin_plan.theory", "theory_name", "theory name must match Protocol IR", expected=protocol_ir.get("theory_name"), observed=plan.get("theory_name")))
    if Counter(plan.get("builtins", [])) != Counter(protocol_ir.get("builtins", [])):
        violations.append(_violation("cot.tamarin_plan.builtins", "builtins", "builtins must exactly match Protocol IR", expected=protocol_ir.get("builtins", []), observed=plan.get("builtins")))

    def signature_table(value: Any, *, state: bool) -> dict[str, tuple[Any, ...]]:
        table: dict[str, tuple[Any, ...]] = {}
        if not isinstance(value, list):
            return table
        for item in value:
            if not isinstance(item, Mapping) or not isinstance(item.get("name"), str):
                continue
            table[item["name"]] = (
                item.get("arity"),
                bool(item.get("persistent", False)) if state else None,
            )
        return table

    expected_actions = signature_table(protocol_ir.get("action_facts"), state=False)
    observed_actions = signature_table(plan.get("action_facts"), state=False)
    if observed_actions != expected_actions:
        violations.append(_violation("cot.tamarin_plan.action_symbols", "action_facts", "action signatures must exactly match Protocol IR", expected=expected_actions, observed=observed_actions))
    expected_states = signature_table(protocol_ir.get("state_facts", []), state=True)
    observed_states = signature_table(plan.get("state_facts", []), state=True)
    if observed_states != expected_states:
        violations.append(_violation("cot.tamarin_plan.state_symbols", "state_facts", "state signatures must exactly match Protocol IR", expected=expected_states, observed=observed_states))

    messages = protocol_ir.get("messages", [])
    expected_steps = set(range(1, len(messages) + 1)) if isinstance(messages, list) else set()
    covered: list[int] = []
    rules = plan.get("rules")
    rule_names: list[str] = []
    if not isinstance(rules, list) or not rules:
        violations.append(_violation("cot.tamarin_plan.rules", "rules", "rules must be a non-empty list"))
    else:
        for index, rule in enumerate(rules):
            if not isinstance(rule, Mapping):
                violations.append(_violation("cot.tamarin_plan.rule", f"rules[{index}]", "rule plan must be an object"))
                continue
            name = rule.get("name")
            if not isinstance(name, str) or not IDENTIFIER.fullmatch(name):
                violations.append(_violation("cot.tamarin_plan.rule_name", f"rules[{index}].name", "rule name must be an identifier"))
            else:
                rule_names.append(name)
            steps = rule.get("covers_steps", [])
            if not isinstance(steps, list) or any(isinstance(step, bool) or not isinstance(step, int) for step in steps):
                violations.append(_violation("cot.tamarin_plan.rule_steps", f"rules[{index}].covers_steps", "covers_steps must be integers"))
                steps = []
            covered.extend(steps)
            state_or_action_refs = [
                item
                for field in ("consumes_state", "produces_state", "emits_actions")
                for item in (
                    rule.get(field, []) if isinstance(rule.get(field, []), list) else []
                )
            ]
            if not steps and not state_or_action_refs:
                violations.append(
                    _violation(
                        "cot.tamarin_plan.unanchored_setup",
                        f"rules[{index}]",
                        "a setup/helper rule must consume or produce a declared state fact or emit a declared action",
                    )
                )
            for field, allowed in (("consumes_state", set(expected_states)), ("produces_state", set(expected_states)), ("emits_actions", set(expected_actions))):
                values = rule.get(field, [])
                if not isinstance(values, list) or any(not isinstance(item, str) for item in values):
                    violations.append(_violation("cot.tamarin_plan.rule_symbols", f"rules[{index}].{field}", f"{field} must be a string list"))
                    continue
                unknown = sorted(set(values) - allowed)
                if unknown:
                    violations.append(_violation("cot.tamarin_plan.rule_symbol_unknown", f"rules[{index}].{field}", "rule references undeclared symbols", unknown=unknown))
            role_names = {
                str(row.get("name")) for row in protocol_ir.get("roles", [])
                if isinstance(row, Mapping) and isinstance(row.get("name"), str)
            }
            if rule.get("role") is not None and rule.get("role") not in role_names:
                violations.append(_violation("cot.tamarin_plan.rule_role", f"rules[{index}].role", "rule role must be declared in Protocol IR", observed=rule.get("role")))
            for field in ("fresh_values", "network_inputs", "network_outputs"):
                values = rule.get(field, [])
                if not isinstance(values, list):
                    violations.append(_violation("cot.tamarin_plan.rule_sources", f"rules[{index}].{field}", f"{field} must be a list"))
            for step in steps:
                if isinstance(messages, list) and 1 <= step <= len(messages) and isinstance(messages[step - 1], Mapping):
                    message = messages[step - 1]
                    if message.get("action") not in rule.get("emits_actions", []):
                        violations.append(_violation("cot.tamarin_plan.step_action", f"rules[{index}].emits_actions", "rule covering a step must emit its IR action", step=step, expected=message.get("action")))
                    for field, plan_field in (("input_state", "consumes_state"), ("output_state", "produces_state")):
                        if not set(message.get(field, [])) <= set(rule.get(plan_field, [])):
                            violations.append(_violation("cot.tamarin_plan.step_state", f"rules[{index}].{plan_field}", "rule must preserve the IR state lifecycle", step=step, expected=message.get(field, [])))
        duplicates = sorted(name for name, count in Counter(rule_names).items() if count > 1)
        if duplicates:
            violations.append(_violation("cot.tamarin_plan.rule_duplicate", "rules", "rule names must be unique", duplicates=duplicates))
        if Counter(covered) != Counter(expected_steps):
            violations.append(_violation("cot.tamarin_plan.step_bijection", "rules[*].covers_steps", "every IR transition must be covered exactly once", expected=sorted(expected_steps), observed=covered))

    witness_map = protocol_ir.get("witness_lemma_map", {})
    witness_names = set(witness_map.values()) if isinstance(witness_map, Mapping) else set()
    goal_map = protocol_ir.get("goal_lemma_map", [])
    goal_by_lemma = {
        item.get("lemma"): item.get("goal")
        for item in goal_map
        if isinstance(item, Mapping) and isinstance(item.get("lemma"), str)
    } if isinstance(goal_map, list) else {}
    lemma_rows = plan.get("lemmas")
    lemma_names: list[str] = []
    if not isinstance(lemma_rows, list) or not lemma_rows:
        violations.append(_violation("cot.tamarin_plan.lemmas", "lemmas", "lemmas must be a non-empty list"))
    else:
        for index, lemma in enumerate(lemma_rows):
            if not isinstance(lemma, Mapping):
                violations.append(_violation("cot.tamarin_plan.lemma", f"lemmas[{index}]", "lemma plan must be an object"))
                continue
            name = lemma.get("name")
            if isinstance(name, str):
                lemma_names.append(name)
            if not isinstance(name, str) or not IDENTIFIER.fullmatch(name):
                violations.append(_violation("cot.tamarin_plan.lemma_name", f"lemmas[{index}].name", "lemma name must be an identifier"))
                continue
            kind = lemma.get("kind")
            if kind not in {"exists-trace", "security"}:
                violations.append(_violation("cot.tamarin_plan.lemma_kind", f"lemmas[{index}].kind", "lemma kind must be exists-trace or security"))
            if name in witness_names and kind != "exists-trace":
                violations.append(_violation("cot.tamarin_plan.witness_kind", f"lemmas[{index}].kind", "IR witness lemma must be exists-trace", lemma=name))
            if name in goal_by_lemma and lemma.get("goal") != goal_by_lemma[name]:
                violations.append(_violation("cot.tamarin_plan.lemma_goal", f"lemmas[{index}].goal", "goal lemma must copy exact goal", expected=goal_by_lemma[name], observed=lemma.get("goal")))
            actions = lemma.get("uses_actions", [])
            if not isinstance(actions, list) or any(action not in expected_actions for action in actions):
                violations.append(_violation("cot.tamarin_plan.lemma_actions", f"lemmas[{index}].uses_actions", "lemma actions must be declared"))
            if name in witness_names and not set(protocol_ir.get("honest_trace_actions", [])) <= set(actions):
                violations.append(_violation("cot.tamarin_plan.witness_actions", f"lemmas[{index}].uses_actions", "witness must plan every honest trace action", missing=sorted(set(protocol_ir.get("honest_trace_actions", [])) - set(actions))))
        required_lemmas = witness_names | set(goal_by_lemma)
        if set(lemma_names) != required_lemmas:
            violations.append(_violation("cot.tamarin_plan.lemma_bijection", "lemmas", "plan must contain exactly the IR witness and goal lemmas", expected=sorted(required_lemmas), observed=sorted(set(lemma_names))))

    obligation_rows = plan.get("obligation_map")
    expected_obligations = set(required_obligations)
    observed_obligations: list[str] = []
    if not isinstance(obligation_rows, list):
        violations.append(_violation("cot.tamarin_plan.obligations", "obligation_map", "obligation_map must be a list"))
    else:
        for index, item in enumerate(obligation_rows):
            if not isinstance(item, Mapping):
                violations.append(_violation("cot.tamarin_plan.obligation", f"obligation_map[{index}]", "obligation mapping must be an object"))
                continue
            obligation_id = item.get("obligation_id")
            observed_obligations.append(obligation_id) if isinstance(obligation_id, str) else None
            if item.get("evidence_source") not in EVIDENCE_SOURCES:
                violations.append(_violation("cot.tamarin_plan.evidence_source", f"obligation_map[{index}].evidence_source", "unsupported evidence source"))
            elements = item.get("plan_elements", [])
            if not isinstance(elements, list) or any(not isinstance(element, str) or not element for element in elements):
                violations.append(_violation("cot.tamarin_plan.plan_elements", f"obligation_map[{index}].plan_elements", "plan_elements must be strings"))
        if Counter(observed_obligations) != Counter(required_obligations):
            violations.append(_violation("cot.tamarin_plan.obligation_bijection", "obligation_map", "plan must map every required leaf obligation exactly once", expected=sorted(expected_obligations), observed=observed_obligations))

    policy = plan.get("repair_policy")
    immutable = policy.get("immutable", []) if isinstance(policy, Mapping) else []
    required_immutable = {"protocol_ir_sha256", "message_order", "goal_lemma_map"}
    if not required_immutable <= set(immutable):
        violations.append(_violation("cot.tamarin_plan.repair_policy", "repair_policy.immutable", "repair policy must preserve the bound IR, message order, and goal map", missing=sorted(required_immutable - set(immutable))))

    return {
        "schema_version": "1.0",
        "passed": not violations,
        "violations": violations,
        "normalizations": normalizations,
        "tamarin_plan": normalized,
        "tamarin_plan_sha256": _canonical_hash(normalized),
        "protocol_ir_sha256": _canonical_hash(dict(protocol_ir)),
    }


def tamarin_plan_source_report(source: str, tamarin_plan: Mapping[str, Any]) -> dict[str, Any]:
    planned_rules = {
        item.get("name") for item in tamarin_plan.get("rules", [])
        if isinstance(item, Mapping) and isinstance(item.get("name"), str)
    }
    planned_lemmas = {
        item.get("name") for item in tamarin_plan.get("lemmas", [])
        if isinstance(item, Mapping) and isinstance(item.get("name"), str)
    }
    source_rules = set(re.findall(r"(?im)^\s*rule\s+([A-Za-z][A-Za-z0-9_]*)", source))
    source_lemmas = set(re.findall(r"(?im)^\s*lemma\s+([A-Za-z][A-Za-z0-9_]*)", source))
    missing_rules = sorted(planned_rules - source_rules)
    missing_lemmas = sorted(planned_lemmas - source_lemmas)
    violations: list[dict[str, Any]] = []
    if missing_rules:
        violations.append(_violation("cot.source.planned_rules", "model_spthy", "source is missing rules committed by TamarinPlan", missing=missing_rules))
    if missing_lemmas:
        violations.append(_violation("cot.source.planned_lemmas", "model_spthy", "source is missing lemmas committed by TamarinPlan", missing=missing_lemmas))
    return {
        "schema_version": "1.0",
        "passed": not violations,
        "violations": violations,
        "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "tamarin_plan_sha256": _canonical_hash(dict(tamarin_plan)),
        "observed_rules": sorted(source_rules),
        "observed_lemmas": sorted(source_lemmas),
    }


def build_repair_diagnosis(
    feedback: Sequence[Mapping[str, Any]],
    *,
    protocol_ir_sha256: str | None,
    tamarin_plan_sha256: str | None,
) -> dict[str, Any]:
    failed: list[str] = []
    error_classes: list[str] = []
    evidence: list[dict[str, Any]] = []
    for item in feedback:
        obligation = item.get("obligation_id")
        if isinstance(obligation, str):
            failed.append(obligation)
        facts = item.get("facts", {})
        text = json.dumps(facts, ensure_ascii=False).lower() if isinstance(facts, Mapping) else str(facts).lower()
        if "parse" in text or "syntax" in text:
            category = "parse_error"
        elif "wellformed" in text or "well-formed" in text or "derivation" in text:
            category = "wellformed_error"
        elif "timeout" in text:
            category = "timeout"
        elif (
            "exists-trace" in text
            or "executability" in text
            or obligation == "O_live_theta"
        ):
            category = "executability_failure"
        elif "constraint" in text:
            category = "constraint_failure"
        else:
            category = "obligation_failure"
        error_classes.append(category)
        evidence.append({"obligation_id": obligation, "error_class": category, "facts": facts})
    return {
        "schema_version": "1.0",
        "failed_obligations": sorted(set(failed)),
        "error_classes": sorted(set(error_classes)),
        "evidence": evidence,
        "allowed_changes": [
            "rules or lemmas directly connected to failed obligations",
            "variable bindings, fact applications, and proof annotations needed for the reported failure",
        ],
        "must_preserve": {
            "protocol_ir_sha256": protocol_ir_sha256,
            "tamarin_plan_sha256": tamarin_plan_sha256,
            "message_order": True,
            "goal_lemma_map": True,
            "already_discharged_obligations": True,
        },
        "policy": "minimal repair; never self-certify; rerun deterministic gates and Tamarin",
        "diagnosis_sha256": _canonical_hash(evidence),
    }
