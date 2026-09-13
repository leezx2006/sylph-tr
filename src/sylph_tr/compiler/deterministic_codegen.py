"""Deterministic Tamarin theory assembly from validated IR and typed units.

The language model is not allowed to emit a complete theory.  It supplies one
typed AST payload for each rule plus a declarative ``PropertyAST`` document;
the backend compiles lemmas, validates symbol usage, and owns the theory
envelope, declarations, ordering, punctuation, and final rendering.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Any, Mapping, Sequence

from sylph_tr.constraints import make_verifier_constraint
from sylph_tr.requirements.structured_cot import DEFAULT_OBLIGATIONS
from sylph_tr.compiler.property_ast import property_ast_contract
from sylph_tr.compiler.tamarin_ast import TamarinAstError
from sylph_tr.compiler.tamarin_ast import render_tamarin_unit
from sylph_tr.compiler.tamarin_ast import unit_ast_identity


_IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_FORBIDDEN_TERM_TOKENS = ("\r", "\n", "\x00", '"', "-->", "--[", "rule ", "lemma ", "theory ")


def _canonical_hash(value: Any) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _violation(code: str, path: str, message: str, **facts: Any) -> dict[str, Any]:
    return make_verifier_constraint(
        code, message, source="deterministic_codegen", target=path,
        expected=facts.get("expected"), actual=facts.get("actual", facts.get("observed")),
        allowed_values=facts.get("allowed_values"), facts=facts,
    )


def derive_tamarin_plan(
    protocol_ir: Mapping[str, Any],
    *,
    required_obligations: Sequence[str] = DEFAULT_OBLIGATIONS,
) -> dict[str, Any]:
    """Derive a canonical plan for the basic two-stage workflow.

    Structured-CoT and VOST may still use their validated model-produced plan.
    The basic two-stage path no longer needs an LLM to choose top-level names.
    """

    setup_rules: list[dict[str, Any]] = []
    for fact in protocol_ir.get("state_facts", []):
        if not isinstance(fact, Mapping) or not fact.get("initially_available"):
            continue
        name = str(fact.get("name", "State"))
        setup_rules.append(
            {
                "name": f"Setup_{name}",
                "covers_steps": [],
                "consumes_state": [],
                "produces_state": [name],
                "emits_actions": [],
                "fresh_values": list(fact.get("parameters", [])),
                "network_inputs": [],
                "network_outputs": [],
            }
        )
    transition_rules: list[dict[str, Any]] = []
    for message in protocol_ir.get("messages", []):
        if not isinstance(message, Mapping):
            continue
        step = int(message.get("step", len(transition_rules) + 1))
        action = str(message.get("action", "Transition"))
        transition_rules.append(
            {
                "name": f"Step_{step}_{action}",
                "covers_steps": [step],
                "consumes_state": list(message.get("input_state", [])),
                "produces_state": list(message.get("output_state", [])),
                "emits_actions": [action],
                "fresh_values": list(message.get("fresh", [])),
                "network_inputs": ([] if step == 1 else [str(message.get("payload", "message"))]),
                "network_outputs": [str(message.get("payload", "message"))],
            }
        )
    witness_names = list(dict.fromkeys(protocol_ir.get("witness_lemma_map", {}).values()))
    goal_rows = [
        row for row in protocol_ir.get("goal_lemma_map", []) if isinstance(row, Mapping)
    ]
    lemma_by_name = {
        name: {
            "name": name,
            "kind": "exists-trace",
            "goal": None,
            "uses_actions": list(protocol_ir.get("honest_trace_actions", [])),
        }
        for name in witness_names
    }
    property_by_lemma = {
        row.get("lemma"): row
        for row in protocol_ir.get("security_properties", [])
        if isinstance(row, Mapping)
    }
    compromise_actions = [
        str(row.get("action"))
        for row in protocol_ir.get("compromises", [])
        if isinstance(row, Mapping) and isinstance(row.get("action"), str)
    ]
    for row in goal_rows:
        name = str(row.get("lemma"))
        prop = property_by_lemma.get(name, {})
        actions = [prop.get("trigger_action"), prop.get("peer_action")]
        if prop.get("kind") == "secrecy":
            actions.extend(compromise_actions)
        if name in lemma_by_name:
            lemma_by_name[name]["goal"] = row.get("goal")
            lemma_by_name[name]["uses_actions"] = list(
                dict.fromkeys(
                    [*lemma_by_name[name]["uses_actions"], *(item for item in actions if isinstance(item, str))]
                )
            )
        else:
            lemma_by_name[name] = {
                "name": name,
                "kind": "security",
                "goal": row.get("goal"),
                "uses_actions": list(dict.fromkeys(item for item in actions if isinstance(item, str))),
            }
    lemmas = list(lemma_by_name.values())
    plan_elements = [
        *(row["name"] for row in setup_rules),
        *(row["name"] for row in transition_rules),
        *(row["name"] for row in lemmas),
    ]
    return {
        "schema_version": "1.0",
        "theory_name": protocol_ir.get("theory_name"),
        "builtins": list(protocol_ir.get("builtins", [])),
        "action_facts": list(protocol_ir.get("action_facts", [])),
        "state_facts": list(protocol_ir.get("state_facts", [])),
        "rules": [*setup_rules, *transition_rules],
        "lemmas": lemmas,
        "obligation_map": [
            {
                "obligation_id": obligation,
                "evidence_source": (
                    "tamarin_prover"
                    if obligation in {"O_live_theta", "O_proof", "Tamarin_check"}
                    else "tamarin_plan_validator"
                ),
                "plan_elements": plan_elements,
            }
            for obligation in required_obligations
        ],
        "repair_policy": {
            "immutable": ["protocol_ir_sha256", "message_order", "goal_lemma_map"],
            "strategy": "minimal change restricted to failed obligations",
        },
    }


def deterministic_codegen_contract(
    protocol_ir: Mapping[str, Any], tamarin_plan: Mapping[str, Any]
) -> dict[str, Any]:
    expected_rule_units = [
        {
            "kind": "rule",
            "name": row.get("name"),
            "fixed_plan": dict(row),
        }
        for row in tamarin_plan.get("rules", [])
        if isinstance(row, Mapping)
    ]
    backend_lemma_units = [
        {
            "kind": "lemma",
            "name": row.get("name"),
            "trace_quantifier": (
                "exists-trace" if row.get("kind") == "exists-trace" else "all-traces"
            ),
            "fixed_plan": dict(row),
        }
        for row in tamarin_plan.get("lemmas", [])
        if isinstance(row, Mapping)
    ]
    all_units = [*expected_rule_units, *backend_lemma_units]
    lemma_names = [
        str(row.get("name"))
        for row in tamarin_plan.get("lemmas", [])
        if isinstance(row, Mapping) and isinstance(row.get("name"), str)
    ]
    return {
        "schema_version": "1.0",
        "backend_owned": {
            "theory_name": protocol_ir.get("theory_name"),
            "builtins": list(protocol_ir.get("builtins", [])),
            "functions": list(protocol_ir.get("functions", [])),
            "unit_order": [f"{row['kind']}:{row['name']}" for row in all_units],
            "compiled_lemma_units": backend_lemma_units,
            "punctuation_and_layout": True,
        },
        "model_supplies": (
            "one typed rule AST for every planned rule plus one PropertyAST document; "
            "no lemma FormulaAST and no model_spthy"
        ),
        "property_ast": property_ast_contract(
            protocol_ir, expected_lemmas=lemma_names
        ),
        "expected_units": expected_rule_units,
        "unit_shapes": {
            "rule": {
                "kind": "rule",
                "name": "exact planned name",
                "let_bindings": [{"name": "termName", "term": "single-line Tamarin term"}],
                "premises": [{"name": "Fr|In|declared state fact", "arguments": ["~n"], "persistent": False}],
                "actions": [{"name": "declared action", "arguments": ["$A", "~n"]}],
                "conclusions": [{"name": "Out|declared state fact", "arguments": ["~n"], "persistent": False}],
            },
        },
    }


def _walk_formula_actions(raw: Any) -> list[Mapping[str, Any]]:
    if not isinstance(raw, Mapping):
        return []
    found: list[Mapping[str, Any]] = []
    if raw.get("kind") == "action" and isinstance(raw.get("fact"), Mapping):
        found.append(raw["fact"])
    for key in ("operand", "left", "right", "body"):
        found.extend(_walk_formula_actions(raw.get(key)))
    operands = raw.get("operands", [])
    if isinstance(operands, list):
        for item in operands:
            found.extend(_walk_formula_actions(item))
    return found


def _walk_formula_quantifiers(raw: Any) -> list[Mapping[str, Any]]:
    if not isinstance(raw, Mapping):
        return []
    found = [raw] if raw.get("kind") == "quantifier" else []
    for key in ("operand", "left", "right", "body"):
        found.extend(_walk_formula_quantifiers(raw.get(key)))
    operands = raw.get("operands", [])
    if isinstance(operands, list):
        for item in operands:
            found.extend(_walk_formula_quantifiers(item))
    return found


def _walk_scalars(raw: Any, path: str = "unit") -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    if isinstance(raw, Mapping):
        for key, value in raw.items():
            child = f"{path}.{key}"
            if key in {"term", "left", "right", "timepoint"} and isinstance(value, str):
                found.append((child, value))
            elif key == "arguments" and isinstance(value, list):
                found.extend(
                    (f"{child}[{index}]", item)
                    for index, item in enumerate(value)
                    if isinstance(item, str)
                )
            else:
                found.extend(_walk_scalars(value, child))
    elif isinstance(raw, list):
        for index, item in enumerate(raw):
            found.extend(_walk_scalars(item, f"{path}[{index}]"))
    return found


def validate_codegen_units(
    raw: Any,
    protocol_ir: Mapping[str, Any],
    tamarin_plan: Mapping[str, Any],
) -> dict[str, Any]:
    violations: list[dict[str, Any]] = []
    units = list(raw) if isinstance(raw, list) else []
    if not isinstance(raw, list):
        violations.append(_violation("codegen.units.list", "codegen_units", "codegen_units must be a list"))

    planned_rules = {
        str(row.get("name")): row
        for row in tamarin_plan.get("rules", [])
        if isinstance(row, Mapping) and isinstance(row.get("name"), str)
    }
    planned_lemmas = {
        str(row.get("name")): row
        for row in tamarin_plan.get("lemmas", [])
        if isinstance(row, Mapping) and isinstance(row.get("name"), str)
    }
    expected = [*(('rule', name) for name in planned_rules), *(('lemma', name) for name in planned_lemmas)]
    observed: list[tuple[str, str]] = []
    rendered: dict[tuple[str, str], str] = {}
    for index, unit in enumerate(units):
        try:
            identity = unit_ast_identity(unit)
            content = render_tamarin_unit(unit)
        except TamarinAstError as exc:
            violations.append(_violation("codegen.unit.ast", f"codegen_units[{index}]", str(exc)))
            continue
        observed.append(identity)
        if identity in rendered:
            violations.append(_violation("codegen.unit.duplicate", f"codegen_units[{index}]", "unit identity must be unique", identity=identity))
        rendered[identity] = content
        for scalar_path, scalar in _walk_scalars(unit, f"codegen_units[{index}]"):
            lowered = scalar.lower()
            forbidden = [token for token in _FORBIDDEN_TERM_TOKENS if token in lowered]
            if forbidden:
                violations.append(_violation("codegen.term.unsafe", scalar_path, "term contains source-structure syntax", forbidden=forbidden))

    if Counter(observed) != Counter(expected):
        violations.append(_violation("codegen.unit.bijection", "codegen_units", "typed units must match the frozen rule and lemma list exactly", expected=expected, observed=observed))

    action_arity = {
        str(row.get("name")): int(row.get("arity"))
        for row in protocol_ir.get("action_facts", [])
        if isinstance(row, Mapping) and isinstance(row.get("name"), str) and isinstance(row.get("arity"), int)
    }
    state_specs = {
        str(row.get("name")): (int(row.get("arity")), bool(row.get("persistent", False)))
        for row in protocol_ir.get("state_facts", [])
        if isinstance(row, Mapping) and isinstance(row.get("name"), str) and isinstance(row.get("arity"), int)
    }
    for index, unit in enumerate(units):
        if not isinstance(unit, Mapping) or unit.get("kind") != "rule":
            continue
        name = unit.get("name")
        plan = planned_rules.get(str(name))
        if plan is None:
            continue
        premises = unit.get("premises", []) if isinstance(unit.get("premises"), list) else []
        actions = unit.get("actions", []) if isinstance(unit.get("actions"), list) else []
        conclusions = unit.get("conclusions", []) if isinstance(unit.get("conclusions"), list) else []
        action_names = [item.get("name") for item in actions if isinstance(item, Mapping)]
        if Counter(action_names) != Counter(plan.get("emits_actions", [])):
            violations.append(_violation("codegen.rule.actions", f"codegen_units[{index}].actions", "rule actions must exactly match TamarinPlan", expected=plan.get("emits_actions", []), observed=action_names))
        premise_states = [item.get("name") for item in premises if isinstance(item, Mapping) and item.get("name") in state_specs]
        conclusion_states = [item.get("name") for item in conclusions if isinstance(item, Mapping) and item.get("name") in state_specs]
        if Counter(premise_states) != Counter(plan.get("consumes_state", [])):
            violations.append(_violation("codegen.rule.consumes", f"codegen_units[{index}].premises", "state premises must exactly match TamarinPlan", expected=plan.get("consumes_state", []), observed=premise_states))
        if Counter(conclusion_states) != Counter(plan.get("produces_state", [])):
            violations.append(_violation("codegen.rule.produces", f"codegen_units[{index}].conclusions", "state conclusions must exactly match TamarinPlan", expected=plan.get("produces_state", []), observed=conclusion_states))
        for collection_name, collection, network_name, expected_count in (
            ("premises", premises, "In", len(plan.get("network_inputs", []))),
            ("conclusions", conclusions, "Out", len(plan.get("network_outputs", []))),
            ("premises", premises, "Fr", len(plan.get("fresh_values", []))),
        ):
            observed_count = sum(isinstance(item, Mapping) and item.get("name") == network_name for item in collection)
            if observed_count != expected_count:
                violations.append(_violation("codegen.rule.io_count", f"codegen_units[{index}].{collection_name}", f"{network_name} count must match TamarinPlan", expected=expected_count, observed=observed_count))
        for collection_name, collection in (("premises", premises), ("conclusions", conclusions)):
            for fact_index, fact in enumerate(collection):
                if not isinstance(fact, Mapping):
                    continue
                fact_name = fact.get("name")
                arguments = fact.get("arguments", [])
                persistent = bool(fact.get("persistent", False))
                if fact_name in {"Fr", "In", "Out"}:
                    if len(arguments) != 1 or persistent:
                        violations.append(_violation("codegen.fact.builtin_shape", f"codegen_units[{index}].{collection_name}[{fact_index}]", "Fr/In/Out must have arity one and cannot be persistent"))
                elif fact_name in state_specs:
                    arity, expected_persistent = state_specs[str(fact_name)]
                    if len(arguments) != arity or persistent != expected_persistent:
                        violations.append(_violation("codegen.fact.state_shape", f"codegen_units[{index}].{collection_name}[{fact_index}]", "state fact arity/persistence must match Protocol IR", expected=[arity, expected_persistent], observed=[len(arguments), persistent]))
                else:
                    violations.append(_violation("codegen.fact.unknown", f"codegen_units[{index}].{collection_name}[{fact_index}]", "only Fr/In/Out and declared state facts are allowed", observed=fact_name))
        for action_index, fact in enumerate(actions):
            if not isinstance(fact, Mapping):
                continue
            action_name = fact.get("name")
            arguments = fact.get("arguments", [])
            if action_name not in action_arity or len(arguments) != action_arity.get(action_name):
                violations.append(_violation("codegen.fact.action_shape", f"codegen_units[{index}].actions[{action_index}]", "action arity must match Protocol IR", action=action_name, expected=action_arity.get(action_name), observed=len(arguments)))

    for index, unit in enumerate(units):
        if not isinstance(unit, Mapping) or unit.get("kind") != "lemma":
            continue
        name = str(unit.get("name"))
        plan = planned_lemmas.get(name)
        if plan is None:
            continue
        expected_quantifier = "exists-trace" if plan.get("kind") == "exists-trace" else "all-traces"
        if unit.get("trace_quantifier", "all-traces") != expected_quantifier:
            violations.append(_violation("codegen.lemma.quantifier", f"codegen_units[{index}].trace_quantifier", "lemma quantifier must match TamarinPlan", expected=expected_quantifier, observed=unit.get("trace_quantifier")))
        action_facts = _walk_formula_actions(unit.get("formula"))
        names = [str(fact.get("name")) for fact in action_facts]
        declared_names = {name for name in names if name != "K"}
        if declared_names != set(plan.get("uses_actions", [])):
            violations.append(_violation("codegen.lemma.actions", f"codegen_units[{index}].formula", "lemma formula must use exactly its planned action symbols", expected=plan.get("uses_actions", []), observed=sorted(set(names))))
        for action_index, fact in enumerate(action_facts):
            action_name = str(fact.get("name"))
            arguments = fact.get("arguments", [])
            expected_arity = 1 if action_name == "K" else action_arity.get(action_name)
            if expected_arity is None or not isinstance(arguments, list) or len(arguments) != expected_arity:
                violations.append(_violation("codegen.lemma.action_shape", f"codegen_units[{index}].formula.actions[{action_index}]", "lemma action arity must match Protocol IR (K is the built-in intruder-knowledge fact with arity one)", action=action_name, expected=expected_arity, observed=len(arguments) if isinstance(arguments, list) else None))
        for quantifier_index, quantifier in enumerate(
            _walk_formula_quantifiers(unit.get("formula"))
        ):
            variables = quantifier.get("variables", [])
            if not isinstance(variables, list):
                continue
            for variable_index, variable in enumerate(variables):
                if not isinstance(variable, Mapping):
                    continue
                sort = variable.get("sort", "message")
                if sort not in {"message", "time"}:
                    violations.append(
                        _violation(
                            "codegen.lemma.variable_sort",
                            f"codegen_units[{index}].formula.quantifiers[{quantifier_index}].variables[{variable_index}].sort",
                            "lemma quantifiers may bind only message or time variables; public/fresh terms are constants introduced by rules, not quantified lemma variables",
                            observed=sort,
                        )
                    )

    normalized = json.loads(json.dumps(units, ensure_ascii=False))
    return {
        "schema_version": "1.0",
        "passed": not violations,
        "violations": violations,
        "codegen_units": normalized,
        "codegen_units_sha256": _canonical_hash(normalized),
        "protocol_ir_sha256": _canonical_hash(dict(protocol_ir)),
        "tamarin_plan_sha256": _canonical_hash(dict(tamarin_plan)),
        "rendered_units": rendered,
    }


def render_deterministic_theory(
    protocol_ir: Mapping[str, Any],
    tamarin_plan: Mapping[str, Any],
    codegen_units: Sequence[Mapping[str, Any]],
) -> str:
    report = validate_codegen_units(codegen_units, protocol_ir, tamarin_plan)
    if not report["passed"]:
        codes = ", ".join(item["code"] for item in report["violations"][:8])
        raise TamarinAstError(f"deterministic codegen validation failed: {codes}")
    theory_name = protocol_ir.get("theory_name")
    if not isinstance(theory_name, str) or not _IDENTIFIER.fullmatch(theory_name):
        raise TamarinAstError("Protocol IR theory_name is invalid")
    lines = [f"theory {theory_name}", "begin"]
    builtins = protocol_ir.get("builtins", [])
    if builtins:
        lines.extend(["", "builtins: " + ", ".join(str(item) for item in builtins)])
    functions = protocol_ir.get("functions", [])
    if functions:
        rendered_functions = []
        for function in functions:
            if not isinstance(function, Mapping):
                raise TamarinAstError("Protocol IR function must be an object")
            suffix = " [private]" if function.get("private", False) else ""
            rendered_functions.append(f"{function['name']}/{function['arity']}{suffix}")
        lines.extend(["", "functions: " + ", ".join(rendered_functions)])
    rendered = report["rendered_units"]
    for row in tamarin_plan.get("rules", []):
        lines.extend(["", rendered[("rule", str(row["name"]))]])
    for row in tamarin_plan.get("lemmas", []):
        lines.extend(["", rendered[("lemma", str(row["name"]))]])
    lines.extend(["", "end", ""])
    return "\n".join(lines)


__all__ = [
    "derive_tamarin_plan",
    "deterministic_codegen_contract",
    "render_deterministic_theory",
    "validate_codegen_units",
]
