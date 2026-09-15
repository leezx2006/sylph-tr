"""Typed-AST variable provenance and cross-rule state lifecycle analysis.

The analyzer never parses rendered Tamarin theories.  It walks the existing
typed rule AST and recursively tokenizes scalar term leaves.  Repair evidence
comes only from frozen ProtocolIR/TamarinPlan declarations.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from copy import deepcopy
from dataclasses import asdict, dataclass
import hashlib
import json
from typing import Any, Literal, Mapping, Sequence, TypedDict

from sylph_tr.constraints import make_verifier_constraint

OriginKind = Literal[
    "fresh", "network", "linear_state", "persistent_fact", "public",
    "let_derived", "term_derived", "unknown", "ambiguous",
]
VariableStatus = Literal[
    "bound", "unbound", "origin_mismatch", "ambiguous", "invalid_dependency",
    "sort_mismatch",
]
Repairability = Literal[
    "deterministic", "slot_filling", "upstream_required", "not_repairable",
]


class VariableOriginRecord(TypedDict):
    variable: str
    sort: str
    used_at: list[str]
    defined_at: list[str]
    expected_origin: dict[str, Any]
    observed_origins: list[dict[str, Any]]
    dependencies: list[str]
    status: VariableStatus
    repairability: Repairability
    eligible_template_ids: list[str]


class RuleOriginReport(TypedDict):
    schema_version: str
    rule_name: str
    passed: bool
    variables: dict[str, VariableOriginRecord]
    failure_codes: list[str]
    violations: list[dict[str, Any]]
    repair_candidates: list[dict[str, Any]]
    public_explanation: str
    report_sha256: str


class StateLifecycleReport(TypedDict):
    schema_version: str
    passed: bool
    producer_consumer_graph: dict[str, Any]
    required_payloads: dict[str, list[str]]
    failure_codes: list[str]
    violations: list[dict[str, Any]]
    repair_candidates: list[dict[str, Any]]
    public_explanation: str
    report_sha256: str


@dataclass(frozen=True)
class TermVariable:
    variable: str
    path: str
    sort: str


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _digest(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _violation(code: str, message: str, **facts: Any) -> dict[str, Any]:
    return make_verifier_constraint(
        code, message, source="variable_origin", target=facts.get("path"),
        expected=facts.get("expected"), actual=facts.get("actual", facts.get("observed")),
        allowed_values=facts.get("allowed_values"), facts=facts,
    )


def _canonical_variable(value: str) -> str:
    return value.lstrip("~$#")


def _variable_sort(value: str) -> str:
    if value.startswith("~"):
        return "fresh"
    if value.startswith("$"):
        return "public"
    if value.startswith("#"):
        return "time"
    return "message"


def _scalar_term_variables(value: str, path: str) -> list[TermVariable]:
    """Tokenize a scalar Tamarin term without regex-based source parsing."""

    found: list[TermVariable] = []
    index = 0
    length = len(value)
    while index < length:
        char = value[index]
        if char == "'":
            index += 1
            while index < length and value[index] != "'":
                index += 1
            index += 1
            continue
        prefix = char if char in "~$#" else ""
        start = index + 1 if prefix else index
        if start >= length or not (value[start].isalpha() or value[start] == "_"):
            index += 1
            continue
        end = start + 1
        while end < length and (value[end].isalnum() or value[end] == "_"):
            end += 1
        token = prefix + value[start:end]
        cursor = end
        while cursor < length and value[cursor].isspace():
            cursor += 1
        # Bare symbols followed by '(' are function/fact names. Prefixed
        # identifiers are variables even if malformed input follows them.
        is_function = not prefix and cursor < length and value[cursor] == "("
        bare = token in {"let", "in", "All", "Ex", "not", "True", "False"}
        if not is_function and not bare and not token[0].isupper():
            found.append(TermVariable(token, path, _variable_sort(token)))
        index = end
    return found


def extract_term_variables(term: Any, *, path: str = "term") -> list[TermVariable]:
    """Recursively extract variables from typed term objects and scalar leaves."""

    if isinstance(term, str):
        return _scalar_term_variables(term, path)
    if isinstance(term, Mapping):
        kind = term.get("kind")
        if kind in {"variable", "var"} and isinstance(term.get("name"), str):
            name = str(term["name"])
            explicit_sort = str(term.get("sort", _variable_sort(name)))
            prefix = {"fresh": "~", "public": "$", "time": "#"}.get(explicit_sort, "")
            if prefix and not name.startswith(prefix):
                name = prefix + name
            return [TermVariable(name, path + ".name", explicit_sort)]
        found: list[TermVariable] = []
        for key in sorted(term):
            if key in {"kind", "function", "symbol", "name", "sort"}:
                continue
            found.extend(extract_term_variables(term[key], path=f"{path}.{key}"))
        return found
    if isinstance(term, (list, tuple)):
        found = []
        for index, item in enumerate(term):
            found.extend(extract_term_variables(item, path=f"{path}[{index}]"))
        return found
    return []


def _fact_rows(rule_ast: Mapping[str, Any], field: str) -> list[Mapping[str, Any]]:
    value = rule_ast.get(field, [])
    return [row for row in value if isinstance(row, Mapping)] if isinstance(value, list) else []


def _fact_variables(fact: Mapping[str, Any], path: str) -> list[TermVariable]:
    return extract_term_variables(fact.get("arguments", []), path=path + ".arguments")


def _signature_table(protocol_ir: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for kind, field in (("action", "action_facts"), ("state", "state_facts")):
        rows = protocol_ir.get(field, [])
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, Mapping) or not isinstance(row.get("name"), str):
                continue
            result[str(row["name"])] = {
                "kind": kind,
                "arity": row.get("arity"),
                "parameters": list(row.get("parameters", [])) if isinstance(row.get("parameters"), list) else [],
                "persistent": bool(row.get("persistent", False)),
                "initially_available": bool(row.get("initially_available", False)),
            }
    return result


def _plan_rule(tamarin_plan: Mapping[str, Any], name: str) -> Mapping[str, Any]:
    rows = tamarin_plan.get("rules", [])
    if not isinstance(rows, list):
        return {}
    return next((row for row in rows if isinstance(row, Mapping) and row.get("name") == name), {})


def _provenance_table(protocol_ir: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    raw = protocol_ir.get("variable_provenance", {})
    result: dict[str, dict[str, Any]] = {}
    if isinstance(raw, Mapping):
        for key, value in raw.items():
            if isinstance(key, str) and isinstance(value, Mapping):
                result[_canonical_variable(key)] = deepcopy(dict(value))
    elif isinstance(raw, list):
        for value in raw:
            if isinstance(value, Mapping) and isinstance(value.get("variable"), str):
                result[_canonical_variable(str(value["variable"]))] = deepcopy(dict(value))
    return result


def _message_id(message: Mapping[str, Any], index: int) -> str:
    return str(message.get("message_id") or message.get("id") or f"message_{index + 1}")


def _complete_message_term(message: Mapping[str, Any]) -> Any | None:
    for field in ("message_term", "term_ast", "message_ast"):
        if field in message:
            return deepcopy(message[field])
    # A payload is accepted as a complete term only when the IR explicitly
    # marks that contract. This avoids turning a summary string into In(x).
    if message.get("payload_is_complete_term") is True and "payload" in message:
        return deepcopy(message["payload"])
    return None


def _rule_messages(protocol_ir: Mapping[str, Any], plan_rule: Mapping[str, Any]) -> list[tuple[int, Mapping[str, Any]]]:
    steps = {step for step in plan_rule.get("covers_steps", []) if isinstance(step, int)}
    rows = protocol_ir.get("messages", [])
    if not isinstance(rows, list):
        return []
    return [
        (index, row) for index, row in enumerate(rows)
        if isinstance(row, Mapping) and row.get("step") in steps
    ]


def _expected_origins(
    rule_ast: Mapping[str, Any], protocol_ir: Mapping[str, Any], tamarin_plan: Mapping[str, Any]
) -> dict[str, list[dict[str, Any]]]:
    name = str(rule_ast.get("name", ""))
    plan = _plan_rule(tamarin_plan, name)
    result: dict[str, list[dict[str, Any]]] = defaultdict(list)
    provenance = _provenance_table(protocol_ir)
    for value in plan.get("fresh_values", []):
        if isinstance(value, str):
            declaration = provenance.get(_canonical_variable(value), {})
            result[_canonical_variable(value)].append(
                {"origin": "fresh", "sort": "fresh", "declared_by": "tamarin_plan", "rule": name, **declaration}
            )
    for term in plan.get("network_inputs", []):
        for item in extract_term_variables(term, path=f"tamarin_plan.rules.{name}.network_inputs"):
            result[_canonical_variable(item.variable)].append(
                {"origin": "network", "sort": item.sort, "declared_by": "tamarin_plan", "declared_symbolic_input": deepcopy(term), "rule": name}
            )
    for index, message in _rule_messages(protocol_ir, plan):
        message_term = _complete_message_term(message)
        if message_term is not None and plan.get("role") == message.get("receiver"):
            for item in extract_term_variables(message_term, path=f"protocol_ir.messages[{index}].message_term"):
                result[_canonical_variable(item.variable)].append(
                    {"origin": "network", "sort": item.sort, "declared_by": "protocol_ir", "message_id": _message_id(message, index), "message_term": message_term, "receiver": message.get("receiver")}
                )
        for fresh in message.get("fresh", []):
            if isinstance(fresh, str) and plan.get("role") == message.get("sender"):
                result[_canonical_variable(fresh)].append(
                    {"origin": "fresh", "sort": "fresh", "declared_by": "protocol_ir", "introduced_at": message.get("step"), "role": message.get("sender")}
                )
    signatures = _signature_table(protocol_ir)
    for fact_name in plan.get("consumes_state", []):
        spec = signatures.get(str(fact_name), {})
        origin = "persistent_fact" if spec.get("persistent") else "linear_state"
        for position, semantic_id in enumerate(spec.get("parameters", [])):
            if isinstance(semantic_id, str):
                declared = [
                    variable for variable, row in provenance.items()
                    if row.get("fact") == str(fact_name)
                    and (
                        row.get("argument_index") == position
                        or row.get("semantic_argument") == semantic_id
                    )
                ]
                target_variable = declared[0] if len(declared) == 1 else _canonical_variable(semantic_id)
                result[target_variable].append(
                    {"origin": origin, "sort": "message", "fact": str(fact_name), "argument_index": position, "semantic_argument": semantic_id, "declared_by": "protocol_ir+tamarin_plan"}
                )
    for variable, row in provenance.items():
        origin = str(row.get("origin", row.get("sort", "unknown")))
        relevant = (
            origin == "public"
            or (origin == "fresh" and _canonical_variable(variable) in {_canonical_variable(str(value)) for value in plan.get("fresh_values", [])})
            or (origin == "network" and any(row.get("message_id") == _message_id(message, index) for index, message in _rule_messages(protocol_ir, plan)))
            or (origin in {"linear_state", "persistent_fact"} and row.get("fact") in plan.get("consumes_state", []))
        )
        if relevant:
            result[variable] = [
                item for item in result.get(variable, []) if item.get("origin") == origin
            ]
            result[variable].append(
                {"origin": origin, **row, "declared_by": "variable_provenance"}
            )
    return result


def _dedupe_origins(rows: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    unique: dict[str, dict[str, Any]] = {}
    for row in rows:
        unique[_canonical(row)] = dict(row)
    return [unique[key] for key in sorted(unique)]


def analyze_rule_variable_origins(
    rule_ast: Mapping[str, Any], *, protocol_ir: Mapping[str, Any],
    tamarin_plan: Mapping[str, Any], fact_signatures: Mapping[str, Any] | None = None,
    predecessor_rules: Sequence[Mapping[str, Any]] = (),
) -> RuleOriginReport:
    """Build a path-exact def-use and semantic-origin proof for one rule AST."""

    name = str(rule_ast.get("name", ""))
    signatures = _signature_table(protocol_ir)
    # Callers may pass the already-frozen signature projection.  It may add
    # signatures absent from older IR artifacts, but never silently replaces
    # an explicit ProtocolIR signature with a conflicting one.
    for fact_name, spec in (fact_signatures or {}).items():
        if fact_name not in signatures and isinstance(fact_name, str) and isinstance(spec, Mapping):
            signatures[fact_name] = deepcopy(dict(spec))
    expected = _expected_origins(rule_ast, protocol_ir, tamarin_plan)
    used: dict[str, list[str]] = defaultdict(list)
    defined: dict[str, list[str]] = defaultdict(list)
    observed: dict[str, list[dict[str, Any]]] = defaultdict(list)
    dependencies: dict[str, list[str]] = defaultdict(list)
    term_names: dict[str, str] = {}
    violations: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []
    predecessor_fresh = {
        _canonical_variable(item.variable)
        for predecessor in predecessor_rules
        if isinstance(predecessor, Mapping)
        for index, fact in enumerate(_fact_rows(predecessor, "premises"))
        if fact.get("name") == "Fr"
        for item in _fact_variables(fact, f"predecessor_rules.{predecessor.get('name', index)}.premises[{index}]")
    }
    provenance = _provenance_table(protocol_ir)

    for field in ("premises", "actions", "conclusions"):
        for index, fact in enumerate(_fact_rows(rule_ast, field)):
            fact_name = str(fact.get("name", ""))
            args = fact.get("arguments", [])
            if fact_name in signatures and isinstance(args, list) and len(args) != signatures[fact_name].get("arity"):
                violations.append(_violation("source.fact.arity", "fact arity differs from frozen signature", rule=name, field=field, index=index, fact=fact_name, expected=signatures[fact_name].get("arity"), observed=len(args)))
            if (
                field == "premises" and isinstance(args, list)
                and signatures.get(fact_name, {}).get("persistent")
            ):
                for position, argument in enumerate(args):
                    owners = [
                        (variable, row) for variable, row in provenance.items()
                        if row.get("fact") == fact_name and row.get("argument_index") == position
                    ]
                    if len(owners) != 1:
                        continue
                    expected_term = str(owners[0][1].get("term") or owners[0][0])
                    observed_terms = extract_term_variables(argument, path=f"{field}[{index}].arguments[{position}]")
                    if len(observed_terms) == 1 and _canonical_variable(observed_terms[0].variable) != _canonical_variable(expected_term):
                        violations.append(_violation(
                            "source.persistent_fact.ownership",
                            "persistent fact argument conflicts with frozen ownership provenance",
                            rule=name, fact=fact_name, argument_index=position,
                            expected=expected_term, observed=observed_terms[0].variable,
                        ))
            vars_in_fact = _fact_variables(fact, f"{field}[{index}]")
            for item in vars_in_fact:
                canonical = _canonical_variable(item.variable)
                term_names.setdefault(canonical, item.variable)
                if item.sort == "public":
                    defined[canonical].append(item.path)
                    observed[canonical].append({"origin": "public", "path": item.path})
                    if field != "premises":
                        used[canonical].append(item.path)
                    continue
                if field == "premises":
                    if fact_name == "Fr":
                        origin: OriginKind = "fresh"
                    elif fact_name == "In":
                        origin = "network"
                    elif fact_name in signatures and signatures[fact_name].get("kind") == "state":
                        origin = "persistent_fact" if signatures[fact_name].get("persistent") else "linear_state"
                    else:
                        origin = "term_derived"
                    defined[canonical].append(item.path)
                    observed[canonical].append({"origin": origin, "path": item.path, "fact": fact_name})
                else:
                    used[canonical].append(item.path)

    for index, constraint in enumerate(rule_ast.get("constraints", []) if isinstance(rule_ast.get("constraints"), list) else []):
        for item in extract_term_variables(constraint, path=f"constraints[{index}]"):
            canonical = _canonical_variable(item.variable)
            term_names.setdefault(canonical, item.variable)
            used[canonical].append(item.path)

    lets = rule_ast.get("let_bindings", [])
    let_rows = [row for row in lets if isinstance(row, Mapping)] if isinstance(lets, list) else []
    pending: dict[str, tuple[str, list[TermVariable], str]] = {}
    for index, row in enumerate(let_rows):
        lhs = row.get("name")
        if not isinstance(lhs, str):
            continue
        lhs_key = _canonical_variable(lhs)
        term_names.setdefault(lhs_key, lhs)
        rhs_vars = extract_term_variables(row.get("term"), path=f"let_bindings[{index}].term")
        pending[lhs_key] = (lhs, rhs_vars, f"let_bindings[{index}].name")
        dependencies[lhs_key] = sorted({_canonical_variable(item.variable) for item in rhs_vars})
        for item in rhs_vars:
            key = _canonical_variable(item.variable)
            term_names.setdefault(key, item.variable)
            used[key].append(item.path)

    bound = set(defined)
    changed = True
    while changed:
        changed = False
        for lhs_key, (lhs, rhs_vars, lhs_path) in list(pending.items()):
            deps = {_canonical_variable(item.variable) for item in rhs_vars}
            if deps <= bound:
                defined[lhs_key].append(lhs_path)
                observed[lhs_key].append({"origin": "let_derived", "path": lhs_path})
                bound.add(lhs_key)
                pending.pop(lhs_key)
                changed = True
    for lhs_key, (_, rhs_vars, lhs_path) in pending.items():
        missing = sorted({_canonical_variable(item.variable) for item in rhs_vars} - bound)
        violations.append(_violation("source.let.dependency_unbound", "let RHS depends on unbound variables", rule=name, variable=term_names.get(lhs_key, lhs_key), path=lhs_path, dependencies=missing))

    all_variables = sorted(set(used) | set(defined) | set(expected) | set(pending))
    records: dict[str, VariableOriginRecord] = {}
    for canonical in all_variables:
        expected_rows = _dedupe_origins(expected.get(canonical, []))
        declared_term = next(
            (str(row["term"]) for row in expected_rows if isinstance(row.get("term"), str)),
            canonical,
        )
        if declared_term == canonical:
            declared_sort = next((str(row["sort"]) for row in expected_rows if row.get("sort")), "message")
            prefix = {"fresh": "~", "public": "$", "time": "#"}.get(declared_sort, "")
            declared_term = prefix + canonical if prefix else canonical
        variable = term_names.get(canonical, declared_term)
        expected_kinds = {str(row.get("origin", "unknown")) for row in expected_rows}
        observed_rows = _dedupe_origins(observed.get(canonical, []))
        observed_kinds = {str(row.get("origin", "unknown")) for row in observed_rows}
        status: VariableStatus = "bound"
        repairability: Repairability = "not_repairable"
        eligible: list[str] = []
        if canonical in pending:
            status = "invalid_dependency"
            repairability = "upstream_required"
        elif used.get(canonical) and canonical not in bound:
            if len(expected_kinds) > 1:
                status = "ambiguous"
                repairability = "slot_filling"
                violations.append(_violation("source.variable.ambiguous", "multiple declared origins can bind the variable", rule=name, variable=variable, origins=sorted(expected_kinds)))
            elif not expected_rows:
                status = "unbound"
                repairability = "upstream_required"
                violations.append(_violation("source.variable.unbound", "variable is first used outside a binding premise", rule=name, variable=variable, used_at=used[canonical]))
            else:
                status = "unbound"
                repairability = "deterministic"
                origin = next(iter(expected_kinds))
                template = {
                    "fresh": "rule.bind_fresh_variable.v1",
                    "network": "rule.bind_input_variable.v1",
                    "linear_state": "rule.bind_from_state_fact.v1",
                    "persistent_fact": "rule.bind_persistent_fact.v1",
                }.get(origin)
                if template:
                    eligible.append(template)
                code = {
                    "fresh": "source.fresh.missing",
                    "network": "source.network.missing",
                    "persistent_fact": "source.persistent_fact.missing",
                    "linear_state": "source.variable.unbound",
                }.get(origin, "source.variable.unbound")
                violations.append(_violation(code, "declared variable source is missing from rule premises", rule=name, variable=variable, expected_origin=expected_rows[0]))
        elif expected_rows and observed_rows and not (
            observed_kinds <= expected_kinds
            or bool(observed_kinds & expected_kinds & {"persistent_fact", "linear_state"})
        ):
            status = "origin_mismatch"
            repairability = "upstream_required"
            violations.append(_violation("source.variable.origin_mismatch", "premise origin conflicts with frozen IR/Plan provenance", rule=name, variable=variable, expected=sorted(expected_kinds), observed=sorted(observed_kinds)))
            if "fresh" in observed_kinds and "fresh" not in expected_kinds:
                violations.append(_violation("source.fresh.not_declared", "Fr binding is not declared for this rule", rule=name, variable=variable))
            if "network" in observed_kinds and expected_kinds & {"fresh", "persistent_fact", "linear_state"}:
                violations.append(_violation("source.network.message_mismatch", "In premise exposes a non-network variable", rule=name, variable=variable, expected=sorted(expected_kinds)))
        elif len(observed_kinds) > 1:
            status = "ambiguous"
            repairability = "not_repairable"
            violations.append(_violation("source.variable.ambiguous", "variable has multiple observed premise origins", rule=name, variable=variable, observed=sorted(observed_kinds)))
        sort = _variable_sort(variable)
        expected_sorts = {str(row.get("sort")) for row in expected_rows if row.get("sort")}
        prefix_sorts = expected_sorts & {"fresh", "public", "time"}
        if prefix_sorts and sort not in prefix_sorts and not (sort == "fresh" and "fresh" in expected_kinds):
            status = "sort_mismatch"
            repairability = "upstream_required"
            violations.append(_violation("source.variable.sort_mismatch", "variable prefix sort conflicts with declared provenance", rule=name, variable=variable, expected=sorted(expected_sorts), observed=sort))
        if len(expected_kinds) == 1 and expected_rows:
            preferred = sorted(
                expected_rows,
                key=lambda row: (
                    0 if row.get("message_term") is not None or row.get("fact") is not None else 1,
                    _canonical(row),
                ),
            )[0]
            expected_payload: dict[str, Any] = preferred
        else:
            expected_payload = {"alternatives": expected_rows} if expected_rows else {}
        records[variable] = {
            "variable": variable,
            "sort": sort,
            "used_at": sorted(set(used.get(canonical, []))),
            "defined_at": sorted(set(defined.get(canonical, []))),
            "expected_origin": expected_payload,
            "observed_origins": observed_rows,
            "dependencies": sorted(set(dependencies.get(canonical, []))),
            "status": status,
            "repairability": repairability,
            "eligible_template_ids": eligible,
        }

    # Convert deterministic proof records to repair candidates. The compiler
    # receives complete terms/facts, never a guessed single-variable In(x).
    for record in records.values():
        if record["repairability"] != "deterministic" or not record["eligible_template_ids"]:
            continue
        evidence = record["expected_origin"]
        template_id = record["eligible_template_ids"][0]
        payload: dict[str, Any] = {"kind": str(evidence.get("origin")), "variable": record["variable"]}
        if template_id == "rule.bind_fresh_variable.v1":
            if not record["variable"].startswith("~"):
                continue
            alternatives = expected.get(_canonical_variable(record["variable"]), [])
            explicit = any(row.get("origin") == "fresh" and row.get("role") for row in alternatives)
            plan_proof = any(row.get("origin") == "fresh" and row.get("declared_by") == "tamarin_plan" for row in alternatives)
            ir_proof = any(row.get("origin") == "fresh" and row.get("declared_by") == "protocol_ir" for row in alternatives)
            if (
                not plan_proof or not (ir_proof or explicit)
                or _canonical_variable(record["variable"]) in predecessor_fresh
            ):
                continue
            payload["term"] = record["variable"]
        elif template_id == "rule.bind_input_variable.v1":
            network_rows = [
                row for row in expected.get(_canonical_variable(record["variable"]), [])
                if row.get("origin") == "network" and row.get("message_term") is not None
            ]
            unique_rows = {
                _canonical({"message_id": row.get("message_id"), "message_term": row.get("message_term")}): row
                for row in network_rows
            }
            network_rows = [unique_rows[key] for key in sorted(unique_rows)]
            if len(network_rows) > 1:
                for network_row in network_rows:
                    variant_payload = {
                        "kind": "network", "variable": record["variable"],
                        "term": deepcopy(network_row["message_term"]),
                        "message_id": network_row.get("message_id"),
                    }
                    candidates.append({
                        "candidate_id": _digest({"template_id": template_id, "target_unit": name, "payload": variant_payload})[:20],
                        "template_id": template_id, "target_unit": name, "level": 2,
                        "repairability": "slot_filling",
                        "reason_codes": ["source.network.missing"],
                        "origin_proof": deepcopy(record), "payload": variant_payload,
                    })
                continue
            term = network_rows[0].get("message_term") if network_rows else None
            if term is None:
                continue
            payload.update({"term": deepcopy(term), "message_id": network_rows[0].get("message_id")})
        elif template_id in {"rule.bind_from_state_fact.v1", "rule.bind_persistent_fact.v1"}:
            fact_name = evidence.get("fact")
            spec = signatures.get(str(fact_name), {})
            parameters = spec.get("parameters", [])
            arguments: list[str] = []
            safe = True
            for semantic in parameters:
                matching = [
                    item for item in records.values()
                    if (
                        _canonical_variable(item["variable"]) == _canonical_variable(str(semantic))
                        or item.get("expected_origin", {}).get("semantic_argument") == semantic
                    )
                    and (
                        item["status"] == "bound"
                        or (item["variable"] == record["variable"] and item["status"] == "unbound")
                    )
                ]
                if len(matching) != 1:
                    safe = False
                    break
                arguments.append(matching[0]["variable"])
            if not safe:
                continue
            payload.update({"fact": str(fact_name), "arguments": arguments, "persistent": bool(spec.get("persistent"))})
        candidate = {
            "candidate_id": _digest({"template_id": template_id, "target_unit": name, "payload": payload})[:20],
            "template_id": template_id,
            "target_unit": name,
            "level": 1,
            "repairability": "deterministic",
            "reason_codes": [next((row["code"] for row in violations if row.get("facts", {}).get("variable") == record["variable"]), "source.variable.unbound")],
            "origin_proof": deepcopy(record),
            "payload": payload,
        }
        candidates.append(candidate)

    deduplicated_candidates: list[dict[str, Any]] = []
    candidate_keys: set[str] = set()
    for candidate in candidates:
        payload = candidate.get("payload", {})
        key_payload = (
            {key: value for key, value in payload.items() if key != "variable"}
            if candidate.get("template_id") == "rule.bind_input_variable.v1"
            else payload
        )
        key = _digest({"template_id": candidate.get("template_id"), "target_unit": candidate.get("target_unit"), "payload": key_payload})
        if key in candidate_keys:
            continue
        candidate_keys.add(key)
        candidate["candidate_id"] = key[:20]
        deduplicated_candidates.append(candidate)
    candidates = deduplicated_candidates
    failure_codes = list(dict.fromkeys(str(row["code"]) for row in violations))
    report: dict[str, Any] = {
        "schema_version": "1.0", "rule_name": name, "passed": not violations,
        "variables": records, "failure_codes": failure_codes,
        "violations": violations, "repair_candidates": candidates,
        "public_explanation": (
            "Every used variable has one compatible declared source."
            if not violations else f"{len(violations)} variable-origin or fact-shape violation(s) found."
        ),
    }
    report["report_sha256"] = _digest(report)
    return report  # type: ignore[return-value]


def analyze_state_lifecycle(
    theory_ast: Sequence[Mapping[str, Any]] | Mapping[str, Any], *,
    protocol_ir: Mapping[str, Any], tamarin_plan: Mapping[str, Any],
) -> StateLifecycleReport:
    """Analyze linear-state producer/consumer flow and backward payload liveness."""

    if isinstance(theory_ast, Mapping):
        raw_units = theory_ast.get("codegen_units", theory_ast.get("units", []))
    else:
        raw_units = theory_ast
    units = [row for row in raw_units if isinstance(row, Mapping) and row.get("kind") == "rule"] if isinstance(raw_units, Sequence) else []
    by_name = {str(row.get("name")): row for row in units if isinstance(row.get("name"), str)}
    signatures = _signature_table(protocol_ir)
    state_specs = {name: row for name, row in signatures.items() if row.get("kind") == "state"}
    plan_rules = [row for row in tamarin_plan.get("rules", []) if isinstance(row, Mapping)] if isinstance(tamarin_plan.get("rules"), list) else []
    producers: dict[str, list[dict[str, Any]]] = defaultdict(list)
    consumers: dict[str, list[dict[str, Any]]] = defaultdict(list)
    violations: list[dict[str, Any]] = []
    candidates: list[dict[str, Any]] = []

    for rule_name, unit in sorted(by_name.items()):
        plan = _plan_rule(tamarin_plan, rule_name)
        for field, sink in (("premises", consumers), ("conclusions", producers)):
            counts: Counter[str] = Counter()
            for index, fact in enumerate(_fact_rows(unit, field)):
                fact_name = str(fact.get("name", ""))
                spec = state_specs.get(fact_name)
                if not spec:
                    continue
                args = list(fact.get("arguments", [])) if isinstance(fact.get("arguments"), list) else []
                counts[fact_name] += 1
                row = {"rule": rule_name, "field": field, "index": index, "arguments": deepcopy(args), "persistent": bool(spec.get("persistent")), "semantic_arguments": list(spec.get("parameters", []))}
                sink[fact_name].append(row)
                if len(args) != spec.get("arity"):
                    violations.append(_violation("source.fact.arity", "state fact arity differs from frozen signature", rule=rule_name, fact=fact_name, field=field, expected=spec.get("arity"), observed=len(args)))
            for fact_name, count in counts.items():
                if count > 1 and not state_specs[fact_name].get("persistent"):
                    code = "source.state.double_consumption" if field == "premises" else "source.state.illegal_duplication"
                    violations.append(_violation(code, "linear state fact occurs more than once in one transition", rule=rule_name, fact=fact_name, count=count))
        expected_consumes = {str(value) for value in plan.get("consumes_state", [])}
        expected_produces = {str(value) for value in plan.get("produces_state", [])}
        actual_consumes = {name for name, rows in consumers.items() if any(row["rule"] == rule_name for row in rows)}
        actual_produces = {name for name, rows in producers.items() if any(row["rule"] == rule_name for row in rows)}
        if actual_consumes != expected_consumes:
            violations.append(_violation("source.state.fact_plan_mismatch", "state premises do not match TamarinPlan", rule=rule_name, expected=sorted(expected_consumes), observed=sorted(actual_consumes)))
        if actual_produces != expected_produces:
            violations.append(_violation("source.state.fact_plan_mismatch", "state conclusions do not match TamarinPlan", rule=rule_name, expected=sorted(expected_produces), observed=sorted(actual_produces)))

    for fact_name, rows in sorted(consumers.items()):
        spec = state_specs.get(fact_name, {})
        if spec.get("persistent") or spec.get("initially_available"):
            continue
        if not producers.get(fact_name):
            for consumer in rows:
                violations.append(_violation("source.state.no_producer", "linear state consumer has no producer", consumer_rule=consumer["rule"], fact=fact_name))
    for fact_name, rows in sorted(producers.items()):
        spec = state_specs.get(fact_name, {})
        if not spec.get("persistent") and not consumers.get(fact_name):
            for producer in rows:
                violations.append(_violation(
                    "source.state.no_consumer",
                    "produced linear intermediate state has no consumer",
                    producer_rule=producer["rule"], fact=fact_name,
                ))

    # Backward liveness is positional and semantic-ID based. For each Plan
    # edge, compare the frozen state parameter IDs and locate the exact dropped
    # position; never infer a replacement from similar variable names.
    required_payloads: dict[str, list[str]] = {}
    provenance = _provenance_table(protocol_ir)

    def semantic_identifier(term: Any) -> str | None:
        variables = extract_term_variables(term, path="state.argument")
        if len(variables) != 1:
            return None
        canonical = _canonical_variable(variables[0].variable)
        row = provenance.get(canonical, {})
        explicit = row.get("semantic_argument") or row.get("semantic_id")
        return str(explicit) if isinstance(explicit, str) else canonical

    for fact_name, spec in sorted(state_specs.items()):
        parameters = [str(value) for value in spec.get("parameters", [])]
        required: set[str] = set()
        for consumer in consumers.get(fact_name, []):
            unit = by_name.get(str(consumer["rule"]), {})
            future_vars: set[str] = set()
            for field in ("actions", "conclusions"):
                for index, fact in enumerate(_fact_rows(unit, field)):
                    if field == "conclusions" and fact.get("name") == fact_name:
                        continue
                    future_vars.update(_canonical_variable(item.variable) for item in _fact_variables(fact, f"{field}[{index}]"))
            for index, binding in enumerate(unit.get("let_bindings", []) if isinstance(unit.get("let_bindings"), list) else []):
                if isinstance(binding, Mapping):
                    future_vars.update(_canonical_variable(item.variable) for item in extract_term_variables(binding.get("term"), path=f"let_bindings[{index}].term"))
            consumer_args = consumer["arguments"]
            for position, semantic_id in enumerate(parameters):
                if position < len(consumer_args):
                    variables = {_canonical_variable(item.variable) for item in extract_term_variables(consumer_args[position], path="state.argument")}
                    if semantic_id in future_vars or variables & future_vars:
                        required.add(semantic_id)
        required_payloads[fact_name] = sorted(required)
        for endpoint_kind, endpoints in (("producer", producers.get(fact_name, [])), ("consumer", consumers.get(fact_name, []))):
            for endpoint in endpoints:
                for position, value in enumerate(endpoint["arguments"]):
                    if position >= len(parameters):
                        continue
                    observed_semantic = semantic_identifier(value)
                    if observed_semantic is not None and observed_semantic in parameters and observed_semantic != parameters[position]:
                        violations.append(_violation("source.fact.argument_mapping", "state argument occupies the wrong frozen semantic position", rule=endpoint["rule"], endpoint=endpoint_kind, fact=fact_name, index=position, expected=parameters[position], observed=observed_semantic))
        for producer in producers.get(fact_name, []):
            args = producer["arguments"]
            for required_semantic_id in sorted(required):
                position = parameters.index(required_semantic_id)
                producer_value = args[position] if position < len(args) else None
                if producer_value is None:
                    producer_unit = by_name.get(str(producer["rule"]), {})
                    origin_report = analyze_rule_variable_origins(
                        producer_unit, protocol_ir=protocol_ir, tamarin_plan=tamarin_plan,
                        fact_signatures=signatures, predecessor_rules=(),
                    )
                    matching = [
                        row for row in origin_report["variables"].values()
                        if _canonical_variable(row["variable"]) == required_semantic_id
                        and row["status"] == "bound"
                    ]
                    deterministic = len(matching) == 1
                    term = matching[0]["variable"] if deterministic else None
                    violation = _violation("source.state.variable_dropped", "required state payload is missing at producer", producer_rule=producer["rule"], fact=fact_name, semantic_argument=required_semantic_id, expected_index=position, producer_value=None, consumer_value=required_semantic_id, repairability="deterministic" if deterministic else "upstream_required")
                    violations.append(violation)
                    if deterministic and term is not None:
                        candidates.append({
                            "candidate_id": _digest(violation)[:20],
                            "template_id": "rule.restore_state_argument.v1",
                            "target_unit": producer["rule"],
                            "level": 1,
                            "repairability": "deterministic",
                            "reason_codes": ["source.state.variable_dropped"],
                            "origin_proof": violation,
                            "payload": {"kind": "state_argument", "field": "conclusions", "index": producer["index"], "fact": fact_name, "argument_index": position, "semantic_argument": required_semantic_id, "term": term, "persistent": bool(spec.get("persistent"))},
                        })

    # Reachability over Plan state edges.
    reachable: set[str] = set()
    progress = True
    while progress:
        progress = False
        for row in plan_rules:
            name = str(row.get("name", ""))
            required_facts = {str(value) for value in row.get("consumes_state", []) if not state_specs.get(str(value), {}).get("initially_available") and not state_specs.get(str(value), {}).get("persistent")}
            producer_rules = {producer["rule"] for fact in required_facts for producer in producers.get(fact, [])}
            if not required_facts or producer_rules & reachable or all(state_specs.get(fact, {}).get("initially_available") for fact in required_facts):
                if name not in reachable:
                    reachable.add(name)
                    progress = True
    for row in plan_rules:
        name = str(row.get("name", ""))
        if name and name not in reachable:
            violations.append(_violation("source.state.unreachable", "rule is unreachable in the frozen state-transition graph", rule=name))

    graph = {
        fact: {
            "persistent": bool(state_specs.get(fact, {}).get("persistent")),
            "parameters": list(state_specs.get(fact, {}).get("parameters", [])),
            "producers": producers.get(fact, []),
            "consumers": consumers.get(fact, []),
        }
        for fact in sorted(state_specs)
    }
    failure_codes = list(dict.fromkeys(str(row["code"]) for row in violations))
    report: dict[str, Any] = {
        "schema_version": "1.0", "passed": not violations,
        "producer_consumer_graph": graph, "required_payloads": required_payloads,
        "failure_codes": failure_codes, "violations": violations,
        "repair_candidates": candidates,
        "public_explanation": (
            "Every planned state transition has a compatible producer, consumer and live payload."
            if not violations else f"{len(violations)} state lifecycle violation(s) found."
        ),
    }
    report["report_sha256"] = _digest(report)
    return report  # type: ignore[return-value]


def analyze_theory_variable_origins(
    codegen_units: Sequence[Mapping[str, Any]], *, protocol_ir: Mapping[str, Any],
    tamarin_plan: Mapping[str, Any],
) -> dict[str, Any]:
    rules = [row for row in codegen_units if isinstance(row, Mapping) and row.get("kind") == "rule"]
    reports = [
        analyze_rule_variable_origins(
            rule, protocol_ir=protocol_ir, tamarin_plan=tamarin_plan,
            fact_signatures=_signature_table(protocol_ir),
            predecessor_rules=rules[:index],
        )
        for index, rule in enumerate(rules)
    ]
    lifecycle = analyze_state_lifecycle(rules, protocol_ir=protocol_ir, tamarin_plan=tamarin_plan)
    return {
        "schema_version": "1.0",
        "passed": all(row["passed"] for row in reports) and lifecycle["passed"],
        "rules": reports,
        "state_lifecycle": lifecycle,
        "failure_codes": list(dict.fromkeys([
            *(code for row in reports for code in row["failure_codes"]),
            *lifecycle["failure_codes"],
        ])),
        "repair_candidates": [
            *(candidate for row in reports for candidate in row["repair_candidates"]),
            *lifecycle["repair_candidates"],
        ],
    }


__all__ = [
    "OriginKind", "Repairability", "RuleOriginReport", "StateLifecycleReport",
    "TermVariable", "VariableOriginRecord", "analyze_rule_variable_origins",
    "analyze_state_lifecycle", "analyze_theory_variable_origins",
    "extract_term_variables",
]
