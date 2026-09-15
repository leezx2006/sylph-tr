"""Typed security-property AST and deterministic Tamarin lemma compiler.

``PropertyAST`` describes what must be proved, while ``ProtocolIR`` describes
how the protocol executes.  The compiler lowers four high-value property
families to the existing typed FormulaAST.  Models never emit quantifiers,
logical punctuation, or the special attacker-knowledge fact directly.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter
from typing import Any, Mapping, Sequence

from sylph_tr.constraints import make_verifier_constraint
from sylph_tr.compiler.tamarin_ast import render_tamarin_unit


SCHEMA_VERSION = "1.0"
PROPERTY_KINDS = frozenset(
    {"reachability", "secrecy", "correspondence", "agreement", "authentication_evidence"}
)
_IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")


def _canonical_hash(value: Any) -> str:
    encoded = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _violation(code: str, path: str, message: str, **facts: Any) -> dict[str, Any]:
    return make_verifier_constraint(
        code, message, source="property_ast", target=path,
        expected=facts.get("expected"), actual=facts.get("actual", facts.get("observed")),
        allowed_values=facts.get("allowed_values"), facts=facts,
    )


def property_ast_contract(
    protocol_ir: Mapping[str, Any],
    *,
    expected_lemmas: Sequence[str] = (),
) -> dict[str, Any]:
    """Return the exact model-facing PropertyAST v1 contract."""

    actions = [
        {
            "name": row.get("name"),
            "arity": row.get("arity"),
            "parameters": list(row.get("parameters", [])),
        }
        for row in protocol_ir.get("action_facts", [])
        if isinstance(row, Mapping)
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "expected_lemmas": list(expected_lemmas),
        "declared_actions": actions,
        "document": {
            "schema_version": SCHEMA_VERSION,
            "properties": "one PropertyAST object for every expected lemma",
        },
        "event_shape": {
            "action": "exact declared Action fact name",
            "arguments": [
                "semantic variable identifier; list length must equal action arity"
            ],
        },
        "property_shapes": {
            "authentication_evidence": {"kind": "authentication_evidence", "lemma_name": "exact expected lemma name", "goal": "exact input goal or null", "evidence": "sylph-tr.authentication-evidence/1.0; explicit bounded noninjective alternatives"},
            "reachability": {
                "kind": "reachability",
                "lemma_name": "exact expected lemma name",
                "goal": "exact input goal or null for witness-only lemma",
                "events": ["EventAST"],
                "ordered": True,
            },
            "secrecy": {
                "kind": "secrecy",
                "lemma_name": "exact expected lemma name",
                "goal": "exact input goal",
                "secret_event": "EventAST",
                "secret_variable": "one argument variable of secret_event",
                "compromise_exceptions": [
                    {"event": "EventAST", "timing": "any|before_secret"}
                ],
            },
            "correspondence": {
                "kind": "correspondence",
                "lemma_name": "exact expected lemma name",
                "goal": "exact input goal",
                "trigger": "EventAST",
                "witness": "EventAST",
                "strictly_before": True,
            },
            "agreement": {
                "kind": "agreement",
                "lemma_name": "exact expected lemma name",
                "goal": "exact input goal",
                "trigger": "EventAST",
                "witness": "EventAST",
                "agreement_variables": [
                    "variables occurring in both trigger and witness"
                ],
                "injective": False,
                "unique_by": [
                    "agreement variables that identify a unique session/data item"
                ],
            },
        },
        "backend_owned": [
            "all quantifiers and timepoint variables",
            "attacker knowledge K(term) @ #k",
            "logical operators and compromise disjunctions",
            "injectivity exclusion formula",
            "lemma trace quantifier, punctuation, and rendering",
        ],
    }


def normalize_property_ast_event_aliases(
    raw: Any,
    protocol_ir: Mapping[str, Any],
) -> tuple[Any, list[dict[str, Any]]]:
    """Canonicalize the narrow ``EventAST.name`` compatibility alias.

    Some JSON models consistently use ``name`` for fact references even when
    the contract says ``action``.  This transformation is deliberately
    limited to two-field event-shaped objects whose name is an action already
    declared by the frozen Protocol IR.  It cannot invent actions, alter
    arguments, or touch property/lemma fields; normal validation still runs
    after canonicalization.
    """

    declared = set(_action_table(protocol_ir))
    normalizations: list[dict[str, Any]] = []

    def visit(value: Any, path: str) -> Any:
        if isinstance(value, list):
            return [visit(item, f"{path}[{index}]") for index, item in enumerate(value)]
        if not isinstance(value, Mapping):
            return value
        row = dict(value)
        keys = set(row)
        if (
            "action" not in row
            and keys <= {"name", "arguments"}
            and isinstance(row.get("name"), str)
            and row["name"] in declared
            and isinstance(row.get("arguments"), list)
        ):
            action = row.pop("name")
            row["action"] = action
            normalizations.append(
                {
                    "code": "property.event.name_alias",
                    "path": path,
                    "from": "name",
                    "to": "action",
                    "declared_action": action,
                }
            )
        return {key: visit(item, f"{path}.{key}") for key, item in row.items()}

    return visit(raw, "$"), normalizations


def _action_table(protocol_ir: Mapping[str, Any]) -> dict[str, int]:
    return {
        str(row.get("name")): int(row.get("arity"))
        for row in protocol_ir.get("action_facts", [])
        if isinstance(row, Mapping)
        and isinstance(row.get("name"), str)
        and isinstance(row.get("arity"), int)
    }


def _goal_table(protocol_ir: Mapping[str, Any]) -> dict[str, str]:
    return {
        str(row.get("lemma")): str(row.get("goal"))
        for row in protocol_ir.get("goal_lemma_map", [])
        if isinstance(row, Mapping)
        and isinstance(row.get("lemma"), str)
        and isinstance(row.get("goal"), str)
    }


def _validate_event(
    raw: Any,
    *,
    path: str,
    actions: Mapping[str, int],
    violations: list[dict[str, Any]],
) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        violations.append(_violation("property.event.object", path, "event must be an object"))
        return {"action": "Invalid", "arguments": []}
    unknown = sorted(set(raw) - {"action", "arguments"})
    if unknown:
        violations.append(
            _violation(
                "property.event.fields",
                path,
                "event contains unknown fields",
                unknown=unknown,
            )
        )
    action = raw.get("action")
    arguments = raw.get("arguments")
    if not isinstance(action, str) or action not in actions:
        violations.append(
            _violation(
                "property.event.action",
                f"{path}.action",
                "event action must be declared by Protocol IR",
                observed=action,
            )
        )
    if not isinstance(arguments, list):
        violations.append(
            _violation(
                "property.event.arguments",
                f"{path}.arguments",
                "event arguments must be a variable-name list",
            )
        )
        arguments = []
    else:
        for index, variable in enumerate(arguments):
            if not isinstance(variable, str) or not _IDENTIFIER.fullmatch(variable):
                violations.append(
                    _violation(
                        "property.event.variable",
                        f"{path}.arguments[{index}]",
                        "event arguments must be unprefixed identifiers",
                        observed=variable,
                    )
                )
        if isinstance(action, str) and action in actions and len(arguments) != actions[action]:
            violations.append(
                _violation(
                    "property.event.arity",
                    f"{path}.arguments",
                    "event argument count must match the declared action arity",
                    action=action,
                    expected=actions[action],
                    observed=len(arguments),
                )
            )
    return {"action": action, "arguments": list(arguments)}


def validate_property_ast(
    raw: Any,
    protocol_ir: Mapping[str, Any],
    *,
    expected_lemmas: Sequence[str] = (),
) -> dict[str, Any]:
    """Validate and normalize a PropertyAST document against Protocol IR."""

    violations: list[dict[str, Any]] = []
    if not isinstance(raw, Mapping):
        document: Mapping[str, Any] = {}
        violations.append(
            _violation("property.document.object", "$", "property_ast must be an object")
        )
    else:
        document = raw
    if document.get("schema_version") != SCHEMA_VERSION:
        violations.append(
            _violation(
                "property.document.schema",
                "schema_version",
                f"schema_version must equal {SCHEMA_VERSION}",
            )
        )
    unknown_document = sorted(set(document) - {"schema_version", "properties"})
    if unknown_document:
        violations.append(
            _violation(
                "property.document.fields",
                "$",
                "property document contains unknown fields",
                unknown=unknown_document,
            )
        )
    rows = document.get("properties")
    if not isinstance(rows, list) or not rows:
        violations.append(
            _violation(
                "property.document.properties",
                "properties",
                "properties must be a non-empty list",
            )
        )
        rows = []
    actions = _action_table(protocol_ir)
    goals = _goal_table(protocol_ir)
    normalized_rows: list[dict[str, Any]] = []
    names: list[str] = []

    for index, raw_property in enumerate(rows):
        path = f"properties[{index}]"
        if not isinstance(raw_property, Mapping):
            violations.append(
                _violation("property.object", path, "property must be an object")
            )
            continue
        kind = raw_property.get("kind")
        lemma_name = raw_property.get("lemma_name")
        goal = raw_property.get("goal")
        common = {"kind", "lemma_name", "goal"}
        allowed_by_kind = {
            "authentication_evidence": common | {"evidence"},
            "reachability": common | {"events", "ordered"},
            "secrecy": common
            | {"secret_event", "secret_variable", "compromise_exceptions"},
            "correspondence": common | {"trigger", "witness", "strictly_before"},
            "agreement": common
            | {
                "trigger",
                "witness",
                "agreement_variables",
                "injective",
                "unique_by",
            },
        }
        if kind not in PROPERTY_KINDS:
            violations.append(
                _violation(
                    "property.kind",
                    f"{path}.kind",
                    "unsupported PropertyAST kind",
                    observed=kind,
                    allowed=sorted(PROPERTY_KINDS),
                )
            )
            allowed = common
        else:
            allowed = allowed_by_kind[str(kind)]
        unknown = sorted(set(raw_property) - allowed)
        if unknown:
            violations.append(
                _violation(
                    "property.fields",
                    path,
                    "property contains fields not allowed for its kind",
                    unknown=unknown,
                )
            )
        if not isinstance(lemma_name, str) or not _IDENTIFIER.fullmatch(lemma_name):
            violations.append(
                _violation(
                    "property.lemma_name",
                    f"{path}.lemma_name",
                    "lemma_name must be a Tamarin identifier",
                    observed=lemma_name,
                )
            )
        else:
            names.append(lemma_name)
            expected_goal = goals.get(lemma_name)
            if expected_goal is not None and goal != expected_goal:
                violations.append(
                    _violation(
                        "property.goal",
                        f"{path}.goal",
                        "goal must copy the exact input goal",
                        expected=expected_goal,
                        observed=goal,
                    )
                )
            if expected_goal is None and goal is not None:
                violations.append(
                    _violation(
                        "property.witness_goal",
                        f"{path}.goal",
                        "a witness-only lemma must have goal=null",
                        observed=goal,
                    )
                )
        normalized: dict[str, Any] = {
            "kind": kind,
            "lemma_name": lemma_name,
            "goal": goal,
        }
        if kind == "authentication_evidence":
            from sylph_tr.compiler.authentication_evidence import validate_evidence
            try:
                normalized["evidence"] = validate_evidence(raw_property.get("evidence"), actions)
            except (ValueError, TypeError, KeyError) as exc:
                violations.append(_violation("property.authentication_evidence", path, str(exc)))
        elif kind == "reachability":
            events_raw = raw_property.get("events")
            if not isinstance(events_raw, list) or not events_raw:
                violations.append(
                    _violation(
                        "property.reachability.events",
                        f"{path}.events",
                        "reachability requires at least one event",
                    )
                )
                events_raw = []
            events = [
                _validate_event(
                    item,
                    path=f"{path}.events[{event_index}]",
                    actions=actions,
                    violations=violations,
                )
                for event_index, item in enumerate(events_raw)
            ]
            ordered = raw_property.get("ordered", False)
            if not isinstance(ordered, bool):
                violations.append(
                    _violation(
                        "property.reachability.ordered",
                        f"{path}.ordered",
                        "ordered must be boolean",
                    )
                )
            normalized.update({"events": events, "ordered": bool(ordered)})
        elif kind == "secrecy":
            event = _validate_event(
                raw_property.get("secret_event"),
                path=f"{path}.secret_event",
                actions=actions,
                violations=violations,
            )
            secret_variable = raw_property.get("secret_variable")
            if secret_variable not in event["arguments"]:
                violations.append(
                    _violation(
                        "property.secrecy.secret_variable",
                        f"{path}.secret_variable",
                        "secret_variable must be an argument of secret_event",
                        observed=secret_variable,
                    )
                )
            exceptions_raw = raw_property.get("compromise_exceptions", [])
            if not isinstance(exceptions_raw, list):
                violations.append(
                    _violation(
                        "property.secrecy.exceptions",
                        f"{path}.compromise_exceptions",
                        "compromise_exceptions must be a list",
                    )
                )
                exceptions_raw = []
            exceptions: list[dict[str, Any]] = []
            for exception_index, exception in enumerate(exceptions_raw):
                exception_path = f"{path}.compromise_exceptions[{exception_index}]"
                if not isinstance(exception, Mapping):
                    violations.append(
                        _violation(
                            "property.secrecy.exception",
                            exception_path,
                            "exception must be an object",
                        )
                    )
                    continue
                if set(exception) - {"event", "timing"}:
                    violations.append(
                        _violation(
                            "property.secrecy.exception_fields",
                            exception_path,
                            "exception contains unknown fields",
                        )
                    )
                timing = exception.get("timing")
                if timing not in {"any", "before_secret"}:
                    violations.append(
                        _violation(
                            "property.secrecy.exception_timing",
                            f"{exception_path}.timing",
                            "exception timing must be any or before_secret",
                            observed=timing,
                        )
                    )
                exceptions.append(
                    {
                        "event": _validate_event(
                            exception.get("event"),
                            path=f"{exception_path}.event",
                            actions=actions,
                            violations=violations,
                        ),
                        "timing": timing,
                    }
                )
            normalized.update(
                {
                    "secret_event": event,
                    "secret_variable": secret_variable,
                    "compromise_exceptions": exceptions,
                }
            )
        elif kind in {"correspondence", "agreement"}:
            trigger = _validate_event(
                raw_property.get("trigger"),
                path=f"{path}.trigger",
                actions=actions,
                violations=violations,
            )
            witness = _validate_event(
                raw_property.get("witness"),
                path=f"{path}.witness",
                actions=actions,
                violations=violations,
            )
            shared = set(trigger["arguments"]) & set(witness["arguments"])
            if not shared:
                violations.append(
                    _violation(
                        "property.correspondence.binding",
                        path,
                        "trigger and witness must share at least one semantic variable",
                    )
                )
            normalized.update({"trigger": trigger, "witness": witness})
            if kind == "correspondence":
                strictly_before = raw_property.get("strictly_before", True)
                if not isinstance(strictly_before, bool):
                    violations.append(
                        _violation(
                            "property.correspondence.order",
                            f"{path}.strictly_before",
                            "strictly_before must be boolean",
                        )
                    )
                normalized["strictly_before"] = bool(strictly_before)
            else:
                agreement_variables = raw_property.get("agreement_variables")
                if not isinstance(agreement_variables, list) or not agreement_variables:
                    violations.append(
                        _violation(
                            "property.agreement.variables",
                            f"{path}.agreement_variables",
                            "agreement_variables must be a non-empty variable list",
                        )
                    )
                    agreement_variables = []
                elif any(
                    not isinstance(item, str) or item not in shared
                    for item in agreement_variables
                ):
                    violations.append(
                        _violation(
                            "property.agreement.binding",
                            f"{path}.agreement_variables",
                            "every agreement variable must occur in trigger and witness",
                            shared=sorted(shared),
                            observed=agreement_variables,
                        )
                    )
                injective = raw_property.get("injective", False)
                if not isinstance(injective, bool):
                    violations.append(
                        _violation(
                            "property.agreement.injective",
                            f"{path}.injective",
                            "injective must be boolean",
                        )
                    )
                unique_by = raw_property.get("unique_by", [])
                if not isinstance(unique_by, list):
                    violations.append(
                        _violation(
                            "property.agreement.unique_by",
                            f"{path}.unique_by",
                            "unique_by must be a variable list",
                        )
                    )
                    unique_by = []
                if injective and (
                    not unique_by
                    or any(item not in agreement_variables for item in unique_by)
                ):
                    violations.append(
                        _violation(
                            "property.agreement.injective_key",
                            f"{path}.unique_by",
                            "injective agreement requires non-empty unique_by drawn from agreement_variables",
                            observed=unique_by,
                        )
                    )
                normalized.update(
                    {
                        "agreement_variables": list(agreement_variables),
                        "injective": bool(injective),
                        "unique_by": list(unique_by),
                    }
                )
        normalized_rows.append(normalized)

    duplicates = sorted(name for name, count in Counter(names).items() if count > 1)
    if duplicates:
        violations.append(
            _violation(
                "property.lemma_duplicate",
                "properties",
                "lemma names must be unique",
                duplicates=duplicates,
            )
        )
    expected = list(dict.fromkeys(str(item) for item in expected_lemmas))
    if expected and Counter(names) != Counter(expected):
        violations.append(
            _violation(
                "property.lemma_bijection",
                "properties",
                "PropertyAST must contain exactly one property per frozen lemma",
                expected=expected,
                observed=names,
            )
        )
    normalized_document = {
        "schema_version": SCHEMA_VERSION,
        "properties": normalized_rows,
    }
    return {
        "schema_version": SCHEMA_VERSION,
        "passed": not violations,
        "violations": violations,
        "property_ast": normalized_document,
        "property_ast_sha256": _canonical_hash(normalized_document),
        "protocol_ir_sha256": _canonical_hash(dict(protocol_ir)),
    }


def _variables(events: Sequence[Mapping[str, Any]]) -> list[str]:
    return list(
        dict.fromkeys(
            str(argument)
            for event in events
            for argument in event.get("arguments", [])
        )
    )


class _FreshVariableNames:
    """One deterministic name supply for every generated binder in a property.

    Reserve semantic names from *all* events before adding quantifiers. Using
    one supply across message and time sorts also avoids confusing cross-sort
    spellings at callers which consume the generated FormulaAST.
    """

    def __init__(self, reserved: Sequence[str]) -> None:
        self.used = set(reserved)

    def allocate(self, preferred: str) -> str:
        candidate = preferred
        index = 2
        while candidate in self.used:
            candidate = f"{preferred}_{index}"
            index += 1
        self.used.add(candidate)
        return candidate


def _event_formula(event: Mapping[str, Any], timepoint: str) -> dict[str, Any]:
    return {
        "kind": "action",
        "fact": {
            "name": event["action"],
            "arguments": list(event.get("arguments", [])),
        },
        "timepoint": timepoint,
    }


def _quantifier(
    quantifier: str,
    variables: Sequence[str],
    timepoints: Sequence[str],
    body: Mapping[str, Any],
) -> dict[str, Any]:
    declarations = [
        *({"name": name, "sort": "message"} for name in variables),
        *({"name": name.lstrip("#"), "sort": "time"} for name in timepoints),
    ]
    return {
        "kind": "quantifier",
        "quantifier": quantifier,
        "variables": declarations,
        "body": dict(body),
    }


def _and(operands: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    if len(operands) == 1:
        return dict(operands[0])
    return {"kind": "and", "operands": [dict(item) for item in operands]}


def _or(operands: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    if len(operands) == 1:
        return dict(operands[0])
    return {"kind": "or", "operands": [dict(item) for item in operands]}


def compile_event_relation_formula(
    *,
    trigger: Mapping[str, Any],
    witness: Mapping[str, Any],
    trigger_variables: Sequence[Mapping[str, str]],
    witness_variables: Sequence[Mapping[str, str]],
    trigger_time: str = "i",
    witness_time: str = "j",
    strictly_before: bool = True,
    duplicate_trigger: Mapping[str, Any] | None = None,
    duplicate_variables: Sequence[Mapping[str, str]] = (),
    duplicate_time: str = "i2",
) -> dict[str, Any]:
    """Build the one canonical correspondence/agreement formula shape.

    ``duplicate_trigger`` enables injectivity.  It must be the trigger event
    with exactly the agreement key retained and every non-key variable renamed.
    Consequently, one witness key cannot justify two distinct trigger events.
    Both the standalone PropertyAST compiler and the typed Protocol DSL use
    this constructor so their injectivity semantics cannot drift apart.
    """

    # A message j and time #j are distinct variables. Comparing bare names
    # used to silently remove the witness time binder in that case.
    trigger_bindings = {
        (str(row.get("sort", "message")), str(row["name"]))
        for row in trigger_variables
    }
    existential_witness_variables = [
        dict(row)
        for row in witness_variables
        if (str(row.get("sort", "message")), str(row["name"]))
        not in trigger_bindings
    ]
    witness_operands: list[Mapping[str, Any]] = [dict(witness)]
    if strictly_before:
        witness_operands.append(
            {
                "kind": "order",
                "left": "#" + witness_time.lstrip("#"),
                "right": "#" + trigger_time.lstrip("#"),
                "operator": "<",
            }
        )
    if duplicate_trigger is not None:
        outer_bindings = trigger_bindings | {
            (str(row.get("sort", "message")), str(row["name"]))
            for row in witness_variables
        }
        duplicate_bindings = [
            (str(row.get("sort", "message")), str(row["name"]))
            for row in duplicate_variables
        ] + [("time", duplicate_time.lstrip("#"))]
        # The shared constructor also accepts already-lowered DSL events.
        # Their scalar compound terms cannot be safely alpha-renamed here.
        # Reject ambiguous caller-created binders instead of guessing which
        # occurrence was meant to be the retained agreement key.
        if (
            len(duplicate_bindings) != len(set(duplicate_bindings))
            or outer_bindings.intersection(duplicate_bindings)
        ):
            raise ValueError("duplicate event binders must be fresh and distinct")
        duplicate_body = _and(
            [
                dict(duplicate_trigger),
                {
                    "kind": "not",
                    "operand": {
                        "kind": "equality",
                        "left": "#" + trigger_time.lstrip("#"),
                        "right": "#" + duplicate_time.lstrip("#"),
                        "operator": "=",
                    },
                },
            ]
        )
        witness_operands.append(
            {
                "kind": "not",
                "operand": {
                    "kind": "quantifier",
                    "quantifier": "exists",
                    "variables": [
                        *[dict(row) for row in duplicate_variables],
                        {"name": duplicate_time.lstrip("#"), "sort": "time"},
                    ],
                    "body": duplicate_body,
                },
            }
        )
    witness_exists = {
        "kind": "quantifier",
        "quantifier": "exists",
        "variables": existential_witness_variables,
        "body": _and(witness_operands),
    }
    return {
        "kind": "quantifier",
        "quantifier": "all",
        "variables": [dict(row) for row in trigger_variables],
        "body": {
            "kind": "implies",
            "left": dict(trigger),
            "right": witness_exists,
        },
    }


def compile_property(property_ast: Mapping[str, Any]) -> dict[str, Any]:
    """Compile one validated PropertyAST object to a typed lemma unit."""

    kind = property_ast["kind"]
    lemma_name = property_ast["lemma_name"]
    if kind == "authentication_evidence":
        from sylph_tr.compiler.authentication_evidence import compile_evidence
        return {"kind": "lemma", "name": lemma_name, "trace_quantifier": "all-traces", "attributes": [], "formula": compile_evidence(property_ast["evidence"])}
    all_events = list(property_ast.get("events", []))
    all_events.extend(
        property_ast[key]
        for key in ("secret_event", "trigger", "witness")
        if key in property_ast
    )
    all_events.extend(
        exception["event"]
        for exception in property_ast.get("compromise_exceptions", [])
    )
    names = _FreshVariableNames(_variables(all_events))
    if kind == "reachability":
        events = list(property_ast["events"])
        timepoints = ["#" + names.allocate(f"i{index + 1}") for index in range(len(events))]
        operands = [
            _event_formula(event, timepoint)
            for event, timepoint in zip(events, timepoints)
        ]
        if property_ast.get("ordered"):
            operands.extend(
                {
                    "kind": "order",
                    "left": left,
                    "right": right,
                    "operator": "<",
                }
                for left, right in zip(timepoints, timepoints[1:])
            )
        formula = _quantifier(
            "exists", _variables(events), timepoints, _and(operands)
        )
        trace_quantifier = "exists-trace"
    elif kind == "secrecy":
        secret_event = property_ast["secret_event"]
        secret_time = "#" + names.allocate("i")
        knowledge_time = "#" + names.allocate("k")
        knowledge = _quantifier(
            "exists",
            [],
            [knowledge_time],
            {
                "kind": "action",
                "fact": {
                    "name": "K",
                    "arguments": [property_ast["secret_variable"]],
                },
                "timepoint": knowledge_time,
            },
        )
        alternatives: list[Mapping[str, Any]] = [
            {"kind": "not", "operand": knowledge}
        ]
        for index, exception in enumerate(property_ast.get("compromise_exceptions", [])):
            event = exception["event"]
            reveal_time = "#" + names.allocate(f"r{index + 1}")
            operands: list[Mapping[str, Any]] = [
                _event_formula(event, reveal_time)
            ]
            if exception.get("timing") == "before_secret":
                operands.append(
                    {
                        "kind": "order",
                        "left": reveal_time,
                        "right": secret_time,
                        "operator": "<",
                    }
                )
            extra_variables = [
                variable
                for variable in _variables([event])
                if variable not in secret_event.get("arguments", [])
            ]
            alternatives.append(
                _quantifier(
                    "exists", extra_variables, [reveal_time], _and(operands)
                )
            )
        formula = _quantifier(
            "all",
            _variables([secret_event]),
            [secret_time],
            {
                "kind": "implies",
                "left": _event_formula(secret_event, secret_time),
                "right": _or(alternatives),
            },
        )
        trace_quantifier = "all-traces"
    else:
        trigger = property_ast["trigger"]
        witness = property_ast["witness"]
        trigger_variables = _variables([trigger])
        witness_variables = _variables([witness])
        trigger_time = names.allocate("i")
        witness_time = names.allocate("j")
        duplicate_time = names.allocate("i2")
        duplicate_event: Mapping[str, Any] | None = None
        duplicate_declarations: list[dict[str, str]] = []
        if kind == "agreement" and property_ast.get("injective"):
            unique_by = set(property_ast["unique_by"])
            # Construct an AST-level variable substitution once per semantic
            # variable. Repeated fields retain the same renamed variable, and
            # retained unique_by fields retain their outer binding exactly.
            duplicate_substitution = {
                variable: names.allocate(f"{variable}2")
                for variable in trigger_variables
                if variable not in unique_by
            }
            duplicate_arguments = [
                duplicate_substitution.get(variable, variable)
                for variable in trigger["arguments"]
            ]
            duplicate_event = _event_formula(
                {
                    "action": trigger["action"],
                    "arguments": duplicate_arguments,
                },
                "#" + duplicate_time,
            )
            duplicate_declarations = [
                {"name": name, "sort": "message"}
                for name in duplicate_substitution.values()
            ]
        formula = compile_event_relation_formula(
            trigger=_event_formula(trigger, "#" + trigger_time),
            witness=_event_formula(witness, "#" + witness_time),
            trigger_variables=[
                *({"name": name, "sort": "message"} for name in trigger_variables),
                {"name": trigger_time, "sort": "time"},
            ],
            witness_variables=[
                *({"name": name, "sort": "message"} for name in witness_variables),
                {"name": witness_time, "sort": "time"},
            ],
            trigger_time=trigger_time,
            witness_time=witness_time,
            strictly_before=(
                property_ast.get("strictly_before", True)
                if kind == "correspondence"
                else True
            ),
            duplicate_trigger=duplicate_event,
            duplicate_variables=duplicate_declarations,
            duplicate_time=duplicate_time,
        )
        trace_quantifier = "all-traces"
    return {
        "kind": "lemma",
        "name": lemma_name,
        "trace_quantifier": trace_quantifier,
        "attributes": [],
        "formula": formula,
    }


def compile_property_ast(
    raw: Any,
    protocol_ir: Mapping[str, Any],
    *,
    expected_lemmas: Sequence[str] = (),
) -> dict[str, Any]:
    """Validate a PropertyAST document and compile all lemmas deterministically."""

    report = validate_property_ast(
        raw, protocol_ir, expected_lemmas=expected_lemmas
    )
    if not report["passed"]:
        return {**report, "lemma_units": [], "rendered_lemmas": []}
    units = [
        compile_property(item) for item in report["property_ast"]["properties"]
    ]
    rendered = [render_tamarin_unit(unit) for unit in units]
    return {**report, "lemma_units": units, "rendered_lemmas": rendered}


__all__ = [
    "PROPERTY_KINDS",
    "SCHEMA_VERSION",
    "compile_property",
    "compile_property_ast",
    "compile_event_relation_formula",
    "normalize_property_ast_event_aliases",
    "property_ast_contract",
    "validate_property_ast",
]
