"""Typed, deterministically rendered Tamarin units used by VOST V3.

The AST deliberately covers the high-risk edit surface (facts, rule structure,
lemma formula structure, and restrictions) while leaving Tamarin terms as
bounded scalar strings.  The backend, rather than the language model, owns
all punctuation and top-level layout.
"""

from __future__ import annotations

import re
from typing import Any, Mapping, Sequence


_IDENTIFIER = re.compile(r"[A-Za-z][A-Za-z0-9_]*\Z")
_VARIABLE = re.compile(r"[A-Za-z][A-Za-z0-9_]*\Z")
_ALLOWED_LEMMA_ATTRIBUTES = frozenset({"sources", "reuse", "use_induction"})


class TamarinAstError(ValueError):
    """Raised when a model-supplied AST cannot be rendered safely."""


def _reject_unknown(raw: Mapping[str, Any], allowed: set[str], path: str) -> None:
    unknown = sorted(str(key) for key in raw if key not in allowed)
    if unknown:
        raise TamarinAstError(f"{path} contains unknown fields: {', '.join(unknown)}")


def _identifier(value: Any, path: str) -> str:
    if not isinstance(value, str) or not _IDENTIFIER.fullmatch(value):
        raise TamarinAstError(f"{path} must be a Tamarin identifier")
    return value


def _scalar(value: Any, path: str, *, limit: int = 2_000) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise TamarinAstError(f"{path} must be a bounded non-empty string")
    if any(char in value for char in "\r\n\x00\""):
        raise TamarinAstError(f"{path} must be a single-line scalar")
    return value.strip()


def render_term(raw: Any, *, path: str = "term") -> str:
    """Render a bounded typed term AST or an existing safe scalar term."""

    if isinstance(raw, str):
        return _scalar(raw, path)
    if not isinstance(raw, Mapping):
        raise TamarinAstError(f"{path} must be a scalar or typed term object")
    kind = raw.get("kind")
    if kind in {"variable", "var"}:
        _reject_unknown(raw, {"kind", "name", "sort"}, path)
        return _variable({"name": raw.get("name"), "sort": raw.get("sort", "message")}, path)
    if kind in {"constant", "literal"}:
        _reject_unknown(raw, {"kind", "value"}, path)
        value = _scalar(raw.get("value"), f"{path}.value", limit=500)
        if not (len(value) >= 2 and value.startswith("'") and value.endswith("'")):
            raise TamarinAstError(f"{path}.value must be a quoted public constant")
        return value
    if kind in {"tuple", "pair"}:
        _reject_unknown(raw, {"kind", "items"}, path)
        items = raw.get("items")
        if not isinstance(items, list) or not 2 <= len(items) <= 32:
            raise TamarinAstError(f"{path}.items must contain 2..32 typed terms")
        return "<" + ", ".join(render_term(item, path=f"{path}.items[{index}]") for index, item in enumerate(items)) + ">"
    if kind in {"function", "application", "crypto"}:
        _reject_unknown(raw, {"kind", "name", "function", "arguments"}, path)
        name = _identifier(raw.get("name", raw.get("function")), f"{path}.name")
        arguments = raw.get("arguments", [])
        if not isinstance(arguments, list) or len(arguments) > 32:
            raise TamarinAstError(f"{path}.arguments must contain at most 32 typed terms")
        return f"{name}(" + ", ".join(render_term(item, path=f"{path}.arguments[{index}]") for index, item in enumerate(arguments)) + ")"
    raise TamarinAstError(f"{path}.kind is unsupported")


def render_fact(raw: Any, *, path: str = "fact", action: bool = False) -> str:
    if not isinstance(raw, Mapping):
        raise TamarinAstError(f"{path} must be an object")
    _reject_unknown(raw, {"name", "arguments", "persistent"}, path)
    name = _identifier(raw.get("name"), f"{path}.name")
    arguments = raw.get("arguments", [])
    if not isinstance(arguments, list) or len(arguments) > 32:
        raise TamarinAstError(f"{path}.arguments must be a list of at most 32 terms")
    args = [render_term(value, path=f"{path}.arguments[{index}]") for index, value in enumerate(arguments)]
    persistent = raw.get("persistent", False)
    if not isinstance(persistent, bool):
        raise TamarinAstError(f"{path}.persistent must be boolean")
    if action and persistent:
        raise TamarinAstError(f"{path} action facts cannot be persistent")
    prefix = "!" if persistent else ""
    return f"{prefix}{name}({', '.join(args)})" if args else f"{prefix}{name}()"


def _variable(raw: Any, path: str) -> str:
    if not isinstance(raw, Mapping):
        raise TamarinAstError(f"{path} must be an object")
    _reject_unknown(raw, {"name", "sort"}, path)
    name = _identifier(raw.get("name"), f"{path}.name")
    sort = raw.get("sort", "message")
    prefixes = {"message": "", "time": "#", "fresh": "~", "public": "$"}
    if sort not in prefixes:
        raise TamarinAstError(f"{path}.sort is unsupported")
    return prefixes[str(sort)] + name


def render_formula(raw: Any, *, path: str = "formula") -> str:
    if not isinstance(raw, Mapping):
        raise TamarinAstError(f"{path} must be an object")
    kind = raw.get("kind")
    if kind == "action":
        _reject_unknown(raw, {"kind", "fact", "timepoint"}, path)
        fact = render_fact(raw.get("fact"), path=f"{path}.fact", action=True)
        timepoint = _scalar(raw.get("timepoint"), f"{path}.timepoint", limit=100)
        if not re.fullmatch(r"#[A-Za-z][A-Za-z0-9_]*", timepoint):
            raise TamarinAstError(f"{path}.timepoint must look like #i")
        return f"{fact} @ {timepoint}"
    if kind in {"equality", "order"}:
        _reject_unknown(raw, {"kind", "left", "right", "operator"}, path)
        left = _scalar(raw.get("left"), f"{path}.left")
        right = _scalar(raw.get("right"), f"{path}.right")
        operator = raw.get("operator", "=" if kind == "equality" else "<")
        allowed = {"=", "!="} if kind == "equality" else {"<"}
        if operator not in allowed:
            raise TamarinAstError(f"{path}.operator is unsupported")
        return f"{left} {operator} {right}"
    if kind == "boolean":
        _reject_unknown(raw, {"kind", "value"}, path)
        value = raw.get("value")
        if not isinstance(value, bool):
            raise TamarinAstError(f"{path}.value must be boolean")
        return "T" if value else "F"
    if kind == "not":
        _reject_unknown(raw, {"kind", "operand"}, path)
        return f"not ({render_formula(raw.get('operand'), path=f'{path}.operand')})"
    if kind in {"and", "or"}:
        _reject_unknown(raw, {"kind", "operands"}, path)
        operands = raw.get("operands")
        if not isinstance(operands, list) or not 2 <= len(operands) <= 32:
            raise TamarinAstError(f"{path}.operands must contain 2..32 formulas")
        separator = " & " if kind == "and" else " | "
        rendered = []
        for index, item in enumerate(operands):
            value = render_formula(item, path=f"{path}.operands[{index}]")
            # Tamarin quantifiers otherwise absorb a following conjunction or
            # disjunction.  Preserve the FormulaAST tree by making quantified
            # operands explicit grouping boundaries.
            if isinstance(item, Mapping) and item.get("kind") == "quantifier":
                value = f"({value})"
            rendered.append(value)
        return "(" + separator.join(rendered) + ")"
    if kind in {"implies", "iff"}:
        _reject_unknown(raw, {"kind", "left", "right"}, path)
        left = render_formula(raw.get("left"), path=f"{path}.left")
        right = render_formula(raw.get("right"), path=f"{path}.right")
        operator = "==>" if kind == "implies" else "<=>"
        return f"({left}) {operator} ({right})"
    if kind == "quantifier":
        _reject_unknown(raw, {"kind", "quantifier", "variables", "body"}, path)
        quantifier = raw.get("quantifier")
        if quantifier not in {"all", "exists"}:
            raise TamarinAstError(f"{path}.quantifier must be all or exists")
        variables = raw.get("variables")
        if not isinstance(variables, list) or not 1 <= len(variables) <= 64:
            raise TamarinAstError(f"{path}.variables must contain 1..64 variables")
        rendered_variables = [
            _variable(item, f"{path}.variables[{index}]")
            for index, item in enumerate(variables)
        ]
        if len(rendered_variables) != len(set(rendered_variables)):
            raise TamarinAstError(f"{path}.variables contains duplicates")
        body = render_formula(raw.get("body"), path=f"{path}.body")
        keyword = "All" if quantifier == "all" else "Ex"
        return f"{keyword} {' '.join(rendered_variables)}. {body}"
    raise TamarinAstError(f"{path}.kind is unsupported")


def _render_rule(ast: Mapping[str, Any]) -> str:
    _reject_unknown(
        ast,
        {"kind", "name", "premises", "actions", "conclusions", "let_bindings"},
        "unit_ast",
    )
    name = _identifier(ast.get("name"), "unit_ast.name")
    premises = ast.get("premises")
    actions = ast.get("actions", [])
    conclusions = ast.get("conclusions")
    if not isinstance(premises, list) or not isinstance(actions, list) or not isinstance(conclusions, list):
        raise TamarinAstError("rule premises/actions/conclusions must be lists")
    if len(premises) > 64 or len(actions) > 64 or len(conclusions) > 64:
        raise TamarinAstError("rule permits at most 64 premises/actions/conclusions")
    rendered_premises = [render_fact(item, path=f"unit_ast.premises[{index}]") for index, item in enumerate(premises)]
    rendered_actions = [render_fact(item, path=f"unit_ast.actions[{index}]", action=True) for index, item in enumerate(actions)]
    rendered_conclusions = [render_fact(item, path=f"unit_ast.conclusions[{index}]") for index, item in enumerate(conclusions)]
    lets = ast.get("let_bindings", [])
    if not isinstance(lets, list) or len(lets) > 32:
        raise TamarinAstError("unit_ast.let_bindings must be a list of at most 32 bindings")
    lines = [f"rule {name}:"]
    if lets:
        lines.append("  let")
        seen: set[str] = set()
        for index, binding in enumerate(lets):
            if not isinstance(binding, Mapping):
                raise TamarinAstError(f"unit_ast.let_bindings[{index}] must be an object")
            _reject_unknown(
                binding,
                {"name", "term"},
                f"unit_ast.let_bindings[{index}]",
            )
            variable = _identifier(binding.get("name"), f"unit_ast.let_bindings[{index}].name")
            if variable in seen:
                raise TamarinAstError("unit_ast.let_bindings contains duplicate names")
            seen.add(variable)
            term = render_term(binding.get("term"), path=f"unit_ast.let_bindings[{index}].term")
            lines.append(f"    {variable} = {term}")
        lines.append("  in")
    lines.extend(
        [
            "  [ " + ", ".join(rendered_premises) + " ]",
            "  --[ " + ", ".join(rendered_actions) + " ]->",
            "  [ " + ", ".join(rendered_conclusions) + " ]",
        ]
    )
    return "\n".join(lines)


def _render_lemma(ast: Mapping[str, Any], *, force_sources: bool = False) -> str:
    _reject_unknown(
        ast,
        {"kind", "name", "attributes", "trace_quantifier", "formula"},
        "unit_ast",
    )
    name = _identifier(ast.get("name"), "unit_ast.name")
    attributes = ast.get("attributes", [])
    if not isinstance(attributes, list) or any(item not in _ALLOWED_LEMMA_ATTRIBUTES for item in attributes):
        raise TamarinAstError("unit_ast.attributes contains an unsupported lemma attribute")
    normalized_attributes = list(dict.fromkeys(str(item) for item in attributes))
    if force_sources and "sources" not in normalized_attributes:
        normalized_attributes.insert(0, "sources")
    suffix = f" [{', '.join(normalized_attributes)}]" if normalized_attributes else ""
    trace_quantifier = ast.get("trace_quantifier", "all-traces")
    if trace_quantifier not in {"all-traces", "exists-trace"}:
        raise TamarinAstError("unit_ast.trace_quantifier is unsupported")
    formula = render_formula(ast.get("formula"), path="unit_ast.formula")
    lines = [f"lemma {name}{suffix}:"]
    if trace_quantifier == "exists-trace":
        lines.append("  exists-trace")
    lines.append(f'  "{formula}"')
    return "\n".join(lines)


def render_tamarin_unit(raw: Any) -> str:
    """Validate and render one top-level unit with canonical formatting."""

    if not isinstance(raw, Mapping):
        raise TamarinAstError("unit_ast must be an object")
    kind = raw.get("kind")
    if kind == "rule":
        return _render_rule(raw)
    if kind == "lemma":
        return _render_lemma(raw)
    if kind == "source_lemma":
        return _render_lemma(raw, force_sources=True)
    if kind == "restriction":
        _reject_unknown(raw, {"kind", "name", "formula"}, "unit_ast")
        name = _identifier(raw.get("name"), "unit_ast.name")
        formula = render_formula(raw.get("formula"), path="unit_ast.formula")
        return f'restriction {name}:\n  "{formula}"'
    raise TamarinAstError("unit_ast.kind must be rule, lemma, source_lemma, or restriction")


def unit_ast_identity(raw: Any) -> tuple[str, str]:
    if not isinstance(raw, Mapping):
        raise TamarinAstError("unit_ast must be an object")
    kind = raw.get("kind")
    name = _identifier(raw.get("name"), "unit_ast.name")
    if kind == "source_lemma":
        return "lemma", name
    if kind not in {"rule", "lemma", "restriction"}:
        raise TamarinAstError("unit_ast.kind is unsupported")
    return str(kind), name


def typed_ast_patch_contract(*, base_source_sha256: str, obligation_id: str) -> dict[str, Any]:
    """Return the V3 model-facing contract; examples are structural, not source text."""

    return {
        "schema_version": "2.0",
        "target_obligation": obligation_id,
        "base_source_sha256": base_source_sha256,
        "changes": [
            {
                "operation": "replace_rule|replace_lemma|replace_source_lemma|replace_restriction|insert_*",
                "target_name": "ExactExistingOrNewName",
                "unit_ast": "one direct object matching exactly one shape in unit_ast_shapes",
            }
        ],
        "unit_ast_shapes": {
            "rule": {
                "kind": "rule",
                "name": "same as target_name",
                "let_bindings": [{"name": "x", "term": "scalar Tamarin term"}],
                "premises": [{"name": "Fr", "arguments": ["~n"], "persistent": False}],
                "actions": [{"name": "Send", "arguments": ["~n"]}],
                "conclusions": [{"name": "Out", "arguments": ["~n"], "persistent": False}],
            },
            "lemma_or_source_lemma": {
                "kind": "lemma|source_lemma",
                "name": "same as target_name",
                "trace_quantifier": "all-traces|exists-trace",
                "attributes": ["sources|reuse|use_induction"],
                "formula": "FormulaAST using formula_kinds",
            },
            "restriction": {
                "kind": "restriction",
                "name": "same as target_name",
                "formula": "FormulaAST using formula_kinds",
            },
        },
        "formula_kinds": [
            "action(fact,timepoint)",
            "equality(left,operator,right)",
            "order(left,<,right)",
            "boolean(value)",
            "not(operand)",
            "and/or(operands)",
            "implies/iff(left,right)",
            "quantifier(quantifier,variables,body)",
        ],
        "expected_effects": ["one bounded, machine-checkable effect"],
    }


__all__ = [
    "TamarinAstError",
    "render_fact",
    "render_term",
    "render_formula",
    "render_tamarin_unit",
    "typed_ast_patch_contract",
    "unit_ast_identity",
]
