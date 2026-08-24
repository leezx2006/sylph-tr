"""Conservative parser for the NativeFragment-v1 guarded trace-formula subset."""

from __future__ import annotations

import re
from typing import Any, Callable

from .native_ir import canonical_hash


TRACE_FORMULA_SCHEMA_VERSION = "sylph-tr.trace-formula/1.0"


class FormulaSyntaxError(ValueError):
    pass


def _balanced_outer(value: str) -> bool:
    if not (value.startswith("(") and value.endswith(")")):
        return False
    depth = 0
    quote: str | None = None
    for index, char in enumerate(value):
        if quote:
            if char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
        elif char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0 and index != len(value) - 1:
                return False
            if depth < 0:
                raise FormulaSyntaxError("unbalanced parentheses")
    if depth != 0 or quote:
        raise FormulaSyntaxError("unbalanced parentheses or quote")
    return True


def _strip_outer(value: str) -> str:
    value = value.strip()
    while _balanced_outer(value):
        value = value[1:-1].strip()
    return value


def _split_top(value: str, operators: tuple[str, ...], *, word: bool = False) -> tuple[str, str, str] | None:
    depth_round = depth_angle = 0
    quote: str | None = None
    index = 0
    while index < len(value):
        char = value[index]
        if quote:
            if char == quote:
                quote = None
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            index += 1
            continue
        if char == "(":
            depth_round += 1
        elif char == ")":
            depth_round -= 1
        elif char == "<":
            # Tuple openers follow a syntactic boundary.  Temporal ordering
            # follows a term/variable; whitespace alone is not a boundary.
            previous = index - 1
            while previous >= 0 and value[previous].isspace():
                previous -= 1
            if previous < 0 or value[previous] in "(,[=":
                depth_angle += 1
        elif char == ">" and depth_angle:
            depth_angle -= 1
        if depth_round == 0 and depth_angle == 0:
            for operator in operators:
                if value.startswith(operator, index):
                    if word:
                        before = value[index - 1] if index else " "
                        after_index = index + len(operator)
                        after = value[after_index] if after_index < len(value) else " "
                        if (before.isalnum() or before == "_") or (after.isalnum() or after == "_"):
                            continue
                    return value[:index].strip(), operator, value[index + len(operator) :].strip()
        index += 1
    return None


def _split_commas(value: str) -> list[str]:
    parts: list[str] = []
    start = 0
    depth_round = depth_angle = 0
    quote: str | None = None
    for index, char in enumerate(value):
        if quote:
            if char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
        elif char == "(":
            depth_round += 1
        elif char == ")":
            depth_round -= 1
        elif char == "<":
            depth_angle += 1
        elif char == ">":
            depth_angle -= 1
        elif char == "," and depth_round == depth_angle == 0:
            parts.append(value[start:index].strip())
            start = index + 1
    parts.append(value[start:].strip())
    return [item for item in parts if item]


def parse_trace_formula(formula: str, *, parse_term: Callable[[str], dict[str, Any]]) -> dict[str, Any]:
    """Parse guarded trace formulas and retain unambiguous structure.

    Supported connectives are quantification, implication/iff, conjunction,
    disjunction, negation, action occurrences, temporal order and equality.
    Unsupported predicate syntax raises ``FormulaSyntaxError`` so callers can
    return ``UNKNOWN`` rather than infer a meaning.
    """

    def parse(value: str) -> dict[str, Any]:
        raw = value.strip()
        value = _strip_outer(raw)
        if value in {"T", "True", "⊤"}:
            return {"kind": "true", "raw": raw}
        if value in {"F", "False", "⊥"}:
            return {"kind": "false", "raw": raw}

        quantifier = re.match(r"^(All|Ex|∀|∃)\s+(.+?)\s*\.\s*(.+)$", value, re.DOTALL)
        if quantifier:
            token, variables_text, body_text = quantifier.groups()
            variables = []
            for item in variables_text.split():
                item = item.rstrip(",")
                match = re.fullmatch(r"([~$#]?[A-Za-z][A-Za-z0-9_]*)(?::([A-Za-z][A-Za-z0-9_]*))?", item)
                if not match:
                    raise FormulaSyntaxError(f"unsupported quantified variable: {item}")
                variables.append({"name": match.group(1), "sort": match.group(2)})
            return {
                "kind": "forall" if token in {"All", "∀"} else "exists",
                "variables": variables,
                "body": parse(body_text),
                "raw": raw,
            }

        for operators, kind, word in (
            (("<=>", "⇔"), "iff", False),
            (("==>", "⇒"), "implies", False),
            (("|", "∨", "or"), "or", True),
            (("&", "∧", "and"), "and", True),
        ):
            split = _split_top(value, operators, word=word)
            if split:
                left, _, right = split
                if not left or not right:
                    raise FormulaSyntaxError(f"empty operand for {kind}")
                return {"kind": kind, "left": parse(left), "right": parse(right), "raw": raw}

        negation = re.match(r"^(not\b|¬|!)\s*(.+)$", value, re.DOTALL)
        if negation:
            return {"kind": "not", "body": parse(negation.group(2)), "raw": raw}

        action = re.fullmatch(r"!?([A-Za-z][A-Za-z0-9_]*)\s*\((.*)\)\s*@\s*(#?[A-Za-z][A-Za-z0-9_]*)", value, re.DOTALL)
        if action:
            return {
                "kind": "action",
                "name": action.group(1),
                "arguments": [parse_term(item) for item in _split_commas(action.group(2))],
                "time": action.group(3),
                "persistent": value.startswith("!"),
                "raw": raw,
            }

        order = re.fullmatch(r"(#?[A-Za-z][A-Za-z0-9_]*)\s*<\s*(#?[A-Za-z][A-Za-z0-9_]*)", value)
        if order:
            return {"kind": "order", "left": order.group(1), "right": order.group(2), "raw": raw}
        reverse_order = re.fullmatch(r"(#?[A-Za-z][A-Za-z0-9_]*)\s*>\s*(#?[A-Za-z][A-Za-z0-9_]*)", value)
        if reverse_order:
            return {"kind": "order", "left": reverse_order.group(2), "right": reverse_order.group(1), "raw": raw}
        subterm = _split_top(value, ("<<",))
        if subterm:
            left, _, right = subterm
            return {"kind": "subterm", "left": parse_term(left), "right": parse_term(right), "raw": raw}

        equality = _split_top(value, ("!=", "="))
        if equality:
            left, operator, right = equality
            return {
                "kind": "not_equal" if operator == "!=" else "equal",
                "left": parse_term(left),
                "right": parse_term(right),
                "raw": raw,
            }

        # Tamarin predicates such as x << y and embedded restriction predicates
        # require semantics not present in NativeFragment-v1.
        raise FormulaSyntaxError(f"unsupported formula atom: {value[:120]}")

    result = parse(formula)
    result["schema_version"] = TRACE_FORMULA_SCHEMA_VERSION
    result["formula_sha256"] = canonical_hash(result)
    return result


def walk_formula(value: Any):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from walk_formula(child)
    elif isinstance(value, list):
        for child in value:
            yield from walk_formula(child)


def action_references(formula: dict[str, Any]) -> list[dict[str, Any]]:
    return [node for node in walk_formula(formula) if node.get("kind") == "action"]


__all__ = ["FormulaSyntaxError", "TRACE_FORMULA_SCHEMA_VERSION", "action_references", "parse_trace_formula", "walk_formula"]
