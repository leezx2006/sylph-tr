"""Bounded native Tamarin front-end used by the semantic firewall.

This module deliberately parses only ``NativeFragment-v1``.  Successful
Tamarin parsing remains part of the trusted base; this front-end supplies a
candidate-bound typed observation and never claims to accept all Tamarin.
"""

from __future__ import annotations

import hashlib
import re
from typing import Any

from .equational_profile import build_profile
from .native_ir import NATIVE_IR_SCHEMA_VERSION, canonical_hash, diagnostic, term, witness
from .trace_formula import FormulaSyntaxError, action_references, parse_trace_formula


NATIVE_SYNTAX_SCHEMA_VERSION = "sylph-tr.native-syntax/1.0"


class NativeSyntaxError(ValueError):
    pass


def mask_comments(source: str) -> str:
    """Mask nested block and line comments while preserving every offset."""

    output = list(source)
    index = 0
    block_depth = 0
    quote: str | None = None
    while index < len(source):
        if block_depth:
            if source.startswith("/*", index):
                output[index] = output[index + 1] = " "
                block_depth += 1
                index += 2
            elif source.startswith("*/", index):
                output[index] = output[index + 1] = " "
                block_depth -= 1
                index += 2
            else:
                if source[index] != "\n":
                    output[index] = " "
                index += 1
            continue
        if quote:
            if source[index] == quote:
                quote = None
            index += 1
            continue
        # Single quotes delimit public constants. Double quotes delimit trace
        # formulas, inside which Tamarin still permits /* ... */ comments.
        if source[index] == "'":
            quote = source[index]
            index += 1
        elif source.startswith("//", index):
            while index < len(source) and source[index] != "\n":
                output[index] = " "
                index += 1
        elif source.startswith("/*", index):
            output[index] = output[index + 1] = " "
            block_depth = 1
            index += 2
        else:
            index += 1
    if block_depth:
        raise NativeSyntaxError("unterminated block comment")
    return "".join(output)


def split_top_level(value: str, separator: str = ",") -> list[str]:
    parts: list[str] = []
    depths = {"(": 0, "[": 0, "<": 0, "{": 0}
    close = {")": "(", "]": "[", ">": "<", "}": "{"}
    quote: str | None = None
    start = 0
    for index, char in enumerate(value):
        if quote:
            if char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
        elif char in depths:
            depths[char] += 1
        elif char in close:
            depths[close[char]] -= 1
            if depths[close[char]] < 0:
                raise NativeSyntaxError("unbalanced delimiter")
        elif char == separator and all(depth == 0 for depth in depths.values()):
            parts.append(value[start:index].strip())
            start = index + 1
    if any(depth != 0 for depth in depths.values()) or quote:
        raise NativeSyntaxError("unbalanced delimiter or quote")
    tail = value[start:].strip()
    if tail:
        parts.append(tail)
    return parts


def _matching(value: str, start: int, opener: str, closer: str) -> int:
    depth = 0
    quote: str | None = None
    for index in range(start, len(value)):
        char = value[index]
        if quote:
            if char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
        elif char == opener:
            depth += 1
        elif char == closer:
            depth -= 1
            if depth == 0:
                return index
    raise NativeSyntaxError(f"unclosed {opener}")


def _find_top_operator(value: str, operators: tuple[str, ...]) -> tuple[int, str] | None:
    round_depth = angle_depth = curly_depth = 0
    quote: str | None = None
    # Rightmost split gives left associative structure and avoids swallowing
    # the tuple delimiter itself.
    found: tuple[int, str] | None = None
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
        elif char == "(":
            round_depth += 1
        elif char == ")":
            round_depth -= 1
        elif char == "<":
            angle_depth += 1
        elif char == ">" and angle_depth:
            angle_depth -= 1
        elif char == "{":
            curly_depth += 1
        elif char == "}" and curly_depth:
            curly_depth -= 1
        if round_depth == angle_depth == curly_depth == 0:
            for operator in operators:
                if operator == "+" and index > 0 and value[index - 1] == "%":
                    continue
                if value.startswith(operator, index):
                    found = (index, operator)
        index += 1
    return found


def parse_term(value: str) -> dict[str, Any]:
    raw = value.strip()
    if not raw:
        raise NativeSyntaxError("empty term")
    if raw.startswith("(") and _matching(raw, 0, "(", ")") == len(raw) - 1:
        return parse_term(raw[1:-1])
    if raw.startswith("<") and _matching(raw, 0, "<", ">") == len(raw) - 1:
        return term("tuple", raw=raw, arguments=[parse_term(item) for item in split_top_level(raw[1:-1])])
    for operators in (("++",), ("XOR",), ("%+", "+"), ("^",), ("*",)):
        split = _find_top_operator(raw, operators)
        if split:
            index, operator = split
            left, right = raw[:index], raw[index + len(operator) :]
            if left.strip() and right.strip():
                return term("binary_operator", raw=raw, operator=operator, arguments=[parse_term(left), parse_term(right)])
    call = re.fullmatch(r"([A-Za-z][A-Za-z0-9_\-]*)\s*\((.*)\)", raw, re.DOTALL)
    if call:
        arguments = split_top_level(call.group(2)) if call.group(2).strip() else []
        return term("function", raw=raw, name=call.group(1), arguments=[parse_term(item) for item in arguments])
    sugar = re.fullmatch(r"([A-Za-z][A-Za-z0-9_\-]*)\s*\{(.*)\}\s*(.+)", raw, re.DOTALL)
    if sugar:
        payload_items = [parse_term(item) for item in split_top_level(sugar.group(2))]
        payload = payload_items[0] if len(payload_items) == 1 else term("tuple", raw="<" + sugar.group(2) + ">", arguments=payload_items)
        return term("function", raw=raw, name=sugar.group(1), arguments=[payload, parse_term(sugar.group(3))])
    if raw.startswith("'") and raw.endswith("'"):
        return term("public_constant", raw=raw, name=raw[1:-1], sort="pub")
    typed = re.fullmatch(r"([~$#]?[A-Za-z][A-Za-z0-9_.]*)(?::([A-Za-z][A-Za-z0-9_]*))?", raw)
    if typed:
        name, sort = typed.groups()
        if name.startswith("~"):
            kind = "fresh_variable"
        elif name.startswith("$"):
            kind = "public_variable"
        elif name.startswith("#"):
            kind = "temporal_variable"
        else:
            kind = "variable"
        return term(kind, raw=raw, name=name, sort=sort)
    natural = re.fullmatch(r"(%?[0-9]+)(?::nat)?", raw)
    if natural:
        return term("natural_constant", raw=raw, name=natural.group(1), sort="nat")
    if re.fullmatch(r"%[A-Za-z][A-Za-z0-9_.]*", raw):
        return term("natural_variable", raw=raw, name=raw, sort="nat")
    if raw == "_":
        return term("wildcard", raw=raw, name="_")
    raise NativeSyntaxError(f"unsupported term: {raw[:120]}")


def parse_fact(value: str) -> dict[str, Any]:
    raw = value.strip()
    persistent = raw.startswith("!")
    text = raw[1:].lstrip() if persistent else raw
    embedded = re.fullmatch(r"_restrict\s*\((.*)\)", text, re.DOTALL)
    if embedded:
        try:
            formula = parse_trace_formula(embedded.group(1), parse_term=parse_term)
        except FormulaSyntaxError as error:
            raise NativeSyntaxError(f"unsupported embedded restriction: {error}") from error
        return {
            "name": "_restrict",
            "persistent": False,
            "arguments": [],
            "arity": 0,
            "embedded_restriction": formula,
            "raw": raw,
        }
    match = re.fullmatch(r"([A-Za-z][A-Za-z0-9_]*)\s*\((.*)\)", text, re.DOTALL)
    if not match:
        raise NativeSyntaxError(f"unsupported fact: {raw[:120]}")
    args = split_top_level(match.group(2)) if match.group(2).strip() else []
    return {
        "name": match.group(1),
        "persistent": persistent,
        "arguments": [parse_term(item) for item in args],
        "arity": len(args),
        "raw": raw,
    }


def _parse_fact_list(value: str) -> list[dict[str, Any]]:
    return [parse_fact(item) for item in split_top_level(value)] if value.strip() else []


def _parse_lets(prefix: str) -> tuple[dict[str, dict[str, Any]], str]:
    match = re.match(r"\s*let\s+(.*?)\s+in\s+(.*)$", prefix, re.DOTALL)
    if not match:
        return {}, prefix
    lets_text, rest = match.groups()
    bindings: dict[str, dict[str, Any]] = {}
    # Bindings are separated by newlines, or by commas only at top level.
    candidates = []
    for line in lets_text.splitlines():
        candidates.extend(split_top_level(line))
    for candidate in candidates:
        if not candidate.strip():
            continue
        binding = re.fullmatch(r"\s*([A-Za-z][A-Za-z0-9_]*)\s*=\s*(.+)\s*", candidate, re.DOTALL)
        if not binding:
            raise NativeSyntaxError(f"unsupported let binding: {candidate[:120]}")
        bindings[binding.group(1)] = parse_term(binding.group(2))
    return bindings, rest


def _parse_rule_body(body: str) -> dict[str, Any]:
    lets, body = _parse_lets(body)
    first = body.find("[")
    if first < 0:
        raise NativeSyntaxError("rule premises missing")
    p_end = _matching(body, first, "[", "]")
    cursor = p_end + 1
    action_open = body.find("--[", cursor)
    plain_arrow = body.find("-->", cursor)
    if action_open >= 0 and (plain_arrow < 0 or action_open < plain_arrow):
        a_bracket = action_open + 2
        a_end = _matching(body, a_bracket, "[", "]")
        arrow = re.match(r"\s*->", body[a_end + 1 :])
        if not arrow:
            raise NativeSyntaxError("action arrow malformed")
        action_text = body[a_bracket + 1 : a_end]
        cursor = a_end + 1 + arrow.end()
    elif plain_arrow >= 0:
        action_text = ""
        cursor = plain_arrow + 3
    else:
        raise NativeSyntaxError("rule arrow missing")
    c_open = body.find("[", cursor)
    if c_open < 0:
        raise NativeSyntaxError("rule conclusions missing")
    c_end = _matching(body, c_open, "[", "]")
    trailing = body[c_end + 1 :].strip()
    if trailing and not trailing.startswith("variants"):
        raise NativeSyntaxError(f"unsupported rule suffix: {trailing[:80]}")
    return {
        "lets": lets,
        "premises": _parse_fact_list(body[first + 1 : p_end]),
        "actions": _parse_fact_list(action_text),
        "conclusions": _parse_fact_list(body[c_open + 1 : c_end]),
    }


def _declarations(masked: str, keyword: str) -> list[str]:
    pattern = re.compile(rf"(?m)^\s*{keyword}\s*:\s*(.*(?:\n\s+[^\n:]*)*)")
    rows: list[str] = []
    for match in pattern.finditer(masked):
        text = match.group(1)
        # Stop continuation at a top-level declaration, even when indented.
        text = re.split(
            r"\n\s*(?=(?:builtins|functions|equations|rule|lemma|restriction|axiom|predicate|predicates|section|channel|sorts|types|tactic|heuristic|end)\b)",
            text,
        )[0]
        rows.append(text.strip())
    return rows


def _parse_functions(texts: list[str]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for text in texts:
        for item in split_top_level(text):
            match = re.fullmatch(r"([A-Za-z][A-Za-z0-9_\-]*)\s*/\s*([0-9]+)\s*(?:\[([^\]]+)\])?", item)
            if not match:
                raise NativeSyntaxError(f"unsupported function declaration: {item}")
            rows.append(
                {
                    "name": match.group(1),
                    "arity": int(match.group(2)),
                    "attributes": sorted(part.strip() for part in (match.group(3) or "").split(",") if part.strip()),
                }
            )
    return rows


def parse_native_theory(source: str, *, source_path: str | None = None) -> dict[str, Any]:
    diagnostics: list[dict[str, Any]] = []
    try:
        masked = mask_comments(source)
    except NativeSyntaxError as error:
        masked = source
        diagnostics.append(diagnostic("native.comment_syntax", source_path or "<memory>", str(error), "balanced comments", "Source offsets and declarations cannot be recovered reliably."))
    theory_match = re.search(r"(?m)^\s*theory\s+([A-Za-z][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*(?:\n\s*)?begin\b", masked)
    if not theory_match:
        diagnostics.append(diagnostic("native.theory_header", "theory", None, "theory NAME ... begin", "The input is not a complete supported Tamarin theory."))
    if not re.search(r"(?m)^\s*end\s*$", masked):
        diagnostics.append(diagnostic("native.theory_end", "end", None, "a final end declaration", "The source unit is incomplete."))

    try:
        builtins = [item.strip() for text in _declarations(masked, "builtins") for item in split_top_level(text) if item.strip()]
        functions = _parse_functions(_declarations(masked, "functions"))
        equations = [item.strip() for text in _declarations(masked, "equations") for item in split_top_level(text) if item.strip()]
    except NativeSyntaxError as error:
        builtins, functions, equations = [], [], []
        diagnostics.append(diagnostic("native.declaration_syntax", "declarations", str(error), "NativeFragment-v1 declarations", "The equational profile and term signatures cannot be established."))
    profile = build_profile(builtins, functions, equations)
    for reason in profile["reasons"]:
        diagnostics.append(diagnostic(reason, "equational_profile", {"builtins": builtins, "equations": equations}, "a registered built-in-only profile", "Term equality or destructor semantics cannot be certified for this theory."))

    marker = re.compile(r"(?m)^\s*(rule|lemma|restriction)\s+(?:\(([^)]*)\)\s*)?([A-Za-z][A-Za-z0-9_]*)\s*(?:\[[^\]]*\])?\s*:")
    matches = list(marker.finditer(masked))
    top_level = re.compile(
        r"(?m)^\s*(?:rule|lemma|restriction|axiom|builtins|functions|equations|macros|predicate|predicates|section|channel|sorts|types|tactic|heuristic|end)\b"
    )
    rules: list[dict[str, Any]] = []
    lemmas: list[dict[str, Any]] = []
    restrictions: list[dict[str, Any]] = []
    final_end = max(masked.rfind("\nend"), 0) or len(masked)
    for index, match in enumerate(matches):
        next_declaration = top_level.search(masked, match.end())
        end = next_declaration.start() if next_declaration is not None else final_end
        block = masked[match.end() : end].strip()
        unit_witness = witness(source, match.start(), end, source_path=source_path)
        kind, modifier, name = match.group(1), match.group(2), match.group(3)
        try:
            if kind == "rule":
                parsed = _parse_rule_body(block)
                parsed.update({"name": name, "modifier": modifier, "witness": unit_witness})
                rules.append(parsed)
            else:
                quoted = re.search(r'"(.*)"', block, re.DOTALL)
                if not quoted:
                    raise NativeSyntaxError(f"{kind} formula is not quoted")
                formula_text = quoted.group(1).strip()
                formula_ast = parse_trace_formula(formula_text, parse_term=parse_term)
                row = {
                    "name": name,
                    "trace_quantifier": "exists-trace" if re.search(r"\bexists-trace\b", block[: quoted.start()]) else "all-traces",
                    "formula": formula_ast,
                    "formula_raw": formula_text,
                    "action_references": action_references(formula_ast),
                    "witness": unit_witness,
                }
                (lemmas if kind == "lemma" else restrictions).append(row)
        except (NativeSyntaxError, FormulaSyntaxError) as error:
            diagnostics.append(
                diagnostic(
                    f"native.{kind}_syntax",
                    f"{kind}.{name}",
                    str(error),
                    f"the NativeFragment-v1 {kind} grammar",
                    f"The {kind} cannot contribute to a certified semantic observation.",
                )
            )

    known_regions = [(match.start(), (matches[i + 1].start() if i + 1 < len(matches) else final_end)) for i, match in enumerate(matches)]
    process_hits = [match.start() for match in re.finditer(r"(?m)^\s*(process|diff|accountability|predicate|predicates|axiom)\b", masked)]
    for hit in process_hits:
        diagnostics.append(diagnostic("native.unsupported_top_level", source_path or "<memory>", masked[hit : masked.find("\n", hit)], "rules, lemmas and restrictions", "The top-level construct has no NativeFragment-v1 semantics."))

    result = {
        "schema_version": NATIVE_SYNTAX_SCHEMA_VERSION,
        "ir_schema_version": NATIVE_IR_SCHEMA_VERSION,
        "theory": None if theory_match is None else theory_match.group(1),
        "source_path": source_path,
        "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "builtins": builtins,
        "functions": functions,
        "equations": equations,
        "equational_profile": profile,
        "rules": rules,
        "lemmas": lemmas,
        "restrictions": restrictions,
        "diagnostics": diagnostics,
        "status": "supported" if not diagnostics else "unknown",
        "parsed_counts": {"rules": len(rules), "lemmas": len(lemmas), "restrictions": len(restrictions)},
        "tcb": [
            "Tamarin parser and wellformedness checker",
            "Tamarin prover and selected built-in equational theories",
            "NativeFragment-v1 front-end implementation",
        ],
    }
    result["ir_sha256"] = canonical_hash(result)
    return result


__all__ = [
    "NATIVE_SYNTAX_SCHEMA_VERSION",
    "NativeSyntaxError",
    "mask_comments",
    "parse_fact",
    "parse_native_theory",
    "parse_term",
    "split_top_level",
]
