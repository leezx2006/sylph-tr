"""Fail-closed parser for the finite Tamarin rule surface emitted by Sylph-TR.

This is an independently executed implementation check over ``model_spthy``.
It is deliberately not advertised as a proof of refinement to Tamarin's own
parser or multiset-rewrite semantics.
"""
from __future__ import annotations

from hashlib import sha256
import re
from typing import Any


class TamarinSurfaceError(ValueError):
    """The generated surface is outside the supported subset or disagrees."""


_DECLARATION = re.compile(r"(?m)^[ \t]*(rule|restriction|lemma|end)\b")
_RULE_HEADER = re.compile(r"(?m)^[ \t]*rule[ \t]+([A-Za-z][A-Za-z0-9_]*)[ \t]*:[ \t]*(?:\r?\n|$)")
_IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_TERM_TOKEN = re.compile(
    r"\s*(?:(?P<quoted>'(?:[^'\\]|\\.)*')|(?P<fresh>~[A-Za-z][A-Za-z0-9_]*)|"
    r"(?P<public>\$[A-Za-z][A-Za-z0-9_]*)|(?P<identifier>[A-Za-z][A-Za-z0-9_]*)|"
    r"(?P<punctuation>[(),<>]))"
)
_BARE_CONSTANTS = {"true", "false"}


def _normalize_term(text: str) -> str:
    """Remove insignificant surface whitespace without changing quoted atoms."""
    # Parse BEFORE erasing trivia: two adjacent identifiers must not become
    # one identifier (including whitespace left by comment masking).
    parse_surface_term(text)
    output: list[str] = []
    quoted = False
    escaped = False
    for character in text.strip():
        if quoted:
            output.append(character)
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == "'":
                quoted = False
        elif character == "'":
            quoted = True
            output.append(character)
        elif not character.isspace():
            output.append(character)
    if quoted:
        raise TamarinSurfaceError("unterminated quoted atom")
    return "".join(output)


def parse_surface_term(text: str) -> dict[str, Any]:
    """Parse the constructor term subset used by the canonical generator."""
    tokens: list[tuple[str, str]] = []
    position = 0
    depth = 0
    while position < len(text):
        match = _TERM_TOKEN.match(text, position)
        if not match:
            if text[position:].strip():
                raise TamarinSurfaceError(f"unsupported term syntax at offset {position}")
            break
        kind = next(name for name, value in match.groupdict().items() if value is not None)
        tokens.append((kind, match.group(kind)))
        if kind == 'punctuation':
            if match.group(kind) in ('(', '<'):
                depth += 1
                if depth > 32:
                    raise TamarinSurfaceError('term nesting limit exceeded')
            elif match.group(kind) in (')', '>'):
                depth -= 1
        position = match.end()
    cursor = 0

    def peek(value: str | None = None) -> bool:
        return cursor < len(tokens) and (value is None or tokens[cursor][1] == value)

    def take(value: str | None = None) -> tuple[str, str]:
        nonlocal cursor
        if not peek(value):
            raise TamarinSurfaceError("unsupported or unbalanced term structure")
        token = tokens[cursor]
        cursor += 1
        return token

    def parse() -> dict[str, Any]:
        kind, value = take()
        if value == "<":
            arguments = [parse()]
            take(",")
            arguments.append(parse())
            while peek(","):
                take(",")
                arguments.append(parse())
            take(">")
            return {"kind": "tuple", "arguments": arguments}
        if kind == "quoted":
            return {"kind": "public_name", "surface": value}
        if kind == "fresh":
            return {"kind": "fresh_variable", "name": value[1:]}
        if kind == "public":
            return {"kind": "public_variable", "name": value}
        if kind != "identifier":
            raise TamarinSurfaceError("term cannot start with punctuation")
        if peek("("):
            take("(")
            arguments = []
            if not peek(")"):
                arguments.append(parse())
                while peek(","):
                    take(",")
                    arguments.append(parse())
            take(")")
            return {"kind": "application", "symbol": value, "arguments": arguments}
        if value in _BARE_CONSTANTS:
            return {"kind": "builtin_constant", "name": value}
        return {"kind": "variable", "name": value}

    if not tokens:
        raise TamarinSurfaceError("empty term")
    result = parse()
    if cursor != len(tokens):
        raise TamarinSurfaceError("unsupported trailing term syntax")
    return result


def _term_variables(term: dict[str, Any]) -> set[str]:
    kind = term["kind"]
    if kind in {"variable", "fresh_variable", "public_variable"}:
        return {term["name"]}
    variables: set[str] = set()
    for argument in term.get("arguments", []):
        variables.update(_term_variables(argument))
    return variables


def _audit_variable_sources(parsed: dict[str, Any]) -> list[dict[str, Any]]:
    """Check the finite lexical source condition over parsed rule terms."""
    audits: list[dict[str, Any]] = []
    for rule in parsed["rules"]:
        premise_bound: set[str] = set()
        for fact in rule["premises"]:
            for argument in fact["arguments"]:
                premise_bound.update(_term_variables(parse_surface_term(argument)))
        available = set(premise_bound)
        binding_audits = []
        for binding_index, binding in enumerate(rule["let_bindings"]):
            dependencies = _term_variables(parse_surface_term(binding["term"]))
            missing = sorted(dependencies - available)
            if missing:
                raise TamarinSurfaceError(
                    f"{rule['name']}.let_bindings[{binding_index}] has unbound variable "
                    + ", ".join(missing)
                )
            binding_audits.append({
                "name": binding["name"], "dependencies": sorted(dependencies)
            })
            available.add(binding["name"])
        section_uses = {"actions": set(), "conclusions": set()}
        for section in ("actions", "conclusions"):
            for fact_index, fact in enumerate(rule[section]):
                dependencies: set[str] = set()
                for argument in fact["arguments"]:
                    dependencies.update(_term_variables(parse_surface_term(argument)))
                section_uses[section].update(dependencies)
                missing = sorted(dependencies - available)
                if missing:
                    raise TamarinSurfaceError(
                        f"{rule['name']}.{section}[{fact_index}] has unbound variable "
                        + ", ".join(missing)
                    )
        audits.append({
            "name": rule["name"],
            "premise_bound_variables": sorted(premise_bound),
            "let_bindings": binding_audits,
            "action_uses": sorted(section_uses["actions"]),
            "conclusion_uses": sorted(section_uses["conclusions"]),
            "available_variables": sorted(available),
        })
    return audits


def _source_span(model: str, start: int, end: int) -> dict[str, int]:
    before_start = model[:start]
    before_end = model[:end]
    return {
        "start_offset": start,
        "end_offset": end,
        "start_line": before_start.count("\n") + 1,
        "start_column": start - before_start.rfind("\n"),
        "end_line": before_end.count("\n") + 1,
        "end_column": end - before_end.rfind("\n"),
    }


def _extract_balanced(text: str, opening: int, left: str, right: str) -> tuple[str, int]:
    if opening >= len(text) or text[opening] != left:
        raise TamarinSurfaceError(f"expected {left!r} at offset {opening}")
    depth = 0
    quoted = False
    escaped = False
    for position in range(opening, len(text)):
        character = text[position]
        if quoted:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == "'":
                quoted = False
            continue
        if character == "'":
            quoted = True
        elif character == left:
            depth += 1
        elif character == right:
            depth -= 1
            if depth == 0:
                return text[opening + 1:position], position + 1
            if depth < 0:
                break
    raise TamarinSurfaceError(f"unbalanced {left}{right} region at offset {opening}")


def _split_top_level_with_spans(text: str, absolute_start: int) -> list[tuple[str, int, int]]:
    regions: list[tuple[str, int, int]] = []
    round_depth = 0
    angle_depth = 0
    quoted = False
    escaped = False
    item_start = 0
    for position, character in enumerate(text):
        if quoted:
            if escaped:
                escaped = False
            elif character == "\\":
                escaped = True
            elif character == "'":
                quoted = False
            continue
        if character == "'":
            quoted = True
        elif character == "(":
            round_depth += 1
        elif character == ")":
            round_depth -= 1
        elif character == "<":
            angle_depth += 1
        elif character == ">":
            angle_depth -= 1
        elif character == "," and round_depth == 0 and angle_depth == 0:
            regions.append((text[item_start:position], absolute_start + item_start,
                            absolute_start + position))
            item_start = position + 1
        if round_depth < 0 or angle_depth < 0:
            raise TamarinSurfaceError("unbalanced fact or term delimiter")
    if quoted or round_depth or angle_depth:
        raise TamarinSurfaceError("unbalanced fact or term delimiter")
    regions.append((text[item_start:], absolute_start + item_start,
                    absolute_start + len(text)))
    return regions


def _parse_fact(model: str, raw: str, raw_start: int, raw_end: int) -> dict[str, Any]:
    leading = len(raw) - len(raw.lstrip())
    trailing = len(raw) - len(raw.rstrip())
    text = raw.strip()
    start = raw_start + leading
    end = raw_end - trailing
    if not text:
        raise TamarinSurfaceError("empty fact in non-empty fact list")
    persistent = text.startswith("!")
    if persistent:
        text = text[1:].lstrip()
    open_position = text.find("(")
    if open_position < 1 or not text.endswith(")"):
        raise TamarinSurfaceError(f"unsupported fact surface at offset {start}")
    name = text[:open_position].strip()
    if not _IDENTIFIER.fullmatch(name):
        raise TamarinSurfaceError(f"invalid fact name {name!r} at offset {start}")
    inner, close_position = _extract_balanced(text, open_position, "(", ")")
    if close_position != len(text):
        raise TamarinSurfaceError(f"trailing fact syntax at offset {start + close_position}")
    arguments = [] if not inner.strip() else [
        _normalize_term(argument)
        for argument, _, _ in _split_top_level_with_spans(inner, 0)
    ]
    return {
        "name": name,
        "arguments": arguments,
        "persistent": persistent,
        "source_span": _source_span(model, start, end),
    }


def _parse_fact_list(model: str, opening: int) -> tuple[list[dict[str, Any]], int]:
    inner, after = _extract_balanced(model, opening, "[", "]")
    if not inner.strip():
        return [], after
    return [
        _parse_fact(model, raw, start, end)
        for raw, start, end in _split_top_level_with_spans(inner, opening + 1)
    ], after


def _next_nonspace(model: str, position: int) -> int:
    match = re.match(r"\s*", model[position:])
    return position + (match.end() if match else 0)


def _parse_let_bindings(model: str, start: int, rule_end: int) -> tuple[list[dict[str, str]], int]:
    position = _next_nonspace(model, start)
    if not re.match(r"let\b", model[position:rule_end]):
        return [], position
    let_line_end = model.find("\n", position, rule_end)
    if let_line_end < 0:
        raise TamarinSurfaceError("unterminated let declaration")
    if model[position:let_line_end].strip() != 'let':
        raise TamarinSurfaceError('unsupported trailing syntax on let header')
    in_match = re.search(r"(?m)^[ \t]*in[ \t]*(?:\r?\n|$)", model[let_line_end + 1:rule_end])
    if not in_match:
        raise TamarinSurfaceError("let declaration has no terminating in")
    bindings_start = let_line_end + 1
    in_start = bindings_start + in_match.start()
    bindings: list[dict[str, str]] = []
    for line in model[bindings_start:in_start].splitlines():
        if not line.strip():
            continue
        if "=" not in line:
            raise TamarinSurfaceError("let binding has no equals sign")
        name, term = line.split("=", 1)
        name = name.strip()
        if not _IDENTIFIER.fullmatch(name) or not term.strip():
            raise TamarinSurfaceError("invalid let binding")
        bindings.append({"name": name, "term": _normalize_term(term)})
    if not bindings:
        raise TamarinSurfaceError("empty let declaration")
    return bindings, bindings_start + in_match.end()


def _parse_rule(model: str, header: re.Match[str], rule_end: int) -> dict[str, Any]:
    let_bindings, position = _parse_let_bindings(model, header.end(), rule_end)
    position = _next_nonspace(model, position)
    if position >= rule_end or model[position] != "[":
        raise TamarinSurfaceError(f"rule {header.group(1)} has no premise list")
    premises, position = _parse_fact_list(model, position)
    action_marker = re.match(r"\s*--\s*\[", model[position:rule_end])
    if not action_marker:
        raise TamarinSurfaceError(f"rule {header.group(1)} has no action list")
    action_opening = position + action_marker.end() - 1
    actions, position = _parse_fact_list(model, action_opening)
    arrow = re.match(r"\s*->\s*", model[position:rule_end])
    if not arrow:
        raise TamarinSurfaceError(f"rule {header.group(1)} has no rewrite arrow")
    position += arrow.end()
    if position >= rule_end or model[position] != "[":
        raise TamarinSurfaceError(f"rule {header.group(1)} has no conclusion list")
    conclusions, position = _parse_fact_list(model, position)
    if model[position:rule_end].strip():
        raise TamarinSurfaceError(f"unsupported trailing syntax in rule {header.group(1)}")
    return {
        "name": header.group(1),
        "let_bindings": let_bindings,
        "premises": premises,
        "actions": actions,
        "conclusions": conclusions,
        "source_span": _source_span(model, header.start(), rule_end),
    }


def parse_tamarin_surface(model: str) -> dict[str, Any]:
    """Parse all rules in a complete generated model, rejecting partial rules."""
    if not isinstance(model, str) or not model.strip():
        raise TamarinSurfaceError("model_spthy must be non-empty text")
    from sylph_tr.verification.surface_trivia import mask_comments
    original_model = model
    try:
        model = mask_comments(model)
    except ValueError as exc:
        raise TamarinSurfaceError(str(exc)) from exc
    if not re.search(r"(?m)^[ \t]*end[ \t\r\n]*\Z", model):
        raise TamarinSurfaceError("model must have a terminal end declaration")
    headers = list(_RULE_HEADER.finditer(model))
    rules: list[dict[str, Any]] = []
    for header in headers:
        next_declaration = _DECLARATION.search(model, header.end())
        rule_end = next_declaration.start() if next_declaration else len(model)
        rules.append(_parse_rule(model, header, rule_end))
    declared_rule_count = len(re.findall(r"(?m)^[ \t]*rule\b", model))
    if declared_rule_count != len(rules):
        raise TamarinSurfaceError("one or more rule headers use unsupported syntax")
    if not rules:
        raise TamarinSurfaceError("model contains no rules")
    return {
        "schema_version": "tamarin-surface-v1",
        "model_sha256": sha256(original_model.encode("utf-8")).hexdigest(),
        "rules": rules,
        "boundary": (
            "Independent parser for the finite generated rule surface only; "
            "not a refinement proof to Tamarin's parser or MSR semantics."
        ),
    }


def _codegen_fact(fact: dict[str, Any]) -> dict[str, Any]:
    return {
        "name": fact.get("name"),
        "arguments": [_normalize_term(argument) for argument in fact.get("arguments", [])],
        "persistent": bool(fact.get("persistent", False)),
    }


def crosscheck_codegen_surface(compiled_protocol: dict[str, Any]) -> dict[str, Any]:
    """Require the final model rule projection to equal the codegen projection."""
    model = compiled_protocol.get("model_spthy")
    parsed = parse_tamarin_surface(model)
    if compiled_protocol.get('surface_mapping') is not None:
        from sylph_tr.verification.canonical_formula_surface import actual_units
        _, parsed = actual_units(compiled_protocol, '')
        parsed = {**parsed, 'rules': [
            {**r, 'let_bindings': [{'name': b['name'], 'term': _normalize_term(b['term'])} for b in r['let_bindings']],
             **{s: [_codegen_fact(f) for f in r[s]] for s in ('premises','actions','conclusions')}}
            for r in parsed['rules']]}
    codegen_rules = [unit for unit in compiled_protocol.get("codegen_units", [])
                     if unit.get("kind") == "rule"]
    if [rule["name"] for rule in parsed["rules"]] != [rule.get("name") for rule in codegen_rules]:
        raise TamarinSurfaceError("rule sequence differs between model_spthy and codegen_units")
    for rule_index, (surface, codegen) in enumerate(zip(parsed["rules"], codegen_rules)):
        expected_bindings = [
            {"name": binding.get("name"), "term": _normalize_term(binding.get("term", ""))}
            for binding in codegen.get("let_bindings", [])
        ]
        if surface["let_bindings"] != expected_bindings:
            raise TamarinSurfaceError(f"{surface['name']}.let_bindings differs from codegen_units")
        for section in ("premises", "actions", "conclusions"):
            actual = [{key: fact[key] for key in ("name", "arguments", "persistent")}
                      for fact in surface[section]]
            expected = [_codegen_fact(fact) for fact in codegen.get(section, [])]
            if len(actual) != len(expected):
                raise TamarinSurfaceError(
                    f"{surface['name']}.{section} length differs from codegen_units"
                )
            for fact_index, (actual_fact, expected_fact) in enumerate(zip(actual, expected)):
                if actual_fact != expected_fact:
                    raise TamarinSurfaceError(
                        f"{surface['name']}.{section}[{fact_index}] differs from codegen_units"
                    )
    variable_source_audit = _audit_variable_sources(parsed)
    result = {
        "schema_version": "tamarin-surface-crosscheck-v1",
        "model_sha256": parsed["model_sha256"],
        "rule_count": len(parsed["rules"]),
        "codegen_rule_count": len(codegen_rules),
        "crosschecked": True,
        "variable_source_audit_passed": True,
        "variable_source_audit": variable_source_audit,
        "rules": parsed["rules"],
        "boundary": parsed["boundary"] + (
            " Variable-source checking is a finite lexical audit, not a proof "
            "of Tamarin substitution or equational deduction semantics."
        ),
    }
    if 'normalization' in parsed:
        result['normalization'] = parsed['normalization']
    return result
