"""Machine-readable structural compatibility profile for Tamigloo v1.0.0.

The pinned upstream compiler accepts a narrower rule/state format than
Tamarin itself.  This module mirrors the checks visible in the upstream
``TamarinToTamigloo`` adapter without changing the semantics of Sylph-TR's
canonical Protocol DSL.  It remains a conservative source-level preflight:
the pinned upstream compiler is authoritative.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import re
from typing import Any


REFINEMENT_PROFILE_SCHEMA_VERSION = "1.0"
TAMIGLOO_PROFILE_ID = "tamigloo-v1.0.0-structural-v0"


_PROFILE_BODY: dict[str, Any] = {
    "schema_version": REFINEMENT_PROFILE_SCHEMA_VERSION,
    "profile_id": TAMIGLOO_PROFILE_ID,
    "backend": "protocol-verification-refinement/tamigloo",
    "artifact_version": "v1.0.0",
    "version_doi": "10.5281/zenodo.7409708",
    "assurance_level": "structural_source_preflight",
    "rule_fragment": {
        "setup": {
            "conclusion": "exactly one Setup_<Role>(rid, ...) fact",
            "actions": "empty",
            "premise_state_facts": "none",
            "conclusion_terms": "literals only; no function applications",
        },
        "state": {
            "premise": "at least one Setup_<Role> or St_<Role>_<Step> fact",
            "conclusion": "at least one St_<Role>_<Step> fact",
            "role_consistency": "all setup/state facts in the rule have one role",
        },
        "environment": {
            "state_facts": "none in premise or conclusion",
        },
    },
    "state_fragment": {
        "setup_name": "Setup_<Role>",
        "state_name": "St_<Role>_<Step>",
        "role_initialization": "every used role has a valid setup rule",
        "rid": "setup/state facts contain a first run-identifier term",
    },
    "enforced_checks": [
        "rule_parse",
        "rule_classification",
        "setup_rule_shape",
        "state_rule_shape",
        "role_consistency",
        "role_initialization",
        "run_identifier_presence",
    ],
    "declared_not_yet_enforced": [
        "restriction_formula_fragment",
        "fact_group_consistency",
        "reserved_variable_names",
        "term_and_equational_theory_fragment",
        "pretty_printer_backend_coverage",
        "generated_io_obligation_coverage",
    ],
    "backend_authoritative": True,
}


def _canonical_sha256(value: Any) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def tamigloo_refinement_profile() -> dict[str, Any]:
    """Return a copy of the pinned, content-addressed Tamigloo profile."""

    profile = deepcopy(_PROFILE_BODY)
    profile["profile_sha256"] = _canonical_sha256(profile)
    return profile


_SETUP_NAME = re.compile(r"^Setup_([A-Za-z][A-Za-z0-9_]*)$")
_STATE_NAME = re.compile(r"^St_([A-Za-z][A-Za-z0-9_]*)_(\d+)$")
_RULE_HEADER = re.compile(
    r"(?m)^[ \t]*rule[ \t]+(?P<name>[A-Za-z][A-Za-z0-9_]*)[^\n:]*:[ \t]*"
)
_ITEM_START = re.compile(
    r"(?m)^[ \t]*(?:rule|lemma|restriction|equivalence|diffEquivLemma|predicate|process|end)\b"
)
_FACT = re.compile(
    r"^\s*(?P<persistent>!)?\s*(?P<name>[A-Za-z][A-Za-z0-9_]*)\s*"
    r"\((?P<arguments>.*)\)\s*$",
    re.DOTALL,
)
_LITERAL_TERM = re.compile(
    r"^(?:[~$#]?[A-Za-z][A-Za-z0-9_]*|'[^'\r\n]*'|[0-9]+)$"
)


def _mask_comments(source: str) -> str:
    """Mask comments while preserving offsets and line numbers."""

    output = list(source)
    index = 0
    quote: str | None = None
    while index < len(source):
        char = source[index]
        if quote is not None:
            if char == "\\" and index + 1 < len(source):
                index += 2
                continue
            if char == quote:
                quote = None
            index += 1
            continue
        if char in {"'", '"'}:
            quote = char
            index += 1
            continue
        if source.startswith("//", index):
            end = source.find("\n", index)
            if end < 0:
                end = len(source)
            for position in range(index, end):
                output[position] = " "
            index = end
            continue
        if source.startswith("/*", index):
            end = source.find("*/", index + 2)
            end = len(source) if end < 0 else end + 2
            for position in range(index, end):
                if output[position] not in {"\r", "\n"}:
                    output[position] = " "
            index = end
            continue
        index += 1
    return "".join(output)


def _line_number(source: str, offset: int) -> int:
    return source.count("\n", 0, max(0, offset)) + 1


def _span(source: str, start: int, end: int) -> dict[str, int]:
    return {
        "line_start": _line_number(source, start),
        "line_end": _line_number(source, max(start, end - 1)),
    }


def _matching_bracket(text: str, opening: int) -> int | None:
    depth = 0
    quote: str | None = None
    for index in range(opening, len(text)):
        char = text[index]
        if quote is not None:
            if char == "\\":
                continue
            if char == quote:
                quote = None
            continue
        if char in {"'", '"'}:
            quote = char
        elif char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return index
    return None


def _split_top_level(text: str) -> list[tuple[str, int]]:
    rows: list[tuple[str, int]] = []
    start = 0
    round_depth = 0
    angle_depth = 0
    square_depth = 0
    quote: str | None = None
    index = 0
    while index < len(text):
        char = text[index]
        if quote is not None:
            if char == "\\":
                index += 2
                continue
            if char == quote:
                quote = None
        elif char in {"'", '"'}:
            quote = char
        elif char == "(":
            round_depth += 1
        elif char == ")":
            round_depth = max(0, round_depth - 1)
        elif char == "<":
            angle_depth += 1
        elif char == ">":
            angle_depth = max(0, angle_depth - 1)
        elif char == "[":
            square_depth += 1
        elif char == "]":
            square_depth = max(0, square_depth - 1)
        elif char == "," and round_depth == angle_depth == square_depth == 0:
            value = text[start:index]
            if value.strip():
                rows.append((value, start))
            start = index + 1
        index += 1
    value = text[start:]
    if value.strip():
        rows.append((value, start))
    return rows


def _parse_fact(text: str, *, source: str, offset: int) -> dict[str, Any]:
    match = _FACT.match(text)
    if match is None:
        return {
            "name": None,
            "raw": text.strip(),
            "arguments": [],
            "parse_error": True,
            "span": _span(source, offset, offset + len(text)),
        }
    arguments = [value.strip() for value, _ in _split_top_level(match.group("arguments"))]
    return {
        "name": match.group("name"),
        "persistent": bool(match.group("persistent")),
        "raw": text.strip(),
        "arguments": arguments,
        "parse_error": False,
        "span": _span(source, offset, offset + len(text)),
    }


def _fact_role(fact: dict[str, Any]) -> tuple[str, str, int | None] | None:
    name = fact.get("name")
    if not isinstance(name, str):
        return None
    setup = _SETUP_NAME.fullmatch(name)
    if setup:
        return ("setup", setup.group(1), None)
    state = _STATE_NAME.fullmatch(name)
    if state:
        return ("state", state.group(1), int(state.group(2)))
    return None


def _diagnostic(
    code: str,
    *,
    path: str,
    span: dict[str, int] | None,
    actual: Any,
    expected: Any,
    backend_impact: str,
    message: str,
) -> dict[str, Any]:
    return {
        "code": code,
        "severity": "error",
        "path": path,
        "span": span,
        "actual": actual,
        "expected": expected,
        "backend_impact": backend_impact,
        "message": message,
    }


def _rule_sections(
    source: str,
    masked: str,
    *,
    body_start: int,
    body_end: int,
) -> tuple[dict[str, Any] | None, str | None]:
    body = masked[body_start:body_end]
    action_arrow = body.find("--[")
    simple_arrow = body.find("-->")
    if action_arrow >= 0 and (simple_arrow < 0 or action_arrow < simple_arrow):
        action_open = action_arrow + 2
        action_close = _matching_bracket(body, action_open)
        if action_close is None or not body.startswith("->", action_close + 1):
            return None, "malformed action arrow"
        arrow_start = action_arrow
        arrow_end = action_close + 3
        action_text = body[action_open + 1 : action_close]
        action_offset = body_start + action_open + 1
    elif simple_arrow >= 0:
        arrow_start = simple_arrow
        arrow_end = simple_arrow + 3
        action_text = ""
        action_offset = body_start + simple_arrow
    else:
        return None, "missing rule arrow"

    premise_open = body.rfind("[", 0, arrow_start)
    if premise_open < 0:
        return None, "missing premise fact list"
    premise_close = _matching_bracket(body, premise_open)
    if premise_close is None or premise_close > arrow_start:
        return None, "malformed premise fact list"
    conclusion_open = body.find("[", arrow_end)
    if conclusion_open < 0:
        return None, "missing conclusion fact list"
    conclusion_close = _matching_bracket(body, conclusion_open)
    if conclusion_close is None:
        return None, "malformed conclusion fact list"

    sections: dict[str, Any] = {}
    for key, text, offset in (
        (
            "premises",
            body[premise_open + 1 : premise_close],
            body_start + premise_open + 1,
        ),
        ("actions", action_text, action_offset),
        (
            "conclusions",
            body[conclusion_open + 1 : conclusion_close],
            body_start + conclusion_open + 1,
        ),
    ):
        sections[key] = [
            _parse_fact(value, source=source, offset=offset + relative)
            for value, relative in _split_top_level(text)
        ]
    return sections, None


def inspect_tamigloo_profile(model: str) -> dict[str, Any]:
    """Inspect the structural Tamigloo v1.0.0 rule/state profile.

    A passing report means that the enforced source-level checks passed.  It
    does not replace execution of the pinned upstream compiler.
    """

    profile = tamigloo_refinement_profile()
    masked = _mask_comments(model)
    diagnostics: list[dict[str, Any]] = []
    rule_reports: list[dict[str, Any]] = []
    setup_occurrences: list[tuple[str, dict[str, Any]]] = []
    state_occurrences: list[tuple[str, int, dict[str, Any]]] = []
    initialized_roles: set[str] = set()
    used_roles: set[str] = set()

    headers = list(_RULE_HEADER.finditer(masked))
    for rule_index, header in enumerate(headers):
        next_item = _ITEM_START.search(masked, header.end())
        body_end = next_item.start() if next_item is not None else len(masked)
        rule_name = header.group("name")
        rule_span = _span(model, header.start(), body_end)
        sections, parse_error = _rule_sections(
            model,
            masked,
            body_start=header.end(),
            body_end=body_end,
        )
        path = f"rules[{rule_index}]"
        if sections is None:
            diagnostics.append(
                _diagnostic(
                    "tamigloo.profile.rule.parse_error",
                    path=path,
                    span=rule_span,
                    actual=parse_error,
                    expected="a Tamarin rule with [premises] --> [conclusions] or --[actions]->",
                    backend_impact="the upstream compiler cannot classify the rule",
                    message=f"rule {rule_name} could not be structurally inspected",
                )
            )
            rule_reports.append(
                {"name": rule_name, "kind": "unknown", "span": rule_span, "parse_error": parse_error}
            )
            continue

        facts = sections["premises"] + sections["conclusions"]
        classified = [(fact, _fact_role(fact)) for fact in facts]
        for fact, role_info in classified:
            if role_info is None:
                continue
            kind, role, step = role_info
            used_roles.add(role)
            if kind == "setup":
                setup_occurrences.append((role, fact))
            else:
                state_occurrences.append((role, int(step), fact))
            if not fact["arguments"]:
                diagnostics.append(
                    _diagnostic(
                        f"tamigloo.profile.{kind}.missing_rid",
                        path=path,
                        span=fact["span"],
                        actual=fact["raw"],
                        expected=f"{kind} fact with a first run-identifier argument",
                        backend_impact="generated interface rules require the first state term as rid",
                        message=f"{fact['name']} has no run-identifier argument",
                    )
                )

        premise_roles = [role_info for fact, role_info in classified[: len(sections["premises"])] if role_info]
        conclusion_roles = [role_info for fact, role_info in classified[len(sections["premises"]):] if role_info]
        premise_has_state = any(kind == "state" for kind, _, _ in premise_roles)
        premise_has_setup_or_state = bool(premise_roles)
        conclusion_has_state = any(kind == "state" for kind, _, _ in conclusion_roles)
        conclusion_has_setup = any(kind == "setup" for kind, _, _ in conclusion_roles)

        kind = "unknown"
        if conclusion_has_setup:
            checks = {
                "empty_actions": not sections["actions"],
                "single_conclusion": len(sections["conclusions"]) == 1,
                "setup_only_conclusion": all(
                    role_info is not None and role_info[0] == "setup"
                    for _, role_info in classified[len(sections["premises"]):]
                ),
                "no_state_premise": not premise_has_state,
                "literal_conclusion_terms": all(
                    _LITERAL_TERM.fullmatch(argument) is not None
                    for fact in sections["conclusions"]
                    for argument in fact["arguments"]
                ),
            }
            for check_name, passed in checks.items():
                if passed:
                    continue
                expected_by_check = {
                    "empty_actions": "no action facts",
                    "single_conclusion": "exactly one conclusion fact",
                    "setup_only_conclusion": "a single Setup_<Role> conclusion",
                    "no_state_premise": "no St_<Role>_<Step> fact in the premise",
                    "literal_conclusion_terms": "literal setup arguments without function applications",
                }
                diagnostics.append(
                    _diagnostic(
                        f"tamigloo.profile.setup_rule.{check_name}",
                        path=path,
                        span=rule_span,
                        actual={
                            "premises": [fact["raw"] for fact in sections["premises"]],
                            "actions": [fact["raw"] for fact in sections["actions"]],
                            "conclusions": [fact["raw"] for fact in sections["conclusions"]],
                        },
                        expected=expected_by_check[check_name],
                        backend_impact="the upstream compiler rejects the setup rule format",
                        message=f"setup rule {rule_name} violates {check_name}",
                    )
                )
            if all(checks.values()):
                kind = "setup"
                initialized_roles.update(role for role_info in conclusion_roles for _, role, _ in [role_info])
        elif premise_has_setup_or_state and conclusion_has_state:
            kind = "state"
            roles = sorted({role for _, role, _ in premise_roles + conclusion_roles})
            if len(roles) != 1:
                diagnostics.append(
                    _diagnostic(
                        "tamigloo.profile.state_rule.mixed_roles",
                        path=path,
                        span=rule_span,
                        actual=roles,
                        expected="one role across all setup/state facts in the rule",
                        backend_impact="the upstream compiler rejects state rules containing different roles",
                        message=f"state rule {rule_name} mixes roles",
                    )
                )
        elif not premise_has_state and not conclusion_has_state:
            kind = "environment"
        else:
            diagnostics.append(
                _diagnostic(
                    "tamigloo.profile.rule.invalid_shape",
                    path=path,
                    span=rule_span,
                    actual={
                        "premise_has_setup_or_state": premise_has_setup_or_state,
                        "premise_has_state": premise_has_state,
                        "conclusion_has_state": conclusion_has_state,
                        "conclusion_has_setup": conclusion_has_setup,
                    },
                    expected="a valid setup, state, or environment rule",
                    backend_impact="the upstream compiler raises a formatting error",
                    message=f"rule {rule_name} does not match an upstream rule category",
                )
            )
        rule_reports.append(
            {
                "name": rule_name,
                "kind": kind,
                "span": rule_span,
                "premise_facts": [fact["raw"] for fact in sections["premises"]],
                "action_facts": [fact["raw"] for fact in sections["actions"]],
                "conclusion_facts": [fact["raw"] for fact in sections["conclusions"]],
            }
        )

    if not setup_occurrences:
        diagnostics.append(
            _diagnostic(
                "tamigloo.profile.missing_setup_fact",
                path="model",
                span=None,
                actual=[],
                expected="at least one Setup_<Role>(...) fact in a parsed rule",
                backend_impact="the upstream compiler cannot initialize a role-local I/O specification",
                message="no recognized setup fact was found",
            )
        )
    if not state_occurrences:
        diagnostics.append(
            _diagnostic(
                "tamigloo.profile.missing_state_fact",
                path="model",
                span=None,
                actual=[],
                expected="at least one St_<Role>_<Step>(...) fact in a parsed rule",
                backend_impact="the upstream compiler cannot identify protocol state",
                message="no recognized state fact was found",
            )
        )
    missing_initialization = sorted(used_roles - initialized_roles)
    if missing_initialization:
        diagnostics.append(
            {
                **_diagnostic(
                    "tamigloo.profile.uninitialized_role",
                    path="model",
                    span=None,
                    actual=missing_initialization,
                    expected="every role used by Setup/St facts has a valid setup rule",
                    backend_impact="the upstream consistency pass rejects uninitialized roles",
                    message="one or more roles are not initialized by a valid setup rule",
                ),
                "current": missing_initialization,
            }
        )

    setup_roles = sorted({role for role, _ in setup_occurrences})
    state_facts = sorted({(role, step) for role, step, _ in state_occurrences})
    return {
        "schema_version": REFINEMENT_PROFILE_SCHEMA_VERSION,
        "profile_id": profile["profile_id"],
        "profile_sha256": profile["profile_sha256"],
        "assurance_level": profile["assurance_level"],
        "passed": not diagnostics,
        "setup_roles": setup_roles,
        "initialized_roles": sorted(initialized_roles),
        "state_facts": [{"role": role, "step": step} for role, step in state_facts],
        "rules": rule_reports,
        "diagnostics": diagnostics,
        "authoritative_backend_check_required": True,
        "scope": (
            "structural source preflight for enforced checks only; declared_not_yet_enforced "
            "profile dimensions and the pinned upstream compiler remain authoritative"
        ),
    }


__all__ = [
    "REFINEMENT_PROFILE_SCHEMA_VERSION",
    "TAMIGLOO_PROFILE_ID",
    "inspect_tamigloo_profile",
    "tamigloo_refinement_profile",
]
