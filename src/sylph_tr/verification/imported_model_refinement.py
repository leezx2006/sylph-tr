"""Lossless refinement checks for pinned, imported Tamarin models.

The regular Sylph-TR path elaborates a protocol sketch into a typed IR.  A
literature artifact starts at the other end: its authoritative executable
semantics is already a Tamarin theory.  This module gives those artifacts a
fail-closed IR by asking Tamarin to elaborate the source into its canonical
typed representation, splitting that representation into typed rule units,
and requiring the IR code generator to reproduce the canonical theory byte
for byte.

This establishes a deliberately narrow refinement theorem:

    render(import_ir(Tamarin(source))) == Tamarin(source)

It does *not* establish that the source theory is a faithful model of prose,
an RFC, or an implementation.  That remains literature/requirements evidence.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256, text_sha256


IMPORTED_IR_VERSION = "sylph-tr.imported-tamarin-ir/3.0"
REFINEMENT_REPORT_VERSION = "sylph-tr.imported-tamarin-refinement/3.0"
LOCAL_DERIVABILITY_VERSION = "sylph-tr.imported-local-derivability/1.0"

_RULE_START = re.compile(
    r"(?m)^rule(?:\s+\(modulo\s+E\))?\s+([^:\r\n]+):\s*\r?\n"
)
_TOP_LEVEL_AFTER_RULE = re.compile(
    r"(?m)^(?:rule(?:\s+\(modulo\s+E\))?|restriction|lemma|equivalence|"
    r"accountability|predicate|test|end)\b"
)
_TOP_LEVEL_AFTER_ALL_RULES = re.compile(
    r"(?m)^(?:lemma|equivalence|accountability|test|end)\b"
)
_IDENTIFIER = re.compile(
    r"(?<![A-Za-z0-9_'])[$~%]?[A-Za-z_][A-Za-z0-9_]*(?:\.[0-9]+)?"
)
_DECLARED_FUNCTION = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)/([0-9]+)\b")
_COMMENT = re.compile(r"//[^\r\n]*|/\*.*?\*/", re.DOTALL)
_QUOTED_PUBLIC_NAME = re.compile(r"'(?:[^'\\]|\\.)*'")


@dataclass(frozen=True, slots=True)
class RuleSections:
    premise: str
    actions: str
    conclusion: str


def _matching_square(text: str, start: int) -> int:
    depth = 0
    quote: str | None = None
    index = start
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
        elif char == "[":
            depth += 1
        elif char == "]":
            depth -= 1
            if depth == 0:
                return index
        index += 1
    raise ValueError("unterminated square-bracket section in canonical rule")


def split_rule_sections(rule_source: str) -> RuleSections:
    """Split a canonical Tamarin rule into premise/action/conclusion text."""

    colon = rule_source.find(":")
    premise_start = rule_source.find("[", colon + 1)
    if colon < 0 or premise_start < 0:
        raise ValueError("canonical rule is missing its premise")
    premise_end = _matching_square(rule_source, premise_start)
    cursor = premise_end + 1
    tail = rule_source[cursor:]
    action_marker = re.search(r"--\s*\[", tail)
    plain_marker = re.search(r"-->", tail)
    if action_marker is not None and (
        plain_marker is None or action_marker.start() < plain_marker.start()
    ):
        action_start = cursor + action_marker.end() - 1
        action_end = _matching_square(rule_source, action_start)
        conclusion_start = rule_source.find("[", action_end + 1)
        actions = rule_source[action_start + 1 : action_end]
    elif plain_marker is not None:
        conclusion_start = rule_source.find("[", cursor + plain_marker.end())
        actions = ""
    else:
        raise ValueError("canonical rule is missing a rewrite arrow")
    if conclusion_start < 0:
        raise ValueError("canonical rule is missing its conclusion")
    conclusion_end = _matching_square(rule_source, conclusion_start)
    return RuleSections(
        premise=rule_source[premise_start + 1 : premise_end],
        actions=actions,
        conclusion=rule_source[conclusion_start + 1 : conclusion_end],
    )


def _declared_nullary_names(canonical_source: str) -> set[str]:
    before_rules = canonical_source[: canonical_source.find("rule")]
    return {
        name
        for name, arity in _DECLARED_FUNCTION.findall(before_rules)
        if arity == "0"
    }


def _variables(text: str, *, nullary_names: set[str]) -> set[str]:
    without_comments = _COMMENT.sub(" ", text)
    # Tamarin public constants are single-quoted and may legally contain
    # hyphens (for example 'iae-require-interaction').  Tokenizing their
    # interior as variables creates false source/derivability obligations.
    without_comments = _QUOTED_PUBLIC_NAME.sub(" ", without_comments)
    variables: set[str] = set()
    for match in _IDENTIFIER.finditer(without_comments):
        token = match.group(0)
        rest = without_comments[match.end() :]
        if re.match(r"\s*\(", rest):
            continue
        bare = token.lstrip("$~%")
        if bare in nullary_names or bare in {
            "let", "in", "true", "false", "modulo", "E", "rule"
        }:
            continue
        variables.add(token)
    return variables


def _fact_names(text: str) -> list[str]:
    return sorted(
        set(re.findall(r"(?<![A-Za-z0-9_])!?([A-Z][A-Za-z0-9_]*)\s*\(", text))
    )


def _fresh_origins(premise: str) -> set[str]:
    origins: set[str] = set()
    for body in re.findall(r"\bFr\s*\(([^)]*)\)", premise):
        origins.update(re.findall(r"~[A-Za-z_][A-Za-z0-9_]*(?:\.[0-9]+)?", body))
    return origins


def _rule_analysis(
    *,
    rule_id: str,
    rule_name: str,
    occurrence: int,
    source: str,
    nullary_names: set[str],
) -> dict[str, Any]:
    sections = split_rule_sections(source)
    premise_variables = _variables(sections.premise, nullary_names=nullary_names)
    action_variables = _variables(sections.actions, nullary_names=nullary_names)
    conclusion_variables = _variables(sections.conclusion, nullary_names=nullary_names)
    used_variables = action_variables | conclusion_variables
    public_or_natural = {
        variable for variable in used_variables if variable.startswith(("$", "%"))
    }
    fresh = _fresh_origins(sections.premise)
    missing = sorted(used_variables - premise_variables - public_or_natural)
    origins = []
    for variable in sorted(premise_variables | used_variables):
        if variable in fresh:
            origin = "fresh_premise"
        elif variable.startswith("~") and variable in premise_variables:
            origin = "fresh_value_carried_by_premise"
        elif variable.startswith("$"):
            origin = "public_name"
        elif variable.startswith("%"):
            origin = "public_natural"
        else:
            origin = "rule_premise"
        origins.append({"variable": variable, "origin": origin})
    violations = [
        {
            "code": "imported_ir.unconstructible_output_variable",
            "rule_id": rule_id,
            "variable": variable,
        }
        for variable in missing
    ]
    return {
        "rule_id": rule_id,
        "name": rule_name,
        "name_occurrence": occurrence,
        "source": source,
        "source_sha256": text_sha256(source),
        "premise_facts": _fact_names(sections.premise),
        "action_facts": _fact_names(sections.actions),
        "conclusion_facts": _fact_names(sections.conclusion),
        "variable_origins": origins,
        "local_derivability_passed": not violations,
        "violations": violations,
    }


def build_imported_ir(
    canonical_source: str,
    *,
    family_id: str,
    variant: str,
    source_model_sha256: str,
    tamarin_version: str,
    semantic_contract: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a lossless typed IR from Tamarin's canonical typed source."""

    canonical = canonical_source.replace("\r\n", "\n").replace("\r", "\n")
    matches = list(_RULE_START.finditer(canonical))
    if not matches:
        raise ValueError("canonical Tamarin source contains no rules")
    nullary_names = _declared_nullary_names(canonical)
    rules: list[dict[str, Any]] = []
    occurrences: dict[str, int] = {}
    for index, match in enumerate(matches):
        if index + 1 < len(matches):
            # Tamarin expands each `_restrict` action into a generated
            # top-level restriction placed between this rule and the next.
            # It is part of the rule's executable semantics and therefore of
            # the lossless IR unit and prefix Seal.
            end = matches[index + 1].start()
        else:
            next_top = _TOP_LEVEL_AFTER_ALL_RULES.search(canonical, match.end())
            end = next_top.start() if next_top is not None else len(canonical)
        source = canonical[match.start() : end]
        name = match.group(1).strip()
        occurrences[name] = occurrences.get(name, 0) + 1
        rule_id = f"{index + 1:03d}:{name}:{occurrences[name]}"
        rules.append(
            _rule_analysis(
                rule_id=rule_id,
                rule_name=name,
                occurrence=occurrences[name],
                source=source,
                nullary_names=nullary_names,
            )
        )
    preamble = canonical[: matches[0].start()]
    last_rule = rules[-1]["source"]
    last_start = canonical.rfind(last_rule)
    tail = canonical[last_start + len(last_rule) :]
    violations = [item for rule in rules for item in rule["violations"]]
    body: dict[str, Any] = {
        "schema_version": IMPORTED_IR_VERSION,
        "family_id": family_id,
        "variant": variant,
        "source_model_sha256": source_model_sha256,
        "tamarin_version": tamarin_version,
        "canonical_typed_source_sha256": text_sha256(canonical),
        "segments": {"preamble": preamble, "rules": rules, "tail": tail},
        "semantic_contract": dict(semantic_contract or {}),
        "derivability": {
            "schema_version": LOCAL_DERIVABILITY_VERSION,
            "passed": not violations,
            "checked_rule_count": len(rules),
            "violations": violations,
            "claim_boundary": (
                "This conservative check proves only that action/conclusion variables "
                "are supplied by the same canonical rule premise (or are public/natural). "
                "It records direct Fr introductions but does not independently reconstruct "
                "transitive freshness provenance across facts. Tamarin remains authoritative."
            ),
        },
    }
    return {**body, "ir_sha256": canonical_sha256(body)}


def render_imported_ir(ir: Mapping[str, Any]) -> str:
    """Deterministically render the exact canonical typed Tamarin theory."""

    if ir.get("schema_version") != IMPORTED_IR_VERSION:
        raise ValueError("unsupported imported Tamarin IR schema")
    segments = ir.get("segments")
    if not isinstance(segments, Mapping):
        raise ValueError("imported Tamarin IR segments are missing")
    rules = segments.get("rules")
    if not isinstance(rules, Sequence) or isinstance(rules, (str, bytes)):
        raise ValueError("imported Tamarin IR rule sequence is missing")
    rendered = str(segments.get("preamble", ""))
    for rule in rules:
        if not isinstance(rule, Mapping) or not isinstance(rule.get("source"), str):
            raise ValueError("imported Tamarin IR contains an invalid rule unit")
        rendered += str(rule["source"])
    rendered += str(segments.get("tail", ""))
    return rendered


def build_refinement_report(
    ir: Mapping[str, Any],
    *,
    canonical_source: str,
    regenerated_source: str,
    source_static_check: Mapping[str, Any],
    regenerated_static_check: Mapping[str, Any],
    exporter_command: Sequence[str],
) -> dict[str, Any]:
    canonical = canonical_source.replace("\r\n", "\n").replace("\r", "\n")
    regenerated = regenerated_source.replace("\r\n", "\n").replace("\r", "\n")
    derivability = ir.get("derivability", {})
    exact = canonical == regenerated
    source_ok = (
        source_static_check.get("return_code") == 0
        and source_static_check.get("syntax_ok") is True
        and source_static_check.get("wellformed_ok") is True
        and source_static_check.get("status") == "passed"
    )
    regenerated_ok = (
        regenerated_static_check.get("return_code") == 0
        and regenerated_static_check.get("syntax_ok") is True
        and regenerated_static_check.get("wellformed_ok") is True
        and regenerated_static_check.get("status") == "passed"
    )
    body = {
        "schema_version": REFINEMENT_REPORT_VERSION,
        "passed": bool(exact and source_ok and regenerated_ok and derivability.get("passed") is True),
        "source_static_check_passed": source_ok,
        "regenerated_static_check_passed": regenerated_ok,
        "local_derivability_passed": derivability.get("passed") is True,
        "canonical_codegen_exact": exact,
        "canonical_typed_source_sha256": text_sha256(canonical),
        "regenerated_source_sha256": text_sha256(regenerated),
        "ir_sha256": ir.get("ir_sha256"),
        "rule_count": len(ir.get("segments", {}).get("rules", [])),
        "exporter_command": list(exporter_command),
        "theorem": "render(import_typed(Tamarin(source))) = Tamarin(source)",
        "claim_boundary": (
            "Exact equality is over Tamarin's canonical typed representation. It "
            "proves no literature-to-model or implementation-to-model refinement."
        ),
    }
    return {**body, "report_sha256": canonical_sha256(body)}


def sha256_bytes(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


__all__ = [
    "IMPORTED_IR_VERSION",
    "LOCAL_DERIVABILITY_VERSION",
    "REFINEMENT_REPORT_VERSION",
    "RuleSections",
    "build_imported_ir",
    "build_refinement_report",
    "render_imported_ir",
    "sha256_bytes",
    "split_rule_sections",
]
