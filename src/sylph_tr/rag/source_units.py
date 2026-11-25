"""Conservative source-unit boundaries over distributed text, not a Tamarin parser.

Reuse the catalog's delimiter and rule-interface observations. These checks
never establish compilation, key ownership, mechanism applicability or proof.
"""
import re

from sylph_tr.hashing import text_sha256
from .model_catalog import MODEL_TOP_LEVEL, _balanced_delimiters, _rule_segments, _fact_calls
from .paper_aligned import _section_kind

VERSION = "sylph-tr.source-unit-surface/1.0"


def _code_mask(text):
    """Mask comments and literals while preserving source character positions."""
    result, position, mode = list(text), 0, None
    while position < len(text):
        char = text[position]
        pair = text[position:position + 2]
        if mode is None:
            if pair in {"//", "/*"}:
                mode = pair
                result[position:position + 2] = "  "
                position += 2
                continue
            if char in "\"'":
                mode = char
                result[position] = " "
        elif mode == "//" and char in "\r\n":
            mode = None
        elif mode == "/*" and pair == "*/":
            result[position:position + 2] = "  "
            mode = None
            position += 2
            continue
        elif mode in {"\"", "'"} and char == "\\":
            result[position:position + 2] = " " * len(pair)
            position += len(pair)
            continue
        elif mode in {"\"", "'"} and char == mode:
            result[position] = " "
            mode = None
        elif char not in "\r\n":
            result[position] = " "
        position += 1
    return "".join(result), None if mode == "//" else mode


def structural_units(text):
    """Return exact, declaration-bounded slices, accepting indented declarations."""
    masked, _ = _code_mask(text)
    matches = sorted([*MODEL_TOP_LEVEL.finditer(masked),
                      *re.finditer(r"(?m)^[ \t]*(?P<kind>end)\b", masked)], key=lambda m: m.start())
    units = []
    for index, match in enumerate(matches):
        kind = _section_kind(match.group("kind"))
        if kind == "end":
            continue
        start = match.start("kind")
        end = matches[index + 1].start() if index + 1 < len(matches) else len(text)
        end = start + len(text[start:end].rstrip())
        fragment = text[start:end]
        check = surface_check(fragment, kind=kind, single_declaration=True)
        units.append({"kind": kind, "start_char": start, "end_char": end,
                      "position_base": "distributed_parent_chunk_text",
                      "text": fragment, "text_sha256": text_sha256(fragment), "surface_check": check})
    return units


def surface_check(text, *, kind, single_declaration=False):
    masked, unfinished = _code_mask(text)
    declarations = list(MODEL_TOP_LEVEL.finditer(masked))
    balanced, issue = _balanced_delimiters(text)
    failures = []
    if unfinished:
        failures.append("unterminated_comment_or_literal")
    if not balanced:
        failures.append(issue)
    accepted = {"signature": {"builtins", "functions"}, "rule": {"rule", "diffrule"},
                "lemma": {"lemma", "accountability lemma"}, "equational_theory": {"equations"},
                "macro": {"macros"}, "header": {"theory"}, "complete_model": {"theory"}}.get(kind, {kind})
    if not declarations or declarations[0].group("kind").lower() not in accepted:
        failures.append("declared_kind_not_at_unit_start")
    if declarations and masked[:declarations[0].start()].strip():
        failures.append("prefix_is_not_a_declaration_boundary")
    if len(declarations) != 1 and (single_declaration or kind != "complete_model"):
        failures.append("multiple_or_missing_declarations")
    summary = None
    if kind == "rule":
        body = text.split(":", 1)[-1]
        segments = _rule_segments(body)
        if segments is None or not masked.rstrip().endswith("]"):
            failures.append("incomplete_rule_interface")
        else:
            summary = {"premises": segments[0].strip(), "events": segments[1].strip(),
                       "conclusions": segments[2].strip(),
                       "fact_arities": [dict(name=name, arity=arity) for name, arity in _fact_calls(body)],
                       "key_ownership_and_target_binding": "unknown; requires explicit target contract"}
    if kind in {"signature", "equational_theory"} and masked.rstrip().endswith((",", ":", "=")):
        failures.append("unfinished_declaration_list")
    return {"schema_version": VERSION, "status": "bounded_surface_pass" if not failures else "fragment_or_mixed_units",
            "issues": failures, "mechanism_summary": summary, "complete_protocol_compiled": False,
            "proof_authority": "none", "scope": "declaration boundaries, delimiters and catalog rule interface only"}
