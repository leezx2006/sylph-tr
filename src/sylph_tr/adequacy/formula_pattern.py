"""Candidate-independent structural patterns for typed Tamarin lemma formulas.

This is a requirement-predicate pattern language, not a protocol language.  It
matches the typed lemma AST already bound to exact raw source by the formal
bridge.  Patterns are partial mappings, exact-length lists, exact literals, or
one of three explicit metavariables: ``$any``, ``$bind``, and ``$ref``.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from typing import Any, Mapping


FORMULA_PATTERN_SCHEMA_VERSION = "sylph-tr.tamarin-formula-pattern/1.0"


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _hash(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _match(
    pattern: Any,
    actual: Any,
    *,
    path: str,
    bindings: dict[str, Any],
    mismatches: list[dict[str, Any]],
) -> None:
    if isinstance(pattern, Mapping) and "$any" in pattern:
        if pattern.get("$any") is not True or len(pattern) != 1:
            mismatches.append(
                {"path": path, "actual": actual, "expected": {"$any": True}}
            )
        return
    if isinstance(pattern, Mapping) and "$bind" in pattern:
        name = pattern.get("$bind")
        if not isinstance(name, str) or not name or set(pattern) - {"$bind", "$pattern"}:
            mismatches.append(
                {"path": path, "actual": pattern, "expected": "valid $bind metavariable"}
            )
            return
        if "$pattern" in pattern:
            _match(
                pattern["$pattern"], actual, path=path, bindings=bindings,
                mismatches=mismatches,
            )
        if name in bindings and bindings[name] != actual:
            mismatches.append(
                {"path": path, "actual": actual, "expected": {"$ref": name}}
            )
        else:
            bindings[name] = deepcopy(actual)
        return
    if isinstance(pattern, Mapping) and "$ref" in pattern:
        name = pattern.get("$ref")
        if not isinstance(name, str) or not name or len(pattern) != 1:
            mismatches.append(
                {"path": path, "actual": pattern, "expected": "valid $ref metavariable"}
            )
        elif name not in bindings:
            mismatches.append(
                {"path": path, "actual": actual, "expected": f"previous binding {name}"}
            )
        elif bindings[name] != actual:
            mismatches.append(
                {"path": path, "actual": actual, "expected": deepcopy(bindings[name])}
            )
        return
    if isinstance(pattern, Mapping):
        if not isinstance(actual, Mapping):
            mismatches.append({"path": path, "actual": actual, "expected": pattern})
            return
        for key, expected in pattern.items():
            if key not in actual:
                mismatches.append(
                    {"path": f"{path}.{key}", "actual": "<missing>", "expected": expected}
                )
            else:
                _match(
                    expected, actual[key], path=f"{path}.{key}",
                    bindings=bindings, mismatches=mismatches,
                )
        return
    if isinstance(pattern, list):
        if not isinstance(actual, list) or len(pattern) != len(actual):
            mismatches.append(
                {
                    "path": path,
                    "actual": {"type": type(actual).__name__, "length": len(actual) if isinstance(actual, list) else None},
                    "expected": {"type": "list", "length": len(pattern)},
                }
            )
            return
        for index, expected in enumerate(pattern):
            _match(
                expected, actual[index], path=f"{path}[{index}]",
                bindings=bindings, mismatches=mismatches,
            )
        return
    if pattern != actual:
        mismatches.append({"path": path, "actual": actual, "expected": pattern})


def match_formula_pattern(pattern: Mapping[str, Any], actual: Any) -> dict[str, Any]:
    """Return an auditable exact/partial structural match result."""

    bindings: dict[str, Any] = {}
    mismatches: list[dict[str, Any]] = []
    _match(pattern, actual, path="formula", bindings=bindings, mismatches=mismatches)
    report = {
        "schema_version": FORMULA_PATTERN_SCHEMA_VERSION,
        "passed": not mismatches,
        "pattern_sha256": _hash(pattern),
        "actual_formula_sha256": _hash(actual),
        "bindings": bindings,
        "mismatches": mismatches,
    }
    report["report_sha256"] = _hash(report)
    return report


__all__ = ["FORMULA_PATTERN_SCHEMA_VERSION", "match_formula_pattern"]
