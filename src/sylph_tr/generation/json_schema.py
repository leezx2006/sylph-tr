"""Small fail-closed JSON Schema subset used by generation gates.

The project intentionally keeps this validator local so structured-output
acceptance never depends on a provider claiming to have enforced a schema.
It implements the draft-2020-12 keywords emitted by Sylph-TR schemas.
"""

from __future__ import annotations

from copy import deepcopy
import re
from typing import Any, Mapping, Sequence

from sylph_tr.constraints import make_verifier_constraint


_SUPPORTED_SCHEMA_KEYWORDS = {
    '$defs', '$id', '$ref', '$schema', '$comment', 'title', 'description',
    'x-sylph-tr-structured-output', 'x-sylph-tr-constraints-sha256', 'x-sylph-tr-host-owned-contract',
    'x-sylph-tr-recommended-operation', 'x-sylph-tr-schema-sha256', 'x-sylph-tr-state-sha256',
    'type', 'const', 'enum', 'properties', 'required', 'additionalProperties',
    'items', 'minItems', 'maxItems', 'uniqueItems', 'pattern', 'minLength',
    'maxLength', 'minimum', 'maximum', 'allOf', 'anyOf', 'oneOf',
}


def _constraint(
    code: str,
    path: str,
    message: str,
    *,
    expected: Any = None,
    actual: Any = None,
    allowed_values: Sequence[Any] = (),
) -> dict[str, Any]:
    return make_verifier_constraint(
        code,
        message,
        source="local_json_schema_validator",
        target=path,
        expected=expected,
        actual=actual,
        allowed_values=allowed_values,
    )


def _resolve_ref(schema: Mapping[str, Any], root: Mapping[str, Any]) -> Mapping[str, Any]:
    reference = schema.get("$ref")
    if not isinstance(reference, str):
        return schema
    if not reference.startswith("#/"):
        raise ValueError(f"unsupported non-local JSON Schema reference: {reference}")
    current: Any = root
    for token in reference[2:].split("/"):
        key = token.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, Mapping) or key not in current:
            raise ValueError(f"unresolved JSON Schema reference: {reference}")
        current = current[key]
    if not isinstance(current, Mapping):
        raise ValueError(f"JSON Schema reference is not an object: {reference}")
    return current


def _type_matches(value: Any, expected: str) -> bool:
    return {
        "object": isinstance(value, Mapping),
        "array": isinstance(value, list),
        "string": isinstance(value, str),
        "integer": isinstance(value, int) and not isinstance(value, bool),
        "number": isinstance(value, (int, float)) and not isinstance(value, bool),
        "boolean": isinstance(value, bool),
        "null": value is None,
    }.get(expected, False)


def validate_json_schema(
    instance: Any,
    schema: Mapping[str, Any],
    *,
    target: str = "$",
    explain_any_of: bool = False,
) -> dict[str, Any]:
    """Validate an instance and return stable machine-readable constraints."""

    root = schema
    violations: list[dict[str, Any]] = []

    def visit(value: Any, current: Mapping[str, Any], path: str) -> None:
        current = _resolve_ref(current, root)
        unsupported = sorted(set(current) - _SUPPORTED_SCHEMA_KEYWORDS)
        if unsupported:
            raise ValueError(f"unsupported JSON Schema keyword: {unsupported[0]}")
        if "allOf" in current:
            for branch in current["allOf"]:
                if isinstance(branch, Mapping):
                    visit(value, branch, path)
        for keyword in ("oneOf", "anyOf"):
            branches = current.get(keyword)
            if not isinstance(branches, list):
                continue
            matches = 0
            branch_failures: list[list[dict[str, Any]]] = []
            for branch in branches:
                if not isinstance(branch, Mapping):
                    continue
                before = len(violations)
                visit(value, branch, path)
                if len(violations) == before:
                    matches += 1
                elif explain_any_of and keyword == "anyOf":
                    # Branch rows are append-only while validating. Retain the
                    # slice only when diagnostics are requested; recursively
                    # copying every failed branch can multiply large schemas.
                    branch_failures.append(violations[before:])
                del violations[before:]
            valid = matches == 1 if keyword == "oneOf" else matches >= 1
            if not valid:
                violations.append(
                    _constraint(
                        f"schema.{'one_of' if keyword == 'oneOf' else 'any_of'}", path,
                        f"value must satisfy {'exactly one' if keyword == 'oneOf' else 'at least one'} schema branch",
                        expected=1 if keyword == "oneOf" else ">=1",
                        actual=matches,
                    )
                )
                if explain_any_of and keyword == "anyOf" and branch_failures:
                    # The closest branch is diagnostic only. It does not make
                    # an invalid value satisfy that branch or authorize repair.
                    closest = min(
                        branch_failures,
                        key=lambda failures: (
                            any(item["constraint_id"] == "schema.type" for item in failures),
                            len(failures),
                        ),
                    )
                    for detail in closest:
                        candidate = deepcopy(detail)
                        candidate["facts"] = {**candidate.get("facts", {}),
                                              "closest_branch_diagnostic_only": True}
                        violations.append(candidate)
            return

        if "const" in current and value != current["const"]:
            violations.append(
                _constraint(
                    "schema.const", path, "value differs from the required constant",
                    expected=current["const"], actual=value,
                )
            )
        enum = current.get("enum")
        if isinstance(enum, list) and value not in enum:
            violations.append(
                _constraint(
                    "schema.enum", path, "value is outside the allowed enumeration",
                    actual=value, allowed_values=enum,
                )
            )

        expected_type = current.get("type")
        expected_types = (
            list(expected_type) if isinstance(expected_type, list)
            else [expected_type] if isinstance(expected_type, str)
            else []
        )
        if expected_types and not any(_type_matches(value, item) for item in expected_types):
            violations.append(
                _constraint(
                    "schema.type", path, "value has the wrong JSON type",
                    expected=expected_types, actual=type(value).__name__,
                )
            )
            return

        if isinstance(value, Mapping):
            properties = current.get("properties", {})
            properties = properties if isinstance(properties, Mapping) else {}
            required = current.get("required", [])
            if isinstance(required, list):
                for name in required:
                    if isinstance(name, str) and name not in value:
                        violations.append(
                            _constraint(
                                "schema.required", f"{path}.{name}",
                                "required property is missing", expected="present", actual="missing",
                            )
                        )
            additional = current.get("additionalProperties", True)
            for name, child in value.items():
                child_path = f"{path}.{name}"
                child_schema = properties.get(name)
                if isinstance(child_schema, Mapping):
                    visit(child, child_schema, child_path)
                elif additional is False:
                    violations.append(
                        _constraint(
                            "schema.additional_property", child_path,
                            "property is not allowed by the schema", actual=name,
                        )
                    )
                elif isinstance(additional, Mapping):
                    visit(child, additional, child_path)

        if isinstance(value, list):
            minimum = current.get("minItems")
            maximum = current.get("maxItems")
            if isinstance(minimum, int) and len(value) < minimum:
                violations.append(_constraint("schema.min_items", path, "array is too short", expected=minimum, actual=len(value)))
            if isinstance(maximum, int) and len(value) > maximum:
                violations.append(_constraint("schema.max_items", path, "array is too long", expected=maximum, actual=len(value)))
            if current.get("uniqueItems") is True:
                for index, item in enumerate(value):
                    if item in value[:index]:
                        violations.append(_constraint("schema.unique_items", f"{path}[{index}]", "array items must be unique", actual=item))
            items = current.get("items")
            if isinstance(items, Mapping):
                for index, child in enumerate(value):
                    visit(child, items, f"{path}[{index}]")

        if isinstance(value, str):
            pattern = current.get("pattern")
            if isinstance(pattern, str) and re.fullmatch(pattern, value) is None:
                violations.append(_constraint("schema.pattern", path, "string does not match the required pattern", expected=pattern, actual=value))
            minimum = current.get("minLength")
            if isinstance(minimum, int) and len(value) < minimum:
                violations.append(_constraint("schema.min_length", path, "string is too short", expected=minimum, actual=len(value)))
            maximum = current.get("maxLength")
            if isinstance(maximum, int) and len(value) > maximum:
                violations.append(_constraint("schema.max_length", path, "string is too long", expected=maximum, actual=len(value)))

        if isinstance(value, (int, float)) and not isinstance(value, bool):
            minimum = current.get("minimum")
            if isinstance(minimum, (int, float)) and value < minimum:
                violations.append(_constraint("schema.minimum", path, "number is below the minimum", expected=minimum, actual=value))
            maximum = current.get("maximum")
            if isinstance(maximum, (int, float)) and value > maximum:
                violations.append(_constraint("schema.maximum", path, "number exceeds the maximum", expected=maximum, actual=value))

    visit(instance, schema, target)
    return {
        "schema_version": "1.0",
        "passed": not violations,
        "violations": violations,
    }


def repair_json_structure(
    instance: Any,
    schema: Mapping[str, Any],
    *,
    max_passes: int = 2,
) -> dict[str, Any]:
    """Remove schema-forbidden fields without inventing semantic values."""

    candidate = deepcopy(instance)
    history: list[dict[str, Any]] = []
    root = schema

    def select_branch(value: Any, branches: Any) -> Mapping[str, Any] | None:
        if not isinstance(branches, list):
            return None
        definitions = root.get("$defs")
        reports = []
        for branch in branches:
            if not isinstance(branch, Mapping):
                continue
            evaluable = dict(branch)
            if isinstance(definitions, Mapping):
                evaluable["$defs"] = definitions
            reports.append((branch, validate_json_schema(value, evaluable)))
        passed = [branch for branch, report in reports if report["passed"]]
        if len(passed) == 1:
            return passed[0]
        ranked = sorted(reports, key=lambda row: len(row[1]["violations"]))
        if ranked and (len(ranked) == 1 or len(ranked[0][1]["violations"]) < len(ranked[1][1]["violations"])):
            return ranked[0][0]
        return None

    def visit(value: Any, current: Mapping[str, Any], path: str) -> bool:
        current = _resolve_ref(current, root)
        branch = select_branch(value, current.get("oneOf")) or select_branch(value, current.get("anyOf"))
        if branch is not None:
            current = _resolve_ref(branch, root)
        changed = False
        if isinstance(value, dict):
            properties = current.get("properties", {})
            properties = properties if isinstance(properties, Mapping) else {}
            if current.get("additionalProperties") is False:
                for name in sorted(set(value) - set(properties)):
                    value.pop(name)
                    history.append({"code": "schema.repair.remove_additional_property", "path": f"{path}.{name}"})
                    changed = True
            for name, child in list(value.items()):
                child_schema = properties.get(name)
                if isinstance(child_schema, Mapping):
                    changed = visit(child, child_schema, f"{path}.{name}") or changed
        elif isinstance(value, list):
            items = current.get("items")
            if isinstance(items, Mapping):
                for index, child in enumerate(value):
                    changed = visit(child, items, f"{path}[{index}]") or changed
        return changed

    for _ in range(max(0, min(int(max_passes), 3))):
        if not visit(candidate, schema, "$"):
            break
    report = validate_json_schema(candidate, schema)
    return {"value": candidate, "history": history, "validation": report}
