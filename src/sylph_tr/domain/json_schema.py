"""Small fail-closed JSON Schema subset used by generation gates.

The project intentionally keeps this validator local so structured-output
acceptance never depends on a provider claiming to have enforced a schema.
It implements the draft-2020-12 keywords emitted by Sylph-TR schemas.
"""

from __future__ import annotations

from copy import deepcopy
import math
import re
from typing import Any, Mapping, Sequence

from sylph_tr.constraints import make_verifier_constraint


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


def _resolve_ref(schema: Mapping[str, Any], root: Mapping[str, Any]) -> Mapping[str, Any] | bool:
    reference = schema.get("$ref")
    if not isinstance(reference, str):
        return schema
    if reference == '#':
        return root
    if not reference.startswith("#/"):
        raise ValueError(f"unsupported non-local JSON Schema reference: {reference}")
    current: Any = root
    for token in reference[2:].split("/"):
        key = token.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, Mapping) or key not in current:
            raise ValueError(f"unresolved JSON Schema reference: {reference}")
        current = current[key]
    if not isinstance(current, (Mapping, bool)):
        raise ValueError(f"JSON Schema reference is not an object: {reference}")
    return current


# This is an explicit subset, not a claim to implement the entire draft.
# Unrecognized assertion keywords, including format, fail closed even in a
# branch which the current instance would not select.
_KEYWORDS = frozenset({
    '$schema', '$id', '$defs', '$ref', '$comment', 'title', 'description',
    'default', 'examples', 'type', 'const', 'enum', 'allOf', 'oneOf', 'anyOf',
    'properties', 'required', 'additionalProperties', 'minProperties', 'maxProperties',
    'items', 'minItems', 'maxItems', 'uniqueItems', 'pattern', 'minLength', 'maxLength',
    'minimum', 'maximum', 'exclusiveMinimum', 'exclusiveMaximum', 'multipleOf',
    'x-sylph-tr-structured-output', 'x-sylph-tr-host-owned-contract',
    'x-sylph-tr-recommended-operation', 'x-sylph-tr-schema-sha256',
    'x-sylph-tr-constraints-sha256', 'x-sylph-tr-state-sha256',
})
_TYPES = frozenset({'object', 'array', 'string', 'integer', 'number', 'boolean', 'null'})


def _json_equal(left: Any, right: Any) -> bool:
    """JSON equality does not conflate booleans with 0/1, even in containers."""
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, Mapping) and isinstance(right, Mapping):
        return left.keys() == right.keys() and all(_json_equal(left[k], right[k]) for k in left)
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(_json_equal(a, b) for a, b in zip(left, right))
    return left == right


def _schema_violations(schema: Any) -> list[dict[str, Any]]:
    violations, seen = [], set()

    def fail(path, message, code='schema.invalid_schema'):
        violations.append(_constraint(code, path, message))

    def visit(current, path, depth=0):
        if isinstance(current, bool):
            return
        if not isinstance(current, Mapping) or depth > 128:
            fail(path, 'schema must be an object or boolean within the supported depth')
            return
        if id(current) in seen:
            return
        seen.add(id(current))
        for key in current:
            if key not in _KEYWORDS:
                fail(path + '.' + str(key), 'unsupported JSON Schema keyword', 'schema.unsupported_keyword')
        types = current.get('type')
        if types is not None and not (isinstance(types, str) and types in _TYPES
                or isinstance(types, list) and types and all(isinstance(t, str) and t in _TYPES for t in types)
                and len(set(types)) == len(types)):
            fail(path + '.type', 'invalid JSON type declaration')
        for key in ('minItems', 'maxItems', 'minLength', 'maxLength', 'minProperties', 'maxProperties'):
            if key in current and (type(current[key]) is not int or current[key] < 0):
                fail(path + '.' + key, 'bound must be a nonnegative integer')
        for key in ('minimum', 'maximum', 'exclusiveMinimum', 'exclusiveMaximum', 'multipleOf'):
            if key in current:
                n = current[key]
                if type(n) not in (int, float) or isinstance(n, float) and not math.isfinite(n) or key == 'multipleOf' and n <= 0:
                    fail(path + '.' + key, 'numeric bound must be finite; multipleOf must be positive')
        if 'uniqueItems' in current and type(current['uniqueItems']) is not bool:
            fail(path + '.uniqueItems', 'uniqueItems must be boolean')
        for key in ('pattern', '$ref', '$schema', '$id'):
            if key in current and not isinstance(current[key], str):
                fail(path + '.' + key, 'expected string')
        if isinstance(current.get('pattern'), str):
            try:
                re.compile(current['pattern'])
            except re.error:
                fail(path + '.pattern', 'invalid regular expression')
        if 'required' in current and not (isinstance(current['required'], list)
                and all(isinstance(n, str) for n in current['required']) and len(set(current['required'])) == len(current['required'])):
            fail(path + '.required', 'required must contain unique property names')
        if 'enum' in current and (not isinstance(current['enum'], list) or not current['enum']):
            fail(path + '.enum', 'enum must be a nonempty array')
        for key in ('properties', '$defs'):
            if key in current:
                if not isinstance(current[key], Mapping):
                    fail(path + '.' + key, 'expected schema map')
                else:
                    for name, child in current[key].items():
                        if not isinstance(name, str):
                            fail(path + '.' + key, 'schema names must be strings')
                        visit(child, path + '.' + key + '.' + str(name), depth + 1)
        for key in ('additionalProperties', 'items'):
            if key in current:
                visit(current[key], path + '.' + key, depth + 1)
        for key in ('allOf', 'oneOf', 'anyOf'):
            if key in current:
                if not isinstance(current[key], list) or not current[key]:
                    fail(path + '.' + key, 'expected nonempty schema array')
                else:
                    for i, child in enumerate(current[key]):
                        visit(child, f'{path}.{key}[{i}]', depth + 1)
        if isinstance(current.get('$ref'), str):
            try:
                resolved = _resolve_ref(current, schema)
                visit(resolved, path + '.$ref', depth + 1)
            except ValueError as exc:
                fail(path + '.$ref', str(exc))

    visit(schema, '$schema')
    return violations


def _instance_violations(instance: Any, target: str) -> list[dict[str, Any]]:
    """Reject Python-only values and cycles, including unconstrained subtrees."""
    violations = []
    active = set()

    def visit(value, path, depth=0):
        if depth > 256:
            violations.append(_constraint('schema.validation_depth', path, 'JSON input depth exceeded'))
            return
        if isinstance(value, float) and not math.isfinite(value):
            violations.append(_constraint('schema.non_finite', path, 'JSON numbers must be finite'))
        elif isinstance(value, (Mapping, list)):
            if id(value) in active:
                violations.append(_constraint('schema.invalid_json', path, 'cyclic input is not JSON'))
                return
            active.add(id(value))
            if isinstance(value, Mapping):
                for key, child in value.items():
                    if not isinstance(key, str):
                        violations.append(_constraint('schema.invalid_json', path, 'JSON object keys must be strings'))
                    visit(child, f'{path}.{key}', depth + 1)
            else:
                for index, child in enumerate(value):
                    visit(child, f'{path}[{index}]', depth + 1)
            active.remove(id(value))
        elif value is not None and not isinstance(value, (str, bool, int, float)):
            violations.append(_constraint('schema.invalid_json', path, 'input contains a non-JSON value'))

    visit(instance, target)
    return violations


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
    schema: Mapping[str, Any] | bool,
    *,
    target: str = "$",
) -> dict[str, Any]:
    """Validate an instance and return stable machine-readable constraints."""

    root = schema
    violations: list[dict[str, Any]] = _schema_violations(schema) + _instance_violations(instance, target)
    if violations:
        return {'schema_version': '1.0', 'passed': False, 'violations': violations}

    def visit(value: Any, current: Mapping[str, Any] | bool, path: str, depth: int = 0) -> None:
        if depth > 256:
            violations.append(_constraint('schema.validation_depth', path, 'validation depth exceeded'))
            return
        if isinstance(current, bool):
            if not current:
                violations.append(_constraint('schema.false', path, 'value rejected by boolean schema'))
            return
        if '$ref' in current:
            visit(value, _resolve_ref(current, root), path, depth + 1)
            # In draft 2020-12 a reference does not discard sibling constraints.
        if "allOf" in current:
            for branch in current["allOf"]:
                visit(value, branch, path, depth + 1)
        for keyword in ("oneOf", "anyOf"):
            branches = current.get(keyword)
            if not isinstance(branches, list):
                continue
            matches, branch_errors = 0, []
            for index, branch in enumerate(branches):
                before = len(violations)
                visit(value, branch, path, depth + 1)
                if len(violations) == before:
                    matches += 1
                else:
                    branch_errors.append(dict(index=index, violations=deepcopy(violations[before:])))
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
                violations[-1]['schema_branch_errors'] = branch_errors

        if "const" in current and not _json_equal(value, current["const"]):
            violations.append(
                _constraint(
                    "schema.const", path, "value differs from the required constant",
                    expected=current["const"], actual=value,
                )
            )
        enum = current.get("enum")
        if isinstance(enum, list) and not any(_json_equal(value, item) for item in enum):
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
            for key, code, comparator in (('minProperties', 'min_properties', lambda a, b: a < b),
                                          ('maxProperties', 'max_properties', lambda a, b: a > b)):
                if key in current and comparator(len(value), current[key]):
                    violations.append(_constraint('schema.' + code, path, 'object property count outside bound', expected=current[key], actual=len(value)))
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
                if name in properties:
                    visit(child, child_schema, child_path, depth + 1)
                elif additional is False:
                    violations.append(
                        _constraint(
                            "schema.additional_property", child_path,
                            "property is not allowed by the schema", actual=name,
                        )
                    )
                elif isinstance(additional, Mapping):
                    visit(child, additional, child_path, depth + 1)

        if isinstance(value, list):
            minimum = current.get("minItems")
            maximum = current.get("maxItems")
            if isinstance(minimum, int) and len(value) < minimum:
                violations.append(_constraint("schema.min_items", path, "array is too short", expected=minimum, actual=len(value)))
            if isinstance(maximum, int) and len(value) > maximum:
                violations.append(_constraint("schema.max_items", path, "array is too long", expected=maximum, actual=len(value)))
            if current.get("uniqueItems") is True:
                for index, item in enumerate(value):
                    if any(_json_equal(item, prior) for prior in value[:index]):
                        violations.append(_constraint("schema.unique_items", f"{path}[{index}]", "array items must be unique", actual=item))
            items = current.get("items")
            if isinstance(items, (Mapping, bool)):
                for index, child in enumerate(value):
                    visit(child, items, f"{path}[{index}]", depth + 1)

        if isinstance(value, str):
            pattern = current.get("pattern")
            if isinstance(pattern, str) and re.search(pattern, value) is None:
                violations.append(_constraint("schema.pattern", path, "string does not match the required pattern", expected=pattern, actual=value))
            minimum = current.get("minLength")
            if isinstance(minimum, int) and len(value) < minimum:
                violations.append(_constraint("schema.min_length", path, "string is too short", expected=minimum, actual=len(value)))
            maximum = current.get('maxLength')
            if maximum is not None and len(value) > maximum:
                violations.append(_constraint('schema.max_length', path, 'string is too long', expected=maximum, actual=len(value)))

        if isinstance(value, (int, float)) and not isinstance(value, bool):
            if isinstance(value, float) and not math.isfinite(value):
                violations.append(_constraint('schema.non_finite', path, 'JSON numbers must be finite'))
                return
            minimum = current.get("minimum")
            if isinstance(minimum, (int, float)) and value < minimum:
                violations.append(_constraint("schema.minimum", path, "number is below the minimum", expected=minimum, actual=value))
            for key, code, comparator in (
                ('maximum', 'maximum', lambda a, b: a > b),
                ('exclusiveMinimum', 'exclusive_minimum', lambda a, b: a <= b),
                ('exclusiveMaximum', 'exclusive_maximum', lambda a, b: a >= b),
            ):
                if key in current and comparator(value, current[key]):
                    violations.append(_constraint('schema.' + code, path, 'number is outside the bound', expected=current[key], actual=value))
            if 'multipleOf' in current:
                from fractions import Fraction
                if Fraction(str(value)) % Fraction(str(current['multipleOf'])) != 0:
                    violations.append(_constraint('schema.multiple_of', path, 'number is not a multiple', expected=current['multipleOf'], actual=value))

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
    if _schema_violations(schema):
        return {'value': candidate, 'history': history, 'validation': validate_json_schema(candidate, schema)}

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
        if isinstance(current, bool):
            return False
        current = _resolve_ref(current, root)
        if isinstance(current, bool):
            return False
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
