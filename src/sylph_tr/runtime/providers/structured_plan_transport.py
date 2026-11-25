"""Lossless JSON-shape transport for the code-owned semantic plan schemas.

Optional fields become mutually exclusive closed-object variants. Values are
never rewritten: absent, null and empty stay distinct. This is a deliberately
small schema compiler, not a protocol compiler or an acceptance authority.
"""
from __future__ import annotations

from copy import deepcopy
from itertools import combinations
from typing import Any, Mapping

from sylph_tr.domain.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256


TRANSPORT_VERSION = 'sylph-tr.structured-plan-transport/1.0'
POLICY_KEY = 'x-sylph-tr-structured-output'
PLAN_VERSIONS = frozenset({
    'sylph-tr.semantic-action-plan/1.0',
    'sylph-tr.semantic-action-plan-patch/1.0',
    'sylph-tr.requirement-semantic-plan/1.0',
    'sylph-tr.requirement-semantic-plan/2.0',
    'sylph-tr.requirement-semantic-plan/3.0',
})
PLAN_PREFIXES = tuple(version.rsplit('/', 1)[0] + '/' for version in sorted(PLAN_VERSIONS))
# Intentionally remains host-only, with explicit response revalidation. The
# current provider does not accept uniqueItems; this is not equivalence of the
# entire transport language when the host schema contains uniqueness checks.
HOST_RECHECK = frozenset({'uniqueItems'})
ANNOTATIONS = frozenset({'$schema', 'title', 'description', 'default', 'examples'})
KEYWORDS = frozenset({'type', 'enum', 'const', 'properties', 'required',
                     'additionalProperties', 'items', 'minItems', 'maxItems',
                     'minLength', 'pattern', 'minimum', 'anyOf', 'oneOf'})


def requires_structured_plan(schema: Mapping[str, Any]) -> bool:
    if POLICY_KEY in schema and schema[POLICY_KEY] != 'required':
        raise ValueError(f'$.{POLICY_KEY}: unsupported structured-output policy')
    version = schema.get('properties', {}).get('schema_version', {})
    versions = version.get('enum', [version.get('const')]) if isinstance(version, Mapping) else []
    for value in versions:
        if isinstance(value, str) and value.startswith(PLAN_PREFIXES) and value not in PLAN_VERSIONS:
            raise ValueError('$.properties.schema_version: unsupported structured plan version')
    return POLICY_KEY in schema or any(v in PLAN_VERSIONS for v in versions if isinstance(v, str))


def _types(schema):
    value = schema.get('type')
    types = {value} if isinstance(value, str) else set(value or [])
    if 'number' in types:
        types.add('integer')
    return types


def _values(schema):
    if 'const' in schema:
        return [schema['const']]
    return schema.get('enum')


def _disjoint(left, right):
    """Sufficient local proof of disjointness, never an overlap guess."""
    lt, rt = _types(left), _types(right)
    if lt and rt and lt.isdisjoint(rt):
        return True
    lv, rv = _values(left), _values(right)
    if isinstance(lv, list) and isinstance(rv, list) and not any(x == y for x in lv for y in rv):
        return True
    if lt == rt == {'object'}:
        for key in set(left.get('required', [])) & set(right.get('required', [])):
            if _disjoint(left['properties'][key], right['properties'][key]):
                return True
    return False


def compile_structured_plan_schema(schema: Mapping[str, Any]) -> dict[str, Any]:
    """Compile only the reviewed subset, rejecting unsupported schema paths."""
    definitions: dict[str, Any] = {}

    def reference(value):
        name = 's_' + canonical_sha256(value)
        definitions.setdefault(name, value)
        return {'$ref': '#/$defs/' + name}

    def compile_node(node, path):
        if not isinstance(node, Mapping):
            raise ValueError(f'{path}: only object schemas are supported')
        unsupported = sorted(k for k in node if k not in KEYWORDS | HOST_RECHECK | ANNOTATIONS
                             and not k.startswith('x-sylph-tr-'))
        if unsupported:
            raise ValueError(f'{path}.{unsupported[0]}: unsupported structured-output keyword')
        out = {k: deepcopy(v) for k, v in node.items()
               if k in KEYWORDS or k in {'title', 'description'}}
        union_keys = [k for k in ('anyOf', 'oneOf') if k in node]
        if len(union_keys) > 1:
            raise ValueError(f'{path}: mixed union keywords are unsupported')
        if union_keys:
            key = union_keys[0]
            branches = node[key]
            if not isinstance(branches, list) or not branches or any(not isinstance(b, Mapping) for b in branches):
                raise ValueError(f'{path}.{key}: nonempty schema branches required')
            if key == 'oneOf' and any(not _disjoint(a, b) for a, b in combinations(branches, 2)):
                raise ValueError(f'{path}.oneOf: branch disjointness cannot be established')
            out.pop(key)
            out['anyOf'] = [compile_node(branch, f'{path}.{key}[{i}]') for i, branch in enumerate(branches)]
        if 'const' in out:
            scalar = out.pop('const')
            scalar_type = ('null' if scalar is None else 'boolean' if isinstance(scalar, bool)
                           else 'integer' if isinstance(scalar, int) else 'number' if isinstance(scalar, float)
                           else 'string' if isinstance(scalar, str) else None)
            if scalar_type is None or ('enum' in out and scalar not in out['enum']):
                raise ValueError(f'{path}.const: unsupported or contradictory constant')
            out['enum'] = [scalar]
            out.setdefault('type', scalar_type)
        if 'type' in out and (not isinstance(out['type'], str)
                              or out['type'] not in {'object', 'array', 'string', 'integer', 'number', 'boolean', 'null'}):
            raise ValueError(f'{path}.type: use explicit disjoint branches for union types')
        if 'enum' in out and (not isinstance(out['enum'], list) or not out['enum']):
            raise ValueError(f'{path}.enum: nonempty enumeration required')
        if 'properties' in node or node.get('type') == 'object':
            if node.get('type') != 'object' or node.get('additionalProperties') is not False:
                raise ValueError(f'{path}.additionalProperties: a typed closed object is required')
            props = node.get('properties', {})
            required = node.get('required', [])
            if (not isinstance(props, Mapping) or not isinstance(required, list)
                    or any(not isinstance(k, str) or k not in props for k in required)
                    or len(set(required)) != len(required)):
                raise ValueError(f'{path}.required: invalid property set')
            converted = {k: compile_node(v, f'{path}.properties.{k}') for k, v in props.items()}
            optional = sorted(set(props) - set(required))
            if optional:
                if union_keys or 'enum' in node or 'const' in node:
                    raise ValueError(f'{path}: optional objects with sibling unions/constants are unsupported')
                # Every variant enforces presence via required and absence via
                # additionalProperties=false. Share property schemas across the
                # variants without changing field names or introducing sentinels.
                shared = {k: reference(v) for k, v in converted.items()}
                variants = []
                for count in range(len(optional) + 1):
                    for present in combinations(optional, count):
                        keys = set(required) | set(present)
                        selected = {k: v for k, v in shared.items() if k in keys}
                        variants.append({'type': 'object', 'additionalProperties': False,
                                         'properties': selected, 'required': list(selected)})
                return {**{k: out[k] for k in ('title', 'description') if k in out}, 'anyOf': variants}
            out['properties'] = converted
            out['required'] = list(props)
        if node.get('type') == 'array':
            if not isinstance(node.get('items'), Mapping):
                raise ValueError(f'{path}.items: array item schema required')
            out['items'] = compile_node(node['items'], f'{path}.items')
        if not any(k in out for k in ('type', 'anyOf')):
            raise ValueError(f'{path}: unconstrained schemas are unsupported')
        return out

    result = compile_node(schema, '$')
    wire = {'$schema': 'https://json-schema.org/draft/2020-12/schema',
            'type': 'object', 'additionalProperties': False,
            'properties': {'result': result}, 'required': ['result']}
    if definitions:
        wire['$defs'] = definitions
    return wire


class StructuredPlanResponseError(RuntimeError):
    def __init__(self, stage, violations):
        self.stage = stage
        self.violations = violations
        path = violations[0].get('target', '$') if violations else '$'
        super().__init__(f'structured response {stage} rejected at {path}')


def _validation_schema(node):
    """Keep union siblings conjunctive with the existing local validator.

    Its union visitor returns after checking branches; place common constraints
    into allOf, which it checks first. This does not change the schema language.
    Only visit schema positions, never enum/const/annotation data.
    """
    out = deepcopy(dict(node))
    for key in ('properties', '$defs'):
        if key in out:
            out[key] = {k: _validation_schema(v) for k, v in out[key].items()}
    if isinstance(out.get('items'), Mapping):
        out['items'] = _validation_schema(out['items'])
    for key in ('anyOf', 'oneOf', 'allOf'):
        if key in out:
            out[key] = [_validation_schema(v) for v in out[key]]
    union = next((k for k in ('anyOf', 'oneOf') if k in out), None)
    if union:
        common = {k: v for k, v in out.items() if k != union and k not in ANNOTATIONS
                  and not k.startswith('x-sylph-tr-')}
        if common:
            return {union: out[union], 'allOf': [common], **({'$defs': out['$defs']} if '$defs' in out else {})}
    return out


def validate_structured_plan_response(host, wire, envelope):
    """No repair or coercion: preserve candidate JSON and all host checks."""
    for stage, value, schema in [('transport', envelope, wire),
                                  ('host', envelope.get('result'), host)]:
        report = validate_json_schema(value, _validation_schema(schema))
        if not report['passed']:
            raise StructuredPlanResponseError(stage, report['violations'])
    if not isinstance(envelope['result'], Mapping):
        raise StructuredPlanResponseError('host', [])
    return dict(envelope['result'])
