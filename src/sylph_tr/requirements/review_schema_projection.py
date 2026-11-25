"""Read-only diagnostic facts from a schema-rejected proposal.

This is deliberately not a RequirementSemanticPlan: it contains no protocol,
version, audit text, or executable environment. Unknown or malformed operands
remain absent/None. Authorized fields are inspected independently; discarded
private fields never become replacement semantics. The original proposal and
all schema failures remain authoritative, and these facts cannot be elaborated.
"""
from dataclasses import dataclass
from copy import deepcopy
from typing import Any

from sylph_tr.domain.json_schema import validate_json_schema
from sylph_tr.domain.semantic_types import SemanticActionError


@dataclass(frozen=True)
class DiagnosticFacts:
    collections: dict[str, list[dict[str, Any]]]
    paths: dict[str, list[str]]
    unavailable_collections: frozenset[str]


def _alternatives(schema):
    yield schema
    for keyword in ('anyOf', 'oneOf'):
        for branch in schema.get(keyword, []):
            yield from _alternatives(branch)


def diagnostic_field_schemas(schema, row):
    """Select only an explicit discriminator's fields, or shared operands.

    A null/invalid discriminator is not permission to infer a branch from the
    other supplied fields. Shared fields remain independently inspectable.
    """
    branches = [branch['properties'] for branch in _alternatives(schema)
                if isinstance(branch.get('properties'), dict)]
    kind = row.get('kind')
    if len(branches) > 1 and isinstance(kind, str):
        selected = [fields for fields in branches if 'kind' in fields
                    and validate_json_schema(kind, fields['kind'])['passed']]
        if selected:
            branches = selected
    shared = [name for name in branches[0] if all(name in fields for fields in branches)] if branches else []
    return {name: [fields[name] for fields in branches] for name in shared}


def _known_field(value, definitions):
    """Project nested operands independently; never produce an executable row.

    A bad holder must not erase a known provisioning scope. Unknown/illegal
    members stay absent or None, while discriminator-dependent fields still
    require the existing closed-schema selection above.
    """
    branches = [branch for definition in definitions for branch in _alternatives(definition)]
    arrays = [branch for branch in branches if branch.get('type') == 'array' and 'items' in branch]
    if isinstance(value, list) and arrays:
        items = [branch['items'] for branch in arrays]
        return True, [known if available else None for available, known in
                      (_known_field(item, items) for item in value)]
    objects = [branch for branch in branches if isinstance(branch.get('properties'), dict)]
    if isinstance(value, dict) and objects:
        fields = diagnostic_field_schemas({'anyOf': objects}, value)
        known = {}
        for field, shapes in fields.items():
            if field in value:
                available, item = _known_field(value[field], shapes)
                if available:
                    known[field] = item
        if known:
            return True, known
    if any(validate_json_schema(value, definition)['passed'] for definition in definitions):
        return True, deepcopy(value)
    return False, None


def project_diagnostic_facts(raw_plan, schema, identities):
    """Inspect only fields allowed by the current host schema, without repair.

    Mixed arrays keep None holes so cardinality/uniqueness checks cannot mistake
    a filtered list for a complete one. Bad relation containers also make their
    declaration namespace incomplete; they cannot prove a reference is absent.
    """
    collections, paths, unavailable = {}, {}, set()
    plan = raw_plan if isinstance(raw_plan, dict) else {}
    properties, required = schema['properties'], schema.get('required', [])
    for group, identity in identities.items():
        collections[group], paths[group] = [], []
        raw_rows = plan.get(group)
        if group not in plan and group not in required:
            continue  # A genuinely optional absent collection declares nothing.
        if not isinstance(raw_rows, list):
            unavailable.add(group)
            continue
        for position, raw in enumerate(raw_rows):
            if not isinstance(raw, dict):
                unavailable.add(group)
                continue
            fields = diagnostic_field_schemas(properties[group]['items'], raw)
            known = {}
            for field, definitions in fields.items():
                if field not in raw:
                    continue
                available, value = _known_field(raw[field], definitions)
                if available:
                    known[field] = value
            identifier = known.get(identity)
            address = f'{group}/{identifier}' if isinstance(identifier, str) else f'{group}/@row-{position}'
            collections[group].append(known)
            paths[group].append(address)
    return DiagnosticFacts(collections, paths, frozenset(unavailable))


def diagnostic_reference_errors(facts, *, identities, outputs, value_fields, role_fields):
    """Check known references only when the relevant namespace is complete."""
    rows, errors = facts.collections, []
    roles = {r['role_id'] for r in rows['roles'] if isinstance(r.get('role_id'), str)}
    values = set()
    role_complete = 'roles' not in facts.unavailable_collections and all(isinstance(r.get('role_id'), str) for r in rows['roles'])
    declarations = {'base_values': ['value_id'], **outputs}
    value_complete = not (facts.unavailable_collections & declarations.keys())
    for group, fields in declarations.items():
        for row in rows[group]:
            for field in fields:
                value = row.get(field)
                if isinstance(value, str):
                    values.add(value)
                else:
                    value_complete = False
    message_ids = {row['message_id'] for row in rows['messages'] if isinstance(row.get('message_id'), str)}
    for group, identity in identities.items():
        seen = set()
        for position, row in enumerate(rows[group]):
            path = facts.paths[group][position]
            identifier = row.get(identity)
            if isinstance(identifier, str):
                if identifier in seen:
                    errors.append(SemanticActionError('review.duplicate_id', path, f'duplicate identifier {identifier}'))
                seen.add(identifier)
            for field, value in row.items():
                namespace = roles if field in role_fields else values if field in value_fields else None
                complete = role_complete if field in role_fields else value_complete
                if namespace is None:
                    continue
                for ref in value if isinstance(value, list) else [value]:
                    if not isinstance(ref, str) or ref in namespace or not complete:
                        continue
                    if field == 'message_ref' and ref in message_ids:
                        errors.append(SemanticActionError('review.reference_kind', path + '/' + field,
                            f'{ref} is a message step, not declared authenticated data'))
                    else:
                        errors.append(SemanticActionError('review.reference_unknown', path + '/' + field,
                            f'references undeclared {ref}'))
                    errors[-1].common_cause = dict(namespace='roles' if field in role_fields else 'values', reference=ref)
            if group == 'base_values' and row.get('value_id') in roles:
                errors.append(SemanticActionError('review.role_value_collision', path + '/value_id',
                    'use a distinct identity value ID, not a role ID as data'))
    return errors
