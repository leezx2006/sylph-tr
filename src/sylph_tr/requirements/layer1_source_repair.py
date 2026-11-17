"""Bounded, source-bound repairs for untrusted six-module extraction proposals.

This module authorizes *where* a model may edit. It does not decide whether an
interpretation follows from prose; that remains a separate source review.
"""
from copy import deepcopy
import re

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_checks import check_structure, structure_checker_sha256
from sylph_tr.requirements.layer1_extraction import (
    anchored_extraction_schema, source_catalog, MAX_SECTION_CITATIONS_V23,
)
from sylph_tr.requirements.layer1_schema import (
    ARRAY_FIELDS, FIELDS, MODULE_BUCKETS_11, REFERENCE_KINDS, cell_schema, id_schema,
)
from sylph_tr.requirements.source_agreement import (
    VERSION_2, VERSION_3, build_source_agreement_request, validate_source_agreement_response,
    source_agreement_revision,
)
from sylph_tr.requirements.source_review import validate_review
from sylph_tr.requirements.layer1_dependencies import build_dependency_graph, patch_impact
from sylph_tr.requirements.object_registry import object_proposal_schema

PATCH_VERSION = "sylph-tr.layer1-repair-patch/1.2"
PREVIOUS_CURRENT_PATCH_VERSION = "sylph-tr.layer1-repair-patch/1.1"
PREVIOUS_PATCH_VERSION = "sylph-tr.layer1-repair-patch/1.0"
SUPPORTED_PATCH_VERSIONS = (PATCH_VERSION, PREVIOUS_CURRENT_PATCH_VERSION, PREVIOUS_PATCH_VERSION)
CONTEXT_VERSION = "sylph-tr.layer1-repair-context/1.0"
RECEIPT_VERSION = "sylph-tr.layer1-repair-receipt/1.0"
CHECKER_REVISION = 'review-registry-10'
_CELL_PATH = re.compile(r"^/structure/modules/([^/]+)/([^/]+)/(\d+)/fields/([^/]+)$")
_ENTITY_PATH = re.compile(r'^/structure/(objects|relations|logic_groups|statements)/(\d+)/(kind|name|aliases|scope|from_id|to_id|operator|alternatives|statement_ids|status|note|fact_ids)$')
_SECTION_WIRE_PATH = re.compile(r'^\$\.sections\.([^.\[]+)\.citation_ids(?:\[\d+\])?$')
_SECTION_PATH = re.compile(r'^/sections/([^/]+)/citation_ids$')
_SECTION_QUESTION_WIRE_PATH = re.compile(r'^\$\.sections\.([^.\[]+)\.question$')
_SECTION_QUESTION_PATH = re.compile(r'^/sections/([^/]+)/question$')
_WIRE_FIELD_PATH = re.compile(r"^\$\.structure\.modules\.([^.]+)\.([^.\[]+)\[(\d+)\]\.fields\.([^.\[]+)(?:[.\[].*)?$")
_WIRE_STATEMENT_STATUS_PATH = re.compile(r'^\$\.structure\.statements\[(\d+)\]\.status$')


def _statement_status_target(proposal, wire_path):
    """Locate a statement-status leaf without assuming its parent is valid."""
    match = _WIRE_STATEMENT_STATUS_PATH.fullmatch(str(wire_path))
    if match is None or not isinstance(proposal, dict):
        return None
    structure = proposal.get('structure')
    statements = structure.get('statements') if isinstance(structure, dict) else None
    index = int(match.group(1))
    if not isinstance(statements, list) or index >= len(statements):
        return None
    statement = statements[index]
    return (index, statement) if isinstance(statement, dict) else None


def _candidate_source_ids(proposal, path):
    """Find the source owned by a compiler-targeted candidate field."""
    if not isinstance(proposal, dict) or not isinstance(path, str) or not path.startswith('/'):
        return []
    node = proposal
    source_ids = []
    for part in path.strip('/').split('/'):
        if isinstance(node, dict):
            source = node.get('source')
            if isinstance(source, dict) and isinstance(source.get('citation_ids'), list):
                source_ids = list(source['citation_ids'])
            elif isinstance(node.get('citation_ids'), list):
                source_ids = list(node['citation_ids'])
            node = node.get(part)
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            break
    return source_ids


class RepairPatchError(ValueError):
    def __init__(self, message, *, edit_index, path, value, current_value, descriptor, constraints, objects):
        super().__init__(message)
        self.diagnostic = {'code': message.split(':', 1)[0], 'edit_index': edit_index,
            'path': path, 'actual': deepcopy(value), 'attempted_value': deepcopy(value),
            'current_value': deepcopy(current_value), 'expected_kind': descriptor,
            'constraints': deepcopy(constraints), 'related_objects': [
                {'id': o['id'], 'kind': o['kind'], 'name': o.get('name')}
                for o in objects if o['kind'] in REFERENCE_KINDS.get(descriptor, ())]}


class RepairPatchBoundaryError(ValueError):
    """A rejected edit with a conservative, versioned machine target."""

    def __init__(self, message, diagnostic):
        super().__init__(message)
        self.diagnostic = diagnostic


def _candidate_value_at_path(candidate, path):
    if not isinstance(path, str) or not path.startswith('/'):
        return None
    node = candidate
    for part in path.strip('/').split('/'):
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return None
    return deepcopy(node)


class RepairPatchShapeError(ValueError):
    """A JSON patch contains a malformed field before edit authorization."""

    def __init__(self, *, path, edit_index, attempted_value, expected_kind,
                 constraint):
        super().__init__('layer1.repair.patch_schema: malformed patch field at ' + path)
        self.diagnostic = {
            'schema_version': 'sylph-tr.layer1-repair-patch-shape-diagnostic/1.0',
            'code': 'layer1.repair.patch_schema', 'edit_index': edit_index,
            'path': path, 'current_value': None,
            'attempted_value': deepcopy(attempted_value),
            'expected_kind': expected_kind, 'related_objects': [],
            'constraints': [deepcopy(constraint)],
        }


class RepairPatchBindingError(ValueError):
    """A top-level patch failure bound to the current source and edit scope."""

    def __init__(self, *, path, current_value, attempted_value, expected_kind,
                 constraint_code, context):
        super().__init__('layer1.repair.binding: invalid or stale patch')
        self.diagnostic = {
            'schema_version': 'sylph-tr.layer1-repair-patch-binding-diagnostic/1.0',
            'code': 'layer1.repair.binding', 'edit_index': None,
            'path': path, 'current_value': deepcopy(current_value),
            'attempted_value': deepcopy(attempted_value),
            'expected_kind': expected_kind, 'related_objects': [],
            'constraints': [{'code': constraint_code, 'path': path,
                             'expected': expected_kind}],
            'source_sha256': context['source_sha256'],
            'parent_candidate_sha256': context['parent_candidate_sha256'],
            'context_sha256': context['context_sha256'],
            'allowed_scope_sha256': context['allowed_scope_sha256'],
        }


def _wire_pointer(target):
    """Map a local schema location to a candidate-independent patch pointer."""
    if not isinstance(target, str) or not target.startswith('$'):
        return '$'
    suffix = re.sub(r'\[(\d+)\]', r'/\1', target[1:]).replace('.', '/')
    return suffix or '$'


def _value_at_wire_target(value, target):
    for name, index in re.findall(r'\.([^\.\[]+)|\[(\d+)\]', target):
        key = int(index) if index else name
        if ((isinstance(value, dict) and key in value)
                or (isinstance(value, list) and isinstance(key, int)
                    and 0 <= key < len(value))):
            value = value[key]
        else:
            return None
    return value


def _validate_patch_edit_shapes(patch):
    decision = patch['decision']
    if not isinstance(decision, str):
        raise RepairPatchShapeError(path='/decision', edit_index=None,
            attempted_value=decision, expected_kind='patch decision string',
            constraint={'code': 'schema.type', 'path': '/decision', 'expected': 'string'})
    branches = repair_patch_schema(version=patch['schema_version'])['properties'][
        'edits']['items']['anyOf']
    for index, edit in enumerate(patch['edits']):
        if not isinstance(edit, dict):
            raise RepairPatchShapeError(path=f'/edits/{index}', edit_index=index,
                attempted_value=edit, expected_kind='patch edit object',
                constraint={'code': 'schema.type', 'path': f'/edits/{index}',
                            'expected': 'object'})
        operation = edit.get('op')
        if not isinstance(operation, str):
            raise RepairPatchShapeError(path=f'/edits/{index}/op', edit_index=index,
                attempted_value=operation, expected_kind='patch operation string',
                constraint={'code': 'schema.type', 'path': f'/edits/{index}/op',
                            'expected': 'string'})
        branch = next((row for row in branches
                       if row['properties']['op'].get('const') == operation), None)
        if branch is None:
            continue  # Preserve the existing unsupported-operation error.
        validation = validate_json_schema(edit, branch)
        if validation['passed']:
            continue
        # This preflight guards Python operations on malformed JSON shapes.
        # Preserve the existing scope/type decisions for well-shaped values
        # such as a string object kind that is not the permitted kind.
        shape_violations = [row for row in validation['violations']
                            if row.get('code') in {'schema.type', 'schema.required'}]
        if not shape_violations:
            continue
        violation = shape_violations[0]
        local_target = violation.get('path', '$')
        path = f'/edits/{index}' + (_wire_pointer(local_target)
                                     if _wire_pointer(local_target) != '$' else '')
        raise RepairPatchShapeError(path=path, edit_index=index,
            attempted_value=_value_at_wire_target(edit, local_target),
            expected_kind=str(violation.get('expected') or 'well-formed patch field'),
            constraint={**violation, 'path': path})


class RepairOutcomeError(ValueError):
    """A validly shaped patch did not produce an acceptable candidate."""

    def __init__(self, message, *, stage, parent, candidate, patch, before, after,
                 compiler_error=None):
        super().__init__(message)
        before_paths = {row['path'] for row in before['deterministic_diagnostics']}
        after_paths = {row['path'] for row in after['deterministic_diagnostics']}
        edits = patch.get('edits', []) if isinstance(patch, dict) else []
        sole_edit = edits[0] if len(edits) == 1 and isinstance(edits[0], dict) else None
        path = sole_edit.get('path') if sole_edit is not None else None
        current_value = expected_kind = None
        if sole_edit is not None and sole_edit.get('op') == 'replace_cell':
            try:
                fact, field, expected_kind = _cell_target(parent, path)
                current_value = deepcopy(fact['fields'].get(field))
            except (ValueError, KeyError, TypeError):
                pass
        matching = next((row for row in after['deterministic_diagnostics']
                         if row['path'] == path), None)
        if matching is None:
            matching = next((row for row in before['diagnostics']
                             if row['path'] == path), None)
        self.diagnostic = {
            'schema_version': 'sylph-tr.layer1-repair-outcome-diagnostic/1.0',
            'code': message.split(':', 1)[0], 'stage': stage,
            'edit_index': 0 if sole_edit is not None else None,
            'path': path, 'current_value': current_value,
            'attempted_value': deepcopy(sole_edit.get('value')) if sole_edit else None,
            'expected_kind': expected_kind or (matching or {}).get('expected_kind'),
            'related_objects': deepcopy((matching or {}).get('related_objects', [])),
            'constraints': ([{'code': 'repair.no_change', 'path': path}]
                if stage == 'no_change' else
                [{'code': row['code'], 'path': row['path']}
                 for row in after['deterministic_diagnostics']]),
            'parent_candidate_sha256': canonical_sha256(parent),
            'patch_sha256': canonical_sha256(patch),
            'proposed_candidate_sha256': canonical_sha256(candidate),
            'candidate_changed': canonical_sha256(candidate) != canonical_sha256(parent),
            'remaining_paths': sorted(after_paths),
            'introduced_paths': sorted(after_paths - before_paths),
            'remaining_diagnostics': deepcopy(after['deterministic_diagnostics']),
            'schema_passed': after['schema_passed'],
            'nonlocal_error_paths': deepcopy(after['nonlocal_error_paths']),
        }
        if stage == 'source_validation':
            detail = getattr(compiler_error, 'diagnostic', None)
            detail = detail if isinstance(detail, dict) else {}
            compiler_path = detail.get('path')
            if not isinstance(compiler_path, str) or not compiler_path.startswith('/'):
                compiler_path = '$'
            elif compiler_path.startswith(('/modules/', '/objects/', '/relations/',
                                           '/logic_groups/', '/statements/')):
                compiler_path = '/structure' + compiler_path
            compiler_code = detail.get('code')
            if not isinstance(compiler_code, str) or not compiler_code:
                compiler_code = 'source.compilation_failed'
            # A late compiler failure may be unrelated to any patch edit.
            # Report the compiler finding without blaming a particular edit.
            self.diagnostic.update({
                'schema_version': 'sylph-tr.layer1-repair-outcome-diagnostic/1.1',
                'edit_index': None, 'path': compiler_path,
                'current_value': deepcopy(detail.get('actual')),
                'attempted_value': None,
                'expected_kind': detail.get('expected_kind') or
                    'source-bound candidate accepted by the compiler',
                'related_objects': deepcopy(detail.get('related_objects', [])),
                'source_segment_ids': _candidate_source_ids(candidate, compiler_path),
                'source_positions': deepcopy(detail.get('source_positions', [])),
                'document_id': detail.get('document_id'),
                'constraints': [{'code': compiler_code, 'path': compiler_path,
                                 'message': str(compiler_error)}],
            })


def repair_patch_schema(*, version=PATCH_VERSION):
    """Wire guidance only; apply_repair_patch enforces the bound edit contract."""
    if version not in SUPPORTED_PATCH_VERSIONS:
        raise ValueError('layer1.repair.schema: unsupported patch version')
    def edit(properties):
        return {"type": "object", "additionalProperties": False,
                "required": list(properties), "properties": properties}

    citation_ids = {"type": "array", "minItems": 1, "items": {"type": "string"}}
    reason = {"type": "string", "minLength": 1}
    cell = {"type": "object", "additionalProperties": False,
            "required": ["status", "value", "question"],
            "properties": {"status": {"type": "string"}, "value": {},
                           "question": {"type": "string"}}}
    obj = {"type": "object", "additionalProperties": False,
           "required": ["id", "kind", "name", "aliases", "scope", "source"],
           "properties": {"id": {"type": "string"}, "kind": {"const": "message"},
                          "name": {"type": "string"},
                          "aliases": {"type": "array", "items": {"type": "string"}},
                          "scope": cell, "source": {"type": "object"}}}
    edits = [
        edit({"op": {"const": "replace_cell"}, "path": {"type": "string"},
              "value": cell, "source_segment_ids": citation_ids, "reason": reason}),
        edit({"op": {"const": "remove_fact"}, "fact_id": {"type": "string"},
              "affected_relation_ids": {"type": "array", "items": {"type": "string"}},
              "source_segment_ids": citation_ids, "reason": reason}),
        edit({"op": {"const": "add_object"}, "for_fact_id": {"type": "string"},
              "object": obj, "source_segment_ids": citation_ids, "reason": reason}),
        edit({"op": {"const": "move_fact"}, "fact_id": {"type": "string"},
              "to_module": {"type": "string"}, "to_bucket": {"type": "string"},
              "affected_reference_ids": {"type": "array", "items": {"type": "string"}},
              "source_segment_ids": citation_ids, "reason": reason}),
    ]
    registered = deepcopy(obj)
    registered['properties']['kind'] = {'enum':['role','key','data','message','session','state']}
    edits.append(edit({'op':{'const':'add_registered_object'}, 'path':{'type':'string'},
        'object':registered, 'affected_reference_paths':{'type':'array','minItems':1,'items':{'type':'string'}},
        'source_segment_ids':citation_ids, 'reason':reason}))
    edits.append(edit({'op': {'const': 'replace_entity_field'}, 'path': {'type': 'string'},
        'value': {}, 'affected_reference_ids': {'type': 'array', 'items': {'type': 'string'}},
        'source_segment_ids': citation_ids, 'reason': reason}))
    edits.append(edit({'op': {'const': 'replace_section_citations'}, 'path': {'type': 'string'},
        'value': {'type': 'array', 'items': {'type': 'string'}, 'maxItems': MAX_SECTION_CITATIONS_V23},
        'source_segment_ids': citation_ids, 'reason': reason}))
    if version in (PATCH_VERSION, PREVIOUS_CURRENT_PATCH_VERSION):
        edits.append(edit({'op': {'const': 'replace_section_question'}, 'path': {'type': 'string'},
            'value': {'type': 'string', 'maxLength': 3000},
            'source_segment_ids': citation_ids, 'reason': reason}))
        edits.append(edit({'op': {'const': 'replace_section_text'}, 'path': {'type': 'string'},
            'value': {'type': 'string', 'minLength': 1, 'maxLength': 3000},
            'source_segment_ids': citation_ids, 'reason': reason}))
    return {"type": "object", "additionalProperties": False,
            "required": ["schema_version", "context_sha256", "decision", "edits", "reason"],
            "properties": {
                "schema_version": {"const": version},
                "context_sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                "decision": {"enum": ["patch", "information_needed", "unsupported"]},
                "edits": {"type": "array", "maxItems": 32 if version == PATCH_VERSION else 8,
                          "items": {"anyOf": edits}},
                "reason": {"type": "string", "minLength": 1}}}


def _facts(proposal):
    for module, buckets in proposal["structure"]["modules"].items():
        for bucket, rows in buckets.items():
            for index, row in enumerate(rows):
                yield f"/structure/modules/{module}/{bucket}/{index}", row


def _cell_target(proposal, path):
    match = _CELL_PATH.fullmatch(path)
    if match is None:
        raise ValueError("layer1.repair.scope: invalid cell path")
    module, bucket, index, field = match.groups()
    try:
        fact = proposal["structure"]["modules"][module][bucket][int(index)]
        descriptor = FIELDS[fact["kind"]][field]
        if not isinstance(fact['fields'], dict):
            raise TypeError('fields must be an object')
    except (KeyError, IndexError, TypeError) as exc:
        raise ValueError("layer1.repair.scope: cell no longer exists") from exc
    return fact, field, descriptor


def _section_citation_diagnostics(proposal, source_text):
    sections = proposal.get('sections') if isinstance(proposal, dict) else None
    if not isinstance(sections, dict):
        return []
    catalog = source_catalog(source_text, granularity='sentence')['segments']
    valid = {row['id'] for row in catalog}
    result = []
    for name, row in sections.items():
        if not isinstance(row, dict) or not isinstance(row.get('citation_ids'), list):
            continue
        ids = row['citation_ids']
        if not all(isinstance(i, str) for i in ids):
            continue
        path = f'/sections/{name}/citation_ids'
        unknown = sorted(set(ids) - valid)
        distinct = set(ids)
        issues = []
        if unknown:
            issues.append(('section.citation_unknown', unknown, True))
        if len(distinct) != len(ids):
            issues.append(('section.citation_duplicate', len(ids) - len(distinct), True))
        if len(distinct & valid) > MAX_SECTION_CITATIONS_V23:
            issues.append(('section.citation_capacity', len(distinct & valid), False))
        for code, actual, repairable in issues:
            result.append({'code': code, 'path': path, 'fact_id': None,
                'actual': actual, 'expected_kind': f'up to {MAX_SECTION_CITATIONS_V23} distinct valid source IDs',
                'source_segment_ids': sorted(distinct & valid), 'repairable': repairable})
    return result


def _source_compilation_diagnostics(proposal, source_text):
    """Expose source-bound compiler errors before a structural repair call."""
    from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction

    catalog = source_catalog(source_text, granularity='sentence')['segments']
    segments = {row['id']: row['text'] for row in catalog}
    issues = []
    for group_index, group in enumerate(proposal['structure'].get('logic_groups', [])):
        ids = group['source']['citation_ids']
        if any(identity not in segments for identity in ids):
            continue
        cited = re.sub(r'\s+', ' ', ' '.join(segments[identity] for identity in ids)).strip()
        for alternative_index, alternative in enumerate(group['alternatives']):
            actual = alternative['text']
            if not re.sub(r'\s+', ' ', actual).strip() in cited:
                issues.append({'code': 'source.logic_alternative_not_cited',
                    'path': f'/structure/logic_groups/{group_index}/alternatives/{alternative_index}/text',
                    'fact_id': None, 'actual': actual,
                    'expected_kind': 'exact fragment of the cited source',
                    'source_segment_ids': list(ids), 'repairable': False,
                    'stage': 'source_compilation', 'resolution': 'manual_revision'})
    try:
        compile_anchored_extraction(proposal, source_text=source_text)
    except (ValueError, KeyError, TypeError) as exc:
        # The structural checker already gives a bounded move_fact action for
        # this known trust-boundary error; do not turn it into an unrelated
        # nonlocal blocker.
        known_structural = str(exc).startswith('layer1.trust_boundary:')
        known_logic = str(exc).startswith('layer1.logic: alternative text') and issues
        if not (known_structural or known_logic):
            detail = getattr(exc, 'diagnostic', None)
            if isinstance(detail, dict) and str(detail.get('path', '')).startswith('/'):
                local_path = detail['path']
                path = local_path if local_path.startswith('/structure/') else '/structure' + local_path
                # Resolve the nearest source-bearing ancestor for every
                # structure entity, not only logic groups.
                source_ids = _candidate_source_ids(proposal, path)
                issues.append({**detail, 'path': path, 'fact_id': None,
                    'source_segment_ids': source_ids,
                    'expected_kind': detail.get('expected_kind',
                        'source-bound candidate accepted by the compiler'),
                    'repairable': False, 'stage': 'source_compilation',
                    'resolution': 'manual_revision'})
            else:
                issues.append({'code': 'source.compilation_failed', 'path': '$',
                    'fact_id': None, 'actual': str(exc),
                    'expected_kind': 'source-bound candidate accepted by the compiler',
                    'source_segment_ids': [], 'repairable': False,
                    'stage': 'source_compilation', 'resolution': 'manual_revision'})
    return issues


def inspect_candidate(proposal, *, source_text, source_agreement=None, source_review=None):
    """Keep schema, structural conflicts and unresolved source claims separate."""
    if source_review is not None and source_agreement is None:
        raise ValueError('source_review.binding: review requires its bound agreement')
    schema = anchored_extraction_schema(source_text, revision="2.3")
    checked = validate_json_schema(proposal, schema, explain_any_of=True)
    section_issues = _section_citation_diagnostics(proposal, source_text)
    section_paths = {d['path'] for d in section_issues}
    # Nonlocal schema faults can invalidate the containers used by every later
    # checker. Report them before walking facts, objects or cited sections.
    nonlocal_violations = [row for row in checked['violations']
                           if row.get('code') != 'schema.any_of'
                           and _WIRE_FIELD_PATH.fullmatch(str(row.get('path', ''))) is None
                           and _statement_status_target(proposal, row.get('path')) is None
                           and not (_SECTION_QUESTION_WIRE_PATH.fullmatch(str(row.get('path', '')))
                                    and row.get('code') in {'schema.required', 'schema.type'}
                                    and isinstance(proposal, dict)
                                    and isinstance(proposal.get('sections'), dict)
                                    and isinstance(proposal['sections'].get(
                                        _SECTION_QUESTION_WIRE_PATH.fullmatch(str(row.get('path', ''))).group(1)), dict))
                           and not (_SECTION_WIRE_PATH.fullmatch(str(row.get('path', '')))
                                    and '/sections/' + _SECTION_WIRE_PATH.fullmatch(str(row.get('path', ''))).group(1)
                                    + '/citation_ids' in section_paths)]
    if nonlocal_violations:
        diagnostics = [{'code': row['code'], 'path': row.get('path', '$'),
                        'fact_id': None, 'actual': row.get('actual'),
                        'expected_kind': row.get('expected'), 'source_segment_ids': [],
                        'source_positions': [], 'related_objects': [], 'repairable': False}
                       for row in nonlocal_violations]
        diagnostics.extend(deepcopy(section_issues))
        return {'json_passed': isinstance(proposal, dict), 'schema_passed': False,
                'deterministic_diagnostics': deepcopy(diagnostics), 'semantic_suspicions': [],
                'source_review_sha256': None, 'schema_violations': checked['violations'],
                'structural_conflicts': [], 'consistency_status': 'uninspectable',
                'diagnostics': diagnostics,
                'nonlocal_error_paths': sorted({row['path'] for row in diagnostics}),
                'allowed': {'cell_paths': [], 'remove_fact_ids': [],
                            'add_message_for_fact_ids': [], 'move_fact_ids': [],
                            'entity_paths': [], 'section_citation_paths': []},
                'representation_status': 'unsupported' if any(
                    d['code'] == 'section.citation_capacity' for d in diagnostics) else 'uninspectable',
                'unmapped_statements': None, 'unmapped_statement_ids': [],
                'unclassified_source_segment_ids': [], 'unresolved_statements': None,
                'source_agreement_sha256': None, 'source_agreement_findings': None,
                'semantic_fidelity_passed': False, 'security_verified': False}
    try:
        consistency = check_structure(proposal["structure"])
    except (KeyError, TypeError, ValueError):
        consistency = {"diagnostics": [], "consistent": False, "status": "uninspectable"}
    diagnostics = []
    nonlocal_errors = []
    for violation in checked["violations"]:
        statement_target = _statement_status_target(proposal, violation.get('path'))
        if statement_target is not None:
            index, statement = statement_target
            source = statement.get('source')
            citation_ids = source.get('citation_ids') if isinstance(source, dict) else None
            diagnostics.append({
                'code': violation['code'],
                'path': f'/structure/statements/{index}/status',
                'original_path': violation['path'],
                'fact_id': None, 'statement_id': statement.get('id'),
                'actual': violation.get('actual'),
                'expected_kind': 'statement_coverage_status',
                'allowed_values': ['mapped', 'unmapped', 'omitted', 'unresolved', 'unsupported'],
                'source_segment_ids': list(citation_ids) if isinstance(citation_ids, list) else [],
                'repairable': False, 'resolution': 'information_needed',
                'reason': 'A statement coverage status needs source review; it is not a fact-cell status.',
            })
            continue
        section_match = _SECTION_WIRE_PATH.fullmatch(str(violation.get('path', '')))
        if section_match and f'/sections/{section_match.group(1)}/citation_ids' in section_paths:
            continue
        match = _WIRE_FIELD_PATH.fullmatch(violation.get("path", ""))
        if violation.get("code") in {"schema.any_of"}:
            continue
        if match is None:
            section = re.match(r"^\$\.sections\.([^.]+)", violation.get("path", ""))
            source_ids = (proposal.get("sections", {}).get(section.group(1), {}).get("citation_ids", [])
                          if section else [])
            question_match = _SECTION_QUESTION_WIRE_PATH.fullmatch(str(violation.get('path', '')))
            question_repairable = bool(question_match and violation['code'] in {
                'schema.required', 'schema.type'} and isinstance(source_ids, list) and source_ids)
            row = {"code": violation["code"],
                   "path": f'/sections/{question_match.group(1)}/question' if question_repairable
                           else violation.get("path", "$"),
                   "fact_id": None, "actual": violation.get("actual"),
                   "expected_kind": violation.get("expected"),
                   "source_segment_ids": list(source_ids), "repairable": question_repairable}
            diagnostics.append(row)
            if not question_repairable:
                nonlocal_errors.append(row["path"])
            continue
        module, bucket, index, field = match.groups()
        path = f"/structure/modules/{module}/{bucket}/{index}/fields/{field}"
        try:
            fact, _, descriptor = _cell_target(proposal, path)
        except ValueError:
            diagnostics.append({"code": violation["code"], "path": path,
                                "fact_id": None, "actual": violation.get("actual"),
                                "expected_kind": violation.get("expected"),
                                "source_segment_ids": [], "repairable": False})
            nonlocal_errors.append(path)
            continue
        diagnostics.append({"code": violation["code"], "path": path,
                            "original_path": violation['path'],
                            "fact_id": fact["id"], "actual": violation.get("actual"),
                            "expected_kind": descriptor,
                            "source_segment_ids": list(fact["source"].get("citation_ids", [])),
                            "repairable": True})
    diagnostics.extend(deepcopy(section_issues))
    if checked['passed']:
        compiler_issues = _source_compilation_diagnostics(proposal, source_text)
        diagnostics.extend(compiler_issues)
        nonlocal_errors.extend(row['path'] for row in compiler_issues)
    for row in consistency["diagnostics"]:
        if row["status"] != "conflict":
            continue
        path = "/structure" + row["path"]
        if row['code'] == 'module.network_key':
            fact = next(f for _, f in _facts(proposal) if f['id'] == row['fact_ids'][0])
            diagnostics.append({'code': row['code'], 'path': path, 'fact_id': fact['id'],
                'actual': 'initial_trust', 'expected_kind': 'interaction',
                'source_segment_ids': list(fact['source']['citation_ids']),
                'repairable': True, 'operation': 'move_fact'})
            continue
        try:
            fact, field, descriptor = _cell_target(proposal, path)
        except ValueError:
            identity = next(iter(row.get("fact_ids", [])), None)
            statement = next((item for item in proposal.get("structure", {}).get("statements", [])
                              if item.get("id") == identity), None)
            obj = next((item for item in proposal.get("structure", {}).get("objects", [])
                        if item.get("id") == identity), None)
            relation = next((item for item in proposal.get("structure", {}).get("relations", [])
                             if item.get("id") == row.get('relation_id')), None)
            if row["code"].startswith("coverage.") and statement is not None:
                coverage_gap = row["code"] == "coverage.mapped_without_fact"
                statement_ids = list(statement["source"].get("citation_ids", []))
                related_facts = [
                    {"id": fact["id"], "kind": fact["kind"],
                     "source_segment_ids": list(fact["source"].get("citation_ids", []))}
                    for _, fact in _facts(proposal)
                    if set(statement_ids) & set(fact["source"].get("citation_ids", []))
                ][:12]
                item = {"code": row["code"], "path": path, "fact_id": None,
                    "statement_id": identity,
                    "actual": list(statement["fact_ids"]) if coverage_gap else row.get("detail"),
                    "expected_kind": "source-supported fact or logic group"
                    if coverage_gap else "declared fact ID",
                    "source_segment_ids": statement_ids, "related_facts": related_facts,
                    "repairable": bool(related_facts) and path.endswith('/fact_ids'),
                    "operation": "replace_entity_field", "resolution": "source_bound_mapping"}
            elif relation is not None:
                item = {"code": row["code"], "path": path, "fact_id": None,
                    "relation_id": relation['id'],
                    "actual": row.get('actual', row.get('detail')),
                    "actual_kind": row.get('actual_kind'),
                    "expected_kind": "declared relation endpoint",
                    "expected_kinds": row.get('expected_kinds', []),
                    "source_segment_ids": list(relation['source'].get('citation_ids', [])),
                    "repairable": row['code'] in {'reference.missing', 'relation.endpoint_kind'}
                                  and path.endswith(('/from_id', '/to_id')),
                    "operation": "replace_entity_field", "resolution": "source_bound_reference"}
            elif obj is not None:
                scope_reference = (row['code'] in {'reference.missing', 'reference.kind'}
                                   and path.endswith('/scope'))
                item = {"code": row["code"], "path": path, "fact_id": None,
                    "object_id": identity, "actual": row.get("detail"),
                    "expected_kind": "scope" if path.endswith("/scope") else "valid object reference",
                    "source_segment_ids": list(obj["source"].get("citation_ids", [])),
                    "repairable": scope_reference,
                    **({'operation': 'replace_entity_field'} if scope_reference else {}),
                    "resolution": 'typed_reference_or_reviewable_unknown' if scope_reference else 'manual_revision'}
                if scope_reference:
                    item['scope_constraints'] = {
                        'existing_session_ids': sorted(o['id'] for o in proposal['structure']['objects']
                            if o['kind'] == 'session' and set(obj['source']['citation_ids']) &
                            set(o['source']['citation_ids'])),
                        'unknown_status': 'ambiguous', 'retain_original_label_in_question': True,
                        'protocol_requires_confirmed_source_review': True}
            else:
                item = {"code": row["code"], "path": path, "fact_id": identity,
                    "actual": row.get("detail"), "expected_kind": "valid structural reference",
                    "source_segment_ids": [], "repairable": False,
                    "resolution": "manual_revision"}
            diagnostics.append(item)
            if not item['repairable']:
                nonlocal_errors.append(path)
            continue
        diagnostics.append({"code": row["code"], "path": path, "fact_id": fact["id"],
                            "actual": fact["fields"][field].get("value"), "expected_kind": descriptor,
                            **({'expected_value': deepcopy(row.get('expected')),
                                'contract_detail': row.get('detail'),
                                'contract_version': row.get('contract_version')}
                               if row['code'].startswith('crypto.') else {}),
                            **({'invalid_reference_id': row['detail']}
                               if descriptor in ARRAY_FIELDS
                               and row['code'] in {'reference.missing', 'reference.kind'} else {}),
                            "source_segment_ids": list(fact["source"].get("citation_ids", [])),
                            "repairable": True})
    semantic_suspicions = []
    agreement = None
    if source_agreement is not None:
        agreement = validate_source_agreement_response(
            build_source_agreement_request(proposal, source_text,
                revision=source_agreement_revision(source_agreement)),
            source_agreement)
        if source_review is not None:
            validate_review(source_review, proposal, source_text, agreement)
        effective_findings = {key: list(agreement.get(key, []))
                              for key in ('findings', 'coverage_findings', 'entity_findings')}
        for addition in (source_review or {}).get('additions', []):
            bucket = {'fact': 'findings', 'coverage': 'coverage_findings',
                      'entity': 'entity_findings'}[addition['category']]
            effective_findings[bucket].append(addition['finding'])
        for finding in effective_findings["findings"]:
            state = next((r['state'] for r in (source_review or {}).get('findings', [])
                          if r['finding'] == finding), 'pending_review')
            semantic_suspicions.append({**deepcopy(finding), 'state':state,
                                       'authority':'model_suggestion'})
            if state != 'confirmed_error':
                continue
            fact, field, descriptor = _cell_target(proposal, finding["path"])
            diagnostics.append({
                "code": "source." + finding["verdict"], "path": finding["path"],
                "fact_id": fact["id"], "fact_kind": fact["kind"],
                "actual": fact["fields"][field].get("value"),
                "expected_kind": descriptor,
                "source_segment_ids": list(finding["source_segment_ids"]),
                "candidate_interpretation": finding["candidate_interpretation"],
                "source_interpretation": finding["source_interpretation"],
                "reason": finding["reason"], "repairable": True})
        for finding in effective_findings['coverage_findings']:
            state = next((r['state'] for r in (source_review or {}).get('findings', [])
                          if r['finding'] == finding), 'pending_review')
            semantic_suspicions.append({**deepcopy(finding), 'state': state,
                                       'authority': 'model_suggestion', 'kind': 'source_coverage'})
        for finding in effective_findings['entity_findings']:
            state = next((r['state'] for r in (source_review or {}).get('findings', [])
                          if r['finding'] == finding), 'pending_review')
            semantic_suspicions.append({**deepcopy(finding), 'state': state,
                                       'authority': 'model_suggestion', 'kind': finding['entity_kind']})
            if state == 'confirmed_error':
                diagnostics.append({'code': 'source.' + finding['verdict'], 'path': finding['path'],
                    'fact_id': None, 'entity_id': finding['entity_id'],
                    'entity_kind': finding['entity_kind'],
                    'actual': finding['candidate_interpretation'], 'expected_kind': 'source-supported entity field',
                    'source_segment_ids': list(finding['source_segment_ids']),
                    'candidate_interpretation': finding['candidate_interpretation'],
                    'source_interpretation': finding['source_interpretation'],
                    'reason': finding['reason'], 'repairable': finding['verdict'] == 'contradicted',
                    'operation': ('replace_section_text' if finding['entity_kind'] == 'section'
                                  and finding['path'].endswith('/text') else
                                  'replace_section_question' if finding['entity_kind'] == 'section'
                                  else 'replace_entity_field')})
    diagnostics = list({(d["code"], d["path"], d.get('invalid_reference_id'),
                         d.get('original_path')): d for d in diagnostics}.values())
    source_by_id = {row["id"]: row for row in source_catalog(source_text, granularity="sentence")["segments"]}
    objects = proposal.get("structure", {}).get("objects", [])
    declared_kinds = {row.get('kind') for row in objects if isinstance(row, dict)}
    declared_kinds.update('fact' for _ in _facts(proposal))
    for diagnostic in diagnostics:
        descriptor = diagnostic.get('expected_kind')
        if (diagnostic['code'] not in {'reference.missing', 'reference.kind', 'schema.pattern'}
                or not isinstance(descriptor, str) or descriptor not in REFERENCE_KINDS
                or diagnostic['path'].endswith('/fields/message')
                or descriptor == 'scope'
                or declared_kinds & set(REFERENCE_KINDS[descriptor])
                or any(other['code'] == 'source.contradicted'
                       and other['path'] == diagnostic['path'] for other in diagnostics)):
            continue
        # The current patch contract cannot invent a non-message object from
        # a raw reference error. Do not spend a model call on an empty choice.
        diagnostic['repairable'] = False
        diagnostic['resolution'] = 'information_needed'
    object_by_id = {row['id']: row for row in objects if isinstance(row, dict)
                    and isinstance(row.get('id'), str)}
    def object_citations(row):
        source = row.get('source') if isinstance(row, dict) else None
        ids = source.get('citation_ids') if isinstance(source, dict) else None
        return {identity for identity in ids if isinstance(identity, str)} \
            if isinstance(ids, list) else set()

    for diagnostic in diagnostics:
        descriptor = diagnostic.get('expected_kind')
        if (diagnostic['code'] != 'reference.kind' or not diagnostic.get('repairable')
                or not isinstance(descriptor, str) or descriptor not in REFERENCE_KINDS
                or diagnostic['path'].endswith('/fields/message')
                or any(other['code'] == 'source.contradicted'
                       and other['path'] == diagnostic['path'] for other in diagnostics)):
            continue
        referent = diagnostic.get('invalid_reference_id', diagnostic.get('actual'))
        actual = object_by_id.get(referent) if isinstance(referent, str) else None
        cited = set(diagnostic.get('source_segment_ids', []))
        actual_cited = object_citations(actual)
        if not cited or not cited & actual_cited:
            continue
        source_local = sorted(row['id'] for row in objects if isinstance(row, dict)
                              and row.get('kind') in REFERENCE_KINDS[descriptor]
                              and cited & object_citations(row))
        if source_local:
            continue
        # Cross-sentence anaphora are proposals for source review, not proof of
        # object identity. Offer only existing, cited keys when the operation's
        # own source actually mentions a key; unrelated data clauses stay blocked.
        target_fact = next((f for _, f in _facts(proposal) if f['id'] == diagnostic.get('fact_id')), None)
        cited_text = ' '.join(source_by_id[i]['text'] for i in cited if i in source_by_id)
        cross_candidates = [row for row in objects if row.get('kind') == 'key'
                            and object_citations(row) and object_citations(row) <= set(source_by_id)]
        if (descriptor == 'key' and target_fact is not None and target_fact['kind'] == 'operation'
                and re.search(r'\bkey\b', cited_text, re.IGNORECASE) and cross_candidates):
            diagnostic['reference_evidence'] = {row['id']: sorted(object_citations(row)) for row in cross_candidates}
            diagnostic['context_source_segment_ids'] = sorted(set().union(*(object_citations(row) for row in cross_candidates)))
            continue
        # The cited source supports the current entity, but gives no local
        # witness for choosing a different object of the required kind. This
        # may be a wrong fact kind rather than a typo in its reference.
        diagnostic['repairable'] = False
        diagnostic['resolution'] = 'information_needed'
        diagnostic['reason'] = ('The wrong-kind referent shares the fact citations, '
                                'but no declared object of the required kind does; '
                                'review the fact kind and referent against the source.')
        diagnostic['source_support'] = {
            'wrong_kind_object_id': actual['id'],
            'shared_source_segment_ids': sorted(cited & actual_cited),
            'same_citation_eligible_object_ids': source_local,
        }
    for diagnostic in diagnostics:
        descriptor = diagnostic.get('expected_kind')
        expected = REFERENCE_KINDS.get(descriptor, ()) if isinstance(descriptor, str) else ()
        referent = diagnostic.get('invalid_reference_id', diagnostic.get('actual'))
        diagnostic["related_objects"] = [
            {"id": row["id"], "kind": row["kind"], "name": row.get("name")}
            for row in objects if row.get("id") == referent or row.get("kind") in expected
        ][:12]
        diagnostic["source_positions"] = [
            {"id": identity, "start": source_by_id[identity]["start"],
             "end": source_by_id[identity]["end"], "text": source_by_id[identity]["text"]}
            for identity in diagnostic["source_segment_ids"] if identity in source_by_id]
    # A broken reference authorizes repairing that cell, never deleting its fact.
    # Fact removal needs a separately confirmed source finding about the fact itself.
    removable = {d["fact_id"] for d in diagnostics if d["repairable"]
                 and d["code"] in {"source.insufficient", "source.contradicted"}
                 and ((d.get("fact_kind") == "state" and d["path"].endswith("/state"))
                      or (d.get("fact_kind") == "key" and d["path"].endswith("/key_kind")))}
    allowed = {"cell_paths": sorted({d["path"] for d in diagnostics if d["repairable"]
                                     and d["code"] != "source.insufficient"
                                     and d.get('operation') not in {'move_fact', 'replace_entity_field',
                                                                    'replace_section_text', 'replace_section_question'}}),
               'entity_paths': sorted({d['path'] for d in diagnostics
                                      if d.get('operation') == 'replace_entity_field' and d['repairable']}),
               'section_citation_paths': sorted({d['path'] for d in section_issues if d['repairable']
                                                 and not any(x['code'] == 'section.citation_capacity'
                                                             and x['path'] == d['path'] for x in section_issues)}),
               'move_fact_ids': sorted({d['fact_id'] for d in diagnostics if d.get('operation') == 'move_fact'}),
               "remove_fact_ids": sorted(removable),
               "add_message_for_fact_ids": sorted({d["fact_id"] for d in diagnostics
                    if d["repairable"] and d["expected_kind"] == "message" and d["code"] in {
                        "reference.missing", "reference.kind", "schema.pattern"}})}
    section_text_paths = sorted({d['path'] for d in diagnostics if d['repairable']
                                and d.get('operation') == 'replace_section_text'})
    if section_text_paths:
        allowed['section_text_paths'] = section_text_paths
    section_question_paths = sorted({d['path'] for d in diagnostics if d['repairable']
                                     and _SECTION_QUESTION_PATH.fullmatch(d['path'])})
    if section_question_paths:
        allowed['section_question_paths'] = section_question_paths
    statements = proposal.get("structure", {}).get("statements", [])
    statement_source_ids = {identity for row in statements
                            for identity in row.get("source", {}).get("citation_ids", [])}
    # Always run the local source-to-field comparison on inspectable v2.3
    # candidates. The optional runtime sidecar mode controls prompt assistance
    # and extra storage, not whether this inspection notices missing bindings.
    from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
    from sylph_tr.requirements.layer1_language_alignment import check_language_alignment
    language_alignment = check_language_alignment(
        build_language_relation_record(source_text), proposal, source=source_text)
    semantic_suspicions.extend({**deepcopy(row), 'state': 'pending_review',
        'authority': 'lexical_source_proposal_not_confirmed_error'}
        for row in language_alignment['diagnostics'] if row['kind'] == 'semantic_suspicion')
    return {"json_passed": True, "schema_passed": bool(checked["passed"]),
            'representation_status': 'unsupported' if any(d['code'] == 'section.citation_capacity'
                                                           for d in section_issues) else 'supported',
            "deterministic_diagnostics": [deepcopy(d) for d in diagnostics if not d['code'].startswith('source.')],
            "semantic_suspicions": semantic_suspicions,
            "language_alignment": language_alignment,
            "source_review_sha256": source_review['review_sha256'] if source_review else None,
            "schema_violations": checked["violations"],
            "structural_conflicts": [d for d in consistency["diagnostics"] if d["status"] == "conflict"],
            "constraint_observations": [deepcopy(d) for d in consistency['diagnostics']
                                        if d['code'].startswith(('crypto.', 'identity.'))],
            "consistency_status": consistency["status"], "diagnostics": diagnostics,
            "nonlocal_error_paths": sorted(set(nonlocal_errors)),
            "allowed": allowed, "unmapped_statements": sum(row.get("status") == "unmapped" for row in statements),
            "unmapped_statement_ids": [row.get("id") for row in statements if row.get("status") == "unmapped"],
            "unclassified_source_segment_ids": sorted(set(source_by_id) - statement_source_ids),
            "unresolved_statements": sum(row.get("status") == "unresolved" for row in statements),
             "source_agreement_sha256": agreement["agreement_sha256"] if agreement else None,
             "source_agreement_findings": len(agreement["findings"]) if agreement else None,
             "semantic_fidelity_passed": False, "security_verified": False}


def build_repair_context(request, raw_response, proposal, inspection, *, round_index,
                         parent_attempt_sha256=None, source_agreement=None, source_review=None,
                         allow_working_candidate=False):
    if type(round_index) is not int or not 1 <= round_index <= 2:
        raise ValueError("layer1.repair.budget: at most two repair rounds")
    source_text = request["natural_language"]
    if request.get("outline_format") != "structured_v2_3" or not isinstance(source_text, str):
        raise ValueError("layer1.repair.input: current anchored extraction required")
    actual = inspect_candidate(proposal, source_text=source_text,
                               source_agreement=source_agreement, source_review=source_review)
    if actual != inspection:
        raise ValueError("layer1.repair.binding: diagnostics changed")
    if actual['nonlocal_error_paths']:
        code = ('layer1.repair.shape_required'
                if actual['consistency_status'] == 'uninspectable'
                else 'layer1.repair.unscoped')
        raise ValueError(code + ': candidate has errors outside a safe dependency graph')
    catalog = source_catalog(source_text, granularity="sentence")
    used = {identity for row in inspection["diagnostics"]
            for identity in [*row["source_segment_ids"], *row.get('context_source_segment_ids', [])]}
    relevant = [{"id": row["id"], "start": row["start"], "end": row["end"], "text": row["text"]}
                for row in catalog["segments"] if row["id"] in used]
    from sylph_tr.requirements.layer1_operation_contracts import generation_contract_context
    body = {"schema_version": CONTEXT_VERSION, "round_index": round_index,
            'checker_revision': CHECKER_REVISION,
            'structure_checker_sha256': structure_checker_sha256(),
            'transaction_mode': 'working_candidate' if allow_working_candidate else 'complete_candidate',
            "source_sha256": text_sha256(source_text), "request_sha256": canonical_sha256(request),
            "schema_sha256": canonical_sha256(anchored_extraction_schema(source_text, revision="2.3")),
            "original_response_sha256": canonical_sha256(raw_response),
            "parent_candidate_sha256": canonical_sha256(proposal),
            "parent_attempt_sha256": parent_attempt_sha256,
            "diagnostics_sha256": canonical_sha256(inspection),
            "allowed_scope_sha256": canonical_sha256(inspection["allowed"]),
            "diagnostics": deepcopy(inspection["diagnostics"]), "allowed": deepcopy(inspection["allowed"]),
            'operation_contracts': generation_contract_context(),
            "source_segments": relevant,
            "dependency_graph_sha256": build_dependency_graph(proposal)['graph_sha256'],
            'dependency_graph': build_dependency_graph(proposal),
            "objects": deepcopy(proposal["structure"]["objects"]),
            "authority": "source_locations_and_host_scope_not_semantic_approval"}
    if source_agreement is not None:
        body["source_agreement"] = deepcopy(source_agreement)
        body["source_agreement_sha256"] = source_agreement["agreement_sha256"]
    if source_review is not None:
        body['source_review'] = deepcopy(source_review)
    return {**body, "context_sha256": canonical_sha256(body)}


def _same_citation(source_ids, edit_ids, catalog_ids):
    if (not isinstance(edit_ids, list) or not edit_ids or len(set(edit_ids)) != len(edit_ids)
            or any(not isinstance(identity, str) or identity not in catalog_ids for identity in edit_ids)
            or not set(edit_ids) <= set(source_ids)):
        raise ValueError("layer1.repair.source: edit lacks the targeted exact source segment")


def _name_grounded(name, source_ids, catalog_ids):
    words = re.findall(r"[A-Za-z0-9]+", name.casefold())
    return any(name in catalog_ids[identity] or
               (words and all(word in re.findall(r"[A-Za-z0-9]+", catalog_ids[identity].casefold())
                              for word in words))
               for identity in source_ids)


def _typed_references(candidate, descriptor, cell):
    if cell["status"] != "specified" or descriptor not in REFERENCE_KINDS:
        return
    values = cell["value"] if descriptor in ARRAY_FIELDS else [cell["value"]]
    objects = {row["id"]: row["kind"] for row in candidate["structure"]["objects"]}
    fact_ids = {fact["id"] for _, fact in _facts(candidate)}
    for identity in values:
        if descriptor == "scope" and identity == "protocol":
            continue
        kind = "fact" if identity in fact_ids else objects.get(identity)
        if kind not in REFERENCE_KINDS[descriptor]:
            raise ValueError("layer1.repair.type: reference is absent or has the wrong kind")


def _inbound_reference_ids(candidate, identity):
    refs = {row["id"] for row in candidate["structure"]["statements"]
            if identity in row["fact_ids"]}
    refs.update(row["id"] for row in candidate["structure"]["relations"]
                if identity in (row["from_id"], row["to_id"]))
    for _, fact in _facts(candidate):
        if fact["id"] == identity:
            continue
        for field, cell in fact["fields"].items():
            if FIELDS[fact['kind']][field] in REFERENCE_KINDS and cell["status"] == "specified" and (cell["value"] == identity
                    or isinstance(cell["value"], list) and identity in cell["value"]):
                refs.add(fact["id"])
    return sorted(refs)


def _register_patch_objects(candidate, edits, context, source_text, catalog_ids):
    mapping = {}; effective = deepcopy(edits)
    existing = {row['id'] for row in candidate['structure']['objects']}
    existing.update(fact['id'] for _,fact in _facts(candidate))
    for edit in effective:
        if not isinstance(edit,dict) or edit.get('op') != 'add_registered_object':
            continue
        if set(edit) != {'op','path','object','affected_reference_paths','source_segment_ids','reason'}:
            raise ValueError('layer1.repair.scope: invalid registered-object proposal')
        if edit['path'] not in context['allowed']['cell_paths'] or not isinstance(edit['reason'],str) or not edit['reason'].strip():
            raise ValueError('layer1.repair.scope: new object is outside diagnosed paths')
        fact,field,descriptor = _cell_target(candidate,edit['path'])
        obj = edit['object']
        if not validate_json_schema({'objects':[obj]},object_proposal_schema(source_text))['passed']:
            raise ValueError('layer1.repair.type: invalid proposed object')
        if obj['kind'] not in REFERENCE_KINDS.get(descriptor, set()):
            raise ValueError('layer1.repair.type: proposed object kind does not match the field')
        legacy_message = descriptor=='message' and fact['id'] in context['allowed']['add_message_for_fact_ids']
        confirmed = any(d['path']==edit['path'] and d['code']=='source.contradicted' for d in context['diagnostics'])
        if not (legacy_message or confirmed):
            raise ValueError('layer1.repair.source: adding this object requires a confirmed source error')
        _same_citation(fact['source']['citation_ids'],edit['source_segment_ids'],catalog_ids)
        if (obj['source'] != fact['source'] or not _name_grounded(obj['name'],edit['source_segment_ids'],catalog_ids)
                or any(not any(alias in catalog_ids[i] for i in edit['source_segment_ids']) for alias in obj['aliases'])):
            raise ValueError('layer1.repair.source: proposed object lacks exact source support')
        scope = fact['fields'].get('scope') or fact['fields'].get('instance_scope')
        if scope and any(obj['scope'].get(k) != scope.get(k) for k in ('status','value')):
            raise ValueError('layer1.repair.source: new object scope differs from its cited fact')
        handle = obj['id']
        if handle in mapping or handle in existing:
            raise ValueError('layer1.repair.identity: new object handle must be unique')
        host_id = 'obj_' + canonical_sha256([text_sha256(source_text),handle,obj['kind']])[:24]
        if host_id in existing:
            raise ValueError('layer1.repair.identity: object ID collision')
        paths = []
        for other in effective:
            if not isinstance(other,dict) or other.get('op')!='replace_cell' or not isinstance(other.get('value'),dict):
                continue
            cell = other['value']; value = cell.get('value')
            if cell.get('status')=='specified' and (value==handle or isinstance(value,list) and handle in value):
                _,_,desc = _cell_target(candidate,other['path'])
                if obj['kind'] not in REFERENCE_KINDS.get(desc,set()) or other['path'] not in context['allowed']['cell_paths']:
                    raise ValueError('layer1.repair.scope: proposed object has unauthorized references')
                paths.append(other['path'])
        declared = edit['affected_reference_paths']
        if (not isinstance(declared,list) or not all(isinstance(p,str) for p in declared)
                or len(set(declared))!=len(declared) or sorted(declared)!=sorted(paths) or edit['path'] not in paths):
            raise ValueError('layer1.repair.references: list all paired references atomically')
        mapping[handle] = host_id; existing.add(host_id)
        candidate['structure']['objects'].append({**deepcopy(obj),'id':host_id})
    for edit in effective:
        if isinstance(edit,dict) and edit.get('op')=='replace_cell' and isinstance(edit.get('value'),dict):
            _,_,descriptor = _cell_target(candidate,edit['path'])
            if descriptor in REFERENCE_KINDS and edit['value'].get('status')=='specified':
                value=edit['value']['value']
                edit['value']['value'] = ([mapping.get(v,v) if isinstance(v,str) else v for v in value]
                    if isinstance(value,list) else mapping.get(value,value) if isinstance(value,str) else value)
    retained = [(index, edit) for index, edit in enumerate(effective)
                if not isinstance(edit, dict) or edit.get('op') != 'add_registered_object']
    return [edit for _, edit in retained], mapping, [index for index, _ in retained]


def _apply_repair_patch_impl(proposal, patch, context, *, source_text, original_response,
                             failure_trace=None):
    """Apply only explicit, source-cited edits; never mutate the parent proposal."""
    source_agreement = context.get("source_agreement") if isinstance(context, dict) else None
    source_review = context.get('source_review') if isinstance(context, dict) else None
    current_inspection = inspect_candidate(proposal, source_text=source_text,
                                           source_agreement=source_agreement, source_review=source_review)
    if (not isinstance(context, dict) or context.get('schema_version') != CONTEXT_VERSION
            or context.get("source_sha256") != text_sha256(source_text)
            or context.get("original_response_sha256") != canonical_sha256(original_response)
            or context.get("parent_candidate_sha256") != canonical_sha256(proposal)
            or context.get("schema_sha256") != canonical_sha256(anchored_extraction_schema(source_text, revision="2.3"))
            or context.get("diagnostics_sha256") != canonical_sha256(current_inspection)
            or context.get("allowed_scope_sha256") != canonical_sha256(current_inspection["allowed"])
            or context.get("source_agreement_sha256") != current_inspection["source_agreement_sha256"]
            or context.get("diagnostics") != current_inspection["diagnostics"]
            or context.get("allowed") != current_inspection["allowed"]
            or context.get('dependency_graph_sha256') != build_dependency_graph(proposal)['graph_sha256']
            or context.get('dependency_graph') != build_dependency_graph(proposal)
            or context.get('checker_revision') != CHECKER_REVISION
            or context.get('structure_checker_sha256') != structure_checker_sha256()
            or context.get('transaction_mode') not in {'working_candidate', 'complete_candidate'}
            or context.get("context_sha256") != canonical_sha256({k: v for k, v in context.items() if k != "context_sha256"})):
        raise ValueError("layer1.repair.binding: source, candidate, schema or context changed")
    def reject_patch(path, current, attempted, expected, code):
        raise RepairPatchBindingError(path=path, current_value=current,
            attempted_value=attempted, expected_kind=expected,
            constraint_code=code, context=context)

    required = {'schema_version', 'context_sha256', 'decision', 'edits', 'reason'}
    if not isinstance(patch, dict):
        reject_patch('$', None, patch, 'versioned patch object', 'schema.type')
    missing = sorted(required - set(patch))
    extra = sorted(set(patch) - required)
    if missing:
        reject_patch('/' + missing[0], None, None, 'required patch field',
                     'schema.required')
    if extra:
        reject_patch('/' + extra[0], None, patch[extra[0]],
                     'declared patch field', 'schema.additional_property')
    if patch['schema_version'] not in SUPPORTED_PATCH_VERSIONS:
        reject_patch('/schema_version', list(SUPPORTED_PATCH_VERSIONS),
                     patch['schema_version'], 'supported patch schema version',
                     'schema.enum')
    if patch['context_sha256'] != context['context_sha256']:
        reject_patch('/context_sha256', context['context_sha256'],
                     patch['context_sha256'], 'current repair context hash',
                     'binding.context_sha256')
    if not isinstance(patch['reason'], str) or not patch['reason'].strip():
        reject_patch('/reason', None, patch['reason'], 'nonempty reason string',
                     'schema.type' if not isinstance(patch['reason'], str)
                     else 'schema.minLength')
    maximum_edits = 32 if patch['schema_version'] == PATCH_VERSION else 8
    if not isinstance(patch['edits'], list) or len(patch['edits']) > maximum_edits:
        reject_patch('/edits', None, patch['edits'],
                     f'array of at most {maximum_edits} authorized edits',
                     'schema.type' if not isinstance(patch['edits'], list)
                     else 'schema.maxItems')
    _validate_patch_edit_shapes(patch)
    if patch['decision'] not in {'patch', 'information_needed', 'unsupported'}:
        reject_patch('/decision', None, patch['decision'],
                     'patch, information_needed or unsupported', 'schema.enum')
    if (patch['decision'] == 'patch') != bool(patch['edits']):
        reject_patch('/edits', None, patch['edits'],
                     'nonempty edits iff decision is patch',
                     'binding.decision_edits')
    candidate = deepcopy(proposal)
    catalog = source_catalog(source_text, granularity="sentence")
    catalog_ids = {row["id"]: row["text"] for row in catalog["segments"]}
    edits, registered_objects, edit_indexes = _register_patch_objects(
        candidate, patch['edits'], context, source_text, catalog_ids)
    for edit in edits:
        if not isinstance(edit, dict) or edit.get("op") != "add_object":
            continue
        found = next(((path, fact) for path, fact in _facts(candidate)
                      if fact["id"] == edit.get("for_fact_id")), None)
        expected_path = found[0] + "/fields/message" if found else None
        if not any(isinstance(other, dict) and other.get("op") == "replace_cell"
                   and other.get("path") == expected_path
                   and isinstance(other.get("value"), dict)
                   and isinstance(edit.get("object"), dict)
                   and other["value"].get("value") == edit["object"].get("id")
                   for other in edits):
            raise ValueError("layer1.repair.scope: added message must name its affected field replacement")
    derived_changes = []
    seen = set()
    priority = {"add_object": 0, "replace_entity_field": 1, 'replace_section_citations': 1,
                'replace_section_question': 1, 'replace_section_text': 1,
                "replace_cell": 2,
                "move_fact": 3, "remove_fact": 4}
    for edit_index, edit in sorted(zip(edit_indexes, edits), key=lambda item: priority.get(item[1].get("op"), 4)
                    if isinstance(item[1], dict) else 4):
        if failure_trace is not None:
            failure_trace['edit_index'] = edit_index
        if not isinstance(edit, dict) or not isinstance(edit.get("reason"), str) or not edit["reason"].strip():
            raise ValueError("layer1.repair.scope: each edit needs a reason")
        operation = edit.get("op")
        expected = ({"replace_cell": {"op", "path", "value", "source_segment_ids", "reason"},
                     "remove_fact": {"op", "fact_id", "affected_relation_ids", "source_segment_ids", "reason"},
                     "add_object": {"op", "for_fact_id", "object", "source_segment_ids", "reason"},
                     "move_fact": {"op", "fact_id", "to_module", "to_bucket",
                                   "affected_reference_ids", "source_segment_ids", "reason"},
                     'replace_entity_field': {'op', 'path', 'value', 'affected_reference_ids',
                                              'source_segment_ids', 'reason'},
                     'replace_section_citations': {'op', 'path', 'value', 'source_segment_ids', 'reason'},
                     'replace_section_question': {'op', 'path', 'value', 'source_segment_ids', 'reason'},
                     'replace_section_text': {'op', 'path', 'value', 'source_segment_ids', 'reason'}}
                    .get(operation))
        if expected is None or set(edit) != expected:
            raise ValueError("layer1.repair.scope: unsupported patch operation or fields")
        target = edit.get("path", edit.get("fact_id", edit.get("for_fact_id")))
        if (operation, target) in seen:
            raise ValueError("layer1.repair.scope: duplicate edit target")
        seen.add((operation, target))
        target_fact_id = (edit.get("fact_id") or edit.get("for_fact_id"))
        if operation == 'replace_entity_field':
            match = _ENTITY_PATH.fullmatch(edit['path'])
            if match is None or edit['path'] not in context['allowed'].get('entity_paths', []):
                raise ValueError('layer1.repair.scope: entity field outside confirmed source findings')
            bucket, index, field = match.groups()
            row = candidate['structure'][bucket][int(index)]
            if field not in row or field in {'id', 'source'}:
                raise ValueError('layer1.repair.scope: entity field cannot change identity or provenance')
            _same_citation(row['source']['citation_ids'], edit['source_segment_ids'], catalog_ids)
            graph = context['dependency_graph']
            inbound = sorted({e['owner'] for e in graph['edges'] if e['target'] == row['id']})
            affected = edit['affected_reference_ids']
            if (not isinstance(affected, list) or len(set(affected)) != len(affected)
                    or sorted(affected) != inbound):
                raise ValueError('layer1.repair.references: list every dependent reference before entity edit')
            if bucket == 'objects' and field == 'scope':
                checked_scope = validate_json_schema(edit['value'], cell_schema('scope'))
                if not checked_scope['passed']:
                    raise ValueError('layer1.repair.type: scope must be a valid typed cell')
                _typed_references(candidate, 'scope', edit['value'])
                constraints = next((d['scope_constraints'] for d in context['diagnostics']
                    if d['path'] == edit['path'] and d.get('scope_constraints')), None)
                confirmed = any(d['path'] == edit['path'] and d['code'] == 'source.contradicted'
                                for d in context['diagnostics'])
                if constraints and not confirmed:
                    value = edit['value']
                    if value['status'] == 'specified':
                        if value['value'] not in constraints['existing_session_ids']:
                            raise ValueError('layer1.repair.scope: scope requires a declared source-linked session; '
                                             'global scope needs confirmed source review')
                    elif (value['status'] != 'ambiguous'
                          or str(row['scope']['value']) not in value['question']):
                        raise ValueError('layer1.repair.preservation: retain the unresolved scope label in an ambiguity question')
            structural_mapping = any(d['path'] == edit['path'] and d['code'].startswith('coverage.')
                                     for d in context['diagnostics'])
            if structural_mapping and bucket == 'statements' and field == 'fact_ids':
                facts_by_id = {f['id']: f for _, f in _facts(candidate)}
                values = edit['value']
                if (not isinstance(values, list) or not values or any(not isinstance(i, str) for i in values)
                        or len(set(values)) != len(values)
                        or not {i for i in row['fact_ids'] if i in facts_by_id} <= set(values)):
                    raise ValueError('layer1.repair.preservation: retain all valid mapped facts')
                if any(i not in facts_by_id or not set(row['source']['citation_ids']) &
                       set(facts_by_id[i]['source']['citation_ids']) for i in values):
                    raise ValueError('layer1.repair.source: mapped facts require the statement source')
            row[field] = deepcopy(edit['value'])
        elif operation == 'replace_section_citations':
            match = _SECTION_PATH.fullmatch(edit['path'])
            if match is None or edit['path'] not in context['allowed'].get('section_citation_paths', []):
                raise ValueError('layer1.repair.scope: section citations outside diagnosed path')
            row = candidate['sections'][match.group(1)]
            old = row['citation_ids']; new = edit['value']
            if (not isinstance(new, list) or not new or len(new) > MAX_SECTION_CITATIONS_V23
                    or len(set(new)) != len(new) or any(not isinstance(i, str) or i not in catalog_ids for i in new)
                    or set(edit['source_segment_ids']) != set(new)):
                raise ValueError('layer1.repair.type: section needs distinct cited source IDs')
            if set(i for i in old if isinstance(i, str) and i in catalog_ids) != set(new):
                raise ValueError('layer1.repair.preservation: section edit dropped or invented a valid citation')
            row['citation_ids'] = deepcopy(new)
        elif operation == 'replace_section_text':
            if edit['path'] not in context['allowed'].get('section_text_paths', []):
                raise ValueError('layer1.repair.scope: summary text needs a confirmed source finding')
            evidence_ids = {i for d in context['diagnostics'] if d['path'] == edit['path']
                            and d['code'] == 'source.contradicted' for i in d['source_segment_ids']}
            _same_citation(evidence_ids, edit['source_segment_ids'], catalog_ids)
            if not isinstance(edit['value'], str) or not edit['value'].strip() or len(edit['value']) > 3000:
                raise ValueError('layer1.repair.preservation: corrected summary cannot be empty or malformed')
            candidate['sections'][edit['path'].split('/')[2]]['text'] = edit['value']
        elif operation == 'replace_section_question':
            match = _SECTION_QUESTION_PATH.fullmatch(edit['path'])
            if (patch['schema_version'] not in (PATCH_VERSION, PREVIOUS_CURRENT_PATCH_VERSION) or match is None
                    or edit['path'] not in context['allowed'].get('section_question_paths', [])):
                raise ValueError('layer1.repair.scope: section question outside diagnosed path')
            row = candidate['sections'][match.group(1)]
            _same_citation(row['citation_ids'], edit['source_segment_ids'], catalog_ids)
            if (not isinstance(edit['value'], str) or len(edit['value']) > 3000
                    or ('question' in row and isinstance(row['question'], str)
                        and row['question'].strip() and not edit['value'].strip())):
                raise ValueError('layer1.repair.preservation: section question cannot be erased or malformed')
            row['question'] = edit['value']
        elif operation == "replace_cell":
            target_fact_id = _cell_target(proposal, edit["path"])[0]["id"]
        if operation != "remove_fact" and any(
                row["code"] == "source.insufficient" and row["fact_id"] == target_fact_id
                for row in context["diagnostics"]):
            raise ValueError("layer1.repair.source: insufficient evidence cannot authorize a new value")
        if operation in {'replace_entity_field', 'replace_section_citations', 'replace_section_question', 'replace_section_text'}:
            continue
        if operation == "replace_cell":
            path = edit["path"]
            if path not in context["allowed"]["cell_paths"]:
                raise ValueError("layer1.repair.scope: field outside diagnosed paths")
            fact, field, descriptor = _cell_target(candidate, path)
            reference_evidence = next((d['reference_evidence'] for d in context['diagnostics']
                                       if d['path'] == path and d.get('reference_evidence')), None)
            if reference_evidence is None:
                _same_citation(fact["source"].get("citation_ids", []), edit["source_segment_ids"], catalog_ids)
            else:
                value = edit['value'].get('value') if isinstance(edit['value'], dict) else None
                evidence_ids = reference_evidence.get(value, []) if isinstance(value, str) else []
                if not evidence_ids or not set(evidence_ids) <= set(edit['source_segment_ids']):
                    raise ValueError('layer1.repair.source: cross-sentence reference needs the declared key evidence')
                _same_citation([*fact['source']['citation_ids'], *evidence_ids], edit['source_segment_ids'], catalog_ids)
                if not set(edit['source_segment_ids']) & set(fact['source']['citation_ids']):
                    raise ValueError('layer1.repair.source: cite the operation and key definition together')
            checked_cell = validate_json_schema(edit['value'], cell_schema(descriptor), explain_any_of=True)
            if not checked_cell['passed']:
                raise RepairPatchError('layer1.repair.type: cell violates its field schema',
                    edit_index=edit_index, path=path, value=edit['value'],
                    current_value=fact['fields'].get(field), descriptor=descriptor,
                    constraints=checked_cell['violations'], objects=candidate['structure']['objects'])
            old_cell = fact['fields'].get(field)
            confirmed_change = any(d['path'] == path and d['code'] == 'source.contradicted'
                                   for d in context['diagnostics'])
            formula_change = any(d['path'] == path and d['code'] in {
                'crypto.formula_inputs', 'crypto.formula_output'}
                and isinstance(d.get('expected_value'), list)
                and edit['value']['status'] == 'specified'
                and isinstance(edit['value']['value'], list)
                and set(edit['value']['value']) == set(d['expected_value'])
                for d in context['diagnostics'])
            if (isinstance(old_cell, dict) and old_cell.get('status') == 'specified'
                    and (edit['value']['status'] != 'specified'
                         or (old_cell.get('value') and edit['value']['value'] in ('', [])))
                    and not confirmed_change):
                raise ValueError('layer1.repair.preservation: reference correction cannot erase specified content')
            if (descriptor in ARRAY_FIELDS and descriptor in REFERENCE_KINDS
                    and isinstance(old_cell, dict) and old_cell.get('status') == 'specified'
                    and isinstance(old_cell.get('value'), list) and not confirmed_change and not formula_change):
                old_values = old_cell['value']
                new_values = edit['value']['value']
                kinds = {row['id']: row['kind'] for row in candidate['structure']['objects']}
                kinds.update({row['id']: 'fact' for _, row in _facts(candidate)})
                retained = (old for old in old_values
                            if isinstance(old, str)
                            and kinds.get(old) in REFERENCE_KINDS[descriptor])
                remaining = iter(new_values)
                if any(not any(new == old for new in remaining) for old in retained):
                    raise ValueError('layer1.repair.preservation: keep valid references in order')
            try:
                _typed_references(candidate, descriptor, edit["value"])
            except ValueError as exc:
                values = (edit['value']['value'] if descriptor in ARRAY_FIELDS
                          else [edit['value']['value']])
                kinds = {row['id']: row['kind'] for row in candidate['structure']['objects']}
                kinds.update({row['id']: 'fact' for _, row in _facts(candidate)})
                offender = next((identity for identity in values
                                 if not (descriptor == 'scope' and identity == 'protocol')
                                 and kinds.get(identity) not in REFERENCE_KINDS[descriptor]), None)
                actual_kind = kinds.get(offender)
                raise RepairPatchError(str(exc), edit_index=edit_index, path=path,
                    value=edit['value'], current_value=old_cell, descriptor=descriptor,
                    constraints=[{'code': 'reference.missing' if actual_kind is None else 'reference.kind',
                                  'actual': offender, 'actual_kind': actual_kind,
                                  'expected_kinds': sorted(REFERENCE_KINDS[descriptor])}],
                    objects=candidate['structure']['objects']) from exc
            fact["fields"][field] = deepcopy(edit["value"])
        elif operation == "add_object":
            fact_id, obj = edit["for_fact_id"], edit["object"]
            if fact_id not in context["allowed"]["add_message_for_fact_ids"] or not isinstance(obj, dict):
                raise ValueError("layer1.repair.scope: new object is outside diagnosed message reference")
            target_fact = next((fact for _, fact in _facts(candidate) if fact["id"] == fact_id), None)
            if target_fact is None or target_fact["kind"] != "message":
                raise ValueError("layer1.repair.scope: target message fact changed")
            _same_citation(target_fact["source"].get("citation_ids", []), edit["source_segment_ids"], catalog_ids)
            old_message = str(target_fact["fields"]["message"].get("value", ""))
            referenced_object = next((row for row in candidate["structure"]["objects"]
                                      if row["id"] == old_message), None)
            old_name = referenced_object.get("name", "") if referenced_object else old_message
            if (set(obj) != {"id", "kind", "name", "aliases", "scope", "source"}
                    or obj["kind"] != "message" or not validate_json_schema(obj["id"], id_schema())["passed"]
                    or not isinstance(obj["name"], str) or not obj["name"].strip()
                    or obj["name"] not in old_name
                    or not _name_grounded(obj["name"], edit["source_segment_ids"], catalog_ids)
                    or not isinstance(obj["scope"], dict)
                    or obj["scope"].get("status") != target_fact["fields"]["scope"]["status"]
                    or obj["scope"].get("value") != target_fact["fields"]["scope"]["value"]
                    or obj["source"] != target_fact["source"]):
                raise ValueError("layer1.repair.type: new message must match the cited existing message fact")
            if (not isinstance(obj["aliases"], list) or any(
                    not isinstance(alias, str) or not alias.strip()
                    or not any(alias in catalog_ids[identity] for identity in edit["source_segment_ids"])
                    for alias in obj["aliases"])):
                raise ValueError("layer1.repair.source: new message aliases must occur verbatim in cited segments")
            all_ids = {row["id"] for row in candidate["structure"]["objects"]}
            all_ids.update(fact["id"] for _, fact in _facts(candidate))
            all_ids.update(row["id"] for key in ("relations", "statements", "logic_groups")
                           for row in candidate["structure"].get(key, []))
            if obj["id"] in all_ids:
                raise ValueError("layer1.repair.scope: duplicate object ID")
            candidate["structure"]["objects"].append(deepcopy(obj))
        else:
            identity = edit["fact_id"]
            authority = 'move_fact_ids' if operation == 'move_fact' else 'remove_fact_ids'
            if identity not in context["allowed"].get(authority, []):
                raise ValueError("layer1.repair.scope: fact outside diagnosed errors")
            found = next(((path, fact) for path, fact in _facts(candidate) if fact["id"] == identity), None)
            if found is None:
                raise ValueError("layer1.repair.scope: fact no longer exists")
            path, fact = found
            _same_citation(fact["source"].get("citation_ids", []), edit["source_segment_ids"], catalog_ids)
            match = re.fullmatch(r"/structure/modules/([^/]+)/([^/]+)/(\d+)", path)
            module, bucket, index = match.groups()
            rows = candidate["structure"]["modules"][module][bucket]
            if operation == "move_fact":
                dest_module, dest_bucket = edit["to_module"], edit["to_bucket"]
                if any(d['code'] == 'module.network_key' and d['fact_id'] == identity
                       for d in context['diagnostics']) and (dest_module, dest_bucket) != ('interaction', 'facts'):
                    raise ValueError('layer1.repair.scope: network key must move to interaction')
                if fact["kind"] not in MODULE_BUCKETS_11.get(dest_module, {}).get(dest_bucket, ()):
                    raise ValueError("layer1.repair.type: destination cannot contain this fact kind")
                refs = edit["affected_reference_ids"]
                if (not isinstance(refs, list) or len(set(refs)) != len(refs)
                        or sorted(refs) != _inbound_reference_ids(candidate, identity)):
                    raise ValueError("layer1.repair.scope: affected_reference_ids must list every inbound reference")
                candidate["structure"]["modules"][dest_module][dest_bucket].append(rows.pop(int(index)))
            else:
                linked = [row for row in candidate["structure"]["relations"]
                          if identity in (row["from_id"], row["to_id"])]
                affected = edit["affected_relation_ids"]
                if (not isinstance(affected, list) or len(set(affected)) != len(affected)
                        or sorted(affected) != sorted(row["id"] for row in linked)):
                    raise ValueError("layer1.repair.scope: affected_relation_ids must list every linked relation")
                for relation in linked:
                    if not set(edit["source_segment_ids"]) & set(relation["source"]["citation_ids"]):
                        raise ValueError("layer1.repair.source: linked relation lacks shared cited source")
                for _, other in _facts(candidate):
                    if other["id"] == identity:
                        continue
                    for field, cell in other["fields"].items():
                        if (FIELDS[other['kind']][field] in REFERENCE_KINDS and cell['status']=='specified'
                                and (cell['value']==identity or isinstance(cell['value'],list) and identity in cell['value'])):
                            raise ValueError("layer1.repair.scope: fact remains referenced by another fact")
                rows.pop(int(index))
                if linked:
                    candidate["structure"]["relations"] = [row for row in candidate["structure"]["relations"]
                        if row["id"] not in affected]
                    derived_changes.extend({"removed_relation_id": row["id"],
                                            "because_removed_fact_id": identity} for row in linked)
                for statement in candidate["structure"]["statements"]:
                    if identity in statement["fact_ids"]:
                        statement["fact_ids"].remove(identity)
                        statement["status"] = "unresolved"
                        if fact["kind"] == "state" and "storage mechanism remains unresolved" not in statement["note"]:
                            statement["note"] += " [Layer 1 repair: storage mechanism remains unresolved.]"
                        derived_changes.append({"statement_id": statement["id"],
                                                "removed_fact_id": identity,
                                                "remaining_behavior_fact_ids": list(statement["fact_ids"]),
                                                "status": "unresolved"})
    if failure_trace is not None:
        failure_trace.clear()
    after = inspect_candidate(candidate, source_text=source_text)
    structurally_valid = after['schema_passed'] and not after['structural_conflicts']
    if patch['decision'] == 'patch':
        if canonical_sha256(candidate) == canonical_sha256(proposal):
            raise RepairOutcomeError('layer1.repair.no_change: patch did not change the candidate',
                stage='no_change', parent=proposal, candidate=candidate, patch=patch,
                before=current_inspection, after=after)
        if not structurally_valid:
            # Staging never grants new edit authority. Require a strict reduction
            # in deterministic errors and retain every remaining diagnostic.
            def errors(report):
                return {canonical_sha256({k: d.get(k) for k in ('code', 'path', 'actual')})
                        for d in report['deterministic_diagnostics']}
            if (context['transaction_mode'] != 'working_candidate'
                    or not errors(after) < errors(current_inspection)
                    or after['nonlocal_error_paths']):
                raise RepairOutcomeError(
                    'layer1.repair.transaction: candidate still has structural errors or new errors; parent unchanged',
                    stage='postcheck', parent=proposal, candidate=candidate, patch=patch,
                    before=current_inspection, after=after)
        else:
            from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
            try:
                compile_anchored_extraction(candidate, source_text=source_text)
            except (ValueError, KeyError, TypeError) as exc:
                raise RepairOutcomeError(
                    'layer1.repair.transaction: full source validation failed; parent unchanged',
                    stage='source_validation', parent=proposal, candidate=candidate,
                    patch=patch, before=current_inspection, after=after,
                    compiler_error=exc) from exc
    body = {"schema_version": RECEIPT_VERSION, "round_index": context["round_index"],
            "decision": patch["decision"], "source_sha256": context["source_sha256"],
            "original_response_sha256": context["original_response_sha256"],
            "parent_attempt_sha256": context["parent_attempt_sha256"],
            "parent_candidate_sha256": context["parent_candidate_sha256"],
            "context_sha256": context["context_sha256"], "patch_sha256": canonical_sha256(patch),
            "candidate_sha256": canonical_sha256(candidate), "diagnostics_after_sha256": canonical_sha256(after),
            "dependency_impact": patch_impact(proposal, patch),
            'registered_objects': registered_objects,
            "derived_changes": derived_changes, "schema_passed": after["schema_passed"],
            'candidate_status': 'structurally_valid' if structurally_valid else 'working_candidate',
            "structural_conflicts": bool(after["structural_conflicts"]),
            "semantic_fidelity_passed": False, "security_verified": False}
    return candidate, {**body, "receipt_sha256": canonical_sha256(body)}


def apply_repair_patch(proposal, patch, context, *, source_text, original_response):
    """Apply a bounded patch and identify an unambiguously failed edit."""
    failure_trace = {}
    try:
        return _apply_repair_patch_impl(proposal, patch, context,
            source_text=source_text, original_response=original_response,
            failure_trace=failure_trace)
    except ValueError as exc:
        if hasattr(exc, 'diagnostic') or not str(exc).startswith((
                'layer1.repair.scope:', 'layer1.repair.type:',
                'layer1.repair.references:', 'layer1.repair.source:',
                'layer1.repair.preservation:')):
            raise
        edits = patch.get('edits') if isinstance(patch, dict) else None
        edit_index = failure_trace.get('edit_index')
        if (not isinstance(edit_index, int) or not isinstance(edits, list)
                or not 0 <= edit_index < len(edits)):
            edit_index = 0 if isinstance(edits, list) and len(edits) == 1 else None
        edit = edits[edit_index] if edit_index is not None \
            and isinstance(edits[edit_index], dict) else None
        path = edit.get('path') if edit is not None else None
        if path is None and edit is not None:
            identity_field = 'fact_id' if 'fact_id' in edit else 'for_fact_id'
            identity = edit.get(identity_field)
            try:
                path = next((item_path for item_path, fact in _facts(proposal)
                             if fact['id'] == identity), None)
            except (KeyError, TypeError, ValueError):
                path = None
            if path is None and edit_index is not None and identity is not None:
                path = f'/edits/{edit_index}/{identity_field}'
        if not isinstance(path, str):
            path = '$'
        matching = next((row for row in context.get('diagnostics', [])
                         if row.get('path') == path), {}) if isinstance(context, dict) else {}
        expected = matching.get('expected_kind') or 'host-authorized patch target'
        expected_reference_kinds = REFERENCE_KINDS.get(expected, ()) \
            if isinstance(expected, str) else ()
        structure = proposal.get('structure') if isinstance(proposal, dict) else None
        objects = structure.get('objects', []) if isinstance(structure, dict) else []
        diagnostic = {
            'schema_version': 'sylph-tr.layer1-patch-boundary-diagnostic/1.0',
            'code': str(exc).split(':', 1)[0], 'stage': 'patch_authorization',
            'edit_index': edit_index if edit is not None else None, 'path': path,
            'current_value': _candidate_value_at_path(proposal, path),
            'attempted_value': deepcopy(edit.get('value', edit.get('fact_id',
                edit.get('for_fact_id')))) if edit is not None else None,
            'expected_kind': expected,
            'related_objects': [{'id': row['id'], 'kind': row['kind'],
                                 'name': row.get('name')}
                                for row in objects if isinstance(row, dict)
                                and row.get('kind') in expected_reference_kinds],
            'source_segment_ids': deepcopy(edit.get('source_segment_ids', []))
                if edit is not None else [],
            'constraints': [{'code': str(exc).split(':', 1)[0],
                             'path': path, 'message': str(exc)}],
            'parent_candidate_sha256': canonical_sha256(proposal),
            'patch_sha256': canonical_sha256(patch),
        }
        raise RepairPatchBoundaryError(str(exc), diagnostic) from exc
