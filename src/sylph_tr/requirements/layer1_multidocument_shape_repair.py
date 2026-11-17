"""Document-bound, source-cited shape repair for a malformed 2.4 candidate.

Only schema-diagnosed containers may change. A successful patch establishes
structure and citation validity, never semantic fidelity.
"""

from copy import deepcopy

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_checks import structure_checker_sha256
from sylph_tr.requirements.layer1_manual_revision import validate_manual_revision
from sylph_tr.requirements.layer1_multi_source_extraction import (
    multidocument_extraction_schema,
)
from sylph_tr.requirements.layer1_multidocument_repair import inspect_multidocument_candidate
from sylph_tr.requirements.layer1_shape_repair import (
    _malformed_paths, _schema_failure_location, _value_at_pointer,
    shape_repair_patch_schema,
)
from sylph_tr.requirements.layer1_source_versions import (
    source_version_catalog, validate_source_version,
)


CONTEXT_VERSION = 'sylph-tr.layer1-multidocument-shape-repair-context/1.0'
QUESTION_CONTEXT_VERSION = 'sylph-tr.layer1-multidocument-shape-repair-context/1.1'
PATCH_VERSION = 'sylph-tr.layer1-multidocument-shape-repair-patch/1.0'
QUESTION_PATCH_VERSION = 'sylph-tr.layer1-multidocument-shape-repair-patch/1.1'
RECEIPT_VERSION = 'sylph-tr.layer1-multidocument-shape-repair-receipt/1.0'
QUESTION_RECEIPT_VERSION = 'sylph-tr.layer1-multidocument-shape-repair-receipt/1.1'
DIAGNOSTIC_VERSION = 'sylph-tr.layer1-multidocument-shape-repair-diagnostic/1.0'


class MultidocumentShapeRepairPatchError(ValueError):
    def __init__(self, code, detail, *, path=None, edit_index=None, constraints=None,
                 parent=None, context=None, attempted_value=None,
                 expected_kind='diagnosed malformed container', patch_field_path=None):
        super().__init__(code + ': ' + detail)
        structure = parent.get('structure') if isinstance(parent, dict) else None
        objects = structure.get('objects') if isinstance(structure, dict) else None
        self.diagnostic = {'schema_version': DIAGNOSTIC_VERSION, 'code': code,
            'path': path, 'edit_index': edit_index,
            'current_value': _value_at_pointer(parent, path),
            'attempted_value': deepcopy(attempted_value),
            'expected_kind': expected_kind,
            'constraints': deepcopy(constraints or []),
            'allowed_shape_paths': deepcopy(context.get('allowed_shape_paths', []))
                if isinstance(context, dict) else [],
            'related_objects': [{'id': row['id'], 'kind': row['kind'],
                'name': row.get('name')} for row in objects[:64]
                if isinstance(row, dict) and 'id' in row and 'kind' in row]
                if isinstance(objects, list) else [],
            'repairable': False,
            **({'patch_field_path': patch_field_path} if patch_field_path else {})}


def multidocument_shape_repairable(candidate, inspection):
    return (isinstance(candidate, dict)
            and inspection.get('schema_passed') is False
            and not any(row.get('code') == 'schema.additional_property'
                        for row in inspection.get('schema_violations', []))
            and bool(_repair_paths(candidate, inspection)))


def _question_paths(candidate, inspection):
    if not isinstance(candidate, dict):
        return []
    sections = candidate.get('sections')
    if not isinstance(sections, dict):
        return []
    paths = []
    for pointer in inspection.get('allowed', {}).get('section_question_paths', []):
        parts = pointer.split('/')
        if (len(parts) == 4 and parts[0] == '' and parts[1] == 'sections'
                and parts[3] == 'question'
                and isinstance(sections.get(parts[2]), dict)
                and not isinstance(sections[parts[2]].get('question'), str)):
            paths.append(('sections', parts[2], 'question'))
    return paths


def _repair_paths(candidate, inspection):
    return _malformed_paths(candidate, inspection) + _question_paths(candidate, inspection)


def multidocument_shape_repair_patch_schema(*, question_mode=False):
    schema = shape_repair_patch_schema()
    schema['properties']['schema_version']['const'] = (
        QUESTION_PATCH_VERSION if question_mode else PATCH_VERSION)
    if question_mode:
        schema['properties']['edits']['items']['properties']['op'] = {
            'enum': ['replace_malformed_container', 'replace_malformed_question']}
    return schema


def _atomic_shape_paths(paths):
    """Containers needed to enumerate entities cannot be repaired piecemeal."""
    def required(path):
        return (isinstance(path[-1], int)
                or path in {('sections',), ('citations',), ('structure',)}
                or len(path) == 2 and path[0] == 'structure' and
                    path[1] in {'objects', 'relations', 'statements', 'logic_groups', 'modules'}
                or len(path) in {3, 4} and path[:2] == ('structure', 'modules'))
    return [path for path in paths if required(path)]


def build_multidocument_shape_repair_context(candidate, source_version,
                                             original_response, inspection, *,
                                             round_index, parent_attempt_sha256):
    version = validate_source_version(source_version)
    if type(round_index) is not int or not 1 <= round_index <= 2:
        raise ValueError('layer1.multidocument_shape_repair.budget: at most two rounds')
    actual = inspect_multidocument_candidate(candidate, version)
    if actual != inspection:
        raise ValueError('layer1.multidocument_shape_repair.binding: diagnostics changed')
    if not multidocument_shape_repairable(candidate, inspection):
        raise ValueError('layer1.multidocument_shape_repair.unsupported: no diagnosed container')
    paths = _repair_paths(candidate, inspection)
    question_paths = _question_paths(candidate, inspection)
    atomic_paths = _atomic_shape_paths(_malformed_paths(candidate, inspection))
    if len(paths) > 32 or len(atomic_paths) > 16:
        raise ValueError('layer1.multidocument_shape_repair.unsupported: atomic scope exceeds budget')
    segments = source_version_catalog(version)['segments']
    body = {'schema_version': QUESTION_CONTEXT_VERSION if question_paths else CONTEXT_VERSION,
        'repair_mode': 'shape',
        'structure_checker_sha256': structure_checker_sha256(),
        'round_index': round_index,
        'source_sha256': version['original_source_sha256'],
        'source_version_sha256': version['source_version_sha256'],
        'schema_sha256': canonical_sha256(multidocument_extraction_schema(version)),
        'original_response_sha256': canonical_sha256(original_response),
        'parent_candidate_sha256': canonical_sha256(candidate),
        'parent_attempt_sha256': parent_attempt_sha256,
        'diagnostics_sha256': canonical_sha256(inspection),
        'allowed_shape_paths': ['/' + '/'.join(map(str, path)) for path in paths],
        **({'allowed_question_paths': ['/' + '/'.join(map(str, path))
                                     for path in question_paths]} if question_paths else {}),
        'required_atomic_shape_paths': ['/' + '/'.join(map(str, path))
                                        for path in atomic_paths],
        'allowed_scope_sha256': canonical_sha256(paths),
        'diagnostics': deepcopy(inspection['diagnostics']),
        'source_segments': [{key: row[key] for key in
            ('id', 'document_id', 'source_kind', 'document_sha256', 'start', 'end', 'text')}
            for row in segments],
        'authority': 'document_citations_and_shape_scope_not_semantic_approval'}
    return {**body, 'context_sha256': canonical_sha256(body)}


def apply_multidocument_shape_repair_patch(candidate, patch, context,
                                           source_version, original_response):
    version = validate_source_version(source_version)
    if not isinstance(context, dict):
        raise MultidocumentShapeRepairPatchError(
            'layer1.multidocument_shape_repair.binding', 'missing context')
    try:
        inspection = inspect_multidocument_candidate(candidate, version)
        expected = build_multidocument_shape_repair_context(candidate, version,
            original_response, inspection, round_index=context['round_index'],
            parent_attempt_sha256=context['parent_attempt_sha256'])
    except (KeyError, TypeError, ValueError) as exc:
        raise MultidocumentShapeRepairPatchError(
            'layer1.multidocument_shape_repair.binding', 'context changed') from exc
    if context != expected:
        raise MultidocumentShapeRepairPatchError(
            'layer1.multidocument_shape_repair.binding',
            'source, schema, candidate or diagnostics changed')
    question_mode = bool(context.get('allowed_question_paths'))
    checked = validate_json_schema(patch,
        multidocument_shape_repair_patch_schema(question_mode=question_mode))
    if not checked['passed'] or patch['context_sha256'] != context['context_sha256']:
        violation = checked['violations'][0] if checked['violations'] else None
        field_path = violation.get('path') if violation else '$.context_sha256'
        edit_index, path, attempted = _schema_failure_location(patch, field_path)
        raise MultidocumentShapeRepairPatchError(
            'layer1.multidocument_shape_repair.binding', 'invalid or stale patch',
            path=path, edit_index=edit_index, parent=candidate, context=context,
            attempted_value=attempted,
            expected_kind='current versioned shape patch',
            patch_field_path=field_path,
            constraints=checked['violations'][:32])
    edits = patch['edits']
    if (patch['decision'] == 'patch') != bool(edits):
        raise MultidocumentShapeRepairPatchError(
            'layer1.multidocument_shape_repair.binding', 'decision and edits disagree',
            parent=candidate, context=context,
            constraints=['nonempty edits exactly when decision is patch'])
    revised = deepcopy(candidate)
    if patch['decision'] == 'patch':
        allowed = {('/' + '/'.join(map(str, path))): path
                   for path in _repair_paths(candidate, inspection)}
        question_paths = set(context.get('allowed_question_paths', []))
        seen = set()
        evidence = []
        for index, edit in enumerate(edits):
            path = edit['path']
            if path not in allowed or path in seen:
                raise MultidocumentShapeRepairPatchError(
                    'layer1.multidocument_shape_repair.scope',
                    'replace only a distinct diagnosed container',
                    path=path, edit_index=index,
                    attempted_value=edit['value'], parent=candidate, context=context,
                    constraints=['allowed_shape_paths'])
            question_edit = path in question_paths
            if (edit['op'] != ('replace_malformed_question' if question_edit
                              else 'replace_malformed_container')):
                raise MultidocumentShapeRepairPatchError(
                    'layer1.multidocument_shape_repair.scope',
                    'operation does not match the diagnosed field type',
                    path=path, edit_index=index, parent=candidate, context=context,
                    attempted_value=edit['value'],
                    constraints=['replace_malformed_question only for question paths'])
            if (question_edit and (not isinstance(edit['value'], str)
                    or not edit['value'].strip() or len(edit['value']) > 3000)):
                raise MultidocumentShapeRepairPatchError(
                    'layer1.multidocument_shape_repair.preservation',
                    'section question needs nonempty bounded text',
                    path=path, edit_index=index, parent=candidate, context=context,
                    attempted_value=edit['value'], expected_kind='nonempty question string',
                    constraints=['type string', 'minLength 1', 'maxLength 3000'])
            seen.add(path)
            parts = allowed[path]
            node = revised
            for part in parts[:-1]:
                node = node[part]
            node[parts[-1]] = deepcopy(edit['value'])
            evidence.extend(edit['change_evidence'])
        if not set(context['required_atomic_shape_paths']) <= seen:
            raise MultidocumentShapeRepairPatchError(
                'layer1.multidocument_shape_repair.scope',
                'unidentified rows must be restored atomically',
                parent=candidate, context=context,
                constraints=['required_atomic_shape_paths'])
        try:
            validate_manual_revision(candidate, revised, evidence, version)
        except ValueError as exc:
            edit_index = 0 if len(edits) == 1 else None
            raise MultidocumentShapeRepairPatchError(
                'layer1.multidocument_shape_repair.source', str(exc),
                path=edits[0]['path'] if edit_index == 0 else None,
                edit_index=edit_index, parent=candidate, context=context,
                attempted_value=edits[0]['value'] if edit_index == 0 else None,
                constraints=['source-cited changed entity and no outside edits']) from exc
        after = inspect_multidocument_candidate(revised, version)
        remaining = _repair_paths(revised, after)
        before_violations = {(row.get('code'), row.get('path'))
                             for row in inspection['schema_violations']}
        after_violations = {(row.get('code'), row.get('path'))
                            for row in after['schema_violations']}
        if (not set(remaining) < set(allowed.values())
                or not after_violations <= before_violations):
            edit_index = 0 if len(edits) == 1 else None
            raise MultidocumentShapeRepairPatchError(
                'layer1.multidocument_shape_repair.transaction',
                'no bounded shape progress or new schema error',
                path=edits[0]['path'] if edit_index == 0 else None,
                edit_index=edit_index, parent=candidate, context=context,
                attempted_value=edits[0]['value'] if edit_index == 0 else None,
                constraints=[{'remaining_shape_paths': [list(path) for path in remaining],
                              'new_schema_violations': list(after_violations - before_violations)}])
    else:
        after = inspection
    structurally_valid = (after['schema_passed'] and not after['nonlocal_error_paths']
                          and not after['structural_conflicts'])
    body = {'schema_version': QUESTION_RECEIPT_VERSION if question_mode else RECEIPT_VERSION,
        'round_index': context['round_index'], 'decision': patch['decision'],
        'source_sha256': context['source_sha256'],
        'source_version_sha256': context['source_version_sha256'],
        'schema_sha256': context['schema_sha256'],
        'original_response_sha256': context['original_response_sha256'],
        'parent_attempt_sha256': context['parent_attempt_sha256'],
        'parent_candidate_sha256': context['parent_candidate_sha256'],
        'diagnostics_sha256': context['diagnostics_sha256'],
        'allowed_scope_sha256': context['allowed_scope_sha256'],
        'context_sha256': context['context_sha256'],
        'patch_sha256': canonical_sha256(patch),
        'candidate_sha256': canonical_sha256(revised),
        'diagnostics_after_sha256': canonical_sha256(after),
        'allowed_shape_paths': context['allowed_shape_paths'],
        'candidate_status': 'structurally_valid' if structurally_valid else 'working_candidate',
        'semantic_fidelity_passed': False, 'security_verified': False}
    return revised, {**body, 'receipt_sha256': canonical_sha256(body)}
