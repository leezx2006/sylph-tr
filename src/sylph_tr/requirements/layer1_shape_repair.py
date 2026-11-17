"""Source-cited, path-limited repairs for malformed Layer 1 containers.

This stage does not construct a dependency graph from an uninspectable parent.
It never certifies that a reconstructed container faithfully represents prose.
"""

from copy import deepcopy
import re

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_extraction import (
    anchored_extraction_schema, compile_anchored_extraction, source_catalog,
)
from sylph_tr.requirements.layer1_manual_revision import validate_manual_revision
from sylph_tr.requirements.layer1_schema import MODULE_BUCKETS_11
from sylph_tr.requirements.layer1_source_repair import inspect_candidate


CONTEXT_VERSION = 'sylph-tr.layer1-shape-repair-context/1.0'
ROW_CONTEXT_VERSION = 'sylph-tr.layer1-shape-repair-context/1.1'
PATCH_VERSION = 'sylph-tr.layer1-shape-repair-patch/1.0'
RECEIPT_VERSION = 'sylph-tr.layer1-shape-repair-receipt/1.0'
DIAGNOSTIC_VERSION = 'sylph-tr.layer1-shape-repair-diagnostic/1.0'


def _value_at_pointer(candidate, pointer):
    if not isinstance(pointer, str) or not pointer.startswith('/'):
        return None
    value = candidate
    try:
        for part in pointer.split('/')[1:]:
            value = value[int(part)] if isinstance(value, list) else value[part]
    except (IndexError, KeyError, TypeError, ValueError):
        return None
    return deepcopy(value)


class ShapeRepairPatchError(ValueError):
    def __init__(self, code, explanation, *, edit_index, path, attempted_value,
                 parent, context, constraints,
                 expected_kind='diagnosed malformed container', patch_field_path=None):
        super().__init__(code + ': ' + explanation)
        self.diagnostic = {'schema_version': DIAGNOSTIC_VERSION, 'code': code,
            'edit_index': edit_index, 'path': path,
            'current_value': _value_at_pointer(parent, path),
            'attempted_value': deepcopy(attempted_value),
            'expected_kind': expected_kind,
            'constraints': deepcopy(constraints),
            'allowed_shape_paths': deepcopy(context['allowed_shape_paths']),
            'required_atomic_shape_paths': deepcopy(
                context.get('required_atomic_shape_paths', [])),
            'related_objects': [],
            **({'patch_field_path': patch_field_path} if patch_field_path is not None else {})}


def _edit_failure_location(edits):
    if len(edits) == 1:
        return 0, edits[0]['path'], edits[0]['value']
    return None, None, None


def _schema_failure_location(patch, wire_path):
    match = re.match(r'^\$\.edits\[(\d+)\](?:\.|$)', wire_path)
    if not match or not isinstance(patch, dict) or not isinstance(patch.get('edits'), list):
        return None, None, None
    index = int(match.group(1))
    if index >= len(patch['edits']) or not isinstance(patch['edits'][index], dict):
        return index, None, None
    edit = patch['edits'][index]
    path = edit.get('path')
    return index, path if isinstance(path, str) else None, edit.get('value')


def _wire_path(parts):
    return '$' + ''.join(f'[{part}]' if isinstance(part, int) else f'.{part}'
                         for part in parts)


def _malformed_paths(candidate, inspection):
    """Return only schema-diagnosed containers whose parent is traversable."""
    if not isinstance(candidate, dict):
        return []
    violations = {row.get('path') for row in inspection.get('schema_violations', [])}
    result = []

    def include(parts, value, expected):
        if not isinstance(value, expected) and _wire_path(parts) in violations:
            result.append(tuple(parts))
            return True
        return False

    if not include(('sections',), candidate.get('sections'), dict):
        sections = candidate.get('sections')
        if isinstance(sections, dict):
            for name in MODULE_BUCKETS_11:
                include(('sections', name), sections.get(name), dict)
    include(('citations',), candidate.get('citations'), list)
    if include(('structure',), candidate.get('structure'), dict):
        return result
    structure = candidate.get('structure')
    if not isinstance(structure, dict):
        return result
    for name in ('objects', 'relations', 'statements', 'logic_groups'):
        if include(('structure', name), structure.get(name), list):
            continue
        rows = structure.get(name)
        if isinstance(rows, list):
            for index, row in enumerate(rows):
                if not include(('structure', name, index), row, dict):
                    if isinstance(row, dict):
                        include(('structure', name, index, 'source'),
                                row.get('source'), dict)
    if include(('structure', 'modules'), structure.get('modules'), dict):
        return result
    modules = structure.get('modules')
    if not isinstance(modules, dict):
        return result
    for module, buckets_contract in MODULE_BUCKETS_11.items():
        module_path = ('structure', 'modules', module)
        if include(module_path, modules.get(module), dict):
            continue
        buckets = modules.get(module)
        if not isinstance(buckets, dict):
            continue
        for bucket in buckets_contract:
            bucket_path = (*module_path, bucket)
            if include(bucket_path, buckets.get(bucket), list):
                continue
            rows = buckets.get(bucket)
            if not isinstance(rows, list):
                continue
            for index, row in enumerate(rows):
                if include((*bucket_path, index), row, dict):
                    continue
                if isinstance(row, dict):
                    include((*bucket_path, index, 'fields'), row.get('fields'), dict)
                    include((*bucket_path, index, 'source'), row.get('source'), dict)
    return result


def shape_repairable(candidate, inspection):
    return (inspection.get('consistency_status') == 'uninspectable'
            and not any(row.get('code') == 'schema.additional_property'
                        for row in inspection.get('schema_violations', []))
            and bool(_malformed_paths(candidate, inspection)))


def shape_repair_patch_schema():
    citation_ids = {'type': 'array', 'minItems': 1,
                    'items': {'type': 'string'}}
    evidence = {'type': 'object', 'additionalProperties': False,
        'required': ['kind', 'id', 'source_segment_ids', 'reason'],
        'properties': {'kind': {'type': 'string'}, 'id': {'type': 'string'},
            'source_segment_ids': citation_ids, 'reason': {'type': 'string', 'minLength': 1}}}
    edit = {'type': 'object', 'additionalProperties': False,
        'required': ['op', 'path', 'value', 'change_evidence'],
        'properties': {'op': {'const': 'replace_malformed_container'},
            'path': {'type': 'string'}, 'value': {},
            'change_evidence': {'type': 'array', 'maxItems': 512, 'items': evidence}}}
    return {'type': 'object', 'additionalProperties': False,
        'required': ['schema_version', 'context_sha256', 'decision', 'edits', 'reason'],
        'properties': {'schema_version': {'const': PATCH_VERSION},
            'context_sha256': {'type': 'string', 'pattern': '^[0-9a-f]{64}$'},
            'decision': {'enum': ['patch', 'information_needed', 'unsupported']},
            'edits': {'type': 'array', 'maxItems': 16, 'items': edit},
            'reason': {'type': 'string', 'minLength': 1}}}


def build_shape_repair_context(request, raw_response, candidate, inspection, *,
                               round_index, parent_attempt_sha256=None):
    if type(round_index) is not int or not 1 <= round_index <= 2:
        raise ValueError('layer1.shape_repair.budget: at most two repair rounds')
    source = request.get('natural_language') if isinstance(request, dict) else None
    if (not isinstance(request, dict)
            or request.get('outline_format') not in ('structured_v2_3', 'structured_v2_5')
            or not isinstance(source, str)):
        raise ValueError('layer1.shape_repair.input: anchored extraction required')
    revision = '2.5' if request['outline_format'] == 'structured_v2_5' else '2.3'
    actual = inspect_candidate(candidate, source_text=source, revision=revision)
    if actual != inspection:
        raise ValueError('layer1.shape_repair.binding: diagnostics changed')
    paths = _malformed_paths(candidate, inspection)
    if not shape_repairable(candidate, inspection):
        raise ValueError('layer1.shape_repair.unsupported: no diagnosed container to restore')
    if len(paths) > 32:
        raise ValueError('layer1.shape_repair.unsupported: diagnosed containers exceed two patches')
    atomic_rows = [path for path in paths if isinstance(path[-1], int)]
    if len(atomic_rows) > 16:
        raise ValueError('layer1.shape_repair.unsupported: unidentified entity rows exceed one atomic patch')
    catalog = source_catalog(source, granularity='sentence')
    body = {'schema_version': ROW_CONTEXT_VERSION if atomic_rows else CONTEXT_VERSION,
        'repair_mode': 'shape',
        'round_index': round_index, 'source_sha256': text_sha256(source),
        'request_sha256': canonical_sha256(request),
        'schema_sha256': canonical_sha256(anchored_extraction_schema(source, revision=revision)),
        'original_response_sha256': canonical_sha256(raw_response),
        'parent_candidate_sha256': canonical_sha256(candidate),
        'parent_attempt_sha256': parent_attempt_sha256,
        'diagnostics_sha256': canonical_sha256(inspection),
        'allowed_shape_paths': ['/' + '/'.join(map(str, path)) for path in paths],
        **({'required_atomic_shape_paths': ['/' + '/'.join(map(str, path))
                                            for path in atomic_rows]} if atomic_rows else {}),
        'allowed_scope_sha256': canonical_sha256(paths),
        'diagnostics': deepcopy(inspection['diagnostics']),
        'source_segments': [{'id': row['id'], 'start': row['start'],
                             'end': row['end'], 'text': row['text']}
                            for row in catalog['segments']],
        'authority': 'source_citations_and_shape_scope_not_semantic_approval'}
    # Historical records without this field retain their original 2.3 binding.
    if revision != '2.3':
        body['extraction_revision'] = revision
    return {**body, 'context_sha256': canonical_sha256(body)}


def apply_shape_repair_patch(candidate, patch, context, *, source_text,
                             original_response):
    if not isinstance(context, dict):
        raise ValueError('layer1.shape_repair.binding: invalid context')
    revision = context.get('extraction_revision', '2.3')
    if revision not in ('2.3', '2.5'):
        raise ValueError('layer1.shape_repair.binding: unsupported extraction revision')
    inspection = inspect_candidate(candidate, source_text=source_text, revision=revision)
    paths = _malformed_paths(candidate, inspection)
    atomic_rows = [path for path in paths if isinstance(path[-1], int)]
    if (context.get('schema_version') !=
            (ROW_CONTEXT_VERSION if atomic_rows else CONTEXT_VERSION)
            or context.get('repair_mode') != 'shape'
            or context.get('source_sha256') != text_sha256(source_text)
            or context.get('original_response_sha256') != canonical_sha256(original_response)
            or context.get('parent_candidate_sha256') != canonical_sha256(candidate)
            or context.get('schema_sha256') != canonical_sha256(
                anchored_extraction_schema(source_text, revision=revision))
            or context.get('diagnostics_sha256') != canonical_sha256(inspection)
            or context.get('diagnostics') != inspection['diagnostics']
            or context.get('allowed_shape_paths') !=
                ['/' + '/'.join(map(str, path)) for path in paths]
            or ('required_atomic_shape_paths' in context) != bool(atomic_rows)
            or (atomic_rows and context.get('required_atomic_shape_paths') !=
                ['/' + '/'.join(map(str, path)) for path in atomic_rows])
            or context.get('allowed_scope_sha256') != canonical_sha256(paths)
            or context.get('context_sha256') != canonical_sha256({
                key: value for key, value in context.items() if key != 'context_sha256'})):
        raise ValueError('layer1.shape_repair.binding: source, parent, schema or diagnostics changed')
    checked_patch = validate_json_schema(patch, shape_repair_patch_schema())
    if not checked_patch['passed']:
        violation = checked_patch['violations'][0]
        wire_path = violation.get('path', '$')
        edit_index, path, attempted_value = _schema_failure_location(patch, wire_path)
        raise ShapeRepairPatchError('layer1.shape_repair.binding',
            'invalid or stale patch', edit_index=edit_index, path=path,
            attempted_value=attempted_value, parent=candidate, context=context,
            constraints=checked_patch['violations'][:64],
            expected_kind='valid shape repair patch', patch_field_path=wire_path)
    if patch['context_sha256'] != context['context_sha256']:
        raise ShapeRepairPatchError('layer1.shape_repair.binding',
            'invalid or stale patch', edit_index=None, path=None,
            attempted_value=patch['context_sha256'], parent=candidate, context=context,
            constraints=[{'code': 'binding.context_sha256',
                'expected': context['context_sha256'],
                'actual': patch['context_sha256']}],
            expected_kind='current shape repair context hash',
            patch_field_path='$.context_sha256')
    if (patch['decision'] == 'patch') != bool(patch['edits']):
        raise ShapeRepairPatchError('layer1.shape_repair.binding',
            'invalid or stale patch', edit_index=None, path=None,
            attempted_value=patch['edits'], parent=candidate, context=context,
            constraints=[{'code': 'binding.decision_edits',
                'expected': 'nonempty edits exactly when decision is patch',
                'actual': patch['decision']}],
            expected_kind='edits matching the patch decision',
            patch_field_path='$.edits')
    revised = deepcopy(candidate)
    if patch['decision'] == 'patch':
        edits = patch['edits']
        declared = [edit['path'] for edit in edits]
        seen = set()
        for index, edit in enumerate(edits):
            path = edit['path']
            if path in seen or path not in context['allowed_shape_paths']:
                raise ShapeRepairPatchError('layer1.shape_repair.scope',
                    'replace only diagnosed containers', edit_index=index,
                    path=path, attempted_value=edit['value'], parent=candidate,
                    context=context, constraints=[
                        'path must be a distinct diagnosed malformed container'])
            seen.add(path)
        missing_atomic = sorted(set(context.get('required_atomic_shape_paths', []))
                                - set(declared))
        if missing_atomic:
            raise ShapeRepairPatchError('layer1.shape_repair.scope',
                'unidentified entity rows must be restored atomically',
                edit_index=None, path=missing_atomic[0], attempted_value=None,
                parent=candidate, context=context,
                constraints=['include every required atomic shape path in one patch'])
        path_map = {'/' + '/'.join(map(str, path)): path for path in paths}
        evidence = []
        for edit in edits:
            target = revised
            path = path_map[edit['path']]
            for part in path[:-1]:
                target = target[part]
            target[path[-1]] = deepcopy(edit['value'])
            evidence.extend(edit['change_evidence'])
        try:
            validate_manual_revision(candidate, revised, evidence, source_text)
        except ValueError as exc:
            edit_index, path, attempted_value = _edit_failure_location(edits)
            message = str(exc)
            raise ShapeRepairPatchError(message.split(':', 1)[0],
                message.split(':', 1)[-1].strip(), edit_index=edit_index,
                path=path, attempted_value=attempted_value, parent=candidate,
                context=context, constraints=[message]) from exc
        after = inspect_candidate(revised, source_text=source_text, revision=revision)
        if after['consistency_status'] == 'uninspectable':
            remaining = _malformed_paths(revised, after)
            before_violations = {(row.get('code'), row.get('path'))
                                 for row in inspection['schema_violations']}
            after_violations = {(row.get('code'), row.get('path'))
                                for row in after['schema_violations']}
            if (not set(remaining) < set(paths)
                    or len(remaining) > 16
                    or not after_violations <= before_violations
                    or after['structural_conflicts']):
                edit_index, path, attempted_value = _edit_failure_location(edits)
                raise ShapeRepairPatchError('layer1.shape_repair.transaction',
                    'no bounded shape progress', edit_index=edit_index,
                    path=path, attempted_value=attempted_value, parent=candidate,
                    context=context, constraints=[
                        'remaining malformed paths: ' + repr([
                            '/' + '/'.join(map(str, row)) for row in remaining]),
                        'new schema violations: ' + repr(sorted(
                            after_violations - before_violations)),
                        'structural conflicts: ' + repr(after['structural_conflicts'])])
        structurally_valid = after['schema_passed'] and not after['structural_conflicts']
        if structurally_valid:
            try:
                compile_anchored_extraction(revised, source_text=source_text)
            except (ValueError, KeyError, TypeError) as exc:
                edit_index, path, attempted_value = _edit_failure_location(edits)
                raise ShapeRepairPatchError('layer1.shape_repair.transaction',
                    'source compilation failed', edit_index=edit_index,
                    path=path, attempted_value=attempted_value, parent=candidate,
                    context=context, constraints=[str(exc)]) from exc
    else:
        after = inspection
        structurally_valid = False
    body = {'schema_version': RECEIPT_VERSION, 'round_index': context['round_index'],
        'decision': patch['decision'], 'source_sha256': context['source_sha256'],
        'original_response_sha256': context['original_response_sha256'],
        'parent_attempt_sha256': context['parent_attempt_sha256'],
        'parent_candidate_sha256': context['parent_candidate_sha256'],
        'context_sha256': context['context_sha256'], 'patch_sha256': canonical_sha256(patch),
        'candidate_sha256': canonical_sha256(revised),
        'diagnostics_after_sha256': canonical_sha256(after),
        'allowed_shape_paths': context['allowed_shape_paths'],
        'candidate_status': 'structurally_valid' if structurally_valid else 'working_candidate',
        'semantic_fidelity_passed': False, 'security_verified': False}
    if revision != '2.3':
        body['extraction_revision'] = revision
        body['schema_sha256'] = context['schema_sha256']
    return revised, {**body, 'receipt_sha256': canonical_sha256(body)}
