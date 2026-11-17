"""Document-bound, deterministic reference repair for Layer 1 extraction 2.4.

Only a diagnosed missing or wrong-kind object reference is editable here.
Source citations bind the edit to its document; they do not certify meaning.
"""

from copy import deepcopy
import re

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_checks import check_structure, structure_checker_sha256
from sylph_tr.requirements.layer1_multi_source_extraction import (
    compile_multidocument_extraction, multidocument_extraction_schema,
)
from sylph_tr.requirements.layer1_schema import ARRAY_FIELDS, FIELDS, REFERENCE_KINDS, iter_facts
from sylph_tr.requirements.layer1_source_versions import (
    source_version_catalog, validate_source_version,
)


CONTEXT_VERSION = 'sylph-tr.layer1-multidocument-repair-context/1.0'
PATCH_VERSION = 'sylph-tr.layer1-multidocument-repair-patch/1.0'
RECEIPT_VERSION = 'sylph-tr.layer1-multidocument-repair-receipt/1.0'
_CELL_PATH = re.compile(r'^/structure/modules/([^/]+)/([^/]+)/(\d+)/fields/([^/]+)$')
_QUESTION_PATH = re.compile(r'^/sections/([^/]+)/question$')


class MultidocumentRepairPatchError(ValueError):
    """A rejected edit with enough detail for a bounded next round."""

    def __init__(self, message, *, index, path, current, attempted, descriptor,
                 document_id, objects, constraint, allowed_reference_paths=None):
        super().__init__(message)
        kinds = REFERENCE_KINDS.get(descriptor, ())
        self.diagnostic = {'schema_version': 'sylph-tr.layer1-multidocument-patch-diagnostic/1.0',
            'code': message.split(':', 1)[0],
            'edit_index': index, 'path': path, 'current_value': deepcopy(current),
            'attempted_value': deepcopy(attempted), 'expected_kind': descriptor,
            'document_id': document_id,
            'constraints': deepcopy(constraint) if isinstance(constraint, list) else [constraint],
            'related_objects': [{'id': row['id'], 'kind': row['kind'],
                'name': row.get('name')} for row in objects if row['kind'] in kinds]}
        if allowed_reference_paths is not None:
            self.diagnostic['allowed_reference_paths'] = deepcopy(allowed_reference_paths)


class MultidocumentRepairTransactionError(ValueError):
    """A complete patch was rejected because its combined result is invalid."""

    def __init__(self, *, context, before, after, candidate, proposed,
                 changed_paths, source_segments):
        super().__init__('layer1.multidocument_repair.transaction: no strict error reduction')
        original_conflicts = {canonical_sha256(row)
            for row in before['structural_conflicts']}
        facts = {fact['id']: fact for _, _, fact in iter_facts(proposed['structure'])}
        new_conflicts = []
        for conflict in after['structural_conflicts']:
            if canonical_sha256(conflict) in original_conflicts:
                continue
            row = deepcopy(conflict)
            row['path'] = '/structure' + row['path']
            row['related_facts'] = []
            for identity in conflict.get('fact_ids', []):
                fact = facts.get(identity)
                if fact is None:
                    continue
                source = fact['source']
                ids = source['citation_ids']
                row['related_facts'].append({'id': identity, 'kind': fact['kind'],
                    'document_id': source['document_id'],
                    'source_segment_ids': deepcopy(ids),
                    'source_positions': [{key: source_segments[segment_id][key]
                        for key in ('id', 'document_id', 'start', 'end', 'text')}
                        for segment_id in ids if segment_id in source_segments]})
            new_conflicts.append(row)
        reasons = []
        if not after['schema_passed']:
            reasons.append('schema_invalid')
        if after['nonlocal_error_paths']:
            reasons.append('nonlocal_error')
        before_repairable = {canonical_sha256({key: row.get(key)
            for key in ('code', 'path', 'actual')}) for row in before['diagnostics']
            if row.get('repairable')}
        after_repairable = {canonical_sha256({key: row.get(key)
            for key in ('code', 'path', 'actual')}) for row in after['diagnostics']
            if row.get('repairable')}
        if not after_repairable < before_repairable:
            reasons.append('no_strict_error_reduction')
        self.diagnostic = {
            'schema_version': 'sylph-tr.layer1-multidocument-patch-diagnostic/1.0',
            'code': 'layer1.multidocument_repair.transaction',
            'edit_index': None,
            'path': new_conflicts[0].get('path') if new_conflicts else
                after['nonlocal_error_paths'][0] if after['nonlocal_error_paths'] else '$',
            'reason_codes': reasons,
            'changed_paths': sorted(changed_paths),
            'allowed_reference_paths': deepcopy(context['allowed']['reference_paths']),
            'parent_candidate_sha256': canonical_sha256(candidate),
            'proposed_candidate_sha256': canonical_sha256(proposed),
            'diagnostics_before_sha256': canonical_sha256(before),
            'diagnostics_after_sha256': canonical_sha256(after),
            'new_conflicts': new_conflicts,
            'remaining_diagnostics': deepcopy(after['diagnostics']),
            'constraints': ['Keep the patch within its authorized paths and '
                'resolve all new cross-module conflicts without removing source requirements'],
        }


def multidocument_repair_patch_schema():
    edit = {'type': 'object', 'additionalProperties': False,
        'required': ['op', 'path', 'value', 'document_id', 'source_segment_ids', 'reason'],
        'properties': {
            'op': {'const': 'replace_reference'}, 'path': {'type': 'string'},
            'value': {'anyOf': [{'type': 'string'}, {'type': 'array',
                'minItems': 1, 'items': {'type': 'string'}}]},
            'document_id': {'type': 'string'},
            'source_segment_ids': {'type': 'array', 'minItems': 1,
                'items': {'type': 'string'}},
            'reason': {'type': 'string', 'minLength': 1}}}
    return {'type': 'object', 'additionalProperties': False,
        'required': ['schema_version', 'context_sha256', 'decision', 'edits', 'reason'],
        'properties': {
            'schema_version': {'const': PATCH_VERSION},
            'context_sha256': {'type': 'string', 'pattern': '^[0-9a-f]{64}$'},
            'decision': {'enum': ['patch', 'information_needed', 'unsupported']},
            'edits': {'type': 'array', 'maxItems': 8, 'items': edit},
            'reason': {'type': 'string', 'minLength': 1}}}


def _target(candidate, path):
    match = _CELL_PATH.fullmatch(path)
    if match is None:
        raise ValueError('layer1.multidocument_repair.scope: invalid reference path')
    module, bucket, index, field = match.groups()
    try:
        fact = candidate['structure']['modules'][module][bucket][int(index)]
        descriptor = FIELDS[fact['kind']][field]
        cell = fact['fields'][field]
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        raise ValueError('layer1.multidocument_repair.scope: reference target changed') from exc
    if descriptor not in REFERENCE_KINDS or not isinstance(cell, dict):
        raise ValueError('layer1.multidocument_repair.scope: target is not a reference cell')
    return fact, cell, descriptor


def _schema_diagnostics(candidate, version, violations):
    """Locate invalid JSON fields without granting an automatic edit."""
    catalog = {row['id']: row for row in source_version_catalog(version)['segments']}
    diagnostics = []
    for violation in violations:
        wire_path = str(violation.get('path', '$'))
        parts = (re.findall(r'[^.\[\]]+|\[\d+\]', wire_path[2:])
                 if wire_path.startswith('$.') else [])
        parts = [part[1:-1] if part.startswith('[') else part for part in parts]
        path = '/' + '/'.join(part.replace('~', '~0').replace('/', '~1')
                            for part in parts) if parts else '$'
        node = candidate
        cited = []
        for part in parts:
            if isinstance(node, dict):
                source = node.get('source')
                ids = source.get('citation_ids') if isinstance(source, dict) else node.get('citation_ids')
                if isinstance(ids, list):
                    cited = [identity for identity in ids
                             if isinstance(identity, str) and identity in catalog]
                node = node.get(part)
            elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
                node = node[int(part)]
            else:
                break
        positions = [{key: catalog[identity][key]
                      for key in ('id', 'document_id', 'start', 'end', 'text')}
                     for identity in cited]
        diagnostics.append({'code': violation['code'], 'path': path,
            'original_path': wire_path, 'actual': deepcopy(violation.get('actual')),
            'expected_kind': deepcopy(violation.get('expected')),
            'source_segment_ids': cited, 'source_positions': positions,
            'repairable': False, 'stage': 'schema',
            'resolution': 'manual_revision'})
    return diagnostics


def normalize_multidocument_compiler_diagnostic(diagnostic):
    """Expose a compiler's structure-relative path as a candidate JSON path."""
    if not isinstance(diagnostic, dict):
        return None
    row = deepcopy(diagnostic)
    compiler_path = row.get('path')
    if (row.get('schema_version') ==
            'sylph-tr.layer1-structure-diagnostic/1.0'
            and isinstance(compiler_path, str) and compiler_path.startswith('/')
            and compiler_path != '/structure'
            and not compiler_path.startswith('/structure/')):
        row['compiler_path'] = compiler_path
        row['path'] = '/structure' + compiler_path
    return row


def inspect_multidocument_candidate(candidate, source_version):
    version = validate_source_version(source_version)
    schema = multidocument_extraction_schema(version)
    checked = validate_json_schema(candidate, schema, explain_any_of=True)
    if not checked['passed']:
        diagnostics = _schema_diagnostics(candidate, version, checked['violations'])
        question_paths = []
        sections = candidate.get('sections') if isinstance(candidate, dict) else None
        for row in diagnostics:
            match = _QUESTION_PATH.fullmatch(row['path'])
            section = sections.get(match.group(1)) if match and isinstance(sections, dict) else None
            if (row['code'] in {'schema.type', 'schema.required'}
                    and isinstance(section, dict)
                    and isinstance(section.get('citation_ids'), list)
                    and row['source_segment_ids']
                    and not isinstance(section.get('question'), str)):
                row['repairable'] = True
                row['resolution'] = 'bounded_shape_repair'
                question_paths.append(row['path'])
        allowed = {'reference_paths': []}
        if question_paths:
            allowed['section_question_paths'] = sorted(set(question_paths))
        return {'schema_passed': False, 'schema_violations': checked['violations'],
            'diagnostics': diagnostics, 'allowed': allowed,
            'nonlocal_error_paths': sorted({row['path'] for row in diagnostics
                if not row['repairable']}),
            'structural_conflicts': [],
            'semantic_fidelity_passed': False}
    try:
        compile_multidocument_extraction(candidate, source_version=version)
    except ValueError as exc:
        diagnostic = normalize_multidocument_compiler_diagnostic(
            getattr(exc, 'diagnostic', None)) or {
            'code': str(exc).split(':', 1)[0], 'path': '$', 'actual': str(exc),
            'repairable': False}
        return {'schema_passed': True, 'schema_violations': [],
            'diagnostics': [diagnostic], 'allowed': {'reference_paths': []},
            'nonlocal_error_paths': [diagnostic.get('path') or '$'],
            'structural_conflicts': [],
            'semantic_fidelity_passed': False}
    consistency = check_structure(candidate['structure'])
    catalog = {row['id']: row for row in source_version_catalog(version)['segments']}
    objects = candidate['structure']['objects']
    diagnostics = []
    nonlocal_paths = []
    for conflict in consistency['diagnostics']:
        if conflict['status'] != 'conflict':
            continue
        path = '/structure' + conflict['path']
        repairable = conflict['code'] in {'reference.missing', 'reference.kind'}
        try:
            fact, cell, descriptor = _target(candidate, path)
        except ValueError:
            repairable = False
        if repairable:
            source = fact['source']
            ids = source['citation_ids']
            expected = REFERENCE_KINDS[descriptor]
            diagnostics.append({'code': conflict['code'], 'path': path,
                'fact_id': fact['id'], 'actual': conflict['detail'],
                'expected_kind': descriptor, 'document_id': source['document_id'],
                'source_segment_ids': deepcopy(ids),
                'source_positions': [{key: catalog[identity][key] for key in
                    ('id', 'document_id', 'start', 'end', 'text')}
                    for identity in ids],
                'related_objects': [{'id': row['id'], 'kind': row['kind'],
                    'name': row.get('name')} for row in objects
                    if row['kind'] in expected or row['id'] == conflict['detail']],
                'repairable': True})
        else:
            statement_id = next(iter(conflict.get('fact_ids', [])), None)
            statement = next((row for row in candidate['structure']['statements']
                if row['id'] == statement_id), None)
            if conflict['code'].startswith('coverage.') and statement is not None:
                source = statement['source']
                ids = source['citation_ids']
                related_facts = [{'id': row['id'], 'kind': row['kind'],
                    'source_segment_ids': deepcopy(row['source']['citation_ids'])}
                    for _, _, row in iter_facts(candidate['structure'])
                    if row['source']['document_id'] == source['document_id']
                    and set(ids) & set(row['source']['citation_ids'])][:12]
                diagnostics.append({'code': conflict['code'], 'path': path,
                    'statement_id': statement_id,
                    'actual': deepcopy(statement['fact_ids']) if conflict['code'] ==
                        'coverage.mapped_without_fact' else conflict['detail'],
                    'expected_kind': ('source-supported fact or logic group' if
                        conflict['code'] == 'coverage.mapped_without_fact' else 'declared fact ID'),
                    'document_id': source['document_id'],
                    'source_segment_ids': deepcopy(ids),
                    'source_positions': [{key: catalog[identity][key] for key in
                        ('id', 'document_id', 'start', 'end', 'text')}
                        for identity in ids], 'related_facts': related_facts,
                    'repairable': False, 'resolution': 'manual_revision'})
            elif path.startswith('/structure/objects/'):
                obj = next((row for row in objects if row['id'] == statement_id), None)
                if obj is None:
                    diagnostics.append({'code': conflict['code'], 'path': path,
                        'actual': conflict['detail'], 'repairable': False})
                else:
                    source = obj['source']
                    ids = source['citation_ids']
                    diagnostics.append({'code': conflict['code'], 'path': path,
                        'object_id': obj['id'], 'actual': conflict['detail'],
                        'expected_kind': 'scope' if path.endswith('/scope')
                            else 'valid object reference',
                        'document_id': source['document_id'],
                        'source_segment_ids': deepcopy(ids),
                        'source_positions': [{key: catalog[identity][key] for key in
                            ('id', 'document_id', 'start', 'end', 'text')}
                            for identity in ids],
                        'repairable': False, 'resolution': 'manual_revision'})
            elif path.startswith('/structure/relations/'):
                relation_id = conflict.get('relation_id') or statement_id
                relation = next((row for row in candidate['structure']['relations']
                    if row['id'] == relation_id), None)
                if relation is None:
                    diagnostics.append({'code': conflict['code'], 'path': path,
                        'actual': conflict['detail'], 'repairable': False})
                else:
                    source = relation['source']
                    ids = source['citation_ids']
                    diagnostics.append({'code': conflict['code'], 'path': path,
                        'relation_id': relation_id,
                        'actual': conflict.get('actual', conflict['detail']),
                        'actual_kind': conflict.get('actual_kind'),
                        'expected_kind': 'declared relation endpoint',
                        'expected_kinds': conflict.get('expected_kinds', []),
                        'document_id': source['document_id'],
                        'source_segment_ids': deepcopy(ids),
                        'source_positions': [{key: catalog[identity][key] for key in
                            ('id', 'document_id', 'start', 'end', 'text')}
                            for identity in ids],
                        'repairable': False, 'resolution': 'manual_revision'})
            else:
                diagnostics.append({'code': conflict['code'], 'path': path,
                    'actual': conflict['detail'], 'repairable': False})
            nonlocal_paths.append(path)
    object_by_id = {row['id']: row for row in objects}
    declared_kinds = {row['kind'] for row in objects}
    if any(True for _ in iter_facts(candidate['structure'])):
        declared_kinds.add('fact')
    for diagnostic in diagnostics:
        descriptor = diagnostic.get('expected_kind')
        if (not diagnostic.get('repairable')
                or diagnostic.get('code') not in {'reference.missing', 'reference.kind'}
                or descriptor not in REFERENCE_KINDS):
            continue
        expected = REFERENCE_KINDS[descriptor]
        if descriptor != 'scope' and not declared_kinds & expected:
            diagnostic['repairable'] = False
            diagnostic['resolution'] = 'information_needed'
            diagnostic['reason'] = ('No declared referent has the required kind; '
                                    'the reference patch cannot create an object or fact.')
            diagnostic['source_support'] = {
                'document_id': diagnostic['document_id'],
                'same_citation_eligible_object_ids': []}
            continue
        if diagnostic['code'] != 'reference.kind' or descriptor in {'scope', 'facts'}:
            continue
        wrong = (object_by_id.get(diagnostic['actual'])
                 if isinstance(diagnostic['actual'], str) else None)
        if wrong is None:
            continue
        source = wrong['source']
        cited = set(diagnostic['source_segment_ids'])
        shared = (cited & set(source['citation_ids'])
                  if source['document_id'] == diagnostic['document_id'] else set())
        if not shared:
            continue
        local = sorted(row['id'] for row in objects
            if row['kind'] in expected
            and row['source']['document_id'] == diagnostic['document_id']
            and cited & set(row['source']['citation_ids']))
        if local:
            continue
        diagnostic['repairable'] = False
        diagnostic['resolution'] = 'information_needed'
        diagnostic['reason'] = ('The wrong-kind referent shares this fact citation, '
            'but no declared referent of the required kind does in the same document; '
            'review the fact kind and referent against their sources.')
        diagnostic['source_support'] = {
            'document_id': diagnostic['document_id'],
            'wrong_kind_object_id': wrong['id'],
            'shared_source_segment_ids': sorted(shared),
            'same_citation_eligible_object_ids': local}
    allowed = {'reference_paths': sorted({row['path'] for row in diagnostics
        if row['repairable']})}
    from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
    from sylph_tr.requirements.layer1_language_alignment import check_language_alignment
    alignment = check_language_alignment(build_language_relation_record(version), candidate, source=version)
    return {'schema_passed': True, 'schema_violations': [],
        'diagnostics': diagnostics, 'allowed': allowed,
        'language_alignment': alignment,
        'semantic_suspicions': [deepcopy(row) for row in alignment['diagnostics']
                               if row['kind'] == 'semantic_suspicion'],
        'nonlocal_error_paths': nonlocal_paths,
        'structural_conflicts': [row for row in consistency['diagnostics']
            if row['status'] == 'conflict'],
        'constraint_observations': [deepcopy(row) for row in consistency['diagnostics']
                                   if row['code'].startswith(('crypto.', 'identity.'))],
        'semantic_fidelity_passed': False}


def build_multidocument_repair_context(candidate, source_version, original_response,
                                       inspection, *, round_index, parent_attempt_sha256):
    version = validate_source_version(source_version)
    if type(round_index) is not int or not 1 <= round_index <= 2:
        raise ValueError('layer1.multidocument_repair.budget: at most two rounds')
    actual = inspect_multidocument_candidate(candidate, version)
    if actual != inspection or not actual['schema_passed'] or actual['nonlocal_error_paths']:
        raise ValueError('layer1.multidocument_repair.binding: diagnostics changed or unscoped')
    if not actual['allowed']['reference_paths']:
        raise ValueError('layer1.multidocument_repair.information_needed: no deterministic reference edit')
    ids = {identity for row in actual['diagnostics'] if row['repairable']
           for identity in row['source_segment_ids']}
    segments = [{key: row[key] for key in ('id', 'document_id', 'source_kind',
                'document_sha256', 'start', 'end', 'text')}
                for row in source_version_catalog(version)['segments'] if row['id'] in ids]
    body = {'schema_version': CONTEXT_VERSION, 'checker_revision': 'multidocument-reference-1',
        'structure_checker_sha256': structure_checker_sha256(),
        'round_index': round_index, 'source_sha256': version['original_source_sha256'],
        'source_version_sha256': version['source_version_sha256'],
        'schema_sha256': canonical_sha256(multidocument_extraction_schema(version)),
        'original_response_sha256': canonical_sha256(original_response),
        'parent_candidate_sha256': canonical_sha256(candidate),
        'parent_attempt_sha256': parent_attempt_sha256,
        'diagnostics_sha256': canonical_sha256(actual),
        'allowed_scope_sha256': canonical_sha256(actual['allowed']),
        'diagnostics': deepcopy(actual['diagnostics']),
        'allowed': deepcopy(actual['allowed']), 'source_segments': segments,
        'objects': deepcopy(candidate['structure']['objects']),
        'authority': 'document_local_deterministic_reference_repair_not_semantic_approval'}
    return {**body, 'context_sha256': canonical_sha256(body)}


def apply_multidocument_repair_patch(candidate, patch, context, source_version,
                                     original_response):
    version = validate_source_version(source_version)
    if not isinstance(context, dict):
        raise ValueError('layer1.multidocument_repair.binding: missing context')
    try:
        expected = build_multidocument_repair_context(candidate, version, original_response,
            inspect_multidocument_candidate(candidate, version),
            round_index=context['round_index'],
            parent_attempt_sha256=context['parent_attempt_sha256'])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError('layer1.multidocument_repair.binding: context changed') from exc
    if context != expected:
        raise ValueError('layer1.multidocument_repair.binding: source, candidate or diagnostics changed')
    def binding_error(field, code, current, attempted, expected_kind):
        path = '/' + field if field is not None else '$'
        return MultidocumentRepairPatchError(
            'layer1.multidocument_repair.binding: invalid or stale patch',
            index=None, path=path, current=current, attempted=attempted,
            descriptor=expected_kind, document_id=None,
            objects=candidate['structure']['objects'],
            constraint=[{'code': code, 'path': '$.' + field if field else '$',
                         'expected': expected_kind}],
            allowed_reference_paths=context['allowed']['reference_paths'])

    required = {'schema_version', 'context_sha256', 'decision', 'edits', 'reason'}
    if not isinstance(patch, dict):
        raise binding_error(None, 'schema.type', None, patch, 'versioned patch object')
    missing = sorted(required - set(patch))
    extra = sorted(set(patch) - required)
    if missing:
        raise binding_error(missing[0], 'schema.required', None, None,
                            'required patch field')
    if extra:
        raise binding_error(extra[0], 'schema.additional_property', None,
                            patch[extra[0]], 'declared patch field')
    if patch['schema_version'] != PATCH_VERSION:
        raise binding_error('schema_version', 'schema.const', PATCH_VERSION,
                            patch['schema_version'], 'current patch schema version')
    if patch['context_sha256'] != context['context_sha256']:
        raise binding_error('context_sha256', 'layer1.repair.stale_context',
                            context['context_sha256'], patch['context_sha256'],
                            'current repair context hash')
    patch_check = validate_json_schema(patch, multidocument_repair_patch_schema())
    if not patch_check['passed']:
        edit_failure = next(((int(match.group(1)), violation)
            for violation in patch_check['violations']
            if (match := re.match(r'^\$\.edits\[(\d+)\]', violation['path']))), None)
        if edit_failure is not None and isinstance(patch.get('edits'), list):
            index, _ = edit_failure
            if index < len(patch['edits']):
                edit = patch['edits'][index]
                path = edit.get('path') if isinstance(edit, dict) else None
                try:
                    fact, cell, descriptor = _target(candidate, path)
                    current = cell.get('value')
                    document_id = fact['source']['document_id']
                except (TypeError, ValueError):
                    descriptor = current = document_id = None
                raise MultidocumentRepairPatchError(
                    'layer1.multidocument_repair.schema: malformed patch edit',
                    index=index, path=path if isinstance(path, str) else
                        f'/edits/{index}/path' if isinstance(edit, dict) else f'/edits/{index}',
                    current=current, attempted=edit.get('value') if isinstance(edit, dict)
                        else edit, descriptor=descriptor,
                    document_id=document_id, objects=candidate['structure']['objects'],
                    constraint=[{'code': row['code'], 'path': row['path'],
                        'expected': row.get('expected')}
                        for row in patch_check['violations']
                        if row['path'].startswith(f'$.edits[{index}]')],
                    allowed_reference_paths=context['allowed']['reference_paths'])
        violation = patch_check['violations'][0]
        field = (violation['path'][2:].split('.', 1)[0].split('[', 1)[0]
                 if violation['path'].startswith('$.') else None)
        raise MultidocumentRepairPatchError(
            'layer1.multidocument_repair.binding: malformed patch',
            index=None, path='/' + field if field else '$', current=None,
            attempted=patch.get(field) if field else patch,
            descriptor=('array of bounded reference edits' if field == 'edits'
                        else 'valid versioned patch field'),
            document_id=None, objects=candidate['structure']['objects'],
            constraint=[{'code': row['code'], 'path': row['path'],
                         'expected': row.get('expected')}
                        for row in patch_check['violations']],
            allowed_reference_paths=context['allowed']['reference_paths'])
    if (patch['decision'] not in {'patch', 'information_needed', 'unsupported'}
            or not isinstance(patch['reason'], str) or not patch['reason'].strip()
            or not isinstance(patch['edits'], list) or len(patch['edits']) > 8
            or (patch['decision'] == 'patch') != bool(patch['edits'])):
        field = ('edits' if not isinstance(patch['edits'], list)
                 or len(patch['edits']) > 8
                 or (patch['decision'] == 'patch') != bool(patch['edits'])
                 else 'decision' if patch['decision'] not in
                      {'patch', 'information_needed', 'unsupported'} else 'reason')
        raise MultidocumentRepairPatchError(
            'layer1.multidocument_repair.binding: invalid or stale patch',
            index=None, path='/' + field, current=None,
            attempted=patch[field],
            descriptor=('nonempty bounded edit list' if field == 'edits'
                        else 'valid versioned patch field'),
            document_id=None, objects=candidate['structure']['objects'],
            constraint=['decision_requires_nonempty_edits'
                if field == 'edits' and (patch['decision'] == 'patch') != bool(patch['edits'])
                else 'valid_' + field],
            allowed_reference_paths=context['allowed']['reference_paths'])
    copy = deepcopy(candidate)
    segments = {row['id']: row for row in source_version_catalog(version)['segments']}
    kinds = {row['id']: row['kind'] for row in copy['structure']['objects']}
    kinds.update({fact['id']: 'fact' for _, _, fact in iter_facts(copy['structure'])})
    seen = set()
    for index, edit in enumerate(patch['edits']):
        if (not isinstance(edit, dict) or set(edit) != {'op', 'path', 'value',
                'document_id', 'source_segment_ids', 'reason'}
                or edit['op'] != 'replace_reference'
                or not isinstance(edit['path'], str)
                or edit['path'] not in context['allowed']['reference_paths']
                or edit['path'] in seen
                or not isinstance(edit['reason'], str) or not edit['reason'].strip()):
            path = edit.get('path') if isinstance(edit, dict) else None
            try:
                fact, cell, descriptor = _target(copy, path)
                current = cell.get('value')
                document_id = fact['source']['document_id']
            except (TypeError, ValueError):
                descriptor = current = document_id = None
            raise MultidocumentRepairPatchError(
                'layer1.multidocument_repair.scope: unauthorized edit',
                index=index, path=path if isinstance(path, str) else f'/edits/{index}/path',
                current=current,
                attempted=edit.get('value') if isinstance(edit, dict) else edit,
                descriptor=descriptor, document_id=document_id,
                objects=copy['structure']['objects'],
                constraint='only distinct, diagnosed reference paths are editable',
                allowed_reference_paths=context['allowed']['reference_paths'])
        seen.add(edit['path'])
        fact, cell, descriptor = _target(copy, edit['path'])
        source = fact['source']
        cited = edit['source_segment_ids']
        if (edit['document_id'] != source['document_id']
                or not isinstance(cited, list) or not cited
                or any(not isinstance(identity, str) for identity in cited)
                or len(set(cited)) != len(cited)
                or not set(cited) <= set(source['citation_ids'])
                or any(segments[identity]['document_id'] != source['document_id']
                       for identity in cited)):
            raise MultidocumentRepairPatchError(
                'layer1.multidocument_repair.source: edit needs target document evidence',
                index=index, path=edit['path'], current=cell['value'],
                attempted=edit['value'], descriptor=descriptor,
                document_id=source['document_id'], objects=copy['structure']['objects'],
                constraint='citations must belong to this fact and its document')
        value = edit['value']
        values = value if descriptor in ARRAY_FIELDS else [value]
        if (cell['status'] != 'specified'
                or descriptor in ARRAY_FIELDS and (not isinstance(value, list) or not value)
                or descriptor not in ARRAY_FIELDS and not isinstance(value, str)
                or any(not isinstance(ref, str) or
                       (ref != 'protocol' or descriptor != 'scope')
                       and kinds.get(ref) not in REFERENCE_KINDS[descriptor]
                       for ref in values)):
            raise MultidocumentRepairPatchError(
                'layer1.multidocument_repair.type: reference absent or wrong kind',
                index=index, path=edit['path'], current=cell['value'],
                attempted=value, descriptor=descriptor,
                document_id=source['document_id'], objects=copy['structure']['objects'],
                constraint='select declared IDs of the required kind and preserve specified status')
        if descriptor in ARRAY_FIELDS:
            old_values = cell['value']
            if (not isinstance(old_values, list) or len(value) != len(old_values)
                    or any((old == 'protocol' and descriptor == 'scope'
                            or kinds.get(old) in REFERENCE_KINDS[descriptor])
                           and new != old
                           for old, new in zip(old_values, value))):
                raise MultidocumentRepairPatchError(
                    'layer1.multidocument_repair.preservation: keep valid references in place',
                    index=index, path=edit['path'], current=cell['value'],
                    attempted=value, descriptor=descriptor,
                    document_id=source['document_id'], objects=copy['structure']['objects'],
                    constraint='retain each valid existing reference at its original index')
        if value == cell['value']:
            raise ValueError('layer1.multidocument_repair.no_change: reference unchanged')
        cell['value'] = deepcopy(value)
    after = inspect_multidocument_candidate(copy, version)
    if patch['decision'] == 'patch':
        before = inspect_multidocument_candidate(candidate, version)
        def errors(report):
            return {canonical_sha256({key: row.get(key) for key in ('code', 'path', 'actual')})
                for row in report['diagnostics'] if row.get('repairable')}
        if (not after['schema_passed'] or after['nonlocal_error_paths']
                or not errors(after) < errors(before)):
            raise MultidocumentRepairTransactionError(context=context,
                before=before, after=after, candidate=candidate, proposed=copy,
                changed_paths=seen, source_segments=segments)
        if not after['structural_conflicts']:
            compile_multidocument_extraction(copy, source_version=version)
    body = {'schema_version': RECEIPT_VERSION, 'round_index': context['round_index'],
        'decision': patch['decision'], 'source_sha256': context['source_sha256'],
        'source_version_sha256': context['source_version_sha256'],
        'original_response_sha256': context['original_response_sha256'],
        'parent_attempt_sha256': context['parent_attempt_sha256'],
        'parent_candidate_sha256': context['parent_candidate_sha256'],
        'context_sha256': context['context_sha256'],
        'patch_sha256': canonical_sha256(patch),
        'candidate_sha256': canonical_sha256(copy),
        'diagnostics_after_sha256': canonical_sha256(after),
        'changed_paths': sorted(seen),
        'candidate_status': 'structurally_valid' if not after['structural_conflicts']
            else 'working_candidate',
        'semantic_fidelity_passed': False, 'security_verified': False}
    return copy, {**body, 'receipt_sha256': canonical_sha256(body)}
