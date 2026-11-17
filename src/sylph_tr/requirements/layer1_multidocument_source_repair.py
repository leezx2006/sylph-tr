"""Reviewed, document-bound local source repair for Layer 1 extraction.

This contract grants field edits only after a host review confirms a source
contradiction. Citations bind provenance; the new candidate remains unreviewed.
"""
from copy import deepcopy
import re

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_checks import RELATION_ENDPOINT_KINDS, check_structure
from sylph_tr.requirements.layer1_dependencies import build_dependency_graph, patch_impact
from sylph_tr.requirements.layer1_multi_source_extraction import (
    compile_multidocument_extraction, multidocument_extraction_schema,
    multidocument_extraction_revision,
)
from sylph_tr.requirements.layer1_schema import FIELDS, REFERENCE_KINDS, cell_schema
from sylph_tr.requirements.layer1_source_versions import (
    source_version_catalog, validate_source_version,
)
from sylph_tr.requirements.source_review import validate_review


CONTEXT_VERSION = 'sylph-tr.layer1-multidocument-source-repair-context/1.0'
PATCH_VERSION = 'sylph-tr.layer1-multidocument-source-repair-patch/1.0'
RECEIPT_VERSION = 'sylph-tr.layer1-multidocument-source-repair-receipt/1.0'
DIAGNOSTIC_VERSION = 'sylph-tr.layer1-source-repair-diagnostic/1.0'
_CELL_PATH = re.compile(r'^/structure/modules/([^/]+)/([^/]+)/(\d+)/fields/([^/]+)$')
_ENTITY_PATH = re.compile(
    r'^/structure/(objects|relations|logic_groups|statements)/(\d+)/'
    r'(kind|name|aliases|scope|from_id|to_id|operator|alternatives|statement_ids|status|note|fact_ids)$')


class MultidocumentSourceRepairPatchError(ValueError):
    """A rejected edit with enough context for a bounded, auditable retry."""

    def __init__(self, message, diagnostic):
        super().__init__(message)
        self.diagnostic = diagnostic


def _patch_error(message, candidate, index, edit, *, descriptor=None, current=None):
    path = edit.get('path')
    if descriptor is None:
        try:
            _, _, descriptor, current, _ = _target(candidate, path, edit.get('op'))
        except (TypeError, ValueError):
            pass
    kinds = REFERENCE_KINDS.get(descriptor, set())
    if descriptor in {'from_id', 'to_id'} and isinstance(path, str):
        match = _ENTITY_PATH.fullmatch(path)
        if match and match.group(1) == 'relations':
            try:
                relation = candidate['structure']['relations'][int(match.group(2))]
                contract = RELATION_ENDPOINT_KINDS.get(relation['kind'])
                if contract is not None:
                    kinds = contract[0 if descriptor == 'from_id' else 1]
                    if kinds is None:
                        kinds = REFERENCE_KINDS['objects'] | {'fact'}
            except (KeyError, IndexError, TypeError, ValueError):
                pass
    objects = candidate.get('structure', {}).get('objects', [])
    choices = [{'id': obj['id'], 'kind': obj['kind'], 'name': obj.get('name')}
               for obj in objects if isinstance(obj, dict)
               and obj.get('kind') in kinds and isinstance(obj.get('id'), str)]
    if 'fact' in kinds:
        for module in candidate.get('structure', {}).get('modules', {}).values():
            for bucket in module.values():
                choices.extend({'id': fact['id'], 'kind': 'fact'}
                               for fact in bucket if isinstance(fact, dict)
                               and isinstance(fact.get('id'), str))
    if edit.get('op') == 'replace_cell':
        expected_type = f'cell<{descriptor}>' if descriptor else None
    elif descriptor == 'scope':
        expected_type = 'cell<session>'
    elif descriptor in {'from_id', 'to_id'} and kinds:
        expected_type = 'reference<' + '|'.join(sorted(kinds)) + '>'
    elif descriptor in {'aliases', 'alternatives', 'statement_ids', 'fact_ids'}:
        expected_type = 'array'
    elif descriptor in {'name', 'kind', 'operator', 'status', 'note'}:
        expected_type = 'string'
    else:
        expected_type = None
    code = message.split(':', 1)[0]
    diagnostic = {'schema_version': DIAGNOSTIC_VERSION,
        'code': code, 'edit_index': index, 'path': path,
        'current_value': deepcopy(current), 'attempted_value': deepcopy(edit.get('value')),
        'expected_type': expected_type, 'valid_object_choices': choices,
        'constraints': [{'code': code, 'message': message.split(':', 1)[-1].strip()}],
        'document_id': edit.get('document_id'),
        'source_segment_ids': deepcopy(edit.get('source_segment_ids', []))}
    return MultidocumentSourceRepairPatchError(message, diagnostic)


def _diagnostic_pointer(value):
    """Normalize the checkers' JSONPath and structure-local paths for edit matching."""
    if not isinstance(value, str):
        return None
    if value.startswith('$.'):
        return '/' + re.sub(r'\[(\d+)\]', r'/\1', value[2:].replace('.', '/'))
    if value.startswith('/structure/'):
        return value
    if value.startswith('/'):
        return '/structure' + value
    return None


def _postcheck_error(message, candidate, patch, constraints, *, stage):
    normalized = []
    matches = {}
    for row in constraints:
        item = deepcopy(row)
        pointer = _diagnostic_pointer(item.get('path', item.get('target')))
        if pointer:
            item['path'] = pointer
            for index, edit in enumerate(patch['edits']):
                edit_path = edit['path']
                if (pointer == edit_path or pointer.startswith(edit_path + '/')
                        or edit_path.startswith(pointer + '/')):
                    matches.setdefault(index, (index, edit, pointer))
        normalized.append(item)
    selected = next(iter(matches.values())) if len(matches) == 1 else None
    if selected is None:
        diagnostic = {'schema_version': DIAGNOSTIC_VERSION,
            'code': message.split(':', 1)[0], 'stage': stage,
            'edit_index': None, 'path': normalized[0].get('path') if normalized else None,
            'current_value': None, 'attempted_value': None, 'expected_type': None,
            'valid_object_choices': [], 'constraints': normalized,
            'changed_paths': [edit['path'] for edit in patch['edits']]}
    else:
        index, edit, exact_path = selected
        diagnostic = _patch_error(message, candidate, index, edit).diagnostic
        diagnostic.update(stage=stage,
                          path=(exact_path if exact_path.startswith(edit['path'])
                                else edit['path']),
                          error_path=exact_path, constraints=normalized,
                          edit_path=edit['path'])
        if re.search(r'/object_ids/\d+$', exact_path):
            diagnostic['expected_type'] = 'object_id'
            diagnostic['valid_object_choices'] = [
                {'id': row['id'], 'kind': row['kind'], 'name': row.get('name')}
                for row in candidate['structure']['objects']]
        elif re.search(r'/statement_ids/\d+$', exact_path):
            diagnostic['expected_type'] = 'statement_id'
            diagnostic['valid_object_choices'] = [
                {'id': row['id'], 'kind': 'statement'}
                for row in candidate['structure']['statements']]
    return MultidocumentSourceRepairPatchError(message, diagnostic)


def _patch_schema_error(candidate, patch, violations):
    message = 'layer1.multidocument_source_repair.patch_schema: invalid patch shape'
    normalized = []
    selected = None
    for row in violations:
        item = deepcopy(row)
        pointer = _diagnostic_pointer(item.get('path', item.get('target')))
        if pointer:
            item['path'] = pointer
            match = re.match(r'^/edits/(\d+)(?:/|$)', pointer)
            if match and selected is None:
                index = int(match.group(1))
                edits = patch.get('edits', [])
                if isinstance(edits, list) and index < len(edits) and isinstance(edits[index], dict):
                    selected = (index, edits[index], pointer)
        normalized.append(item)
    if selected:
        index, edit, error_path = selected
        diagnostic = _patch_error(message, candidate, index, edit).diagnostic
        diagnostic.update(stage='patch_schema', error_path=error_path,
                          constraints=normalized)
    else:
        diagnostic = {'schema_version': DIAGNOSTIC_VERSION,
            'code': message.split(':', 1)[0], 'stage': 'patch_schema',
            'edit_index': None, 'path': None, 'current_value': None,
            'attempted_value': None, 'expected_type': None,
            'valid_object_choices': [], 'constraints': normalized}
    return MultidocumentSourceRepairPatchError(message, diagnostic)


def _compile_constraints(candidate, version, error):
    from sylph_tr.requirements.layer1_multi_source_extraction import SourceCitationError

    if isinstance(error, SourceCitationError):
        return [error.diagnostic]
    if str(error).startswith('layer1.logic: alternative text'):
        segments = {row['id']: row for row in source_version_catalog(version)['segments']}
        for group_index, group in enumerate(candidate['structure'].get('logic_groups', [])):
            cited_rows = [segments[identity] for identity in group['source']['citation_ids']
                          if identity in segments]
            cited = re.sub(r'\s+', ' ', ' '.join(row['text'] for row in cited_rows)).strip()
            for alternative_index, alternative in enumerate(group['alternatives']):
                actual = re.sub(r'\s+', ' ', alternative['text']).strip()
                if actual not in cited:
                    return [{'code': 'source.logic_alternative_not_cited',
                        'path': f'/structure/logic_groups/{group_index}/alternatives/{alternative_index}/text',
                        'message': str(error), 'actual': alternative['text'],
                        'expected_type': 'exact fragment of cited source',
                        'source_segment_ids': list(group['source']['citation_ids']),
                        'source_positions': [{key: row[key] for key in
                            ('id', 'document_id', 'start', 'end', 'text')} for row in cited_rows]}]
    if isinstance(getattr(error, 'diagnostic', None), dict):
        return [error.diagnostic]
    return [{'code': 'source.compilation_failed', 'path': None,
        'message': str(error)}]


def multidocument_source_repair_patch_schema():
    reason = {'type': 'string', 'minLength': 1}
    citations = {'type': 'array', 'minItems': 1, 'items': {'type': 'string'}}
    edit = {'type': 'object', 'additionalProperties': False,
        'required': ['op', 'path', 'value', 'document_id', 'source_segment_ids',
                     'affected_reference_ids', 'reason'],
        'properties': {'op': {'enum': ['replace_cell', 'replace_entity_field']},
            'path': {'type': 'string'}, 'value': {}, 'document_id': {'type': 'string'},
            'source_segment_ids': citations,
            'affected_reference_ids': {'type': 'array', 'items': {'type': 'string'}},
            'reason': reason}}
    return {'type': 'object', 'additionalProperties': False,
        'required': ['schema_version', 'context_sha256', 'decision', 'edits', 'reason'],
        'properties': {'schema_version': {'const': PATCH_VERSION},
            'context_sha256': {'type': 'string', 'pattern': '^[0-9a-f]{64}$'},
            'decision': {'enum': ['patch', 'information_needed', 'unsupported']},
            'edits': {'type': 'array', 'maxItems': 8, 'items': edit}, 'reason': reason}}


def _target(candidate, path, kind):
    section = re.fullmatch(r'/sections/([^/]+)/(text|question)', path)
    if section is not None and kind == 'replace_entity_field':
        name, field = section.groups()
        if name not in candidate['sections']:
            raise ValueError('layer1.multidocument_source_repair.scope: unknown summary')
        row = candidate['sections'][name]
        return row, field, field, row[field], path
    match = (_CELL_PATH if kind == 'replace_cell' else _ENTITY_PATH).fullmatch(path)
    if match is None:
        raise ValueError('layer1.multidocument_source_repair.scope: unsupported field path')
    try:
        if kind == 'replace_cell':
            module, bucket, index, field = match.groups()
            row = candidate['structure']['modules'][module][bucket][int(index)]
            descriptor = FIELDS[row['kind']][field]
            value = row['fields'][field]
            node = path
        else:
            bucket, index, field = match.groups()
            row = candidate['structure'][bucket][int(index)]
            descriptor = field
            value = row[field]
            node = row['id']
    except (KeyError, IndexError, TypeError, ValueError) as exc:
        raise ValueError('layer1.multidocument_source_repair.scope: target changed') from exc
    return row, field, descriptor, value, node


def _confirmed_findings(candidate, review):
    result = {}
    for row in review['findings']:
        if row['state'] != 'confirmed_error':
            continue
        finding = row['finding']
        if finding.get('verdict') != 'contradicted' or 'path' not in finding:
            continue
        kind = ('replace_cell' if 'fact_id' in finding else
                'replace_entity_field' if 'entity_id' in finding else None)
        if kind is None:
            continue
        path = finding['path']
        target, _, _, _, _ = _target(candidate, path, kind)
        section = path.startswith('/sections/')
        if section:
            name = path.split('/')[2]
            if finding.get('entity_kind') != 'section' or finding.get('entity_id') != f"section:{name}:{finding['document_id']}":
                raise ValueError('layer1.multidocument_source_repair.binding: reviewed summary changed')
        elif (target['id'] != finding.get('fact_id', finding.get('entity_id'))
                or target['source'].get('document_id') != finding['document_id']
                or not set(finding['source_segment_ids']) <=
                    set(target['source']['citation_ids'])):
            raise ValueError('layer1.multidocument_source_repair.binding: reviewed target changed')
        result[path] = {'operation': kind, 'document_id': finding['document_id'],
            'source_segment_ids': deepcopy(finding['source_segment_ids']),
            'finding_id': row['id']}
    return result


def build_multidocument_source_repair_context(candidate, source_version,
        original_response, review, agreement, *, round_index, parent_attempt_sha256):
    version = validate_source_version(source_version)
    if type(round_index) is not int or not 1 <= round_index <= 2:
        raise ValueError('layer1.multidocument_source_repair.budget: at most two rounds')
    compile_multidocument_extraction(candidate, source_version=version)
    validate_review(review, candidate, version, agreement)
    confirmed = [row for row in review['findings'] if row['state'] == 'confirmed_error']
    if not confirmed:
        raise ValueError('source_review.confirmed: no confirmed error authorizes repair')
    findings = _confirmed_findings(candidate, review)
    if not findings:
        raise ValueError('layer1.multidocument_source_repair.information_needed: no supported confirmed edit')
    catalog = source_version_catalog(version)
    cited = {identity for row in findings.values() for identity in row['source_segment_ids']}
    segments = [{key: segment[key] for key in ('id', 'document_id', 'source_kind',
                'document_sha256', 'start', 'end', 'text')}
                for segment in catalog['segments'] if segment['id'] in cited]
    graph = build_dependency_graph(candidate)
    if graph.get('complete') is False:
        raise ValueError('layer1.multidocument_source_repair.unsupported: incomplete dependency graph')
    allowed = {'cell_paths': sorted(path for path, row in findings.items()
                             if row['operation'] == 'replace_cell'),
               'entity_paths': sorted(path for path, row in findings.items()
                               if row['operation'] == 'replace_entity_field')}
    body = {'schema_version': CONTEXT_VERSION, 'checker_revision': 'reviewed-multidocument-2',
        'round_index': round_index, 'source_sha256': version['original_source_sha256'],
        'source_version_sha256': version['source_version_sha256'],
        'schema_sha256': canonical_sha256(multidocument_extraction_schema(version,
            revision=multidocument_extraction_revision(candidate))),
        'original_response_sha256': canonical_sha256(original_response),
        'parent_candidate_sha256': canonical_sha256(candidate),
        'parent_attempt_sha256': parent_attempt_sha256,
        'review_sha256': review['review_sha256'],
        'agreement_sha256': agreement['agreement_sha256'],
        'diagnostics_sha256': canonical_sha256(findings),
        'allowed_scope_sha256': canonical_sha256(allowed),
        'confirmed_findings': findings, 'allowed': allowed,
        'source_segments': segments, 'dependency_graph': graph,
        'dependency_graph_sha256': graph['graph_sha256'],
        'objects': deepcopy(candidate['structure']['objects']),
        'authority': 'host_confirmed_source_error_not_semantic_fidelity_approval'}
    return {**body, 'context_sha256': canonical_sha256(body)}


def apply_multidocument_source_repair_patch(candidate, patch, context, source_version,
        original_response, review, agreement):
    version = validate_source_version(source_version)
    if not isinstance(context, dict):
        raise ValueError('layer1.multidocument_source_repair.binding: context missing')
    try:
        expected = build_multidocument_source_repair_context(candidate, version,
            original_response, review, agreement, round_index=context['round_index'],
            parent_attempt_sha256=context['parent_attempt_sha256'])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError('layer1.multidocument_source_repair.binding: context changed') from exc
    if context != expected:
        raise ValueError('layer1.multidocument_source_repair.binding: source, candidate or review changed')
    if not isinstance(patch, dict):
        raise MultidocumentSourceRepairPatchError(
            'layer1.multidocument_source_repair.patch_schema: patch must be an object',
            {'schema_version': DIAGNOSTIC_VERSION,
             'code': 'layer1.multidocument_source_repair.patch_schema',
             'stage': 'patch_schema', 'edit_index': None, 'path': None,
             'current_value': None, 'attempted_value': None,
             'expected_type': 'object', 'valid_object_choices': [],
             'constraints': [{'code': 'schema.type', 'path': '/',
                              'message': 'patch must be an object'}]})
    patch_schema = validate_json_schema(patch, multidocument_source_repair_patch_schema())
    if not patch_schema['passed']:
        raise _patch_schema_error(candidate, patch, patch_schema['violations'])
    if patch['context_sha256'] != context['context_sha256']:
        raise ValueError('layer1.multidocument_source_repair.binding: stale patch')
    if (patch['decision'] == 'patch') != bool(patch['edits']):
        raise MultidocumentSourceRepairPatchError(
            'layer1.multidocument_source_repair.patch_schema: decision and edits disagree',
            {'schema_version': DIAGNOSTIC_VERSION,
             'code': 'layer1.multidocument_source_repair.patch_schema',
             'stage': 'patch_schema', 'edit_index': None, 'path': '/decision',
             'current_value': None, 'attempted_value': patch['decision'],
             'expected_type': 'patch with edits or non-patch without edits',
             'valid_object_choices': [],
             'constraints': [{'code': 'patch.decision_edits', 'path': '/decision',
                              'message': 'decision and edits disagree'}]})
    revised = deepcopy(candidate)
    segments = {row['id']: row for row in source_version_catalog(version)['segments']}
    seen = set()
    for index, edit in enumerate(patch['edits']):
        path = edit['path']
        target_kind = edit['op']
        if (path in seen or target_kind not in {'replace_cell', 'replace_entity_field'}
                or path not in context['allowed'][
                    'cell_paths' if target_kind == 'replace_cell' else 'entity_paths']):
            raise _patch_error('layer1.multidocument_source_repair.scope: unauthorized edit',
                revised, index, edit)
        seen.add(path)
        try:
            row, field, descriptor, old, node = _target(revised, path, target_kind)
        except ValueError as exc:
            raise _patch_error(str(exc), revised, index, edit) from exc
        finding = context['confirmed_findings'][path]
        cited = edit['source_segment_ids']
        section = path.startswith('/sections/')
        target_source = ({'document_id': finding['document_id'],
                          'citation_ids': row['citation_ids'] or finding['source_segment_ids']}
                         if section else row['source'])
        if (edit['document_id'] != finding['document_id']
                or edit['document_id'] != target_source['document_id']
                or not isinstance(cited, list) or not cited or len(set(cited)) != len(cited)
                or not set(cited) <= set(finding['source_segment_ids'])
                or not set(cited) <= set(target_source['citation_ids'])
                or any(identity not in segments or
                       segments[identity]['document_id'] != edit['document_id']
                       for identity in cited)):
            raise _patch_error('layer1.multidocument_source_repair.document: edit lacks target document evidence',
                revised, index, edit, descriptor=descriptor, current=old)
        affected = sorted({edge['owner'] for edge in context['dependency_graph']['edges']
                           if edge['target'] == node})
        if (not isinstance(edit['affected_reference_ids'], list)
                or len(set(edit['affected_reference_ids'])) != len(edit['affected_reference_ids'])
                or sorted(edit['affected_reference_ids']) != affected):
            raise _patch_error('layer1.multidocument_source_repair.dependencies: list all affected references',
                revised, index, edit, descriptor=descriptor, current=old)
        value = edit['value']
        if section and (not isinstance(value, str) or len(value) > 3000 or field == 'text' and not value.strip()):
            raise _patch_error('layer1.multidocument_source_repair.type: corrected summary must retain text',
                revised, index, edit, descriptor=descriptor, current=old)
        if target_kind == 'replace_cell':
            if not validate_json_schema(value, cell_schema(descriptor))['passed']:
                raise _patch_error('layer1.multidocument_source_repair.type: cell violates field schema',
                    revised, index, edit, descriptor=descriptor, current=old)
        else:
            if field == 'scope' and not validate_json_schema(value, cell_schema('scope'))['passed']:
                raise _patch_error('layer1.multidocument_source_repair.type: object scope violates schema',
                    revised, index, edit, descriptor=descriptor, current=old)
            if field in {'name', 'kind', 'from_id', 'to_id', 'operator', 'status', 'note'} \
                    and not isinstance(value, str):
                raise _patch_error('layer1.multidocument_source_repair.type: entity field must be a string',
                    revised, index, edit, descriptor=descriptor, current=old)
            if field in {'aliases', 'alternatives', 'statement_ids', 'fact_ids'} \
                    and not isinstance(value, list):
                raise _patch_error('layer1.multidocument_source_repair.type: entity field must be an array',
                    revised, index, edit, descriptor=descriptor, current=old)
        if (isinstance(old, dict) and old.get('status') == 'specified'
                and isinstance(value, dict)
                and (value.get('status') != 'specified' or value.get('value') in ('', []))):
            raise _patch_error('layer1.multidocument_source_repair.preservation: specified content cannot be erased',
                revised, index, edit, descriptor=descriptor, current=old)
        if old == value:
            raise _patch_error('layer1.multidocument_source_repair.no_change: field unchanged',
                revised, index, edit, descriptor=descriptor, current=old)
        if target_kind == 'replace_cell':
            row['fields'][field] = deepcopy(value)
        else:
            row[field] = deepcopy(value)
    if patch['decision'] == 'patch':
        schema_result = validate_json_schema(revised, multidocument_extraction_schema(version,
            revision=multidocument_extraction_revision(candidate)))
        if not schema_result['passed']:
            raise _postcheck_error(
                'layer1.multidocument_source_repair.schema: revised candidate invalid',
                candidate, patch, schema_result['violations'], stage='candidate_schema')
        try:
            compile_multidocument_extraction(revised, source_version=version)
        except (ValueError, KeyError, TypeError) as exc:
            raise _postcheck_error(
                'layer1.multidocument_source_repair.compile: revised candidate failed source compilation',
                candidate, patch, _compile_constraints(revised, version, exc),
                stage='source_compile') from exc
        consistency = check_structure(revised['structure'])
        if not consistency['consistent']:
            conflicts = [row for row in consistency['diagnostics']
                         if row.get('status') == 'conflict']
            raise _postcheck_error(
                'layer1.multidocument_source_repair.transaction: dependency check failed',
                candidate, patch, conflicts, stage='cross_module_consistency')
    impact = patch_impact(candidate, patch) if patch['decision'] == 'patch' else None
    body = {'schema_version': RECEIPT_VERSION, 'decision': patch['decision'],
        'round_index': context['round_index'], 'source_sha256': context['source_sha256'],
        'source_version_sha256': context['source_version_sha256'],
        'schema_sha256': context['schema_sha256'],
        'original_response_sha256': context['original_response_sha256'],
        'parent_candidate_sha256': context['parent_candidate_sha256'],
        'parent_attempt_sha256': context['parent_attempt_sha256'],
        'review_sha256': context['review_sha256'],
        'agreement_sha256': context['agreement_sha256'],
        'diagnostics_sha256': context['diagnostics_sha256'],
        'allowed_scope_sha256': context['allowed_scope_sha256'],
        'context_sha256': context['context_sha256'],
        'patch_sha256': canonical_sha256(patch),
        'candidate_sha256': canonical_sha256(revised),
        'changed_paths': sorted(seen), 'dependency_impact': impact,
        'semantic_fidelity_passed': False, 'security_verified': False}
    return revised, {**body, 'receipt_sha256': canonical_sha256(body)}
