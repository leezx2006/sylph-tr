"""Host-owned object identities and reference enums for staged extraction."""
from copy import deepcopy
import re
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.requirements.layer1_extraction import anchored_extraction_schema
from sylph_tr.requirements.layer1_extraction import source_catalog
from sylph_tr.requirements.layer1_source_versions import (
    source_version_catalog, validate_source_version,
)
from sylph_tr.requirements.layer1_schema import ARRAY_FIELDS, REFERENCE_KINDS
from sylph_tr.requirements.layer1_schema import array_schema, cell_schema, text_schema

REGISTRY_REPAIR_CONTEXT = 'sylph-tr.object-registry-repair-context/1.2'
MULTIDOCUMENT_REGISTRY_REPAIR_CONTEXT = 'sylph-tr.object-registry-repair-context/1.3'
REGISTRY_PATCH = 'sylph-tr.object-registry-patch/1.3'
PREVIOUS_REGISTRY_PATCH = 'sylph-tr.object-registry-patch/1.2'
LEGACY_REGISTRY_PATCH = 'sylph-tr.object-registry-patch/1.1'
INITIAL_REGISTRY_PATCH = 'sylph-tr.object-registry-patch/1.0'
REGISTRY_PATCH_VERSIONS = (REGISTRY_PATCH, PREVIOUS_REGISTRY_PATCH,
                           LEGACY_REGISTRY_PATCH, INITIAL_REGISTRY_PATCH)
OBJECT_KINDS = ('role', 'key', 'data', 'message', 'session', 'state')
_KIND_ERROR_PATH = re.compile(r'^\$\.objects\[(\d+)\]\.kind$')
_ALIASES_ERROR_PATH = re.compile(r'^\$\.objects\[(\d+)\]\.aliases(?:\[\d+\])?$')


def _source_version(source):
    return validate_source_version(source) if isinstance(source, dict) else None


def _source_hash(source):
    version = _source_version(source)
    return version['original_source_sha256'] if version is not None else text_sha256(source)


def _source_segments(source):
    version = _source_version(source)
    return (source_version_catalog(version)['segments'] if version is not None
            else source_catalog(source, granularity='sentence')['segments'])


def _multidocument_object_source_errors(objects, version):
    """Check document-local citations and authority before assigning object IDs."""
    if not isinstance(objects, list):
        return []
    catalog = {row['id']: row for row in source_version_catalog(version)['segments']}
    documents = {row['id']: row for row in version['documents']}
    authority = {'original_explicit': {'original', 'original_addendum'},
                 'user_supplement': {'user_requirement'},
                 'modeling_choice': {'modeling_choice'},
                 'model_interpretation': {'original', 'original_addendum',
                                          'user_requirement', 'modeling_choice'}}
    errors = []
    for index, obj in enumerate(objects):
        if not isinstance(obj, dict) or not isinstance(obj.get('source'), dict):
            continue
        source = obj['source']
        document_id = source.get('document_id')
        kind = source.get('kind')
        citation_ids = source.get('citation_ids')
        document = documents.get(document_id) if isinstance(document_id, str) else None
        valid_kinds = authority.get(kind, set()) if isinstance(kind, str) else set()
        if document is None or document['source_kind'] not in valid_kinds:
            errors.append({'code': 'object_registry.source_authority',
                'path': f'/objects/{index}/source/kind', 'actual': kind,
                'expected': 'source kind authorized by ' + str(document_id),
                'source_segment_ids': (citation_ids if isinstance(citation_ids, list) else []),
                'repairable': False})
        if not isinstance(citation_ids, list):
            errors.append({'code': 'object_registry.source_citations',
                'path': f'/objects/{index}/source/citation_ids', 'actual': citation_ids,
                'expected': 'document-scoped citation IDs',
                'source_segment_ids': [], 'repairable': False})
            continue
        for citation_index, citation_id in enumerate(citation_ids):
            segment = catalog.get(citation_id) if isinstance(citation_id, str) else None
            if segment is None or segment['document_id'] != document_id:
                errors.append({'code': 'object_registry.source_document',
                    'path': f'/objects/{index}/source/citation_ids/{citation_index}',
                    'actual': citation_id, 'expected': 'citation from ' + str(document_id),
                    'source_segment_ids': [citation_id], 'repairable': False})
    return errors


class RegistryPatchError(ValueError):
    """A rejected object edit with enough detail for a bounded next round."""

    def __init__(self, message, *, edit_index, edit, current_value, context,
                 constraints=None):
        super().__init__(message)
        raw_path = edit.get('path')
        path = (raw_path if isinstance(raw_path, str)
                else f'/edits/{edit_index}/path')
        field = path.rsplit('/', 1)[-1]
        objects = context.get('objects', [])
        sessions = [row for row in objects if isinstance(row, dict) and row.get('kind') == 'session']
        allowed = (['protocol', *sorted(row['id'] for row in sessions)] if field == 'scope'
                   else list(OBJECT_KINDS) if field == 'kind' else None)
        code = message.split(':', 1)[0]
        self.diagnostic = {
            'schema_version': 'sylph-tr.object-registry-patch-diagnostic/1.0',
            'code': code, 'edit_index': edit_index, 'path': path,
            'current_value': deepcopy(current_value),
            'attempted_value': deepcopy(edit.get('value') if isinstance(raw_path, str)
                                        else raw_path),
            'expected_type': ('string' if not isinstance(raw_path, str) else
                              field if field in {'scope', 'kind', 'aliases'} else
                              'diagnosed object field'),
            'allowed_values': allowed,
            'constraints': deepcopy(constraints) if constraints is not None else
                [{'code': code, 'message': message}],
            'related_objects': [{'id': row['id'], 'kind': row['kind'], 'name': row.get('name')}
                                for row in sessions],
            'source_segment_ids': deepcopy(edit.get('source_segment_ids', [])),
        }


class RegistryPatchSchemaError(ValueError):
    """A malformed patch field outside an individual object edit."""

    def __init__(self, patch, violations):
        super().__init__('object_registry.binding: malformed patch')
        first = violations[0]
        schema_path = first['path']
        pointer = ('/' + re.sub(r'\[(\d+)\]', r'/\1',
                           schema_path[2:].replace('.', '/'))
                   if schema_path.startswith('$.') else '/')
        value = patch
        for component in pointer.strip('/').split('/') if pointer != '/' else []:
            if isinstance(value, dict):
                value = value.get(component)
            elif isinstance(value, list) and component.isdigit() and int(component) < len(value):
                value = value[int(component)]
            else:
                value = None
                break
        top_level = pointer.strip('/').split('/')[0]
        property_schema = registry_patch_schema(
            version=patch['schema_version'])['properties'].get(top_level, {})
        expected = (first.get('expected') or property_schema.get('enum')
                    or property_schema.get('type'))
        self.diagnostic = {
            'schema_version': 'sylph-tr.object-registry-patch-diagnostic/1.0',
            'code': 'object_registry.schema', 'edit_index': None,
            'path': pointer, 'current_value': None,
            'attempted_value': deepcopy(value),
            'expected_type': deepcopy(expected),
            'allowed_values': None, 'related_objects': [],
            'source_segment_ids': [],
            'constraints': [{'code': row['code'], 'path': row['path'],
                             'expected': row.get('expected')}
                            for row in violations],
            'semantic_fidelity_passed': False}


def registry_patch_schema(*, version=REGISTRY_PATCH):
    """Provider guidance; apply_registry_patch is authoritative."""
    if version not in REGISTRY_PATCH_VERSIONS:
        raise ValueError('object_registry.patch_schema: unknown version')
    def edit_schema(op, value_schema):
        return {'type': 'object', 'additionalProperties': False,
            'required': ['op', 'path', 'value', 'source_segment_ids', 'reason'],
            'properties': {'op': {'const': op}, 'path': {'type': 'string'},
                'value': value_schema,
                'source_segment_ids': {'type': 'array', 'minItems': 1,
                    'items': {'type': 'string'}},
                'reason': {'type': 'string', 'minLength': 1}}}
    scope_edit = edit_schema('replace_scope', cell_schema('scope'))
    edits = [scope_edit]
    if version != INITIAL_REGISTRY_PATCH:
        edits.append(edit_schema('replace_kind', {'enum': list(OBJECT_KINDS)}))
    if version in (REGISTRY_PATCH, PREVIOUS_REGISTRY_PATCH):
        edits.append(edit_schema('replace_aliases', array_schema(text_schema(), 24)))
    items = edits[0] if len(edits) == 1 else {'anyOf': edits}
    return {'type': 'object', 'additionalProperties': False,
        'required': ['schema_version', 'context_sha256', 'decision', 'reason', 'edits'],
        'properties': {'schema_version': {'const': version},
            'context_sha256': {'type': 'string', 'pattern': '^[0-9a-f]{64}$'},
            'decision': {'enum': ['patch', 'information_needed', 'unsupported']},
            'reason': {'type': 'string', 'minLength': 1},
            'edits': {'type': 'array', 'maxItems': 64 if version == REGISTRY_PATCH else 8,
                      'items': items}}}


def inspect_registry_proposal(proposal, source_text, *, revision=None):
    check = validate_json_schema(proposal, object_proposal_schema(source_text, revision=revision))
    diagnostics = []
    objects = proposal.get('objects') if isinstance(proposal, dict) else None
    version = _source_version(source_text)
    source_errors = (_multidocument_object_source_errors(objects, version)
                     if version is not None else [])
    kind_errors = []
    alias_errors = []
    if isinstance(objects, list):
        for row in check['violations']:
            match = _KIND_ERROR_PATH.fullmatch(row['path'])
            if match and row['code'] in ('schema.enum', 'schema.required'):
                index = int(match.group(1))
                if index < len(objects) and isinstance(objects[index], dict):
                    kind_errors.append((row, index))
            match = _ALIASES_ERROR_PATH.fullmatch(row['path'])
            if match and row['code'] in ('schema.required', 'schema.type'):
                index = int(match.group(1))
                if index < len(objects) and isinstance(objects[index], dict):
                    alias_errors.append((row, index))
    only_local_errors = bool(kind_errors or alias_errors) and (
        len(kind_errors) + len(alias_errors) == len(check['violations']))
    if not check['passed']:
        for row in check['violations']:
            kind_match = _KIND_ERROR_PATH.fullmatch(row['path'])
            alias_match = _ALIASES_ERROR_PATH.fullmatch(row['path'])
            match = kind_match or alias_match
            index = int(match.group(1)) if match else None
            obj = objects[index] if isinstance(objects, list) and index is not None and index < len(objects) else None
            kind_repair = bool(kind_match and row['code'] in ('schema.enum', 'schema.required'))
            alias_repair = bool(alias_match and row['code'] in ('schema.required', 'schema.type'))
            repairable = (only_local_errors and (kind_repair or alias_repair)
                          and isinstance(obj, dict) and isinstance(obj.get('source'), dict)
                          and isinstance(obj['source'].get('citation_ids'), list)
                          and bool(obj['source']['citation_ids']))
            diagnostics.append({'code': row['code'],
                'path': f'/objects/{index}/{"kind" if kind_repair else "aliases"}' if repairable else row['path'],
                'actual': row.get('actual'),
                'expected': (list(OBJECT_KINDS) if kind_repair else 'source-cited aliases array')
                            if repairable else row.get('expected'),
                'source_segment_ids': list(obj['source']['citation_ids']) if repairable else [],
                'repairable': repairable})
    if isinstance(objects, list) and (check['passed'] or only_local_errors):
        sessions = {o['id'] for o in objects if o.get('kind') == 'session'}
        unresolved_kinds = {objects[index]['id'] for _, index in kind_errors}
        for index, obj in enumerate(objects):
            scope = obj['scope']
            if scope['status'] == 'specified' and scope['value'] in unresolved_kinds:
                diagnostics.append({'code': 'object_registry.scope_deferred',
                    'path': f'/objects/{index}/scope', 'actual': scope['value'],
                    'expected': 'resolve referenced object kind first',
                    'related_objects': [{'id': row['id'], 'kind': row.get('kind'), 'name': row['name']}
                                        for row in objects if row['id'] == scope['value']],
                    'source_segment_ids': list(obj['source']['citation_ids']), 'repairable': False})
                continue
            if scope['status'] == 'specified' and scope['value'] not in sessions | {'protocol'}:
                diagnostics.append({'code': 'object_registry.scope', 'path': f'/objects/{index}/scope',
                    'actual': scope['value'], 'expected': ['protocol', *sorted(sessions)],
                    'related_objects': [{'id': o['id'], 'kind': o['kind'], 'name': o['name']}
                                        for o in objects if o['kind'] == 'session'],
                    'source_segment_ids': list(obj['source']['citation_ids']), 'repairable': True})
    if source_errors:
        for diagnostic in diagnostics:
            diagnostic['repairable'] = False
        diagnostics.extend(source_errors)
    return {'schema_passed': check['passed'] and not source_errors, 'diagnostics': diagnostics,
        'allowed_paths': sorted({d['path'] for d in diagnostics if d['repairable']}),
        'semantic_fidelity_passed': False}


def build_registry_repair_context(proposal, source_text, *, round_index, revision=None):
    if type(round_index) is not int or round_index not in (1, 2):
        raise ValueError('object_registry.budget: at most two repair rounds')
    inspection = inspect_registry_proposal(proposal, source_text, revision=revision)
    version = _source_version(source_text)
    body = {'schema_version': (MULTIDOCUMENT_REGISTRY_REPAIR_CONTEXT if version is not None
                              else REGISTRY_REPAIR_CONTEXT), 'round_index': round_index,
        'source_sha256': _source_hash(source_text),
        **({'source_version_sha256': version['source_version_sha256']} if version is not None else {}),
        'parent_candidate_sha256': canonical_sha256(proposal),
        'schema_sha256': canonical_sha256(object_proposal_schema(source_text, revision=revision)),
        'patch_schema_sha256': canonical_sha256(registry_patch_schema()),
        'diagnostics_sha256': canonical_sha256(inspection), 'inspection': inspection,
        'allowed_paths_sha256': canonical_sha256(inspection['allowed_paths']),
        'source_segments': _source_segments(source_text),
        'objects': deepcopy(proposal.get('objects', []) if isinstance(proposal, dict) else [])}
    if revision in ('2.5', '2.6'):
        body['extraction_revision'] = revision
    return {**body, 'context_sha256': canonical_sha256(body)}


def apply_registry_patch(proposal, patch, context, source_text):
    if not isinstance(context, dict):
        raise ValueError('object_registry.binding: invalid repair context')
    revision = context.get('extraction_revision')
    expected = build_registry_repair_context(proposal, source_text,
        round_index=context.get('round_index', 0), revision=revision)
    if context != expected:
        raise ValueError('object_registry.binding: stale source, candidate, schema or diagnostics')
    patch_version = patch.get('schema_version') if isinstance(patch, dict) else None
    if patch_version not in REGISTRY_PATCH_VERSIONS:
        raise ValueError('object_registry.binding: malformed or stale patch')
    patch_check = validate_json_schema(patch, registry_patch_schema(version=patch_version))
    if not patch_check['passed']:
        for row in patch_check['violations']:
            match = re.match(r'^\$\.edits\[(\d+)\]', row['path'])
            if match and isinstance(patch.get('edits'), list):
                index = int(match.group(1))
                if index < len(patch['edits']) and isinstance(patch['edits'][index], dict):
                    edit = patch['edits'][index]
                    edit_path = edit.get('path')
                    parts = edit_path.split('/') if isinstance(edit_path, str) else []
                    obj = (proposal['objects'][int(parts[2])]
                           if len(parts) == 4 and parts[2].isdigit()
                           and int(parts[2]) < len(proposal['objects']) else {})
                    current = obj.get(parts[-1]) if isinstance(obj, dict) and parts else None
                    raise RegistryPatchError('object_registry.schema: malformed patch edit',
                        edit_index=index, edit=edit, current_value=current, context=context,
                        constraints=[{'code': violation['code'], 'path': violation['path'],
                                      'expected': violation.get('expected')}
                                     for violation in patch_check['violations']])
        raise RegistryPatchSchemaError(patch, patch_check['violations'])
    if (patch['context_sha256'] != context['context_sha256']
            or (patch['decision'] == 'patch') != bool(patch['edits'])):
        raise ValueError('object_registry.binding: malformed or stale patch')
    if patch['decision'] != 'patch':
        raise ValueError('object_registry.' + patch['decision'] + ': ' + patch['reason'])
    candidate = deepcopy(proposal)
    catalog = {r['id']: r['text'] for r in _source_segments(source_text)}
    changed = set()
    def reject(message, index, edit, *, constraints=None):
        path = edit.get('path', '')
        parts = path.split('/')
        obj = (proposal['objects'][int(parts[2])] if len(parts) == 4 and parts[2].isdigit()
               and int(parts[2]) < len(proposal['objects']) else {})
        current = obj.get(parts[-1]) if isinstance(obj, dict) else None
        raise RegistryPatchError(message, edit_index=index, edit=edit,
                                 current_value=current, context=context, constraints=constraints)
    for index, edit in enumerate(patch['edits']):
        path = edit['path']
        if path not in context['inspection']['allowed_paths'] or path in changed:
            reject('object_registry.scope: edit outside diagnosed object field', index, edit)
        changed.add(path)
        object_index = int(path.split('/')[2]); obj = candidate['objects'][object_index]
        ids = edit['source_segment_ids']
        if (len(set(ids)) != len(ids) or not set(ids) <= set(obj['source']['citation_ids'])
                or any(key not in catalog for key in ids)):
            reject('object_registry.source: edit lacks its exact object source citation', index, edit)
        if path.endswith('/scope') and edit['op'] == 'replace_scope':
            if edit['value']['status'] != 'specified':
                reject('object_registry.preservation: scope cannot be weakened to unknown', index, edit)
            obj['scope'] = deepcopy(edit['value'])
        elif path.endswith('/kind') and edit['op'] == 'replace_kind':
            obj['kind'] = edit['value']
        elif path.endswith('/aliases') and edit['op'] == 'replace_aliases':
            old = obj.get('aliases')
            preserved = ([item for item in old if isinstance(item, str)] if isinstance(old, list)
                         else [old] if isinstance(old, str) else [])
            if not set(preserved) <= set(edit['value']):
                reject('object_registry.preservation: valid existing aliases cannot be removed', index, edit)
            cited = [' '.join(catalog[identity].split()).casefold() for identity in ids]
            for alias in edit['value']:
                phrase = ' '.join(alias.split()).casefold()
                whole_phrase = r'(?<!\w)' + re.escape(phrase) + r'(?!\w)'
                if (not alias.strip() or
                        (alias not in preserved and not any(
                            re.search(whole_phrase, segment) for segment in cited))):
                    reject('object_registry.source: new alias is absent from cited source', index, edit)
            obj['aliases'] = deepcopy(edit['value'])
        else:
            reject('object_registry.scope: edit operation does not match diagnosed field', index, edit)
    if canonical_sha256(candidate) == canonical_sha256(proposal):
        if patch['edits']:
            reject('object_registry.no_change: patch made no correction', 0, patch['edits'][0])
        raise ValueError('object_registry.no_change: patch made no correction')
    try:
        registry = build_registry(candidate, source_text, revision=revision)
    except ValueError as exc:
        inspection = inspect_registry_proposal(candidate, source_text, revision=revision)
        for index, edit in enumerate(patch['edits']):
            failures = [row for row in inspection['diagnostics']
                        if row['path'] == edit['path']]
            if failures:
                reject(str(exc), index, edit, constraints=[
                    {'code': row['code'], 'path': row['path'], 'expected': row.get('expected')}
                    for row in failures])
        raise
    version = _source_version(source_text)
    receipt = {'schema_version': ('sylph-tr.object-registry-repair-receipt/1.3'
                                  if version is not None else 'sylph-tr.object-registry-repair-receipt/1.2'),
        'source_sha256': _source_hash(source_text),
        **({'source_version_sha256': version['source_version_sha256']} if version is not None else {}),
        'parent_candidate_sha256': canonical_sha256(proposal),
        'context_sha256': context['context_sha256'], 'patch_sha256': canonical_sha256(patch),
        'new_candidate_sha256': canonical_sha256(candidate), 'registry_sha256': registry['registry_sha256'],
        'semantic_fidelity_passed': False}
    if revision in ('2.5', '2.6'):
        receipt['extraction_revision'] = revision
        receipt['schema_sha256'] = context['schema_sha256']
    return candidate, registry, {**receipt, 'receipt_sha256': canonical_sha256(receipt)}


def _registry_extraction_schema(source_text, revision):
    version = _source_version(source_text)
    if version is None:
        revision = '2.3' if revision is None else revision
        if revision not in ('2.3', '2.5'):
            raise ValueError('object_registry.version: single-source extraction requires 2.3 or 2.5')
        return anchored_extraction_schema(source_text, revision=revision)
    revision = '2.4' if revision is None else revision
    if revision not in ('2.4', '2.6'):
        raise ValueError('object_registry.version: multidocument extraction requires 2.4 or 2.6')
    from sylph_tr.requirements.layer1_multi_source_extraction import multidocument_extraction_schema
    return multidocument_extraction_schema(version, revision=revision)


def object_proposal_schema(source_text, *, revision=None):
    full = _registry_extraction_schema(source_text, revision)
    return {'type':'object', 'required':['objects'], 'additionalProperties':False,
            'properties':{'objects':deepcopy(full['properties']['structure']['properties']['objects'])},
            '$defs':deepcopy(full['$defs'])}


def build_registry(proposal, source_text, *, revision=None):
    check = validate_json_schema(proposal, object_proposal_schema(source_text, revision=revision))
    if not check['passed']:
        raise ValueError('object_registry.schema: ' + str(check['violations'][:3]))
    objects = deepcopy(proposal['objects'])
    version = _source_version(source_text)
    if version is not None:
        errors = _multidocument_object_source_errors(objects, version)
        if errors:
            raise ValueError('object_registry.document: ' + str(errors[:3]))
    handles = [r['id'] for r in objects]
    if len(handles) != len(set(handles)):
        raise ValueError('object_registry.identity: duplicate handles')
    source_hash = _source_hash(source_text)
    identity_hash = version['source_version_sha256'] if version is not None else source_hash
    mapping = {r['id']: 'obj_' + canonical_sha256([identity_hash, r['id'], r['kind']])[:24] for r in objects}
    kinds = {r['id']:r['kind'] for r in objects}
    for row in objects:
        row['id'] = mapping[row['id']]
        scope = row['scope']
        if scope['status'] == 'specified' and scope['value'] != 'protocol':
            if kinds.get(scope['value']) != 'session':
                raise ValueError('object_registry.scope: scope must reference a declared session')
            scope['value'] = mapping[scope['value']]
    body = {'schema_version': ('sylph-tr.object-registry/2.0' if version is not None
                               else 'sylph-tr.object-registry/1.0'),
            'source_sha256':source_hash,
            **({'source_version_sha256': version['source_version_sha256']} if version is not None else {}),
            'handle_to_id':dict(sorted(mapping.items())), 'objects':sorted(objects,key=lambda r:r['id']),
            'authority':'identity_and_type_only_not_source_entailment'}
    return {**body,'registry_sha256':canonical_sha256(body)}


def validate_registry_manual_revision(parent, proposal, evidence, source_text, *, revision=None):
    """Require cited evidence for every human object edit; certify no semantics."""
    registry = build_registry(proposal, source_text, revision=revision)
    old_rows = parent.get('objects') if isinstance(parent, dict) else None
    old = ({row['id']: row for row in old_rows if isinstance(row, dict) and isinstance(row.get('id'), str)}
           if isinstance(old_rows, list) else {})
    new = {row['id']: row for row in proposal['objects']}
    changed = {identity for identity in old.keys() | new.keys() if old.get(identity) != new.get(identity)}
    if (not changed or not isinstance(evidence, list) or len(evidence) != len(changed)
            or len(evidence) > 512):
        raise ValueError('object_registry.manual.scope: every changed object needs one evidence record')
    source_ids = {row['id'] for row in _source_segments(source_text)}
    seen = set()
    for item in evidence:
        if (not isinstance(item, dict) or set(item) != {'kind', 'id', 'source_segment_ids', 'reason'}
                or item['kind'] != 'object' or not isinstance(item['id'], str)
                or item['id'] not in changed or item['id'] in seen
                or not isinstance(item['reason'], str) or not item['reason'].strip()):
            raise ValueError('object_registry.manual.scope: missing or unrelated object evidence')
        cited = item['source_segment_ids']
        row = new.get(item['id'], old.get(item['id']))
        if (not isinstance(cited, list) or not cited or len(set(cited)) != len(cited)
                or any(not isinstance(identity, str) or identity not in source_ids for identity in cited)
                or not set(cited) & set(row.get('source', {}).get('citation_ids', []))):
            raise ValueError('object_registry.manual.source: evidence must cite the changed object')
        seen.add(item['id'])
    return registry, {'changed_object_handles': sorted(changed),
        'change_evidence_sha256': canonical_sha256(evidence),
        'semantic_fidelity_passed': False}


def validate_registry(registry, source_text, *, revision=None):
    if not isinstance(registry, dict):
        raise ValueError('object_registry.binding: object registry must be a record')
    version = _source_version(source_text)
    if (registry.get('source_sha256') != _source_hash(source_text)
            or (version is not None and
                (registry.get('source_version_sha256') != version['source_version_sha256']
                 or registry.get('schema_version') not in {
                     'sylph-tr.object-registry/2.0', 'sylph-tr.object-registry/2.1'}))
            or (version is None and registry.get('source_version_sha256') is not None)
            or
            registry.get('registry_sha256') != canonical_sha256({k:v for k,v in registry.items() if k != 'registry_sha256'})):
        raise ValueError('object_registry.binding: stale source or object registry')
    if version is not None or revision is not None:
        objects = registry.get('objects')
        mapping = registry.get('handle_to_id')
        if (not validate_json_schema({'objects': objects},
                object_proposal_schema(source_text, revision=revision))['passed']
                or (version is not None and _multidocument_object_source_errors(objects, version))
                or not isinstance(mapping, dict)
                or any(not isinstance(key, str) or not isinstance(value, str)
                       for key, value in mapping.items())
                or {row['id'] for row in objects} != set(mapping.values())
                or len(mapping) != len(set(mapping.values()))):
            scope = 'document' if version is not None else 'source'
            raise ValueError(f'object_registry.binding: invalid {scope}-scoped object table')


def synchronize_registry(registry, objects, source_text, *, registered_handles=None, revision=None):
    """Derive a registry version from an already validated candidate transaction."""
    validate_registry(registry, source_text, revision=revision)
    if not validate_json_schema({'objects': objects},
            object_proposal_schema(source_text, revision=revision))['passed']:
        raise ValueError('object_registry.schema: candidate objects are invalid')
    identities = {row['id'] for row in objects}
    if len(identities) != len(objects):
        raise ValueError('object_registry.identity: candidate object IDs are not unique')
    mapping = {handle: identity for handle, identity in registry['handle_to_id'].items() if identity in identities}
    for handle, identity in (registered_handles or {}).items():
        if identity not in identities or (handle in mapping and mapping[handle] != identity):
            raise ValueError('object_registry.binding: new handle conflicts with the validated candidate')
        mapping[handle] = identity
    # Manual revisions may add objects directly using permanent IDs.
    for identity in sorted(identities - set(mapping.values())):
        if identity in mapping and mapping[identity] != identity:
            raise ValueError('object_registry.binding: new object collides with an existing handle')
        mapping[identity] = identity
    if objects == registry['objects'] and mapping == registry['handle_to_id']:
        return deepcopy(registry)
    version = _source_version(source_text)
    body = {'schema_version': ('sylph-tr.object-registry/2.1' if version is not None
                               else 'sylph-tr.object-registry/1.1'),
        'source_sha256': _source_hash(source_text),
        **({'source_version_sha256': version['source_version_sha256']} if version is not None else {}),
        'parent_registry_sha256': registry['registry_sha256'],
        'handle_to_id': dict(sorted(mapping.items())), 'objects': deepcopy(objects),
        'authority': 'identity_and_type_only_not_source_entailment'}
    return {**body, 'registry_sha256': canonical_sha256(body)}


def constrained_extraction_schema(source_text, registry, *, revision=None):
    validate_registry(registry, source_text, revision=revision)
    schema = _registry_extraction_schema(source_text, revision)
    schema['properties']['structure']['properties']['objects'] = {'const':deepcopy(registry['objects'])}
    for descriptor, kinds in REFERENCE_KINDS.items():
        if descriptor == 'facts' or 'cell_' + descriptor not in schema['$defs']:
            continue
        ids = [r['id'] for r in registry['objects'] if r['kind'] in kinds]
        if descriptor == 'scope': ids.append('protocol')
        # Both `type` and `const` are enforced locally; `not` is not supported.
        # No value is simultaneously a string and null. Use a missing cell instead.
        value = {'enum':ids} if ids else {'type':'string','const':None}
        if descriptor in ARRAY_FIELDS: value = {'type':'array','items':value,'maxItems':64}
        schema['$defs']['cell_' + descriptor]['anyOf'][0]['properties']['value'] = value
    return schema
