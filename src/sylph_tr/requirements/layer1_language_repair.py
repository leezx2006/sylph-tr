"""Atomic model proposals under a candidate-bound local source review.

The local caller narrows paths; a model cannot authorize itself. A successful
receipt is mechanical evidence, and the child still needs fresh source review.
"""
from copy import deepcopy
import hashlib
from pathlib import Path
import re

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_checks import structure_checker_sha256
from sylph_tr.requirements.layer1_dependencies import build_dependency_graph, impact_for_nodes
from sylph_tr.requirements.layer1_extraction import anchored_extraction_schema
from sylph_tr.requirements.layer1_language_alignment import validate_language_alignment
from sylph_tr.requirements.layer1_language_relations import validate_language_relation_record
from sylph_tr.requirements.layer1_language_review import validate_language_review
from sylph_tr.requirements.layer1_language_revision import require_language_revision_scope, language_revision_neighborhood
from sylph_tr.requirements.layer1_manual_revision import _entities
from sylph_tr.requirements.layer1_source_repair import inspect_candidate
from sylph_tr.requirements.layer1_schema import MODULE_BUCKETS_11, FIELDS, id_schema


CONTEXT_VERSION = 'sylph-tr.layer1-language-repair-context/1.1'
PATCH_VERSION = 'sylph-tr.layer1-language-repair-patch/1.0'
RECEIPT_VERSION = 'sylph-tr.layer1-language-repair-receipt/1.0'
_CELL = re.compile(r'^/structure/modules/[^/]+/[^/]+/\d+/fields/[^/]+$')
_LEAF = re.compile(r'^/structure/(statements|relations|logic_groups)/\d+/(status|note|fact_ids|from_id|to_id|operator|alternatives|statement_ids)$')
_OBJECT = re.compile(r'^/structure/objects/\d+/(scope|name|aliases)$')


def language_repair_extraction_schema(source):
    if isinstance(source, dict):
        from sylph_tr.requirements.layer1_multi_source_extraction import multidocument_extraction_schema
        return multidocument_extraction_schema(source)
    return anchored_extraction_schema(source, revision='2.3')


def inspect_language_repair_candidate(candidate, source):
    if not isinstance(source, dict):
        return inspect_candidate(candidate, source_text=source)
    from sylph_tr.requirements.layer1_multidocument_repair import inspect_multidocument_candidate
    from sylph_tr.requirements.layer1_checks import check_structure
    result = inspect_multidocument_candidate(candidate, source)
    status = 'uninspectable' if not result['schema_passed'] else check_structure(candidate['structure'])['status']
    return {**result, 'json_passed': isinstance(candidate, dict),
        'deterministic_diagnostics': deepcopy(result['diagnostics']),
        'consistency_status': status, 'security_verified': False}


def _append_kind(path):
    collections = {'objects': 'object', 'statements': 'statement',
                   'relations': 'relation', 'logic_groups': 'logic_group'}
    for collection, kind in collections.items():
        if path == f'/structure/{collection}/-':
            return kind
    for module, buckets in MODULE_BUCKETS_11.items():
        for bucket in buckets:
            if path == f'/structure/modules/{module}/{bucket}/-':
                return 'fact'
    return None


def _addition_permissions(permissions, paths, parent, record, finding):
    if not isinstance(permissions, list) or len(permissions) > 32:
        raise LanguageRepairError('scope', 'at most 32 explicit addition permissions required')
    old_ids = {identity for _, identity in _entities(parent)}
    source_ids = {s['source_segment_id'] for s in record['statements']}
    seen = set()
    allowed_types = {'object': {'role', 'key', 'data', 'message', 'session', 'state'},
        'fact': set(FIELDS), 'statement': {'statement'},
        'relation': {'before', 'verifies', 'depends_on', 'same_as', 'conflicts_with'},
        'logic_group': {'at_least_one', 'exactly_one'}}
    for permission in permissions:
        if (not isinstance(permission, dict)
                or set(permission) != {'path', 'kind', 'id', 'entity_type', 'source_segment_ids', 'reason'}):
            raise LanguageRepairError('scope', 'closed local addition permission required')
        kind = _append_kind(permission['path']) if isinstance(permission['path'], str) else None
        identities = permission['source_segment_ids']
        if (kind != permission['kind'] or kind not in allowed_types
                or permission['path'] not in paths
                or not validate_json_schema(permission['id'], id_schema())['passed']
                or permission['id'] in old_ids or permission['id'] in seen
                or not isinstance(permission['entity_type'], str)
                or permission['entity_type'] not in allowed_types[kind]
                or not isinstance(identities, list) or not identities
                or any(not isinstance(i, str) or i not in source_ids for i in identities)
                or len(set(identities)) != len(identities)
                or finding['source_segment_id'] not in identities
                or not isinstance(permission['reason'], str) or not permission['reason'].strip()):
            raise LanguageRepairError('scope', 'addition permission must bind a new ID, type, path and confirmed source')
        if kind == 'fact':
            _, _, _, module, bucket, _ = permission['path'].split('/')
            if permission['entity_type'] not in MODULE_BUCKETS_11[module][bucket]:
                raise LanguageRepairError('scope', 'fact type does not belong in the authorized module')
        seen.add(permission['id'])
    return sorted(deepcopy(permissions), key=lambda p: (p['path'], p['id']))


class LanguageRepairError(ValueError):
    def __init__(self, stage, reason, *, diagnostics=None):
        super().__init__(f'language_repair.{stage}: {reason}')
        self.diagnostic = {'schema_version': 'sylph-tr.layer1-language-repair-diagnostic/1.0',
            'code': 'language_repair.' + stage, 'reason': reason,
            'diagnostics': deepcopy(diagnostics or [])}


def language_repair_patch_schema():
    return {'type': 'object', 'additionalProperties': False,
        'required': ['schema_version', 'context_sha256', 'decision', 'reason', 'edits', 'affected_entities'],
        'properties': {'schema_version': {'const': PATCH_VERSION},
            'context_sha256': {'type': 'string', 'pattern': '^[0-9a-f]{64}$'},
            'decision': {'enum': ['patch', 'information_needed', 'unsupported']},
            'reason': {'type': 'string', 'minLength': 1},
            'affected_entities': {'type': 'array', 'maxItems': 64, 'items': {
                'type': 'object', 'additionalProperties': False, 'required': ['kind', 'id'],
                'properties': {'kind': {'enum': ['object', 'fact', 'statement', 'relation', 'logic_group']},
                               'id': {'type': 'string', 'minLength': 1}}}},
            'edits': {'type': 'array', 'maxItems': 32, 'items': {
                'type': 'object', 'additionalProperties': False,
                'required': ['op', 'path', 'value', 'source_segment_ids', 'evidence', 'reason'],
                'properties': {'op': {'enum': ['replace', 'append']}, 'path': {'type': 'string'},
                    'value': {}, 'source_segment_ids': {'type': 'array', 'minItems': 1,
                        'items': {'type': 'string'}}, 'reason': {'type': 'string', 'minLength': 1},
                    'evidence': {'type': 'array', 'minItems': 1, 'items': {
                        'type': 'object', 'additionalProperties': False,
                        'required': ['document_id', 'start', 'end', 'quote'],
                        'properties': {'document_id': {'type': 'string'}, 'start': {'type': 'integer'},
                            'end': {'type': 'integer'}, 'quote': {'type': 'string', 'minLength': 1}}}}}}}}}


def _node(candidate, path):
    current = candidate
    for part in path.strip('/').split('/'):
        if isinstance(current, dict) and part in current:
            current = current[part]
        elif isinstance(current, list) and part.isdigit() and int(part) < len(current):
            current = current[int(part)]
        else:
            raise LanguageRepairError('scope', 'path does not exist')
    return current


def build_language_repair_context(parent, record, report, review, relation_id, *,
        source, original_response, allowed_paths, round_index, previous_diagnostic=None,
        addition_permissions=None):
    if type(round_index) is not int or round_index not in (1, 2):
        raise LanguageRepairError('limit', 'at most two automatic attempts per initial extraction')
    validate_language_relation_record(record, source)
    validate_language_alignment(report, record, parent, source=source)
    validate_language_review(review, record, report, parent, source=source)
    finding = next((f for f in review['findings'] if f['relation_id'] == relation_id), None)
    if (finding is None or finding['source_state'] != 'confirmed'
            or finding['alignment_state'] != 'confirmed_error'):
        raise LanguageRepairError('confirmed', 'confirmed source relation and candidate error required')
    if (not isinstance(allowed_paths, list) or not 1 <= len(allowed_paths) <= 32
            or any(not isinstance(p, str) for p in allowed_paths)
            or len(set(allowed_paths)) != len(allowed_paths)):
        raise LanguageRepairError('scope', 'explicit unique local edit paths required')
    mapping = next(m for m in report['mappings'] if m['source_statement_id'] == finding['statement_id'])
    try:
        graph, impact, roots, neighborhood = language_revision_neighborhood(parent, mapping)
    except (KeyError, TypeError, ValueError, IndexError) as exc:
        raise LanguageRepairError('unsupported', 'dependency graph cannot be constructed') from exc
    if not graph.get('complete', True):
        raise LanguageRepairError('unsupported', 'incomplete graph cannot authorize semantic edits')
    allowed_ids = {identity for _, identity in neighborhood}
    permissions = _addition_permissions([] if addition_permissions is None else addition_permissions,
                                       allowed_paths, parent, record, finding)
    nodes = {n['path']: n for n in graph['nodes']}
    descriptions = []
    for path in allowed_paths:
        append_kind = _append_kind(path)
        if append_kind:
            if not isinstance(_node(parent, path.rsplit('/', 1)[0]), list):
                raise LanguageRepairError('scope', 'append target must be an existing collection')
            if append_kind != 'relation' and not any(p['path'] == path for p in permissions):
                raise LanguageRepairError('scope', 'collection permission must name each new entity ID and type')
            descriptions.append({'path': path, 'entity_id': None, 'entity_kind': append_kind,
                                 'current_value': None, 'operation': 'append'})
            continue
        if _CELL.fullmatch(path):
            entity_path = path.split('/fields/')[0]
        elif _LEAF.fullmatch(path) or _OBJECT.fullmatch(path):
            entity_path = path.rsplit('/', 1)[0]
        else:
            raise LanguageRepairError('scope', 'only explicit typed entity leaves may be replaced')
        entity = nodes.get(entity_path)
        if entity is None or entity['id'] not in allowed_ids:
            raise LanguageRepairError('scope', 'path is outside the confirmed finding and its dependencies')
        owner = _node(parent, entity_path)
        if finding['source_segment_id'] not in owner.get('source', {}).get('citation_ids', []):
            raise LanguageRepairError('scope', 'target lacks its original confirmed-source link')
        descriptions.append({'path': path, 'entity_id': entity['id'], 'operation': 'replace',
                             'entity_kind': 'object' if _OBJECT.fullmatch(path) else entity['kind'],
                             'current_value': deepcopy(_node(parent, path))})
    schema = language_repair_extraction_schema(source)
    body = {'schema_version': CONTEXT_VERSION, 'round_index': round_index,
        'repair_code_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'structure_checker_sha256': structure_checker_sha256(),
        'schema_sha256': canonical_sha256(schema), 'source_sha256': record['source_sha256'],
        'source_version_sha256': record['source_version_sha256'],
        'original_response_sha256': canonical_sha256(original_response),
        'parent_candidate_sha256': canonical_sha256(parent),
        'relation_record_sha256': record['record_sha256'], 'alignment_report_sha256': report['report_sha256'],
        'relation_review_sha256': review['review_sha256'], 'relation_id': relation_id,
        'confirmed_finding': deepcopy(finding), 'allowed_paths': sorted(allowed_paths),
        'addition_permissions': permissions,
        'allowed_scope_sha256': canonical_sha256({'paths': sorted(allowed_paths), 'additions': permissions}),
        'targets': descriptions,
        'objects': deepcopy(parent['structure']['objects']), 'dependency_graph_sha256': graph['graph_sha256'],
        'dependency_impact': impact, 'source_fragments': [deepcopy(s) for s in record['statements']
            if s['statement_id'] == finding['statement_id']], 'previous_diagnostic': deepcopy(previous_diagnostic),
        'semantic_fidelity_passed': False, 'handoff_authorized': False}
    return {**body, 'context_sha256': canonical_sha256(body)}


def apply_language_repair_patch(parent, patch, context, record, report, review, *,
                                source, original_response):
    if not isinstance(context, dict):
        raise LanguageRepairError('binding', 'context required')
    try:
        expected = build_language_repair_context(parent, record, report, review, context['relation_id'],
            source=source, original_response=original_response, allowed_paths=context['allowed_paths'],
            round_index=context['round_index'], previous_diagnostic=context['previous_diagnostic'],
            addition_permissions=context.get('addition_permissions'))
    except KeyError as exc:
        raise LanguageRepairError('binding', 'context fields missing') from exc
    if expected != context:
        raise LanguageRepairError('binding', 'source, candidate, review, schema, code or scope changed')
    shape = validate_json_schema(patch, language_repair_patch_schema())
    if not shape['passed']:
        raise LanguageRepairError('patch_schema', 'invalid patch shape', diagnostics=shape['violations'])
    if patch['context_sha256'] != context['context_sha256']:
        raise LanguageRepairError('binding', 'stale patch')
    if bool(patch['edits']) != (patch['decision'] == 'patch'):
        raise LanguageRepairError('patch_schema', 'decision and edits disagree')
    candidate = deepcopy(parent)
    evidence = {}
    seen = set()
    target_by_path = {t['path']: t for t in context['targets']}
    for edit in patch['edits']:
        path = edit['path']
        target_key = (path, edit['value'].get('id')) if edit['op'] == 'append' and isinstance(edit['value'], dict) else (path, None)
        if path not in target_by_path or target_key in seen:
            raise LanguageRepairError('scope', 'edit outside allowed paths or duplicate target')
        target = target_by_path[path]
        if edit['op'] != target['operation']:
            raise LanguageRepairError('scope', 'operation differs from explicit local permission')
        seen.add(target_key)
        source_ids = edit['source_segment_ids']
        if (len(set(source_ids)) != len(source_ids)
                or context['confirmed_finding']['source_segment_id'] not in source_ids):
            raise LanguageRepairError('evidence', 'every edit must cite the confirmed source')
        for span in edit['evidence']:
            if not any(s['source_segment_id'] in source_ids
                and span['document_id'] == s['source_document_id']
                and s['start'] <= span['start'] < span['end'] <= s['end']
                and s['text'][span['start']-s['start']:span['end']-s['start']] == span['quote']
                for s in record['statements']):
                raise LanguageRepairError('evidence', 'exact source position and quote required')
        if not any(span['document_id'] == s['source_document_id']
                   and s['start'] <= span['start'] < span['end'] <= s['end']
                   and s['text'][span['start']-s['start']:span['end']-s['start']] == span['quote']
                   for span in edit['evidence'] for s in context['source_fragments']):
            raise LanguageRepairError('evidence', 'every edit must quote the actual confirmed source statement')
        owner = _node(candidate, path.rsplit('/', 1)[0])
        if edit['op'] == 'append':
            value = edit['value']
            kind = target['entity_kind']
            if (not isinstance(value, dict) or not isinstance(value.get('id'), str)
                    or context['confirmed_finding']['source_segment_id'] not in value.get('source', {}).get('citation_ids', [])):
                raise LanguageRepairError('scope', 'new entity must retain its confirmed source link')
            permission = next((p for p in context['addition_permissions']
                if p['path'] == path and p['kind'] == kind and p['id'] == value['id']), None)
            if permission is None and (kind != 'relation' or any(p['path'] == path for p in context['addition_permissions'])):
                raise LanguageRepairError('scope', 'new entity ID lacks an explicit local permission')
            if permission is not None:
                actual_type = 'statement' if kind == 'statement' else value.get('operator' if kind == 'logic_group' else 'kind')
                if actual_type != permission['entity_type'] or not set(source_ids) <= set(permission['source_segment_ids']):
                    raise LanguageRepairError('scope', 'new entity differs from its permitted type or source')
            if value['id'] in {identity for _, identity in _entities(candidate)}:
                raise LanguageRepairError('scope', 'new entity ID must be globally unique')
            owner.append(deepcopy(value))
            key = kind, value['id']
        else:
            owner[path.rsplit('/', 1)[1]] = deepcopy(edit['value'])
            key = target['entity_kind'], target['entity_id']
        entry = evidence.setdefault(key, {'kind': key[0], 'id': key[1], 'source_segment_ids': [], 'reason': ''})
        entry['source_segment_ids'] = sorted(set(entry['source_segment_ids']) | set(source_ids))
        entry['reason'] += edit['reason'] + '\n'
    scope = None
    inspection = None
    dependency_impact = context['dependency_impact']
    if patch['decision'] == 'patch':
        old, new = _entities(parent), _entities(candidate)
        changed = [{'kind': k[0], 'id': k[1]} for k in sorted(old.keys() | new.keys()) if old.get(k) != new.get(k)]
        if (not changed or sorted(patch['affected_entities'], key=lambda r: (r['kind'], r['id'])) != changed):
            raise LanguageRepairError('affected_entities', 'declare every changed entity exactly once')
        try:
            scope = require_language_revision_scope(parent, candidate, list(evidence.values()),
                record, report, review, context['relation_id'], source=source)
        except ValueError as exc:
            raise LanguageRepairError('scope', str(exc)) from exc
        inspection = inspect_language_repair_candidate(candidate, source)
        if (not inspection['schema_passed'] or inspection['deterministic_diagnostics']
                or inspection['consistency_status'] == 'uninspectable'):
            raise LanguageRepairError('candidate_validation', 'complete candidate checks failed',
                                      diagnostics=inspection['diagnostics'])
        # Recompute impact on both sides, since a patch can add/change edges.
        changed_ids = [r['id'] for r in changed]
        prior_impact = impact_for_nodes(build_dependency_graph(parent), changed_ids)
        next_impact = impact_for_nodes(build_dependency_graph(candidate), changed_ids)
        dependency_impact = {'before': prior_impact, 'after': next_impact,
            'recheck_ids': sorted(set(prior_impact['recheck_ids']) | set(next_impact['recheck_ids']))}
    elif patch['affected_entities']:
        raise LanguageRepairError('affected_entities', 'non-patch decision cannot claim changes')
    body = {'schema_version': RECEIPT_VERSION, 'decision': patch['decision'],
        'context_sha256': context['context_sha256'], 'patch_sha256': canonical_sha256(patch),
        'allowed_scope_sha256': context['allowed_scope_sha256'],
        'source_sha256': record['source_sha256'], 'source_version_sha256': record['source_version_sha256'],
        'original_response_sha256': context['original_response_sha256'],
        'parent_candidate_sha256': context['parent_candidate_sha256'], 'candidate_sha256': canonical_sha256(candidate),
        'relation_review_sha256': review['review_sha256'], 'scope': scope,
        'inspection': inspection, 'dependency_impact': dependency_impact,
        'candidate_status': 'structurally_valid_requires_source_review' if patch['decision'] == 'patch' else patch['decision'],
        'semantic_fidelity_passed': False, 'handoff_authorized': False}
    return candidate, {**body, 'receipt_sha256': canonical_sha256(body)}
