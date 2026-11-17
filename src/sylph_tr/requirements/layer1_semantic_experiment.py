"""Isolated proposals for unconfirmed source suspicions, with no review bypass.

This module never calls the production contract store or creates a review. It
reuses typed schemas, the reference graph, source evidence validation and full
candidate inspection. Receipts explicitly lack production/handoff authority.
"""
from copy import deepcopy
import hashlib
from pathlib import Path

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_checks import structure_checker_sha256
from sylph_tr.requirements.layer1_dependencies import build_dependency_graph, impact_for_nodes
from sylph_tr.requirements.layer1_language_alignment import check_language_alignment
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from sylph_tr.requirements.layer1_language_repair import (
    _CELL, _LEAF, _OBJECT, _append_kind, _node, language_repair_extraction_schema,
    language_repair_patch_schema, inspect_language_repair_candidate,
)
from sylph_tr.requirements.layer1_language_revision import (
    language_revision_neighborhood, _require_connected_additions,
)
from sylph_tr.requirements.layer1_manual_revision import _entities, validate_manual_revision
from sylph_tr.requirements.layer1_patch_preservation import require_cell_preservation

VERSION = 'sylph-tr.layer1-semantic-experiment/1.0'
PATCH_VERSION = 'sylph-tr.layer1-semantic-experiment-patch/1.0'
AUTHORITY = 'isolated_experiment_not_production_review'


def experiment_patch_schema():
    schema = language_repair_patch_schema()
    schema['properties']['schema_version'] = {'const': PATCH_VERSION}
    schema['properties']['edits']['items']['properties']['op']['enum'].append('remove_identity')
    return schema


def _code_hash():
    files = ['layer1_semantic_experiment.py', 'layer1_patch_preservation.py',
             'layer1_language_repair.py', 'layer1_language_revision.py',
             'layer1_manual_revision.py', 'layer1_dependencies.py', 'layer1_source_repair.py']
    return canonical_sha256({name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
                             for name in files})


def _fail(code, text):
    raise ValueError(f'layer1.experiment.{code}: {text}')


def build_experiment_context(parent, *, source, source_statement_ids, allowed_paths,
                             original_response, round_index=1, previous_receipt=None,
                             addition_permissions=None, removal_permissions=None):
    if type(round_index) is not int or round_index not in (1, 2):
        _fail('budget', 'at most two rounds per first extraction')
    record = build_language_relation_record(source)
    report = check_language_alignment(record, parent, source=source)
    inspection = inspect_language_repair_candidate(parent, source)
    if not inspection['schema_passed'] or inspection['consistency_status'] == 'uninspectable':
        _fail('shape', 'use the existing shape repair path before a semantic experiment')
    if previous_receipt is not None:
        body = {k: v for k, v in previous_receipt.items() if k != 'receipt_sha256'}
        if (round_index != 2 or previous_receipt.get('round_index') != 1
                or previous_receipt.get('authority') != AUTHORITY
                or previous_receipt.get('receipt_sha256') != canonical_sha256(body)
                or previous_receipt.get('candidate_sha256') != canonical_sha256(parent)
                or previous_receipt.get('source_sha256') != record['source_sha256']
                or previous_receipt.get('original_response_sha256') != canonical_sha256(original_response)):
            _fail('binding', 'second round must follow its original response and bound parent receipt')
    elif round_index != 1:
        _fail('binding', 'second round requires previous receipt')
    if (not isinstance(source_statement_ids, list) or not source_statement_ids
            or len(set(source_statement_ids)) != len(source_statement_ids)
            or not set(source_statement_ids) <= {s['statement_id'] for s in record['statements']}):
        _fail('source', 'explicit source statement IDs required')
    if (not isinstance(allowed_paths, list) or not 1 <= len(allowed_paths) <= 32
            or not all(isinstance(p, str) for p in allowed_paths)
            or len(set(allowed_paths)) != len(allowed_paths)):
        _fail('scope', 'at most 32 explicit distinct paths required')
    source_rows = [s for s in record['statements'] if s['statement_id'] in source_statement_ids]
    source_ids = {s['source_segment_id'] for s in source_rows}
    roots, neighborhood = set(), set()
    for mapping in report['mappings']:
        if mapping['source_statement_id'] in source_statement_ids:
            _, _, these_roots, allowed = language_revision_neighborhood(parent, mapping)
            roots.update(these_roots); neighborhood.update(identity for _, identity in allowed)
    graph = build_dependency_graph(parent)
    if not graph.get('complete', True):
        _fail('scope', 'complete dependency graph required')
    nodes = {n['path']: n for n in graph['nodes']}
    permissions = deepcopy(addition_permissions or [])
    removals = deepcopy(removal_permissions or [])
    if not isinstance(removals, list) or len(removals) > 16:
        _fail('scope', 'bounded identity-removal permissions required')
    for permission in removals:
        if (not isinstance(permission, dict) or set(permission) != {'path', 'id', 'source_segment_ids', 'reason'}
                or permission['path'] not in allowed_paths or not permission['reason']
                or not permission['source_segment_ids'] or not set(permission['source_segment_ids']) <= source_ids):
            _fail('scope', 'closed source-bound identity-removal permission required')
        relation = _node(parent, permission['path'])
        if (not permission['path'].startswith('/structure/relations/')
                or not isinstance(relation, dict) or relation.get('id') != permission['id']
                or relation.get('kind') != 'same_as' or relation['id'] not in neighborhood
                or not set(permission['source_segment_ids']) <= set(relation['source']['citation_ids'])):
            _fail('scope', 'only explicitly selected same_as relation can be removed in isolation')
    if not isinstance(permissions, list) or len(permissions) > 16:
        _fail('scope', 'bounded explicit addition permissions required')
    existing_ids = {identity for _, identity in _entities(parent)}
    additions = set()
    for permission in permissions:
        if not isinstance(permission, dict) or set(permission) != {
                'path', 'kind', 'id', 'entity_type', 'source_segment_ids', 'reason'}:
            _fail('scope', 'closed addition permission required')
        if (permission['path'] not in allowed_paths or _append_kind(permission['path']) != permission['kind']
                or permission['id'] in existing_ids | additions
                or not permission['reason'] or not permission['source_segment_ids']
                or not set(permission['source_segment_ids']) <= source_ids):
            _fail('scope', 'new entity requires unique identity, source and explicit local permission')
        # Unconfirmed experiments cannot introduce storage, trust or traffic.
        # Such proposals need the existing independently reviewed revision path.
        if ((permission['kind'] == 'object' and permission['entity_type'] in {'state', 'message'})
                or (permission['kind'] == 'fact' and permission['entity_type'] in {
                    'state', 'state_access', 'message', 'knowledge', 'key'})):
            _fail('scope', 'unconfirmed experiment cannot introduce state, traffic or trust facts')
        additions.add(permission['id'])
    targets = []
    for path in sorted(allowed_paths):
        removal = next((p for p in removals if p['path'] == path), None)
        if removal:
            targets.append({'path': path, 'operation': 'remove_identity', 'entity_kind': 'relation',
                            'entity_id': removal['id'], 'current_value': deepcopy(_node(parent, path))})
            continue
        kind = _append_kind(path)
        if kind:
            if not any(p['path'] == path for p in permissions):
                _fail('scope', 'append requires an explicit entity permission')
            targets.append({'path': path, 'operation': 'append', 'entity_kind': kind})
            continue
        if _CELL.fullmatch(path):
            entity_path = path.split('/fields/')[0]
        elif _LEAF.fullmatch(path) or _OBJECT.fullmatch(path):
            entity_path = path.rsplit('/', 1)[0]
        else:
            _fail('scope', 'only typed fields and explicit entity leaves may be replaced')
        node = nodes.get(entity_path)
        if node is None or node['id'] not in neighborhood:
            _fail('scope', 'target outside source mapping dependency neighborhood')
        entity = _node(parent, entity_path)
        if not source_ids & set(entity.get('source', {}).get('citation_ids', [])):
            _fail('scope', 'target must have a link to the selected source')
        targets.append({'path': path, 'operation': 'replace', 'entity_id': node['id'],
            'entity_kind': 'object' if _OBJECT.fullmatch(path) else node['kind'],
            'current_value': deepcopy(_node(parent, path))})
    body = {'schema_version': VERSION, 'authority': AUTHORITY, 'round_index': round_index,
        'source_sha256': record['source_sha256'], 'source_version_sha256': record['source_version_sha256'],
        'source_statement_ids': sorted(source_statement_ids), 'source_fragments': source_rows,
        'original_response_sha256': canonical_sha256(original_response),
        'parent_candidate_sha256': canonical_sha256(parent),
        'schema_sha256': canonical_sha256(language_repair_extraction_schema(source)),
        'checker_sha256': structure_checker_sha256(), 'repair_code_sha256': _code_hash(),
        'diagnostics_sha256': canonical_sha256(inspection), 'alignment_sha256': report['report_sha256'],
        'allowed_paths': sorted(allowed_paths), 'addition_permissions': permissions, 'removal_permissions': removals,
        'allowed_scope_sha256': canonical_sha256({'paths': sorted(allowed_paths), 'additions': permissions,
                                                'identity_removals': removals}),
        'targets': targets, 'objects': deepcopy(parent['structure']['objects']),
        'dependency_graph': graph, 'dependency_roots': sorted(roots),
        'dependency_neighborhood': sorted(neighborhood),
        'parent_receipt_sha256': (previous_receipt or {}).get('receipt_sha256'),
        'previous_receipt': deepcopy(previous_receipt),
        'diagnostics': inspection, 'semantic_fidelity_passed': False, 'handoff_authorized': False}
    return {**body, 'context_sha256': canonical_sha256(body)}


def apply_experiment_patch(parent, patch, context, *, source, original_response):
    if not isinstance(patch, dict):
        _fail('patch_schema', 'patch must be a JSON object')
    try:
        expected = build_experiment_context(parent, source=source,
            source_statement_ids=context['source_statement_ids'], allowed_paths=context['allowed_paths'],
            original_response=original_response, round_index=context['round_index'],
            previous_receipt=context['previous_receipt'], addition_permissions=context['addition_permissions'],
            removal_permissions=context['removal_permissions'])
    except (KeyError, TypeError) as exc:
        _fail('binding', f'malformed context: {type(exc).__name__}')
    if context != expected or patch.get('context_sha256') != context['context_sha256']:
        _fail('binding', 'source, parent, rules, schema, diagnostics or scope changed')
    if not validate_json_schema(patch, experiment_patch_schema())['passed']:
        _fail('patch_schema', 'invalid patch')
    if bool(patch['edits']) != (patch['decision'] == 'patch'):
        _fail('patch_schema', 'decision and edits disagree')
    candidate = deepcopy(parent)
    target_map = {t['path']: t for t in context['targets']}
    evidence, seen = {}, set()
    removed_indexes = []
    for edit in patch['edits']:
        path = edit['path']; target = target_map.get(path)
        identity = edit['value'].get('id') if edit['op'] == 'append' and isinstance(edit['value'], dict) else None
        if not target or target['operation'] != edit['op'] or (path, identity) in seen:
            _fail('scope', 'outside permission or duplicate edit')
        seen.add((path, identity))
        ids = edit['source_segment_ids']
        sources = [s for s in context['source_fragments'] if s['source_segment_id'] in ids]
        if not ids or len(set(ids)) != len(ids) or set(ids) - {s['source_segment_id'] for s in sources}:
            _fail('evidence', 'cite selected source segments')
        if not edit['evidence'] or any(not any(
                span['document_id'] == s['source_document_id']
                and s['start'] <= span['start'] < span['end'] <= s['end']
                and s['text'][span['start']-s['start']:span['end']-s['start']] == span['quote']
                for s in sources) for span in edit['evidence']):
            _fail('evidence', 'exact selected source quotations required')
        owner = _node(candidate, path.rsplit('/', 1)[0])
        if edit['op'] == 'remove_identity':
            permission = next(p for p in context['removal_permissions'] if p['path'] == path)
            if edit['value'] != {'id': target['entity_id']} or not set(ids) <= set(permission['source_segment_ids']):
                _fail('scope', 'identity deletion differs from explicit local permission')
            removed_indexes.append(int(path.rsplit('/', 1)[1]))
            key = 'relation', target['entity_id']
        elif edit['op'] == 'append':
            item = edit['value']
            permission = next((p for p in context['addition_permissions'] if p['path'] == path and p['id'] == identity), None)
            actual_type = ('statement' if target['entity_kind'] == 'statement' else
                           item.get('operator' if target['entity_kind'] == 'logic_group' else 'kind'))
            if (permission is None or actual_type != permission['entity_type']
                    or not set(ids) <= set(permission['source_segment_ids'])
                    or not set(ids) <= set(item.get('source', {}).get('citation_ids', []))):
                _fail('scope', 'addition differs from explicit identity/type/source permission')
            owner.append(deepcopy(item)); key = target['entity_kind'], identity
        else:
            leaf = path.rsplit('/', 1)[1]
            if _CELL.fullmatch(path):
                require_cell_preservation(owner[leaf], edit['value'])
            if leaf in {'fact_ids', 'statement_ids'} and not set(owner[leaf]) <= set(edit['value']):
                _fail('preservation', 'cannot delete source mappings')
            if leaf == 'status' and owner[leaf] == 'mapped' and edit['value'] != 'mapped':
                _fail('preservation', 'cannot remove mapped source coverage')
            owner[leaf] = deepcopy(edit['value']); key = target['entity_kind'], target['entity_id']
        entry = evidence.setdefault(key, {'kind': key[0], 'id': key[1], 'source_segment_ids': [], 'reason': ''})
        entry['source_segment_ids'] = sorted(set(entry['source_segment_ids']) | set(ids))
        entry['reason'] += edit['reason'] + '\n'
    # Paths refer to the immutable parent. Delay removal so sibling indices
    # cannot be retargeted by an earlier edit in the same atomic transaction.
    for index in sorted(removed_indexes, reverse=True):
        del candidate['structure']['relations'][index]
    scope, inspection, impact = None, None, None
    if patch['decision'] == 'patch':
        scope = validate_manual_revision(parent, candidate, list(evidence.values()), source)
        if scope['full_reconstruction'] or scope.get('shape_scope_paths'):
            _fail('scope', 'semantic experiment is not full reconstruction')
        changed = scope['changed_entities']
        if sorted(patch['affected_entities'], key=lambda x: (x['kind'], x['id'])) != changed:
            _fail('affected_entities', 'declare every changed entity exactly once')
        old = _entities(parent)
        allowed = {k for k in old if k[1] in context['dependency_neighborhood']}
        _require_connected_additions(parent, candidate, {(r['kind'], r['id']) for r in changed}, set(context['dependency_roots']),
                                     allowed, context['source_fragments'][0]['source_segment_id'])
        inspection = inspect_language_repair_candidate(candidate, source)
        if (not inspection['schema_passed'] or inspection['deterministic_diagnostics']
                or inspection['consistency_status'] == 'uninspectable'):
            _fail('candidate_validation', 'complete candidate checks failed: ' +
                  ', '.join(sorted({d['code'] for d in inspection['diagnostics']})))
        ids = [r['id'] for r in changed]
        impact = {'before': impact_for_nodes(build_dependency_graph(parent), ids),
                  'after': impact_for_nodes(build_dependency_graph(candidate), ids)}
    elif patch['affected_entities']:
        _fail('affected_entities', 'non-patch decision cannot claim changes')
    body = {'schema_version': VERSION, 'authority': AUTHORITY, 'round_index': context['round_index'],
        'decision': patch['decision'], 'context_sha256': context['context_sha256'],
        'source_sha256': context['source_sha256'], 'original_response_sha256': context['original_response_sha256'],
        'parent_candidate_sha256': canonical_sha256(parent), 'candidate_sha256': canonical_sha256(candidate),
        'patch_sha256': canonical_sha256(patch), 'allowed_scope_sha256': context['allowed_scope_sha256'],
        'parent_receipt_sha256': context['parent_receipt_sha256'],
        'scope': scope, 'inspection': inspection, 'dependency_impact': impact,
        'candidate_status': 'experimental_requires_independent_review', 'model_generated': None,
        'model_calls': 0, 'patch_origin': 'caller_supplied_unverified',
        'semantic_fidelity_passed': False, 'handoff_authorized': False}
    return candidate, {**body, 'receipt_sha256': canonical_sha256(body)}
