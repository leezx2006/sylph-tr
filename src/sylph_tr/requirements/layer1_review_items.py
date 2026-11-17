"""Lossless exact-observation aggregation above the existing diagnostics.

Grouping removes duplicate presentation only. Original channel, position and
payload remain available; this read-only view never grants patch authority.
"""
from copy import deepcopy

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_language_alignment import _cites
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from sylph_tr.requirements.layer1_statement_generation import _at

VERSION = 'sylph-tr.layer1-review-items/1.0'
_DISPLAY_ONLY = {'state', 'review_state', 'authority', 'repair_authorized'}


def _classification(channel, row, inspection):
    code = row.get('code', '')
    if channel == 'semantic_suspicions' or row.get('kind') == 'semantic_suspicion':
        return 'unconfirmed_semantic_suspicion'
    if row.get('status') == 'unknown':
        return 'unresolved_observation'
    if code.startswith('source.'):
        return ('reviewed_semantic_error' if inspection.get('source_review_sha256')
                and row.get('repairable') else 'unconfirmed_semantic_suspicion')
    if channel == 'language_alignment.diagnostics' and row.get('kind') != 'deterministic':
        return 'unconfirmed_semantic_suspicion'
    return 'deterministic_error'


def _category(row):
    code = row.get('code', '')
    if code.startswith(('identity.', 'reference.')):
        return 'object_identity_or_reference'
    if code.startswith('crypto.'):
        return 'cryptographic_parameters'
    if code.startswith('schema.'):
        return 'format_or_shape'
    if code.startswith(('language_relation.', 'source.', 'accounting.')):
        return 'source_meaning_or_coverage'
    return 'other_structural_constraint'


def build_review_items(candidate, *, source, inspection, accounting=None):
    record = build_language_relation_record(source)
    inspection = inspection if isinstance(inspection, dict) else {}
    candidate_hash = canonical_sha256(candidate)
    channels = [(key, inspection.get(key, [])) for key in (
        'diagnostics', 'deterministic_diagnostics', 'structural_conflicts',
        'semantic_suspicions', 'constraint_observations')]
    channels.append(('language_alignment.diagnostics',
        (inspection.get('language_alignment') or {}).get('diagnostics', [])))
    accounting_status = 'not_available'
    if isinstance(accounting, dict):
        accounting_status = ('matches_candidate' if accounting.get('candidate_sha256') == candidate_hash
                             else 'stale_for_candidate')
        if accounting_status == 'matches_candidate':
            channels.append(('statement_accounting.diagnostics', accounting.get('diagnostics', [])))
    raw, groups = [], {}
    for channel, rows in channels:
        for index, row in enumerate(rows if isinstance(rows, list) else []):
            if not isinstance(row, dict):
                continue
            classification = _classification(channel, row, inspection)
            identity = canonical_sha256({'classification': classification,
                'observation': {k:v for k,v in row.items() if k not in _DISPLAY_ONLY}})
            raw_id = 'diagnostic_' + canonical_sha256({'channel': channel, 'index': index, 'payload': row})[:24]
            raw.append({'diagnostic_id': raw_id, 'channel': channel, 'index': index, 'payload': deepcopy(row)})
            if identity in groups:
                groups[identity]['diagnostic_ids'].append(raw_id)
                continue
            paths = []
            for value in [row.get('path'), row.get('candidate_path'), *row.get('fact_paths', [])]:
                if isinstance(value, str) and value not in paths:
                    paths.append(value)
            snapshots, entities = [], []
            for path in paths:
                if not path.startswith('/'):
                    continue
                try:
                    value = _at(candidate, path)
                    snapshots.append({'path': path, 'value': deepcopy(value)})
                    entity_path = path.split('/fields/')[0]
                    entity = _at(candidate, entity_path)
                    if isinstance(entity, dict) and isinstance(entity.get('id'), str):
                        entities.append({'path': entity_path, 'id': entity['id'], 'entity': entity})
                except (KeyError, IndexError, TypeError, ValueError):
                    snapshots.append({'path': path, 'unavailable': True})
            positions = []
            if isinstance(row.get('source_position'), dict):
                positions.append(deepcopy(row['source_position']))
            positions.extend(deepcopy(row.get('source_positions', [])))
            source_ids = set(row.get('source_segment_ids', []))
            for statement in record['statements']:
                if (statement['statement_id'] == row.get('source_statement_id')
                        or statement['source_segment_id'] in source_ids
                        or any(_cites(e['entity'], statement) for e in entities)):
                    positions.append({'document_id': statement['source_document_id'],
                        'segment_id': statement['source_segment_id'],
                        'source_statement_id': statement['statement_id'],
                        'parent_statement_id': statement['parent_statement_id'],
                        'start': statement['start'], 'end': statement['end'], 'text': statement['text']})
            positions = list({canonical_sha256(p): p for p in positions if isinstance(p, dict)}.values())
            pending = classification in {'unconfirmed_semantic_suspicion', 'unresolved_observation'}
            groups[identity] = {'item_id': 'review_' + canonical_sha256([candidate_hash, record['source_sha256'], identity])[:24],
                'issue_key': identity, 'candidate_sha256': candidate_hash,
                'source_sha256': record['source_sha256'], 'classification': classification,
                'category': _category(row), 'code': row.get('code'),
                'candidate_paths': paths, 'candidate_values': snapshots,
                'fact_or_object_ids': sorted({e['id'] for e in entities}), 'source_positions': positions,
                'evidence': deepcopy(row), 'diagnostic_ids': [raw_id],
                'unknown_reasons': ([{'cause': 'source_review_pending',
                    'explanation': 'Lexical or identity observations have not been independently adjudicated.'}] if pending else [])
                    + ([{'cause': 'source_context_not_located',
                         'explanation': 'No source location was established for this diagnostic.'}] if not positions else []),
                'suggested_action': ('review_source_then_prepare_isolated_proposal' if pending
                                     else 'use_existing_diagnostic_scoped_repair_context'),
                'human_decision': None, 'repair_authorized': False}
    body = {'schema_version': VERSION, 'candidate_sha256': candidate_hash,
        'source_sha256': record['source_sha256'], 'source_version_sha256': record['source_version_sha256'],
        'inspection_sha256': canonical_sha256(inspection), 'accounting_status': accounting_status,
        'raw_diagnostics': raw, 'items': sorted(groups.values(), key=lambda row: row['issue_key']),
        'counts': {'raw_observations': len(raw), 'review_items': len(groups),
                   'duplicate_presentations': len(raw)-len(groups)},
        'semantic_fidelity_passed': False, 'handoff_authorized': False,
        'authority': 'read_only_aggregation_not_independent_votes_or_patch_permission'}
    return {**body, 'report_sha256': canonical_sha256(body)}
