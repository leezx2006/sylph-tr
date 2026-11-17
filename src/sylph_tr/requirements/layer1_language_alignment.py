"""Read-only comparison of source relation proposals with six-module mappings."""

from copy import deepcopy
import hashlib
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_language_relations import validate_language_relation_record


VERSION = 'sylph-tr.layer1-language-alignment/1.3'


def _inventory(candidate):
    structure = candidate.get('structure', candidate) if isinstance(candidate, dict) else None
    if not isinstance(structure, dict):
        raise ValueError('language_alignment.input: candidate structure required')
    statements = structure.get('statements')
    modules = structure.get('modules')
    if not isinstance(statements, list) or not isinstance(modules, dict):
        raise ValueError('language_alignment.input: candidate statements and modules required')
    facts = {}
    for module, buckets in modules.items():
        if not isinstance(buckets, dict):
            continue
        for bucket, rows in buckets.items():
            if not isinstance(rows, list):
                continue
            for index, row in enumerate(rows):
                if isinstance(row, dict) and isinstance(row.get('id'), str):
                    facts[row['id']] = f'/structure/modules/{module}/{bucket}/{index}'
    return statements, facts


def _cites(candidate_statement, source_statement):
    source = candidate_statement.get('source') if isinstance(candidate_statement, dict) else None
    if not isinstance(source, dict):
        return False
    if source_statement['source_segment_id'] in source.get('citation_ids', []):
        return True
    if source.get('document_id', 'original') != source_statement['source_document_id']:
        return False
    spans = source.get('spans', [])
    return isinstance(spans, list) and any(
        isinstance(span, dict) and type(span.get('start')) is int and type(span.get('end')) is int
        and span['start'] < source_statement['end'] and span['end'] > source_statement['start']
        for span in spans)


def check_language_alignment(record, candidate, *, source):
    """Flag unrepresented sources and review obligations; never approve repairs."""
    validate_language_relation_record(record, source)
    candidate_statements, facts = _inventory(candidate)
    related = {}
    for row in record['relations']:
        related.setdefault(row['statement_id'], []).append(row['relation_id'])
    for row in record['requirements']:
        related.setdefault(row['statement_id'], []).append(row['requirement_id'])
    for row in record['unresolved_cues']:
        related.setdefault(row['statement_id'], []).append(row['cue_id'])
    for row in record.get('context_bindings', []):
        related.setdefault(row['statement_id'], []).append(row['binding_id'])
    diagnostics = []
    mappings = []
    unmapped = []
    fact_rows = {row['id']: row for buckets in candidate.get('structure', candidate)['modules'].values()
                 if isinstance(buckets, dict) for rows in buckets.values()
                 if isinstance(rows, list) for row in rows if isinstance(row, dict) and 'id' in row}

    def issue(code, kind, source_statement, candidate_path, actual, expected, fact_paths=()):
        diagnostics.append({'code': code, 'kind': kind,
            'source_statement_id': source_statement['statement_id'],
            'source_position': {'document_id': source_statement['source_document_id'],
                'source_kind': source_statement['source_kind'],
                'segment_id': source_statement['source_segment_id'],
                'start': source_statement['start'], 'end': source_statement['end'],
                'text': source_statement['text']},
            'candidate_path': candidate_path, 'fact_paths': list(fact_paths),
            'source_relations': deepcopy([r for r in record['relations']
                if r['statement_id'] == source_statement['statement_id']]),
            'source_requirements': deepcopy([r for r in record['requirements']
                if r['statement_id'] == source_statement['statement_id']]),
            'source_unresolved_cues': deepcopy([r for r in record['unresolved_cues']
                if r['statement_id'] == source_statement['statement_id']]),
            'source_context_bindings': deepcopy([r for r in record.get('context_bindings', [])
                if r['statement_id'] == source_statement['statement_id']]),
            'candidate_facts': [{'path': p, 'fact': deepcopy(fact_rows[i])}
                for i, p in facts.items() if p in fact_paths and i in fact_rows],
            'actual': deepcopy(actual), 'expected': expected,
            'review_state': 'pending_review', 'repair_authorized': False})

    for source_statement in record['statements']:
        matches = [(index, row) for index, row in enumerate(candidate_statements)
                   if _cites(row, source_statement)]
        mapped = [(index, row) for index, row in matches if row.get('status') == 'mapped']
        fact_ids = sorted({fact_id for _, row in matches
                           for fact_id in row.get('fact_ids', []) if isinstance(fact_id, str)})
        mapped_fact_ids = sorted({fact_id for _, row in mapped
                                  for fact_id in row.get('fact_ids', []) if isinstance(fact_id, str)})
        fact_paths = [facts[identity] for identity in fact_ids if identity in facts]
        mappings.append({'source_statement_id': source_statement['statement_id'],
            'candidate_statement_ids': [row.get('id') for _, row in matches],
            'candidate_fact_ids': fact_ids,
            'candidate_fact_paths': fact_paths,
            'relation_ids': related.get(source_statement['statement_id'], []),
            'status': 'mapped' if mapped else 'unmapped'})
        if not mapped:
            unmapped.append(source_statement['statement_id'])
            issue('language_relation.source_unmapped', 'semantic_suspicion', source_statement,
                  f'/structure/statements/{matches[0][0]}/status' if matches else '/structure/statements',
                  [row.get('status') for _, row in matches],
                  'source meaning assessed and mapped, or a reviewed reason for omission',
                  fact_paths)
        for index, row in matches:
            missing = sorted({identity for identity in row.get('fact_ids', [])
                              if isinstance(identity, str) and identity not in facts})
            if missing:
                issue('language_relation.fact_reference_missing', 'deterministic',
                      source_statement, f'/structure/statements/{index}/fact_ids',
                      missing, 'existing fact IDs')
        if not mapped:
            continue
        first_path = f'/structure/statements/{mapped[0][0]}'
        if related.get(source_statement['statement_id']):
            if not mapped_fact_ids:
                issue('language_relation.mapping_empty', 'semantic_suspicion', source_statement,
                      first_path + '/fact_ids', [],
                      'a reviewed relation-to-fact or logic-group mapping')
            else:
                issue('language_relation.preservation_unverified', 'semantic_suspicion',
                      source_statement, first_path, mapped_fact_ids,
                      'review direction, modality, condition and scope against mapped facts',
                      [facts[identity] for identity in mapped_fact_ids if identity in facts])

    body = {'schema_version': VERSION, 'checker_version': VERSION,
        'checker_code_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'source_sha256': record['source_sha256'],
        'source_version_sha256': record['source_version_sha256'],
        'candidate_sha256': canonical_sha256(candidate),
        'relation_record_sha256': record['record_sha256'],
        'mappings': mappings, 'diagnostics': diagnostics,
        'coverage': {'source_statement_count': len(record['statements']),
                     'unmapped_source_statement_ids': unmapped},
        'repair_authorized_paths': [], 'semantic_fidelity_passed': False,
        'handoff_authorized': False, 'model_calls': 0,
        'authority': 'source_relation_alignment_requires_independent_semantic_review'}
    return {**body, 'report_sha256': canonical_sha256(body)}


def validate_language_alignment(report, record, candidate, *, source):
    if report != check_language_alignment(record, candidate, source=source):
        raise ValueError('language_alignment.report.binding: source, relation record, candidate or checker changed')
    return deepcopy(report)
