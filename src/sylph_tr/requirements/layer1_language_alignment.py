"""Read-only comparison of source relation proposals with six-module mappings."""

from copy import deepcopy
import hashlib
from pathlib import Path
import re

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_language_relations import validate_language_relation_record
from sylph_tr.requirements import layer1_operation_contracts as operation_contracts


VERSION = 'sylph-tr.layer1-language-alignment/1.4'

# Existing fields that can carry behavior and its qualifiers. A section
# summary, a question or a source quote is not itself an executable binding.
_BEHAVIOR_FIELDS = frozenset({'predicate', 'behavior', 'when', 'exceptions', 'on_success',
    'on_failure', 'repeat_condition', 'conditions', 'composition', 'property', 'duties'})
_REFERENCE_FIELDS = frozenset({'actor', 'subject', 'peer', 'sender', 'receiver', 'role',
    'inputs', 'outputs', 'data', 'message', 'key', 'state', 'scope', 'instance_scope'})


def _text(value):
    return re.sub(r'\s+', ' ', value).strip().rstrip('.').casefold() if isinstance(value, str) else ''


def _field_bindings(record, statement, mapped_facts, fact_rows, fact_paths):
    """Expose source facets against fields without treating lexical overlap as truth."""
    sid = statement['statement_id']
    events = {e['event_id']: e for e in record['events']}
    fields = []
    identities = []
    for identity in sorted(mapped_facts):
        fact = fact_rows.get(identity, {})
        path = fact_paths.get(identity)
        if path is None:
            continue
        for field, cell in sorted(fact.get('fields', {}).items()):
            row = {'fact_id': identity, 'path': path + '/fields/' + field,
                   'field': field, 'cell': deepcopy(cell)}
            if field in _BEHAVIOR_FIELDS:
                fields.append(row)
            if field in _REFERENCE_FIELDS:
                identities.append(row)
    facets = []
    for collection, key, kind in [('relations', 'relation_id', 'type'),
                                  ('requirements', 'requirement_id', 'requirement_kind'),
                                  ('unresolved_cues', 'cue_id', 'cue_type'),
                                  ('context_bindings', 'binding_id', 'kind')]:
        for item in record.get(collection, []):
            if item['statement_id'] != sid:
                continue
            facet_kind = item.get(kind, 'context_binding')
            event_ids = [item[k] for k in ('event_id', 'left_event_id', 'right_event_id') if k in item]
            condition = deepcopy(item.get('condition'))
            pieces = []
            if isinstance(condition, dict) and condition.get('source_span', {}).get('text'):
                pieces.append(condition['source_span']['text'])
            pieces.extend(events[e]['source_span']['text'] for e in event_ids if e in events)
            full = _text(statement['text'])
            text_fields = [f for f in fields if isinstance(f['cell'], dict)
                           and f['cell'].get('status') == 'specified'
                           and isinstance(f['cell'].get('value'), str)]
            matches = [f['path'] for f in text_fields if full and full in _text(f['cell']['value'])]
            partial = [f['path'] for f in text_fields if any(
                len(_text(p)) >= 3 and _text(p) in _text(f['cell']['value']) for p in pieces)]
            unknown = isinstance(condition, dict) and condition.get('operator') == 'unknown'
            status = ('unsupported_scope_requires_review' if unknown else
                      'text_present_requires_review' if matches else
                      'partial_text_requires_review' if partial else 'unrepresented')
            facets.append({'source_statement_id': sid, 'source_facet_id': item[key],
                'facet_kind': facet_kind, 'source_position': {
                    'document_id': statement['source_document_id'],
                    'segment_id': statement['source_segment_id'], 'start': statement['start'],
                    'end': statement['end'], 'text': statement['text']},
                'condition': condition or {}, 'direction': item.get('direction'),
                'source_proposal': deepcopy(item),
                'source_events': [deepcopy(events[e]) for e in event_ids if e in events],
                'candidate_fields': deepcopy(fields), 'candidate_references': deepcopy(identities),
                'matching_field_paths': matches, 'partial_field_paths': partial,
                'binding_status': status, 'review_state': 'pending_review',
                'repair_authorized': False,
                'authority': 'source_lexical_proposal_to_field_comparison_not_entailment'})
    return facets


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
    field_bindings = []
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
        field_bindings.extend(_field_bindings(record, source_statement, fact_ids, fact_rows, facts))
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

    # Preserve the older mapping diagnostics and add precise field-level review
    # obligations. None of these natural-language proposals authorize repairs.
    by_statement = {s['statement_id']: s for s in record['statements']}
    for binding in field_bindings:
        statement = by_statement[binding['source_statement_id']]
        fields = binding['candidate_fields']
        path = fields[0]['path'] if fields else '/structure/statements'
        paths = sorted({f['path'].split('/fields/')[0] for f in fields})
        if binding['binding_status'] != 'text_present_requires_review':
            issue('language_relation.field_binding_missing', 'semantic_suspicion', statement,
                  path, binding, 'review source facet against concrete behavior fields and their scope', paths)
        if binding['facet_kind'] == 'requires_success':
            hits = set(binding['matching_field_paths'] + binding['partial_field_paths'])
            for field in fields:
                if field['field'] == 'on_failure' and field['path'] in hits:
                    issue('language_relation.success_in_failure_branch', 'semantic_suspicion',
                          statement, field['path'], field['cell'],
                          'review whether a successful-prerequisite behavior was attached to a failure branch', paths)

    # Check cited descriptions, never key names. Pronoun binding and containment
    # still need source review, so even this strong lexical cue is not a hard
    # error and cannot rewrite the model's declaration automatically.
    objects = {o.get('id'): o for o in candidate.get('structure', candidate).get('objects', [])
               if isinstance(o, dict)}
    for identity, fact in fact_rows.items():
        if fact.get('kind') != 'operation' or operation_contracts.operation_kind(
                operation_contracts.value(fact, 'primitive')) != 'sign':
            continue
        key = operation_contracts.value(fact, 'key')
        obj = objects.get(key)
        if not obj:
            continue
        cited = [s for s in record['statements'] if _cites(obj, s)]
        public = [s for s in cited if re.search(r'\bpublic\s+(?:authentication\s+)?key\b', s['text'], re.I)]
        excludes_private = [s for s in cited if re.search(
            r'\b(?:MUST\s+NOT|does\s+not|SHALL\s+NOT)\s+contain\s+(?:a\s+|any\s+)?private\s+key\b', s['text'], re.I)]
        if public and excludes_private:
            issue('crypto.source_key_capability', 'semantic_suspicion', excludes_private[0],
                  facts[identity] + '/fields/key',
                  {'object': deepcopy(obj), 'cited_descriptions': deepcopy(cited)},
                  'review signing-key reference: cited public-key object excludes private key material',
                  [facts[identity]])

    body = {'schema_version': VERSION, 'checker_version': VERSION,
        'checker_code_sha256': canonical_sha256({
            'alignment': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
            'operation_contracts': hashlib.sha256(Path(operation_contracts.__file__).read_bytes()).hexdigest()}),
        'source_sha256': record['source_sha256'],
        'source_version_sha256': record['source_version_sha256'],
        'candidate_sha256': canonical_sha256(candidate),
        'relation_record_sha256': record['record_sha256'],
        'mappings': mappings, 'diagnostics': diagnostics, 'field_bindings': field_bindings,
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
