"""Candidate-bound human opinions on source-language proposals and alignment.

The local review path supplies decisions. A provider response cannot use this
module to confirm its own proposals; and even confirmed candidate mismatches
do not themselves authorize a patch, handoff, or security conclusion.
"""

from copy import deepcopy

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_language_alignment import validate_language_alignment
from sylph_tr.requirements.layer1_language_relations import validate_language_relation_record


VERSION = 'sylph-tr.layer1-language-review/1.0'
_SOURCE_STATES = {'confirmed', 'dismissed', 'uncertain'}
_ALIGNMENT_STATES = {'confirmed_error', 'dismissed', 'uncertain'}


def _seal(body):
    return {**body, 'review_sha256': canonical_sha256(body)}


def create_language_review(record, report, candidate, *, source):
    validate_language_relation_record(record, source)
    validate_language_alignment(report, record, candidate, source=source)
    statements = {row['statement_id']: row for row in record['statements']}
    findings = []
    for rows, id_key, kind in (
            (record['relations'], 'relation_id', 'relation'),
            (record['requirements'], 'requirement_id', 'requirement'),
            (record['unresolved_cues'], 'cue_id', 'unresolved_cue'),
            (record.get('context_bindings', []), 'binding_id', 'context_binding')):
        for row in rows:
            statement = statements[row['statement_id']]
            findings.append({'relation_id': row[id_key], 'kind': kind,
                'statement_id': row['statement_id'],
                'source_segment_id': statement['source_segment_id'],
                'source_document_id': statement['source_document_id'],
                'source_state': 'pending_review', 'alignment_state': 'pending_review'})
    body = {'schema_version': VERSION, 'source_sha256': record['source_sha256'],
        'source_version_sha256': record['source_version_sha256'],
        'relation_record_sha256': record['record_sha256'],
        'alignment_report_sha256': report['report_sha256'],
        'candidate_sha256': report['candidate_sha256'],
        'revision': 0, 'parent_review_sha256': None,
        'findings': findings, 'history': [], 'repair_authorized_paths': [],
        'semantic_fidelity_passed': False, 'handoff_authorized': False,
        'authority': 'local_source_review_opinions_not_automatic_repair_or_approval'}
    return _seal(body)


def _apply(review, payload, record, report):
    if (not isinstance(payload, dict) or set(payload) != {'review_sha256', 'decisions'}
            or payload['review_sha256'] != review['review_sha256']
            or not isinstance(payload['decisions'], list) or not payload['decisions']):
        raise ValueError('language_review.binding: stale or malformed decision')
    source_by_id = {row['statement_id']: row for row in record['statements']}
    by_id = {row['relation_id']: row for row in review['findings']}
    paths_by_statement = {}
    for diagnostic in report['diagnostics']:
        paths_by_statement.setdefault(diagnostic['source_statement_id'], set()).add(
            diagnostic['candidate_path'])
    body = deepcopy({key: value for key, value in review.items() if key != 'review_sha256'})
    editable = {row['relation_id']: row for row in body['findings']}
    seen = set()
    for decision in payload['decisions']:
        if (not isinstance(decision, dict) or set(decision) != {
                'relation_id', 'source_state', 'alignment_state', 'evidence_start',
                'evidence_end', 'quote', 'candidate_path', 'reason'}
                or decision['relation_id'] not in by_id
                or decision['relation_id'] in seen
                or decision['source_state'] not in _SOURCE_STATES
                or decision['alignment_state'] not in _ALIGNMENT_STATES
                or decision['alignment_state'] == 'confirmed_error'
                   and decision['source_state'] != 'confirmed'
                or not isinstance(decision['reason'], str) or not decision['reason'].strip()
                or not isinstance(decision['quote'], str) or not decision['quote'].strip()
                or not isinstance(decision['candidate_path'], str)):
            raise ValueError('language_review.decision: invalid or duplicate decision')
        finding = by_id[decision['relation_id']]
        statement = source_by_id[finding['statement_id']]
        start, end = decision['evidence_start'], decision['evidence_end']
        if (type(start) is not int or type(end) is not int
                or not statement['start'] <= start < end <= statement['end']
                or statement['text'][start - statement['start']:end - statement['start']]
                   != decision['quote']
                or decision['candidate_path'] not in paths_by_statement.get(
                    finding['statement_id'], set())):
            raise ValueError('language_review.evidence: exact source and current candidate path required')
        editable[decision['relation_id']]['source_state'] = decision['source_state']
        editable[decision['relation_id']]['alignment_state'] = decision['alignment_state']
        seen.add(decision['relation_id'])
    body['revision'] += 1
    body['parent_review_sha256'] = review['review_sha256']
    body['history'].append({'revision': body['revision'], 'reviewer': 'local_console',
                            'decision': deepcopy(payload)})
    return _seal(body)


def validate_language_review(review, record, report, candidate, *, source):
    expected = create_language_review(record, report, candidate, source=source)
    if not isinstance(review, dict) or not isinstance(review.get('history'), list):
        raise ValueError('language_review.binding: malformed review')
    for entry in review['history']:
        if (not isinstance(entry, dict) or set(entry) != {'revision', 'reviewer', 'decision'}
                or entry['reviewer'] != 'local_console'
                or entry['revision'] != expected['revision'] + 1):
            raise ValueError('language_review.binding: invalid decision lineage')
        expected = _apply(expected, entry['decision'], record, report)
    if review != expected:
        raise ValueError('language_review.binding: source, candidate or review changed')
    return deepcopy(review)


def transition_language_review(review, payload, record, report, candidate, *, source):
    validate_language_review(review, record, report, candidate, source=source)
    return _apply(review, payload, record, report)
