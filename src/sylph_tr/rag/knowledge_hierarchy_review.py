"""Source-pinned classification review feeding the existing hierarchy contract.

An explicitly prospective subject covers only the existing card-assembly change
of interpretation_status. It is review material, never a completed review.
Identity and source semantics must still be established by independent people.
"""
from __future__ import annotations

from copy import deepcopy
from pathlib import Path
import re
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.card_index_admission import CardSnapshot
from sylph_tr.rag.independent_review_packet import _source_passages
from sylph_tr.rag.knowledge_hierarchy import (
    SCHEMA_VERSION as HIERARCHY_SCHEMA, SCHEMA_VERSION_11 as HIERARCHY_SCHEMA_11,
    classification_review_digest, read_hierarchy_json, validate_knowledge_hierarchy,
)
from sylph_tr.rag.knowledge_release import RELEASE_SCHEMA_V2

PACKET_SCHEMA = 'sylph-tr.knowledge-hierarchy-review-packet/1.0'
PACKET_SCHEMA_11 = 'sylph-tr.knowledge-hierarchy-review-packet/1.1'
DECISIONS_SCHEMA = 'sylph-tr.knowledge-hierarchy-review-decisions/1.0'
AUTHORITY = 'classification_review_material_only_not_card_review_gold_activation_or_proof'
TRANSITION = 'exact_card_except_interpretation_status_to_independently_reviewed'
REVIEW_FIELDS = ('layer_fidelity', 'module_field_fidelity', 'relation_fidelity',
                 'source_traceability', 'permission_boundary')
_PACKET_FIELDS = {'schema_version', 'authority', 'status', 'content_transition',
    'catalog_sha256', 'source_ledger_sha256', 'hierarchy_sha256', 'hierarchy',
    'counts', 'passages', 'entries'}
_ROW_FIELDS = {'document_id', 'proposal_entry_sha256', 'review_subject_sha256',
               'proposed_entry', 'review_subject', 'card'}
_DECISION_FIELDS = {'document_id', 'review_subject_sha256', 'disposition',
                    'reviewer_id', 'review_notes', *REVIEW_FIELDS}


def _shape(value: Any, fields: set[str], label: str) -> None:
    if not isinstance(value, Mapping) or set(value) != fields:
        raise ValueError(f'hierarchy.review.{label}: exact schema fields required')


def _pin(value: Any, expected: str, label: str) -> None:
    if (not isinstance(expected, str) or re.fullmatch(r'[0-9a-f]{64}', expected) is None
            or canonical_sha256(value) != expected):
        raise ValueError(f'hierarchy.review.{label}: host pin differs')


def _reviewed_card(card: Mapping[str, Any]) -> dict[str, Any]:
    result = deepcopy(dict(card))
    if result['knowledge']['provenance']['interpretation_status'] != 'analyst_development_pending_independent_review':
        raise ValueError('hierarchy.review.card: pending interpretation required')
    result['knowledge']['provenance']['interpretation_status'] = 'independently_reviewed'
    return result


def _subject(entry: Mapping[str, Any], card: Mapping[str, Any]) -> dict[str, Any]:
    subject = {key: deepcopy(value) for key, value in entry.items() if key != 'classification_review'}
    subject['content_sha256'] = canonical_sha256(_reviewed_card(card))
    subject['classification_authority'] = 'independently_reviewed'
    for relation in subject['relations']:
        relation['review_status'] = 'independently_reviewed'
    return subject


def _packet_schema(hierarchy: Mapping[str, Any]) -> str:
    if hierarchy['schema_version'] == HIERARCHY_SCHEMA:
        return PACKET_SCHEMA
    if hierarchy['schema_version'] == HIERARCHY_SCHEMA_11:
        return PACKET_SCHEMA_11
    raise ValueError('hierarchy.review.packet: unsupported classification contract')


def build_knowledge_hierarchy_review_packet(*, snapshot: CardSnapshot,
        hierarchy: Mapping[str, Any], source_ledger: Path, repository_root: Path,
        expected_hierarchy_sha256: str, forbidden_source_ids: Sequence[str] = (),
        revoked_hierarchy_sha256: Sequence[str] = ()) -> dict[str, Any]:
    """Export exact pending proposals and future review subjects with fixed excerpts."""
    checked = validate_knowledge_hierarchy(hierarchy, snapshot=snapshot,
        namespace='development', source_ledger=source_ledger, repository_root=repository_root,
        expected_hierarchy_sha256=expected_hierarchy_sha256,
        forbidden_source_ids=forbidden_source_ids, revoked_hierarchy_sha256=revoked_hierarchy_sha256)
    if any(e['classification_review']['status'] != 'pending_independent_review' for e in checked.entries):
        raise ValueError('hierarchy.review.packet: only unreviewed classification proposals are exported')
    documents = {c['document_id']: c for c in snapshot.documents}
    ledger = read_hierarchy_json(source_ledger)
    passages = _source_passages(ledger, Path(repository_root).resolve())
    entries = []
    for entry in checked.entries:
        card = documents[entry['document_id']]
        subject = _subject(entry, card)
        entries.append({'document_id': entry['document_id'],
            'proposal_entry_sha256': canonical_sha256(entry),
            'review_subject_sha256': classification_review_digest(subject, hierarchy=hierarchy),
            'proposed_entry': deepcopy(entry), 'review_subject': subject, 'card': deepcopy(card)})
    return {'schema_version': _packet_schema(hierarchy), 'authority': AUTHORITY,
        'status': 'pending_independent_review', 'content_transition': TRANSITION,
        'catalog_sha256': canonical_sha256(snapshot.catalog),
        'source_ledger_sha256': snapshot.source_ledger_sha256,
        'hierarchy_sha256': checked.hierarchy_sha256, 'hierarchy': deepcopy(dict(hierarchy)),
        'counts': {'cards': len(entries), 'sources': len(checked.source_nodes),
            'passages': len(passages), 'relations': sum(len(e['relations']) for e in checked.entries),
            'layers': checked.layer_counts}, 'passages': passages, 'entries': entries}


def hierarchy_review_decisions_template(packet: Mapping[str, Any]) -> dict[str, Any]:
    """Make blank decisions; this has no identity or review authority."""
    _shape(packet, _PACKET_FIELDS, 'packet')
    if (packet['schema_version'] != _packet_schema(packet['hierarchy']) or packet['authority'] != AUTHORITY
            or packet['status'] != 'pending_independent_review' or packet['content_transition'] != TRANSITION
            or not isinstance(packet['entries'], list) or not packet['entries']):
        raise ValueError('hierarchy.review.packet: pending review material required')
    _pin(packet['hierarchy'], packet['hierarchy_sha256'], 'proposal')
    if ([r.get('document_id') for r in packet['entries'] if isinstance(r, Mapping)]
            != [e['document_id'] for e in packet['hierarchy']['entries']]):
        raise ValueError('hierarchy.review.packet: exact proposal entry set required')
    rows = []
    for row, entry in zip(packet['entries'], packet['hierarchy']['entries']):
        _shape(row, _ROW_FIELDS, 'packet_row')
        if (row['proposed_entry'] != entry or row['card']['document_id'] != entry['document_id']
                or canonical_sha256(row['card']) != entry['content_sha256']
                or row['review_subject'] != _subject(entry, row['card'])):
            raise ValueError('hierarchy.review.packet: changed card, proposal or prospective subject')
        _pin(entry, row['proposal_entry_sha256'], 'proposal_entry')
        if row['review_subject_sha256'] != classification_review_digest(row['review_subject'], hierarchy=packet['hierarchy']):
            raise ValueError('hierarchy.review.review_subject: field contract or subject pin differs')
        rows.append({'document_id': row['document_id'],
            'review_subject_sha256': row['review_subject_sha256'], 'disposition': 'unassessed',
            'reviewer_id': '', 'review_notes': '', **{field: 'unassessed' for field in REVIEW_FIELDS}})
    return {'schema_version': DECISIONS_SCHEMA, 'review_packet_sha256': canonical_sha256(packet),
            'entries': rows}


def assemble_reviewed_knowledge_hierarchy(*, packet: Mapping[str, Any],
        decisions: Mapping[str, Any], development_snapshot: CardSnapshot,
        development_hierarchy: Mapping[str, Any], reviewed_snapshot: CardSnapshot,
        source_ledger: Path, repository_root: Path, expected_hierarchy_sha256: str,
        expected_packet_sha256: str, expected_decisions_sha256: str,
        forbidden_source_ids: Sequence[str] = (),
        revoked_hierarchy_sha256: Sequence[str] = ()) -> dict[str, Any]:
    """Apply externally completed classification review to already-reviewed v2 cards.

    Review IDs are structurally checked, not authenticated. The resulting metadata
    must still pass existing index/runtime/governance gates before host activation.
    """
    _pin(packet, expected_packet_sha256, 'packet')
    _pin(decisions, expected_decisions_sha256, 'decision')
    regenerated = build_knowledge_hierarchy_review_packet(snapshot=development_snapshot,
        hierarchy=development_hierarchy, source_ledger=source_ledger, repository_root=repository_root,
        expected_hierarchy_sha256=expected_hierarchy_sha256,
        forbidden_source_ids=forbidden_source_ids, revoked_hierarchy_sha256=revoked_hierarchy_sha256)
    if packet != regenerated:
        raise ValueError('hierarchy.review.packet: differs from current source-bound proposals')
    if (not isinstance(reviewed_snapshot, CardSnapshot) or reviewed_snapshot.release is None
            or reviewed_snapshot.release.schema_version != RELEASE_SCHEMA_V2
            or reviewed_snapshot.source_ledger_sha256 != development_snapshot.source_ledger_sha256):
        raise ValueError('hierarchy.review.formal: current reviewed release v2 and same sources required')
    reviewed_snapshot._check_case_bindings(reviewed_snapshot.documents)
    selected = {card['document_id']: card for card in reviewed_snapshot.documents}
    originals = {row['document_id']: row for row in packet['entries']}
    if not selected or not set(selected) <= set(originals):
        raise ValueError('hierarchy.review.release: reviewed card set is outside review packet')
    for identity, card in selected.items():
        if card != _reviewed_card(originals[identity]['card']):
            raise ValueError('hierarchy.review.card: changed reviewed card requires a new packet and review subject')

    _shape(decisions, {'schema_version', 'review_packet_sha256', 'entries'}, 'decisions')
    if (decisions['schema_version'] != DECISIONS_SCHEMA
            or decisions['review_packet_sha256'] != expected_packet_sha256
            or not isinstance(decisions['entries'], list)
            or [r.get('document_id') if isinstance(r, Mapping) else None for r in decisions['entries']]
                != [r['document_id'] for r in packet['entries']]):
        raise ValueError('hierarchy.review.decisions: exact pinned packet and decision set required')
    reviewed_entries = []
    author = development_hierarchy['author_id']
    for source, decision in zip(packet['entries'], decisions['entries']):
        _shape(decision, _DECISION_FIELDS, 'decision_row')
        if decision['review_subject_sha256'] != source['review_subject_sha256']:
            raise ValueError('hierarchy.review.decision: stale review subject')
        disposition = decision['disposition']
        if disposition == 'unassessed':
            if (decision['reviewer_id'] != '' or decision['review_notes'] != ''
                    or any(decision[field] != 'unassessed' for field in REVIEW_FIELDS)):
                raise ValueError('hierarchy.review.decision: pending row cannot claim a reviewer or assessment')
        elif disposition in {'accepted', 'rejected'}:
            if (any(not isinstance(decision[field], str) or not decision[field].strip()
                    for field in ('reviewer_id', 'review_notes'))
                    or decision['reviewer_id'] == author):
                raise ValueError('hierarchy.review.decision: distinct reviewer and review notes required')
            if (disposition == 'accepted' and any(decision[field] != 'accepted' for field in REVIEW_FIELDS)
                    or disposition == 'rejected' and
                        (any(decision[field] not in {'unassessed', 'accepted', 'rejected'} for field in REVIEW_FIELDS)
                         or not any(decision[field] == 'rejected' for field in REVIEW_FIELDS))):
                raise ValueError('hierarchy.review.decision: all five review dimensions must be complete for acceptance')
        else:
            raise ValueError('hierarchy.review.decision: unknown disposition')
        if decision['document_id'] not in selected:
            continue
        if disposition != 'accepted':
            raise ValueError('hierarchy.review.decision: every released card needs accepted classification review')
        entry = deepcopy(source['review_subject'])
        entry['classification_review'] = {'status': 'independently_reviewed',
            'reviewer_id': decision['reviewer_id'], 'reviewed_entry_sha256': source['review_subject_sha256'],
            'notes': decision['review_notes']}
        reviewed_entries.append(entry)

    result = deepcopy(dict(development_hierarchy))
    result.update(namespace='formal', classification_status='independently_reviewed',
        catalog_sha256=canonical_sha256(reviewed_snapshot.catalog),
        release_sha256=reviewed_snapshot.release.release_sha256,
        origin={'schema_version': development_hierarchy['schema_version'], 'hierarchy_sha256': expected_hierarchy_sha256},
        entries=reviewed_entries)
    validate_knowledge_hierarchy(result, snapshot=reviewed_snapshot, namespace='formal',
        source_ledger=source_ledger, repository_root=repository_root,
        expected_hierarchy_sha256=canonical_sha256(result),
        forbidden_source_ids=forbidden_source_ids, revoked_hierarchy_sha256=revoked_hierarchy_sha256)
    return result
