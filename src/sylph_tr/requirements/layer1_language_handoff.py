"""Default-deny, separately signed source-language workflow admission.

Public keys are supplied by the host's configured reviewer registry, never by
the submitted assessment. Signatures authenticate declared review decisions;
they do not mathematically prove those decisions or any security property.
"""
from copy import deepcopy
import hashlib
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_bundle import validate_handoff, validate_structure
from sylph_tr.requirements.layer1_extraction import compile_anchored_extraction
from sylph_tr.requirements.layer1_language_relations import validate_language_relation_record
from sylph_tr.requirements.layer1_language_alignment import validate_language_alignment
from sylph_tr.requirements.layer1_language_review import validate_language_review
from sylph_tr.requirements.layer1_language_evaluation import UNKNOWN_REASONS


VERSION = 'sylph-tr.layer1-language-handoff/1.0'
TASK_REVIEW_VERSION = 'sylph-tr.layer1-language-task-review/1.0'


def _assessment(task_review, bindings, registry, record, report, review, task_id):
    blockers = []
    if task_review is None:
        return ['independent_task_review_missing'], False, None
    if (not isinstance(task_review, dict) or set(task_review) != {
            'schema_version', 'bindings', 'task_id', 'task_description', 'reviewer_ids',
            'adjudication_status', 'statements', 'assessment_sha256', 'signatures'}
            or task_review['schema_version'] != TASK_REVIEW_VERSION
            or task_review['bindings'] != bindings or task_review['task_id'] != task_id
            or task_review['adjudication_status'] != 'final'
            or not isinstance(task_review['task_description'], str) or not task_review['task_description'].strip()):
        return ['independent_task_review_binding_invalid'], False, None
    body = {k: v for k, v in task_review.items() if k not in {'assessment_sha256', 'signatures'}}
    digest = canonical_sha256(body)
    if task_review['assessment_sha256'] != digest:
        return ['independent_task_review_hash_invalid'], False, digest
    ids = task_review['reviewer_ids']
    signatures = task_review['signatures']
    verified = False
    try:
        if (not isinstance(ids, list) or len(ids) < 2 or len(ids) > 16
                or any(not isinstance(i, str) or not i.strip() for i in ids)
                or len(set(ids)) != len(ids) or not isinstance(signatures, list)
                or len(signatures) != len(ids) or not isinstance(registry, dict)):
            raise ValueError('invalid reviewer declarations')
        keys = []
        signatures_by_id = {}
        for s in signatures:
            if not isinstance(s, dict) or set(s) != {'reviewer_id', 'signature_hex'} or s['reviewer_id'] in signatures_by_id:
                raise ValueError('invalid signature declarations')
            signatures_by_id[s['reviewer_id']] = s['signature_hex']
        if set(signatures_by_id) != set(ids):
            raise ValueError('signer IDs differ')
        for identity in ids:
            entry = registry[identity]
            if entry['role'] != 'independent_source_reviewer':
                raise ValueError('not configured for independent source review')
            raw = bytes.fromhex(entry['public_key_hex'])
            if raw in keys:
                raise ValueError('one signing key cannot act as two independent reviewers')
            keys.append(raw)
            Ed25519PublicKey.from_public_bytes(raw).verify(bytes.fromhex(signatures_by_id[identity]), bytes.fromhex(digest))
        verified = True
    except (ValueError, TypeError, KeyError, InvalidSignature):
        blockers.append('independent_reviewer_signatures_invalid')

    statements = {s['statement_id']: s for s in record['statements']}
    mappings = {m['source_statement_id']: m for m in report['mappings']}
    rows = task_review['statements']
    labels = {}
    if not isinstance(rows, list):
        blockers.append('task_statement_review_incomplete')
        rows = []
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get('source_statement_id'), str):
            blockers.append('task_statement_review_invalid')
            continue
        identity = row['source_statement_id']
        if identity not in statements or identity in labels:
            blockers.append('task_statement_review_invalid')
            continue
        labels[identity] = row
        statement = statements[identity]
        evidence = row.get('evidence')
        if (row.get('relevance') not in ('essential', 'contextual', 'irrelevant')
                or row.get('source_interpretation') not in ('reviewed', 'unknown')
                or row.get('coverage') not in ('preserved', 'omitted', 'unsupported', 'not_applicable')
                or row.get('unknown_reason') not in tuple(UNKNOWN_REASONS) + (None,)
                or type(row.get('blocks_modeling')) is not bool
                or not isinstance(row.get('candidate_fact_ids'), list)
                or any(not isinstance(i, str) for i in row.get('candidate_fact_ids', []))
                or not isinstance(row.get('reason'), str) or not row['reason'].strip()
                or not isinstance(evidence, dict) or evidence != {
                    'document_id': statement['source_document_id'], 'start': statement['start'],
                    'end': statement['end'], 'quote': statement['text']}):
            blockers.append('task_statement_review_invalid')
            continue
        if row['blocks_modeling']:
            blockers.append('task_relevant_unknown_blocks_modeling')
        if row['relevance'] == 'essential':
            mapping = mappings[identity]
            if (row['source_interpretation'] != 'reviewed' or row['unknown_reason'] is not None
                    or row['coverage'] != 'preserved' or mapping['status'] != 'mapped'
                    or not row['candidate_fact_ids']
                    or set(row['candidate_fact_ids']) != set(mapping['candidate_fact_ids'])):
                blockers.append('important_statement_not_covered')
        for finding in review['findings']:
            if finding['statement_id'] != identity or row['relevance'] == 'irrelevant':
                continue
            if (finding['source_state'] not in {'confirmed', 'dismissed'}
                    or finding['alignment_state'] != 'dismissed'):
                blockers.append('unreviewed_relevant_findings')
    if set(labels) != set(statements):
        blockers.append('task_statement_review_incomplete')
    return blockers, verified, digest


def build_language_handoff_manifest(bundle, candidate, record, report, review, *,
                                    source, task_review=None, reviewer_registry=None):
    validate_handoff(bundle)
    validate_language_relation_record(record, source)
    validate_language_alignment(report, record, candidate, source=source)
    validate_language_review(review, record, report, candidate, source=source)
    if bundle['binding']['source_sha256'] != record['source_sha256']:
        raise ValueError('language_handoff.binding: bundle source differs')
    structure = candidate['structure']
    if candidate.get('schema_version') == 'sylph-tr.layer1-extraction/2.3':
        structure = compile_anchored_extraction(candidate, source_text=source)[0]['structure']
    elif candidate.get('schema_version') == 'sylph-tr.layer1-extraction/2.4':
        from sylph_tr.requirements.layer1_multi_source_extraction import compile_multidocument_extraction
        structure = compile_multidocument_extraction(candidate, source_version=source)[0]['structure']
    structure = validate_structure(structure, bundle['source_documents'])
    if structure != bundle['structure']:
        raise ValueError('language_handoff.binding: bundle differs from reviewed candidate; review the final structure')
    bindings = {'bundle_content_sha256': bundle['content_sha256'],
        'source_sha256': record['source_sha256'], 'source_version_sha256': record['source_version_sha256'],
        'candidate_sha256': report['candidate_sha256'], 'relation_record_sha256': record['record_sha256'],
        'alignment_report_sha256': report['report_sha256'], 'relation_review_sha256': review['review_sha256']}
    task_id = bundle['binding']['protocol_id']
    blockers, verified, assessment_hash = _assessment(task_review, bindings, reviewer_registry or {}, record, report, review, task_id)
    if any(d['kind'] == 'deterministic' for d in report['diagnostics']):
        blockers.append('deterministic_alignment_error')
    body = {'schema_version': VERSION, 'bindings': bindings, 'task_id': task_id,
        'gate_code_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'task_review_sha256': assessment_hash,
        'reviewer_registry_sha256': canonical_sha256(reviewer_registry or {}),
        'reviewer_signatures_verified': verified, 'blockers': sorted(set(blockers)),
        'handoff_authorized': verified and not blockers,
        'semantic_fidelity_passed': False, 'security_verified': False,
        'authority': 'signed_source_review_workflow_admission_not_semantic_or_security_proof'}
    return {**body, 'manifest_sha256': canonical_sha256(body)}


def validate_language_handoff_manifest(manifest, bundle, candidate, record, report, review, *,
                                      source, task_review=None, reviewer_registry=None):
    expected = build_language_handoff_manifest(bundle, candidate, record, report, review,
        source=source, task_review=task_review, reviewer_registry=reviewer_registry)
    if manifest != expected:
        raise ValueError('language_handoff.binding: manifest or review dependencies changed')
    return deepcopy(manifest)
