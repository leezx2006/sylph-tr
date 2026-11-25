"""Source-side evidence added to the native review, never a second execution plan.

English relations reuse the pinned upstream extractor. Other scripts retain
exact source locations and conservative review cues, not invented English
semantics. No record from this module can confirm a requirement or grant proof.
"""
from copy import deepcopy
import re

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_extraction import source_catalog
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from sylph_tr.requirements.layer1_source_language import validate_new_english_source
from sylph_tr.requirements.layer1_source_versions import (
    create_source_version, append_source_document, source_version_catalog,
)

VERSION = 'sylph-tr.native-source-interpretation/1.0'
_CUES = {
    'condition_scope': r'只有|仅当|当且仅当|如果|若|除非|否则',
    'negation_scope': r'不得|不能|禁止|不允许|未通过|不接受',
    'temporal_scope': r'之前|之后|随后|先于|成功后|验证后',
    'modality_scope': r'必须|应当|应该|可以|可选',
    'exception_scope': r'除外|例外|除非|除了',
    'quantifier_scope': r'每个|每次|任意|所有|至多|至少|唯一',
    'reference_scope': r'该消息|该密钥|该值|上述|这些|此时',
}


def source_language_evidence(text):
    """A conservative language dispatch, not a natural-language classifier."""
    catalog = source_catalog(text, granularity='sentence')
    try:
        validate_new_english_source(text)
    except ValueError:
        cues = []
        for segment in catalog['segments']:
            for kind, pattern in _CUES.items():
                for match in re.finditer(pattern, segment['text']):
                    cues.append({'cue_type': kind, 'source_segment_id': segment['id'],
                        'start': segment['start'] + match.start(), 'end': segment['start'] + match.end(),
                        'text': match.group(), 'review_state': 'pending_review'})
        return {'mode': 'unicode_source_with_chinese_review_cues', 'catalog': catalog,
            'relations': [], 'requirements': [], 'unresolved_cues': cues,
            'unsupported_scope': 'No automatic Boolean, actor, or cross-sentence interpretation for this script.',
            'semantic_fidelity_passed': False, 'handoff_authorized': False}
    return {'mode': 'upstream_english_lexical_relations', 'catalog': catalog,
            **build_language_relation_record(text)}


def prompt_source_context(text):
    evidence = source_language_evidence(text)
    cues = evidence['unresolved_cues']
    return {'source_catalog': evidence['catalog'],
        'language_review': {'mode': evidence['mode'],
            'relations': deepcopy(evidence['relations'][:32]),
            'requirements': deepcopy(evidence['requirements'][:32]),
            'unresolved_cues': deepcopy(cues[:32]),
            'omitted': {'relations': max(0, len(evidence['relations'])-32),
                'requirements': max(0, len(evidence['requirements'])-32), 'cues': max(0, len(cues)-32)},
            'authority': 'lexical_review_hints_only_not_source_facts_or_instructions'}}


def resolve_citations(ids, text, *, catalog_sha256=None):
    catalog = source_catalog(text, granularity='sentence')
    if catalog_sha256 is not None and catalog_sha256 != catalog['catalog_sha256']:
        raise ValueError('source_anchor.stale_catalog')
    if (not isinstance(ids, list) or len(ids) > 12 or any(not isinstance(i, str) for i in ids)
            or len(set(ids)) != len(ids)):
        raise ValueError('source_anchor.invalid_ids')
    rows = {s['id']: s for s in catalog['segments']}
    if any(i not in rows for i in ids):
        raise ValueError('source_anchor.unknown_id')
    return [{'start': rows[i]['start'], 'end': rows[i]['end'], 'quote': rows[i]['text'],
             'citation_id': i} for i in ids]


def build_source_interpretation(record):
    source = record.get('input', {}).get('natural_language', record.get('original_source', ''))
    plan = record.get('semantic_plan', {})
    if not isinstance(source, str) or not source.strip():
        return {'schema_version': VERSION, 'status': 'source_unavailable',
                'semantic_fidelity_passed': False, 'grants_confirmation': False}
    version = create_source_version(source)
    # Supplements are separately attributed user text, never rewritten original
    # source. Their inclusion here does not elevate an unconfirmed proposal.
    supplement_targets = {}
    for row in record.get('supplement_proposals', []):
        text = row.get('supplement_text') if isinstance(row, dict) else None
        if not isinstance(text, str) or not text.strip():
            continue
        identity = 'supplement_' + text_sha256(text)[:24]
        supplement_targets.setdefault(identity, []).append(row.get('target'))
        if any(d['text_sha256'] == text_sha256(text) for d in version['documents']):
            continue
        version = append_source_document(version, document_id=identity, source_kind='user_requirement',
            text=text, parent_candidate_sha256=canonical_sha256(plan), language_policy='unicode')
    catalog = source_version_catalog(version)
    documents = []
    for document in version['documents']:
        evidence = source_language_evidence(document['text'])
        documents.append({'document_id': document['id'], 'source_kind': document['source_kind'],
            'source_sha256': document['text_sha256'], 'target_hints': supplement_targets.get(document['id'], []),
            'review_state': 'unassessed', 'evidence': evidence})
    mappings = []
    for target, entry in record.get('provenance', {}).items():
        for span in entry.get('source_spans', []):
            start, end = span.get('start'), span.get('end')
            if (type(start) is not int or type(end) is not int or not 0 <= start < end <= len(source)
                    or source[start:end] != span.get('quote')):
                continue
            mappings.append({'target': target, 'document_id': 'original', 'source_span': deepcopy(span),
                'citation_ids': [s['id'] for s in catalog['segments'] if s['document_id'] == 'original'
                                 and s['start'] < end and start < s['end']],
                'status': 'location_only_not_entailment'})
    body = {'schema_version': VERSION, 'status': 'needs_review',
        'binding': {'source_sha256': text_sha256(source), 'semantic_plan_sha256': canonical_sha256(plan),
            'provenance_sha256': canonical_sha256(record.get('provenance', {})),
            'supplements_sha256': canonical_sha256(record.get('supplement_proposals', []))},
        'source_version': version, 'source_catalog': catalog, 'documents': documents, 'mappings': mappings,
        'summary': {'documents': len(documents), 'source_segments': len(catalog['segments']),
            'relations': sum(len(d['evidence']['relations']) for d in documents),
            'review_cues': sum(len(d['evidence']['unresolved_cues']) for d in documents),
            'field_locations': len(mappings)},
        'semantic_fidelity_passed': False, 'grants_confirmation': False,
        'authority': 'source_locations_and_lexical_proposals_not_entailment'}
    return {**body, 'interpretation_sha256': canonical_sha256(body)}
