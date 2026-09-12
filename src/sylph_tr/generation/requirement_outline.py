"""Six-section editable source review, not an IR or a fidelity certificate.

Uses the existing clarification store/receipt and canonical generation input.
Quotes establish provenance, not entailment. No implicit protocol completion.
"""
from copy import deepcopy
import json
import re

from sylph_tr.hashing import canonical_sha256, text_sha256
from .requirement_clarification import VERSION
from .signature_source_admission import validate_task_mode

KIND = 'protocol_requirement_outline'
SECTIONS = {
    'participants': 'Participants, roles and duties',
    'cryptography': 'Cryptographic operations and signed/MACed/transcript fields',
    'initial_trust': 'Initial knowledge, key ownership and trust sources',
    'interaction': 'Ordered messages, checks and accept/reject conditions',
    'state_and_threat': 'State lifecycle, freshness, attacker and compromise conditions',
    'goals': 'Functional requirements and requested security properties',
}


def validate_outline_request(payload):
    allowed = {'intent', 'natural_language', 'protocol_id', 'task_mode', 'provider',
               'model', 'reasoning_effort', 'confirm_model_calls'}
    if set(payload) - allowed or payload.get('intent') != 'extract_protocol_requirements':
        raise ValueError('outline.input: unsupported or frozen-task fields')
    if payload.get('confirm_model_calls') is not True:
        raise ValueError('outline.confirmation: explicitly authorize the extraction call')
    source = payload.get('natural_language')
    if not isinstance(source, str) or not source.strip() or len(source) > 40000:
        raise ValueError('outline.source: require 1-40000 characters')
    if source != source.strip():
        raise ValueError('outline.source.whitespace: remove outer whitespace explicitly before extraction; source must not be silently rebound')
    protocol = payload.get('protocol_id')
    if not isinstance(protocol, str) or not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]{0,127}', protocol):
        raise ValueError('outline.protocol_id: ASCII identifier required')
    validate_task_mode(payload.get('task_mode'))
    if payload.get('provider') not in ('codex_app_cli', 'deepseek'):
        raise ValueError('outline.provider: unsupported')
    if payload.get('reasoning_effort', 'low') not in ('none', 'minimal', 'low', 'medium', 'high', 'xhigh'):
        raise ValueError('outline.reasoning: unsupported')
    model = payload.get('model')
    if model is not None and (not isinstance(model, str) or not model.strip() or len(model) > 128):
        raise ValueError('outline.model: invalid')


def outline_schema():
    row = {'type': 'object', 'additionalProperties': False, 'required': ['text', 'quotes', 'question'],
           'properties': {'text': {'type': 'string'}, 'quotes': {'type': 'array', 'items': {'type': 'string'}},
                          'question': {'type': 'string'}}}
    return {'type': 'object', 'additionalProperties': False, 'required': ['sections'],
            'properties': {'sections': {'type': 'object', 'additionalProperties': False,
                'required': list(SECTIONS), 'properties': {key: deepcopy(row) for key in SECTIONS}}}}


def build_outline(payload, proposal):
    validate_outline_request(payload)
    if not isinstance(proposal, dict) or set(proposal) != {'sections'}:
        raise ValueError('outline.output: only six public sections allowed')
    rows = proposal['sections']
    if not isinstance(rows, dict) or set(rows) != set(SECTIONS):
        raise ValueError('outline.sections: exactly six sections required')
    source = payload['natural_language']
    sections = {}
    for key in SECTIONS:
        row = rows[key]
        if not isinstance(row, dict) or set(row) != {'text', 'quotes', 'question'}:
            raise ValueError('outline.section: invalid fields')
        if any(not isinstance(row[field], str) or len(row[field]) > 3000 for field in ('text', 'question')):
            raise ValueError('outline.section: bounded text required')
        quotes = row['quotes']
        if not isinstance(quotes, list) or len(quotes) > 12 or any(
            not isinstance(q, str) or not q.strip() or q not in source for q in quotes):
            raise ValueError('outline.quote: exact source quotation required')
        if row['text'].strip() and not quotes:
            raise ValueError('outline.quote: extracted statements require provenance')
        sections[key] = {**deepcopy(row), 'status': 'proposed' if row['text'].strip() else 'unknown',
            'source_spans': [{'start': source.index(q), 'end': source.index(q) + len(q), 'quote': q} for q in dict.fromkeys(quotes)]}
    body = {'schema_version': VERSION, 'review_kind': KIND, 'status': 'needs_outline_confirmation',
        'input': {key: payload[key] for key in ('natural_language', 'protocol_id', 'task_mode')},
        'source_sha256': text_sha256(source), 'sections': sections,
        'accepted': False, 'semantic_fidelity_passed': False,
        'coverage': 'model_proposal_requires_user_review_not_exhaustive_or_certified',
        'ready_to_resolve': True}
    body['draft_sha256'] = canonical_sha256(body)
    return body


def resolve_outline(draft, response):
    if not isinstance(response, dict) or set(response) != {'draft_sha256', 'confirmed', 'sections'}:
        raise ValueError('outline.confirmation: exact response fields required')
    # Host-authenticated record plus content identity; no client self-certification.
    body = {key: value for key, value in draft.items() if key not in ('clarification_id', 'draft_sha256', 'extraction')}
    if canonical_sha256(body) != draft['draft_sha256'] or response['draft_sha256'] != draft['draft_sha256']:
        raise ValueError('outline.binding: stale or modified draft')
    if response['confirmed'] is not True:
        raise ValueError('outline.confirmation: explicit confirmation required')
    rows = response['sections']
    if not isinstance(rows, dict) or set(rows) != set(SECTIONS):
        raise ValueError('outline.sections: confirm all six sections')
    reviewed = {}
    for key in SECTIONS:
        row = rows[key]
        if not isinstance(row, dict) or set(row) != {'text', 'retain_unknown'}:
            raise ValueError('outline.confirmation: invalid section')
        text = row['text']
        if not isinstance(text, str) or len(text) > 3000 or type(row['retain_unknown']) is not bool:
            raise ValueError('outline.confirmation: invalid text or unknown flag')
        if not text.strip() and not row['retain_unknown']:
            raise ValueError('outline.unknown: supplement missing information or explicitly retain unknown')
        if draft['sections'][key]['question'].strip() and text == draft['sections'][key]['text'] and not row['retain_unknown']:
            raise ValueError('outline.unknown: answer the clarification question or explicitly retain unknown')
        reviewed[key] = {**row, 'origin': 'confirmed_proposal' if text == draft['sections'][key]['text'] else 'user_supplement'}
    source = draft['input']['natural_language'] + '\n\nUser-confirmed requirement review (not a security or fidelity certificate):\n' + json.dumps(reviewed, ensure_ascii=False, sort_keys=True)
    source += '\nUnspecified information remains unknown, not a design permission. Preserve the original source; conflicts require clarification, not silent overrides. This review is not a complete machine-checkable contract.'
    if len(source) > 40000:
        raise ValueError('outline.source: confirmed source exceeds 40000 characters; shorten the draft explicitly')
    result = {'schema_version': VERSION, 'review_kind': KIND, 'status': 'resolved_requires_fidelity_review',
        'accepted': False, 'semantic_fidelity_passed': False, 'review_required': True,
        'draft_sha256': draft['draft_sha256'], 'answers_sha256': canonical_sha256(response),
        'parent_source_sha256': draft['source_sha256'], 'reviewed_sections': reviewed,
        'original_source': draft['input']['natural_language'],
        'generation_input': {**draft['input'], 'natural_language': source, 'document_contract': None},
        'authority': 'user_confirmed_source_not_registered_task_or_structural_fidelity_contract'}
    result['resolution_sha256'] = canonical_sha256(result)
    return result
