"""Machine-authored session source fixture; confirmation is synthetic test input."""
from copy import deepcopy
import json
from pathlib import Path

from sylph_tr.requirements.layer1_schema import proposal_structure

ROOT = Path(__file__).resolve().parents[2]
SESSION_QUOTE = ('A requester and responder may have multiple concurrent sessions. '
                 'Each session is identified by a fresh requester nonce.')


def specified(value):
    return {'status': 'specified', 'value': value, 'question': ''}


def session_source_inputs():
    original = json.loads((ROOT/'tests/fixtures/one-shot-session-source-handoff-development-20261002.json').read_text(encoding='utf-8'))
    source = original['source_text']; bundle = original['layer1_output']
    structure = proposal_structure(bundle['structure'])
    structure['schema_version'] = 'sylph-tr.layer1-structure/1.4'
    source_ref = {'document_id': 'original', 'kind': 'original_explicit', 'spans': [
        {'start': source.index(SESSION_QUOTE), 'end': source.index(SESSION_QUOTE)+len(SESSION_QUOTE), 'quote': SESSION_QUOTE}]}
    not_applicable = {'status': 'not_applicable', 'value': None, 'question': ''}
    # The original says "fresh requester nonce" but does not name a creation
    # operation. Its explicit operation and linkage remain an interpretation.
    interpreted_source = {**deepcopy(source_ref), 'kind': 'model_interpretation'}
    structure['modules']['cryptography']['facts'].append({
        'id': 'create_session_nonce', 'kind': 'operation', 'source': deepcopy(interpreted_source), 'fields': {
            'primitive': specified('fresh'), 'actor': specified('requester'), 'inputs': specified([]),
            'key': deepcopy(not_applicable), 'outputs': specified(['nonce']), 'binds': deepcopy(not_applicable),
            'composition': deepcopy(not_applicable), 'scope': specified('session')}})
    structure['modules']['participants']['facts'].append({
        'id': 'session_definition', 'kind': 'session', 'source': deepcopy(interpreted_source), 'fields': {
            'session': specified('session'), 'identity_values': specified(['nonce']),
            'creation_facts': specified(['create_session_nonce']), 'participants': specified(['requester', 'responder'])}})
    structure['statements'].append({'id': 'session_definition_statement', 'source': deepcopy(source_ref),
        'fact_ids': ['session_definition', 'create_session_nonce'], 'status': 'mapped',
        'note': 'Machine-authored development interpretation, not independent review.'})
    proposal = {'structure': structure, 'sections': {name: {
        'text': row['text'], 'quotes': [span['quote'] for span in row['proposed_source_spans']],
        'question': row.get('proposed_question', '')} for name, row in bundle['sections'].items()}}
    request = {'intent': 'extract_protocol_requirements', 'natural_language': source,
        'protocol_id': bundle['binding']['protocol_id'], 'task_mode': 'synthesize_new',
        'provider': 'codex_app_cli', 'confirm_model_calls': True, 'outline_format': 'structured_v2_5'}
    return request, proposal


def session_handoff():
    from sylph_tr.requirements.requirement_outline import build_outline, resolve_outline
    request, proposal = session_source_inputs()
    draft = build_outline(request, proposal)
    response = {'draft_sha256': draft['draft_sha256'], 'confirmed': True,
        'sections': {name: {'text': row['text'], 'retain_unknown': bool(row['question'])}
                     for name, row in draft['sections'].items()},
        'structure_review': {'decisions': [], 'supplements': []}}
    return resolve_outline(draft, response)['generation_input']['layer1_output']


def session_wire_inputs():
    """Synthetic provider response selecting real host-owned source locations."""
    from sylph_tr.requirements.layer1_extraction import source_catalog
    from sylph_tr.requirements.layer1_schema import iter_facts

    request, proposal = session_source_inputs()
    segments = source_catalog(request['natural_language'], granularity='sentence')['segments']

    def citations(spans):
        return [segment['id'] for segment in segments if any(
            span['start'] < segment['end'] and segment['start'] < span['end'] for span in spans)]

    structure = proposal['structure']
    for row in [*structure['objects'], *(fact for _, _, fact in iter_facts(structure)),
                *structure['relations'], *structure['statements'], *structure.get('logic_groups', [])]:
        row['source'] = {'kind': row['source']['kind'], 'citation_ids': citations(row['source']['spans'])}
    sections = {}
    for name, row in proposal['sections'].items():
        spans = [{'start': request['natural_language'].index(quote),
                  'end': request['natural_language'].index(quote)+len(quote)} for quote in row['quotes']]
        sections[name] = {'text': row['text'], 'question': row['question'], 'citation_ids': citations(spans)}
    return request, {'schema_version': 'sylph-tr.layer1-extraction/2.5',
                     'sections': sections, 'structure': structure}
