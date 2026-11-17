"""Opt-in, authenticated Layer 1 source-language sidecars.

Off is byte-for-byte legacy behavior. Shadow records only; assist additionally
offers bounded, explicitly unverified source cues to the first extractor.
Neither mode grants a repair, a reviewer decision, or a handoff.
"""

from copy import deepcopy
import os

from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_language_alignment import (
    check_language_alignment, validate_language_alignment,
)
from sylph_tr.requirements.layer1_language_relations import (
    build_language_relation_record, validate_language_relation_record,
)
from sylph_tr.requirements.layer1_source_versions import validate_source_version
from sylph_tr.runtime.api.layer1_workflow import save_once


MODE_ENV = 'SYLPH_TR_LAYER1_LANGUAGE_RELATIONS_MODE'
SOURCE_STAGE = 'language-relations-source'
_PROMPT_ROWS_PER_KIND = 32


def language_relation_mode():
    mode = os.environ.get(MODE_ENV, 'off').strip().lower()
    if mode not in {'off', 'shadow', 'assist'}:
        raise ValueError('language_relation.mode: expected off, shadow or assist')
    return mode


def _seal(body):
    return {**body, 'sidecar_sha256': canonical_sha256(body)}


def ensure_language_source(store, identity, source, mode):
    if mode == 'off':
        return None
    record = build_language_relation_record(source)
    sidecar = _seal({'schema_version': 'sylph-tr.layer1-language-source-sidecar/1.0',
        'mode': mode, 'source_sha256': record['source_sha256'],
        'source_version_sha256': record['source_version_sha256'],
        'record_sha256': record['record_sha256'], 'record': record,
        'authority': 'unverified_source_lexical_proposals'})
    save_once(store, identity, SOURCE_STAGE, sidecar)
    return sidecar


def source_relation_context(source, *, record=None):
    """Bound prompt hints while retaining the complete source record elsewhere."""
    record = (build_language_relation_record(source) if record is None else
              validate_language_relation_record(record, source))
    relations = [{key: row[key] for key in (
        'relation_id', 'statement_id', 'type', 'direction', 'connective_span',
        'left_event_id', 'right_event_id', 'condition', 'scope',
        'review_state')} for row in record['relations'][:_PROMPT_ROWS_PER_KIND]]
    requirements = [{key: row[key] for key in (
        'requirement_id', 'statement_id', 'requirement_kind', 'marker',
        'keyword_case', 'event_id', 'scope',
        'review_state')} for row in record['requirements'][:_PROMPT_ROWS_PER_KIND]]
    cues = [{key: row[key] for key in (
        'cue_id', 'statement_id', 'cue_type', 'start', 'end', 'text',
        'review_state')} for row in record['unresolved_cues'][:_PROMPT_ROWS_PER_KIND]]
    bindings = deepcopy(record.get('context_bindings', [])[:_PROMPT_ROWS_PER_KIND])
    referenced = {identity for row in relations for identity in
                  (row['left_event_id'], row['right_event_id'])}
    referenced.update(row['event_id'] for row in requirements if row['event_id'])
    referenced.update(identity for row in bindings for identity in row['target_event_ids'])

    def condition_events(tree):
        if not isinstance(tree, dict):
            return
        if tree.get('event_id'):
            referenced.add(tree['event_id'])
        condition_events(tree.get('argument'))
        for child in tree.get('arguments', []):
            condition_events(child)
    for row in relations:
        condition_events(row['condition'])
    relevant_events = [e for e in record['events'] if e['event_id'] in referenced]
    event_rows = deepcopy(relevant_events[:128])
    return {'relation_record_sha256': record['record_sha256'],
        'relation_record_version': record['schema_version'],
        'source_sha256': record['source_sha256'],
        'relation_proposals': relations, 'modal_proposals': requirements,
        'unresolved_cues': cues, 'context_bindings': bindings, 'event_proposals': event_rows,
        'omitted_from_prompt': {'relations': len(record['relations']) - len(relations),
            'requirements': len(record['requirements']) - len(requirements),
            'cues': len(record['unresolved_cues']) - len(cues),
            'context_bindings': len(record.get('context_bindings', [])) - len(bindings),
            'referenced_events': len(relevant_events) - len(event_rows)},
        'model_calls': 0, 'authority': 'unverified_source_lexical_proposals'}


def save_language_attempt_sidecars(runtime, identity, round_index, attempt):
    mode = language_relation_mode()
    if mode == 'off':
        return None
    request = attempt.get('request')
    if not isinstance(request, dict):
        raw = runtime._contract_store.load_clarification(identity, 'extraction-raw')
        request = raw.get('request') if isinstance(raw, dict) else None
    if not isinstance(request, dict) or request.get('outline_format') != 'structured_v2_3':
        return None
    original = request.get('natural_language')
    if not isinstance(original, str) or attempt.get('source_sha256', text_sha256(original)) != text_sha256(original):
        raise ValueError('language_relation.source.binding: attempt source changed')
    store = runtime._contract_store
    manifest = store.load_clarification(identity, 'source-manifest-2')
    if manifest is not None:
        manifest = validate_source_version(manifest)
        if (manifest['documents'][0]['text'] != original
                or attempt.get('source_version_sha256', manifest['source_version_sha256'])
                   != manifest['source_version_sha256']):
            raise ValueError('language_relation.source.binding: source version changed')
    source = manifest if manifest is not None else original
    source_sidecar = ensure_language_source(store, identity, source, mode)
    candidate = attempt.get('candidate')
    report = None
    status = 'no_candidate' if candidate is None else 'alignment_unavailable'
    error = None
    if isinstance(candidate, dict):
        try:
            report = check_language_alignment(source_sidecar['record'], candidate, source=source)
            status = 'needs_review'
        except (ValueError, KeyError, TypeError) as exc:
            error = str(exc)
    elif candidate is not None:
        error = 'language_alignment.input: candidate must be an object'
    sidecar = _seal({'schema_version': 'sylph-tr.layer1-language-alignment-sidecar/1.0',
        'mode': mode, 'round_index': round_index, 'attempt_sha256': attempt['attempt_sha256'],
        'candidate_sha256': (canonical_sha256(candidate) if candidate is not None else None),
        'source_record_sha256': source_sidecar['record_sha256'],
        'status': status, 'error': error, 'report': report,
        'report_sha256': report['report_sha256'] if report is not None else None,
        'semantic_fidelity_passed': False, 'handoff_authorized': False,
        'authority': 'read_only_source_relation_alignment_not_repair_authority'})
    save_once(store, identity, f'language-alignment-{round_index}', sidecar)
    return sidecar


def validate_saved_language_alignment(store, identity, round_index, candidate, source):
    source_sidecar = store.load_clarification(identity, SOURCE_STAGE)
    sidecar = store.load_clarification(identity, f'language-alignment-{round_index}')
    attempt = store.load_extraction_attempt(identity, round_index)
    if not isinstance(source_sidecar, dict) or not isinstance(sidecar, dict) or not isinstance(attempt, dict):
        raise ValueError('language_relation.sidecar.binding: saved source, alignment or attempt missing')
    validate_language_relation_record(source_sidecar['record'], source)
    if (source_sidecar.get('sidecar_sha256') != canonical_sha256({
            k: v for k, v in source_sidecar.items() if k != 'sidecar_sha256'})
            or sidecar.get('sidecar_sha256') != canonical_sha256({
                k: v for k, v in sidecar.items() if k != 'sidecar_sha256'})
            or source_sidecar.get('source_sha256') != source_sidecar['record']['source_sha256']
            or source_sidecar.get('source_version_sha256') !=
               source_sidecar['record']['source_version_sha256']
            or sidecar.get('source_record_sha256') != source_sidecar.get('record_sha256')
            or sidecar.get('attempt_sha256') != attempt.get('attempt_sha256')
            or sidecar.get('candidate_sha256') != canonical_sha256(candidate)
            or attempt.get('candidate_sha256') != canonical_sha256(candidate)
            or attempt.get('candidate') != candidate):
        raise ValueError('language_relation.sidecar.binding: source or candidate changed')
    if sidecar.get('report') is None:
        raise ValueError('language_relation.sidecar.binding: no alignment for this candidate')
    validate_language_alignment(sidecar['report'], source_sidecar['record'], candidate, source=source)
    return deepcopy(sidecar)
