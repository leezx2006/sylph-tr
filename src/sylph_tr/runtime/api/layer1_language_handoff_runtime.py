"""Host-bound language admission, independent of the current preview mode."""
from copy import deepcopy
import json
import os
from pathlib import Path

from sylph_tr.hashing import canonical_sha256
from sylph_tr.requirements.layer1_language_handoff import build_language_handoff_manifest
from sylph_tr.runtime.api.layer1_workflow import save_once


REVIEWERS_ENV = 'SYLPH_TR_LAYER1_INDEPENDENT_REVIEWERS_FILE'


def recorded_language_mode(runtime, identity):
    seen = set()
    while identity:
        if identity in seen:
            raise ValueError('language_handoff.binding: cyclic candidate lineage')
        seen.add(identity)
        store = runtime._contract_store
        source = store.load_clarification(identity, 'language-relations-source')
        if source is not None:
            if (source.get('mode') not in {'shadow', 'assist'} or source.get('sidecar_sha256') !=
                    canonical_sha256({k: v for k, v in source.items() if k != 'sidecar_sha256'})):
                raise ValueError('language_handoff.binding: preparation mode changed')
            return source['mode']
        draft = store.load_clarification(identity, 'draft') or {}
        first = store.load_extraction_attempt(identity, 0) or {}
        identity = draft.get('extraction', {}).get('parent_clarification_id', first.get('parent_clarification_id'))
    return 'off'


def reviewer_registry():
    path = os.environ.get(REVIEWERS_ENV)
    if not path:
        return {}
    try:
        value = json.loads(Path(path).read_text(encoding='utf-8'))
    except (OSError, ValueError) as exc:
        raise ValueError('language_handoff.reviewers: configured registry cannot be read') from exc
    if not isinstance(value, dict):
        raise ValueError('language_handoff.reviewers: expected reviewer ID to public-key map')
    return value


def _inputs(runtime, identity):
    from sylph_tr.runtime.api.runtime_clarification import _latest_language_review
    store = runtime._contract_store
    draft = store.load_clarification(identity, 'draft')
    resolved = store.load_clarification(identity, 'resolution')
    if not isinstance(draft, dict) or not isinstance(resolved, dict):
        raise ValueError('language_handoff.information_needed: resolved host bundle required')
    bundle = resolved.get('generation_input', {}).get('layer1_output')
    if not isinstance(bundle, dict):
        raise ValueError('language_handoff.unsupported: structured host bundle required')
    attempt = store.load_extraction_attempt(identity, draft.get('extraction', {}).get('repair_rounds', 0))
    if not isinstance(attempt, dict) or not isinstance(attempt.get('candidate'), dict):
        raise ValueError('language_handoff.binding: bound extraction candidate unavailable')
    current = {'input': draft['input'], 'revision_editor': {'candidate': attempt['candidate']}}
    version = store.load_clarification(identity, 'source-manifest-2')
    if version is not None:
        current['source_manifest'] = version
    record, report, review, source, candidate = _latest_language_review(runtime, identity, current)
    return bundle, candidate, record, report, review, source


def current_language_handoff(runtime, identity, *, submitted_review=None):
    bundle, candidate, record, report, review, source = _inputs(runtime, identity)
    registry = reviewer_registry()
    assessments = [submitted_review] if submitted_review is not None else []
    if submitted_review is None:
        directory = runtime._contract_store.root / 'clarifications' / identity
        for path in sorted(directory.glob('language-task-review-*.json')):
            saved = runtime._contract_store.load_clarification(identity, path.stem)
            if saved is not None:
                assessments.append(saved['task_review'])
    manifest = build_language_handoff_manifest(bundle, candidate, record, report, review,
        source=source, reviewer_registry=registry)
    for assessment in assessments:
        proposal = build_language_handoff_manifest(bundle, candidate, record, report, review,
            source=source, task_review=assessment, reviewer_registry=registry)
        if submitted_review is not None or proposal['handoff_authorized']:
            manifest = proposal
    save_once(runtime._contract_store, identity,
        'language-handoff-' + manifest['manifest_sha256'][:24], manifest)
    return manifest


def submit_language_task_review(runtime, identity, payload):
    if set(payload) != {'action', 'task_review'} or not isinstance(payload['task_review'], dict):
        raise ValueError('language_handoff.review: signed assessment object required')
    # No key registry or claimed success flag is accepted from this payload.
    manifest = current_language_handoff(runtime, identity, submitted_review=payload['task_review'])
    if not manifest['handoff_authorized']:
        return {'status': 'not_admitted', 'manifest': manifest}
    review = deepcopy(payload['task_review'])
    saved = {'task_review': review, 'task_review_sha256': review['assessment_sha256'],
             'manifest_sha256': manifest['manifest_sha256']}
    save_once(runtime._contract_store, identity,
              'language-task-review-' + review['assessment_sha256'][:24], saved)
    return {'status': 'admitted_by_signed_source_review', 'manifest': manifest}
