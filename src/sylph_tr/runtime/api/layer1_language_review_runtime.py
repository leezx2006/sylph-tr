"""Read authenticated historical opinions without carrying their authority forward."""

from copy import deepcopy
import re

from sylph_tr.hashing import canonical_sha256


_BINDINGS = ('source_sha256', 'source_version_sha256', 'relation_record_sha256',
             'alignment_report_sha256', 'candidate_sha256')


def _chain(store, identity, prefix):
    # A gap is corruption, not an empty chain. Authentication still happens
    # in load_clarification before any record is used or displayed.
    pattern = re.compile(re.escape(prefix) + r'-([1-9][0-9]{0,2})\.json')
    directory = store.root / 'clarifications' / identity
    revisions = sorted(int(match.group(1)) for path in directory.glob(prefix + '-*.json')
                       if (match := pattern.fullmatch(path.name)))
    if revisions != list(range(1, len(revisions) + 1)):
        raise ValueError('language_review.binding: missing historical review revision')
    rows, previous = [], None
    for revision in revisions:
        saved = store.load_clarification(identity, f'{prefix}-{revision}')
        if (not isinstance(saved, dict)
                or saved.get('review_sha256') != canonical_sha256({
                    k: v for k, v in saved.items() if k != 'review_sha256'})
                or saved.get('schema_version') != 'sylph-tr.layer1-language-review/1.0'
                or saved.get('revision') != revision
                or not isinstance(saved.get('history'), list)
                or len(saved['history']) != revision
                or saved.get('semantic_fidelity_passed') is not False
                or saved.get('handoff_authorized') is not False
                or saved.get('repair_authorized_paths') != []):
            raise ValueError('language_review.binding: invalid historical review record')
        for index, entry in enumerate(saved['history'], 1):
            if (not isinstance(entry, dict) or entry.get('revision') != index
                    or entry.get('reviewer') != 'local_console'
                    or not isinstance(entry.get('decision'), dict)
                    or not isinstance(entry['decision'].get('review_sha256'), str)):
                raise ValueError('language_review.binding: invalid historical decision lineage')
        if saved['history'][-1]['decision']['review_sha256'] != saved['parent_review_sha256']:
            raise ValueError('language_review.binding: invalid historical parent')
        if previous is not None and (
                saved['parent_review_sha256'] != previous['review_sha256']
                or saved['history'][:-1] != previous['history']
                or any(saved.get(k) != previous.get(k) for k in _BINDINGS)):
            raise ValueError('language_review.binding: broken historical review chain')
        rows.append(saved)
        previous = saved
    return rows


def review_storage_context(store, identity, seed):
    """Select the legacy chain or a deterministic new context; never rewrite either."""
    legacy = _chain(store, identity, 'language-review')
    prefix, refresh = 'language-review', {'status': 'current_context', 'prior_review_sha256': None}
    if legacy:
        first, last = legacy[0], legacy[-1]
        changed = [key for key in _BINDINGS if first.get(key) != seed.get(key)]
        initial_hash = first['history'][0]['decision']['review_sha256']
        if initial_hash != seed['review_sha256'] and not changed:
            changed.append('review_contract')
        if changed:
            prefix = 'language-review-' + seed['review_sha256'][:24]
            refresh = {'status': 'prior_context_invalidated',
                       'prior_review_sha256': last['review_sha256'],
                       'changed_bindings': changed,
                       'authority': 'historical_opinions_do_not_authorize_current_candidate'}
    active = legacy if prefix == 'language-review' else _chain(store, identity, prefix)
    return prefix, deepcopy(refresh), active
