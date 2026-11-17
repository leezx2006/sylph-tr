"""Human relation decisions are source/candidate-bound and confer no repair power."""
from copy import deepcopy

import pytest

from sylph_tr.requirements.layer1_language_alignment import check_language_alignment
from sylph_tr.requirements.layer1_language_relations import build_language_relation_record
from sylph_tr.requirements.layer1_language_review import (
    create_language_review, transition_language_review, validate_language_review,
)


SOURCE = 'If A, the server MUST accept B.'
CANDIDATE = {'structure': {'modules': {}, 'statements': []}}


def _bound():
    record = build_language_relation_record(SOURCE)
    report = check_language_alignment(record, CANDIDATE, source=SOURCE)
    return record, report


def _decision(review, record, report):
    statement = record['statements'][0]
    return {'review_sha256': review['review_sha256'], 'decisions': [{
        'relation_id': record['relations'][0]['relation_id'],
        'source_state': 'confirmed', 'alignment_state': 'confirmed_error',
        'evidence_start': statement['start'], 'evidence_end': statement['end'],
        'quote': statement['text'], 'candidate_path': '/structure/statements',
        'reason': 'The conditional acceptance requirement is absent from the candidate.',
    }]}


def test_review_requires_independent_source_decision_and_stays_non_authoritative():
    record, report = _bound()
    review = create_language_review(record, report, CANDIDATE, source=SOURCE)
    updated = transition_language_review(review, _decision(review, record, report),
                                         record, report, CANDIDATE, source=SOURCE)
    assert updated['revision'] == 1
    assert updated['findings'][0]['source_state'] == 'confirmed'
    assert updated['findings'][0]['alignment_state'] == 'confirmed_error'
    assert updated['repair_authorized_paths'] == []
    assert updated['semantic_fidelity_passed'] is False
    assert updated['handoff_authorized'] is False
    assert validate_language_review(updated, record, report, CANDIDATE, source=SOURCE) == updated


@pytest.mark.parametrize('change', ['stale_candidate', 'wrong_quote', 'missing_source_confirmation',
                                   'unrelated_path', 'model_reviewer'])
def test_review_rejects_stale_or_unsubstantiated_confirmation(change):
    record, report = _bound()
    review = create_language_review(record, report, CANDIDATE, source=SOURCE)
    payload = _decision(review, record, report)
    if change == 'stale_candidate':
        candidate = deepcopy(CANDIDATE)
        candidate['structure']['statements'].append({'id': 'new'})
        with pytest.raises(ValueError, match='binding'):
            transition_language_review(review, payload, record, report, candidate,
                                       source=SOURCE)
        return
    if change == 'wrong_quote':
        payload['decisions'][0]['quote'] = 'The server MUST accept B.'
    elif change == 'missing_source_confirmation':
        payload['decisions'][0]['source_state'] = 'uncertain'
    elif change == 'unrelated_path':
        payload['decisions'][0]['candidate_path'] = '/structure/objects/0'
    else:
        payload['reviewer'] = 'model'
    with pytest.raises(ValueError, match='review'):
        transition_language_review(review, payload, record, report, CANDIDATE,
                                   source=SOURCE)
