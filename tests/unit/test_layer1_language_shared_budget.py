"""Changing an experiment directory cannot renew its shared HTTP quota."""
import io
import json
from urllib.request import Request

import pytest

from tools.evaluation.layer1_language_pilot_transport import RecordedPilotTransport, _load, _save_new
from sylph_tr.hashing import canonical_sha256


def request():
    return Request('https://example.invalid/chat', data=b'{"model":"fixture","response_format":{"type":"json_object"}}')


def response(req, *, timeout):
    return io.BytesIO(b'{"model":"fixture-actual","choices":[]}')


def test_prior_requests_and_new_experiment_directories_share_one_absolute_cap(tmp_path):
    prior = tmp_path / 'prior'
    old = RecordedPilotTransport(response, root=prior, limit=2)
    old(request(), timeout=1)
    old(request(), timeout=1)
    hashes = {p.name: p.read_bytes() for p in prior.iterdir()}
    budget = tmp_path / 'shared'
    first = RecordedPilotTransport(response, root=tmp_path / 'new-a', limit=3,
                                  budget_root=budget, prior_roots=[prior])
    first(request(), timeout=1)
    second = RecordedPilotTransport(response, root=tmp_path / 'new-b', limit=3,
                                   budget_root=budget, prior_roots=[prior])
    with pytest.raises(RuntimeError, match='limit|exhausted'):
        second(request(), timeout=1)
    assert {p.name: p.read_bytes() for p in prior.iterdir()} == hashes
    assert len(list((tmp_path / 'new-a').glob('http-*-request.json'))) == 1
    assert not list((tmp_path / 'new-b').glob('http-*-request.json'))
    assert len(list(budget.glob('reservation-*.json'))) == 1


def test_shared_budget_counts_failed_requests_across_new_directories(tmp_path):
    def failure(req, *, timeout):
        raise TimeoutError('fixture transport failure')

    shared = tmp_path / 'shared'
    transport = RecordedPilotTransport(failure, root=tmp_path / 'failed', limit=1,
                                      budget_root=shared, prior_roots=[])
    with pytest.raises(TimeoutError):
        transport(request(), timeout=1)
    next_transport = RecordedPilotTransport(response, root=tmp_path / 'next', limit=1,
                                           budget_root=shared, prior_roots=[])
    with pytest.raises(RuntimeError, match='limit|exhausted'):
        next_transport(request(), timeout=1)
    result = _load(next((tmp_path / 'failed').glob('http-*-result.json')))
    assert not result['success']


def test_imported_budget_mutation_is_rejected_before_a_new_reservation(tmp_path):
    prior = tmp_path / 'prior'
    old = RecordedPilotTransport(response, root=prior, limit=2)
    old(request(), timeout=1)
    budget = tmp_path / 'shared'
    new = RecordedPilotTransport(response, root=tmp_path / 'new', limit=3,
                                 budget_root=budget, prior_roots=[prior])
    old(request(), timeout=1)
    with pytest.raises(RuntimeError, match='prior|import|changed'):
        new(request(), timeout=1)
    assert not list(budget.glob('reservation-*.json'))


def test_uncertain_reservation_is_counted_and_never_reissued(tmp_path):
    budget = tmp_path / 'shared'
    first = RecordedPilotTransport(response, root=tmp_path / 'first', limit=1,
                                   budget_root=budget, prior_roots=[])
    # Crash after durable reservation and before local request/result creation.
    _save_new(budget / 'reservation-001.json', {
        'schema_version': 'sylph-tr.layer1-language-shared-reservation/1.0',
        'attempt': 1, 'trial_id': 'uncertain', 'experiment_http_root': str((tmp_path / 'first').resolve()),
        'budget_policy_sha256': first.shared.policy['record_sha256'],
        'reserved_at': '2026-10-01T00:00:00+00:00'})
    resumed = RecordedPilotTransport(response, root=tmp_path / 'resumed', limit=1,
                                     budget_root=budget, prior_roots=[])
    with pytest.raises(RuntimeError, match='limit|exhausted'):
        resumed(request(), timeout=1)
    assert not list((tmp_path / 'resumed').glob('http-*-request.json'))


@pytest.mark.parametrize('changed_field', ['attempt', 'budget_policy_sha256'])
def test_resealed_reservation_cannot_change_its_index_or_policy_binding(tmp_path, changed_field):
    shared = tmp_path / 'shared'
    transport = RecordedPilotTransport(response, root=tmp_path / 'first', limit=3,
                                      budget_root=shared, prior_roots=[])
    transport(request(), timeout=1)
    path = shared / 'reservation-001.json'
    reservation = _load(path)
    reservation.pop('record_sha256')
    reservation[changed_field] = 2 if changed_field == 'attempt' else 'a' * 64
    # A newly computed hash cannot make a record belong to another request/policy.
    path.write_text(json.dumps({**reservation, 'record_sha256': canonical_sha256(reservation)}), encoding='utf-8')
    with pytest.raises(RuntimeError, match='reservation|binding'):
        transport(request(), timeout=1)
    assert len(list((tmp_path / 'first').glob('http-*-request.json'))) == 1
