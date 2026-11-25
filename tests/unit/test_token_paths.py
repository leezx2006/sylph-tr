"""Accounting and replay with synthetic artifacts; no provider calls."""
import json

import pytest

from sylph_tr.evaluation.token_paths import analyze_token_paths
from sylph_tr.hashing import canonical_sha256
from unit.test_repair_context_selection import fixture


def save(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data), encoding='utf-8')


def evidence(root, name, *, usage=None, parent=None, payload=None):
    request = dict(messages=[dict(role='system', content=json.dumps(dict(response_schema={}))),
        dict(role='system', content='Repair within scope.'),
        dict(role='user', content=json.dumps(payload or {}))])
    response = dict(usage=usage) if usage is not None else dict(error='unknown_usage')
    row = dict(call_id=name, model='fixture', provider_called=True,
        purpose='correct_requirement_extraction' if parent else 'plan',
        request_sha256=canonical_sha256(request), response_sha256=canonical_sha256(response),
        **(usage or {}))
    directory = root / name
    save(directory / 'evidence.json', row)
    save(directory / 'request.json', request)
    save(directory / 'response.json', response)
    return row, request, response


def test_unique_accounting_partial_usage_and_conflicting_copies(tmp_path):
    row, request, response = evidence(tmp_path, 'call1', usage=dict(prompt_tokens=10, completion_tokens=2, total_tokens=12))
    save(tmp_path/'copy/evidence.json', {**row, 'artifact_directory': 'export-copy'})
    evidence(tmp_path, 'call2')
    evidence(tmp_path, 'call3', usage={'prompt_tokens': 3})
    result = analyze_token_paths(tmp_path)
    assert result['unique_calls'] == 3 and result['duplicate_copies_ignored'] == 1
    stage = result['stages'][0]
    assert stage['observed_total_tokens'] == 12 and stage['total_tokens_known_calls'] == 1
    assert stage['observed_prompt_tokens'] == 13 and stage['usage_missing_calls'] == 2
    save(tmp_path/'copy/evidence.json', {**row, 'total_tokens': 99})
    with pytest.raises(ValueError, match='conflicting call identity'):
        analyze_token_paths(tmp_path)


def test_replay_preserves_original_evidence_and_does_not_invent_new_token_usage(tmp_path):
    parent, payload = fixture()
    calls, parents = tmp_path/'calls', tmp_path/'parents'
    evidence(calls, 'repair1', usage=dict(prompt_tokens=100, completion_tokens=5, total_tokens=105), parent=parent, payload=payload)
    save(parents/'parent/draft.json', {'record': parent})
    before = {p: p.read_bytes() for p in tmp_path.rglob('*.json')}
    result = analyze_token_paths(calls, parent_root=parents)
    assert result['accounting_errors'] == []
    assert result['repair_replays'][0]['status'] == 'prepared_offline'
    assert result['repair_replays'][0]['proposed_prompt_tokens'] is None
    assert result['replay_summary']['generation_success_change'] is None
    assert all(p.read_bytes() == data for p, data in before.items())
    # Oversized mandatory content remains a reported blocked case in the denominator.
    small = analyze_token_paths(calls, parent_root=parents, max_bytes=500)
    assert small['replay_summary']['attempted'] == 1 and small['replay_summary']['paired'] == 0
    assert small['replay_summary']['statuses'] == {'budget_blocked': 1}


def test_missing_parent_and_mismatched_usage_are_explicit(tmp_path):
    parent, payload = fixture()
    row, _, response = evidence(tmp_path, 'repair1', usage=dict(prompt_tokens=100, completion_tokens=5, total_tokens=105), parent=parent, payload=payload)
    row['total_tokens'] = 1
    save(tmp_path/'repair1/evidence.json', row)
    result = analyze_token_paths(tmp_path)
    assert result['repair_replays'][0]['status'] == 'missing_parent_snapshot'
    assert result['accounting_errors'][0]['reason'] == 'ledger_response_usage_mismatch'
    response['usage']['prompt_tokens'] = 99
    save(tmp_path/'repair1/response.json', response)
    assert any(e['reason'] == 'artifact_hash_mismatch' for e in analyze_token_paths(tmp_path)['accounting_errors'])
