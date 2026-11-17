"""Real Layer 1 entry; only the external HTTP service is substituted."""
import io
from copy import deepcopy
import json
from pathlib import Path

import pytest

from integration.test_layer1_registry_runtime import valid_case
from unit.test_layer1_source_agreement import _response
from sylph_tr.hashing import canonical_sha256, text_sha256


def source_experiment(tmp_path):
    request, candidate = valid_case()
    request.pop('outline_format', None)
    root = tmp_path / 'source'
    (root / 'cases/example').mkdir(parents=True)
    (root / 'cases/example/request.json').write_text(json.dumps(request), encoding='utf-8')
    body = {'schema_version': 'sylph-tr.cross-protocol-experiment/1.0', 'cases': [{
        'case_id': 'example', 'protocol': 'test_fixture', 'request_file': 'cases/example/request.json',
        'request_sha256': canonical_sha256(request), 'source_sha256': text_sha256(request['natural_language'])}]}
    body['manifest_sha256'] = canonical_sha256(body)
    (root / 'dataset-manifest.json').write_text(json.dumps(body), encoding='utf-8')
    return root, candidate


def test_pilot_uses_actual_entry_counts_screening_and_resumes_without_reissuing(tmp_path, monkeypatch):
    from tools.evaluation.run_layer1_language_pilot import freeze_pilot, run_pilot
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'fixture-secret-never-record')
    source, candidate = source_experiment(tmp_path)
    output = tmp_path / 'pilot'
    plan = freeze_pilot(source, output, case_ids=['example'], per_trial_limit=4)
    bodies = []

    def service(request, *, timeout):
        wire = json.loads(request.data)
        bodies.append(wire)
        user = json.loads(next(m['content'] for m in reversed(wire['messages']) if m['role'] == 'user'))
        value = (_response(user['source_agreement_request'], findings=[])
                 if 'source_agreement_request' in user else candidate)
        return io.BytesIO(json.dumps({'model': 'fixture-model', 'choices': [{
            'finish_reason': 'stop', 'message': {'content': json.dumps(value)}}],
            'usage': {'prompt_tokens': 20, 'completion_tokens': 10}}).encode())

    summary = run_pilot(output, transport=service)
    assert summary['planned_trials'] == 3
    assert summary['http_attempts'] == 6  # extraction + source screen in each arm
    assert summary['first_mechanical_passed'] == 3
    assert summary['semantic_metrics'] is None
    assert summary['independent_source_review_completed'] is False
    assert all(t['status'] == 'draft_created_unconfirmed' for t in summary['trials'])
    extraction = {}
    for trial in plan['trials']:
        sent = [b for b in bodies if not any('source_agreement_request' in m['content']
                                          for m in b['messages'] if m['role'] == 'user')]
        index = next(i for i, row in enumerate(plan['trials']) if row == trial)
        extraction[trial['mode']] = sent[index]
    assert extraction['off']['messages'] == extraction['shadow']['messages']
    assert 'source_relation_context' in extraction['assist']['messages'][-1]['content']
    records = list((output / 'http').glob('http-*-request.json'))
    assert len(records) == 6
    assert all(json.loads(p.read_text())['actual_format_mode'] == 'json_object' for p in records)
    assert not any('fixture-secret-never-record' in p.read_text() for p in output.rglob('*.json'))
    resumed = run_pilot(output, transport=service)
    assert resumed == summary
    assert len(bodies) == 6


def test_global_cap_blocks_provider_retry_and_later_trials(tmp_path, monkeypatch):
    from tools.evaluation.run_layer1_language_pilot import freeze_pilot, run_pilot
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'fixture')
    source, _ = source_experiment(tmp_path)
    output = tmp_path / 'pilot'
    freeze_pilot(source, output, case_ids=['example'], http_limit=1)
    from urllib.error import HTTPError
    calls = []

    def failing(request, *, timeout):
        calls.append(request)
        raise HTTPError(request.full_url, 503, 'fixture', {}, io.BytesIO(b'{"error":"fixture"}'))

    summary = run_pilot(output, transport=failing)
    assert summary['http_attempts'] == 1
    assert len(calls) == 1
    assert summary['first_observed_count'] == 0
    assert summary['trials'][0]['budget_censored'] is True
    assert [t['status'] for t in summary['trials'][1:]] == ['not_run_budget', 'not_run_budget']
    assert json.loads((output / 'http/http-001-result.json').read_text())['raw_response'] == '{"error":"fixture"}'


def test_extension_plan_imports_prior_attempts_and_cannot_spend_a_fresh_quota(tmp_path, monkeypatch):
    from tools.evaluation.run_layer1_language_pilot import freeze_pilot, run_pilot
    from tools.evaluation.layer1_language_pilot_transport import RecordedPilotTransport
    from urllib.request import Request
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'fixture')
    source, candidate = source_experiment(tmp_path)
    prior = tmp_path / 'prior-http'
    legacy = RecordedPilotTransport(lambda req, timeout: io.BytesIO(b'{}'), root=prior, limit=2)
    wire = Request('https://example.invalid', data=b'{}')
    legacy(wire, timeout=1)
    legacy(wire, timeout=1)
    budget = tmp_path / 'shared-budget'
    output = tmp_path / 'extension'
    freeze_pilot(source, output, case_ids=['example'], http_limit=3,
                 budget_root=budget, prior_http_roots=[prior])
    calls = []

    def service(request, *, timeout):
        calls.append(request)
        return io.BytesIO(json.dumps({'model': 'fixture', 'choices': [{
            'finish_reason': 'stop', 'message': {'content': json.dumps(candidate)}}]}).encode())

    summary = run_pilot(output, transport=service)
    assert len(calls) == 1
    assert summary['http_attempts'] == 1
    assert summary['shared_budget']['imported_http_requests'] == 2
    assert summary['shared_budget']['cumulative_http_requests'] == 3
    assert [t['status'] for t in summary['trials'][1:]] == ['not_run_budget', 'not_run_budget']
    assert run_pilot(output, transport=service) == summary
    assert len(calls) == 1


def test_changed_frozen_source_is_rejected_before_http(tmp_path, monkeypatch):
    from tools.evaluation.run_layer1_language_pilot import freeze_pilot, run_pilot
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'fixture')
    source, _ = source_experiment(tmp_path)
    output = tmp_path / 'pilot'
    plan = freeze_pilot(source, output, case_ids=['example'])
    path = output / plan['cases'][0]['request_file']
    request = json.loads(path.read_text())
    request['natural_language'] += '\nchanged'
    path.write_text(json.dumps(request), encoding='utf-8')
    with pytest.raises(ValueError, match='frozen request'):
        run_pilot(output, transport=lambda *a, **k: pytest.fail('must not reach HTTP'))
    assert not list((output / 'http').glob('http-*-request.json'))


def test_interrupted_trial_is_not_reissued(tmp_path, monkeypatch):
    from tools.evaluation.run_layer1_language_pilot import freeze_pilot, run_pilot
    from tools.evaluation.layer1_language_pilot_transport import _save_new
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'fixture')
    source, _ = source_experiment(tmp_path)
    output = tmp_path / 'pilot'
    plan = freeze_pilot(source, output, case_ids=['example'], http_limit=1)
    trial = plan['trials'][0]
    folder = output / 'trials' / trial['trial_id']
    folder.mkdir(parents=True)
    _save_new(folder / 'intent.json', {'plan_sha256': plan['plan_sha256'], 'trial': trial})
    def unavailable(*args, **kwargs):
        raise OSError('fixture offline')
    summary = run_pilot(output, transport=unavailable)
    assert summary['trials'][0]['status'] == 'interrupted_not_reissued'
    assert summary['trials'][0]['http_attempts'] == 0
    assert summary['http_attempts'] == 1


def test_second_runner_cannot_treat_live_executor_as_interrupted(tmp_path):
    from tools.evaluation.run_layer1_language_pilot import execution_guard
    output = tmp_path / 'pilot'
    output.mkdir()
    with execution_guard(output):
        with pytest.raises(RuntimeError, match='active pilot'):
            with execution_guard(output):
                pytest.fail('live process must retain exclusive ownership')
    with execution_guard(output):
        assert not list(output.glob('summary.json'))


def test_pilot_records_real_first_failure_and_automatic_reference_repair(tmp_path, monkeypatch):
    from tools.evaluation.run_layer1_language_pilot import freeze_pilot, run_pilot
    monkeypatch.setenv('DEEPSEEK_API_KEY', 'fixture')
    source, complete = source_experiment(tmp_path)
    output = tmp_path / 'pilot'
    freeze_pilot(source, output, case_ids=['example'], per_trial_limit=4)
    wrong = deepcopy(complete)
    message = wrong['structure']['modules']['interaction']['facts'][0]
    message['fields']['message']['value'] = 'OTP message name instead of ID'

    def service(request, *, timeout):
        wire = json.loads(request.data)
        user = json.loads(next(m['content'] for m in reversed(wire['messages']) if m['role'] == 'user'))
        if 'source_agreement_request' in user:
            value = _response(user['source_agreement_request'], findings=[])
        elif 'repair_context' in user:
            value = {'schema_version': 'sylph-tr.layer1-repair-patch/1.0',
                'context_sha256': user['repair_context']['context_sha256'], 'decision': 'patch',
                'reason': 'Restore the declared message reference only.',
                'edits': [{'op': 'replace_cell', 'path': '/structure/modules/interaction/facts/0/fields/message',
                    'value': complete['structure']['modules']['interaction']['facts'][0]['fields']['message'],
                    'source_segment_ids': message['source']['citation_ids'], 'reason': 'Declared OTP message ID.'}]}
        else:
            value = wrong
        return io.BytesIO(json.dumps({'model': 'fixture-model', 'choices': [{
            'finish_reason': 'stop', 'message': {'content': json.dumps(value)}}]}).encode())

    summary = run_pilot(output, transport=service)
    assert summary['first_observed_count'] == 3
    assert summary['first_mechanical_passed'] == 0
    assert summary['repair_mechanical_passed'] == 3
    assert summary['http_attempts'] == 9
    assert all(len(t['attempts']) == 2 for t in summary['trials'])
    assert all(t['sidecars'] for t in summary['trials'] if t['mode'] != 'off')
