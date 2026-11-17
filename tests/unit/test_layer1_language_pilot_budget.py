"""The pilot budget counts HTTP attempts across modes and process restarts."""
import io
import importlib
import importlib.util
import json
from urllib.request import Request

import pytest


def api():
    name = 'tools.evaluation.layer1_language_pilot_transport'
    assert importlib.util.find_spec(name) is not None, 'persistent pilot HTTP cap is missing'
    return importlib.import_module(name)


def test_twenty_ninth_http_attempt_is_blocked_even_with_a_fresh_counter_instance(tmp_path):
    calls = []
    def transport(request, *, timeout):
        calls.append(request)
        return io.BytesIO(b'{"model":"fixture-model","choices":[]}')
    for index in range(28):
        cap = api().RecordedPilotTransport(transport, root=tmp_path, limit=28)
        request = Request('https://example.test/api', data=json.dumps({'mode': index % 3}).encode())
        with cap(request, timeout=1) as response:
            assert json.loads(response.read())['model'] == 'fixture-model'
    cap = api().RecordedPilotTransport(transport, root=tmp_path, limit=28)
    with pytest.raises(RuntimeError, match='HTTP.*limit'):
        cap(request, timeout=1)
    assert len(calls) == 28
    assert len(list(tmp_path.glob('http-*-request.json'))) == 28


def test_http_failure_spends_budget_and_records_request_without_authorization_secret(tmp_path):
    def transport(request, *, timeout):
        raise OSError('offline transport probe')
    cap = api().RecordedPilotTransport(transport, root=tmp_path, limit=1)
    request = Request('https://example.test/api', data=b'{"model":"fixture","response_format":{"type":"json_object"}}',
                      headers={'Authorization': 'Bearer TEST_SECRET_DO_NOT_STORE'})
    with pytest.raises(OSError):
        cap(request, timeout=1)
    with pytest.raises(RuntimeError, match='HTTP.*limit'):
        api().RecordedPilotTransport(transport, root=tmp_path, limit=1)(request, timeout=1)
    reservation = json.loads((tmp_path / 'http-001-request.json').read_text())
    assert reservation['actual_format_mode'] == 'json_object'
    assert 'TEST_SECRET_DO_NOT_STORE' not in json.dumps(reservation)
    result = json.loads((tmp_path / 'http-001-result.json').read_text())
    assert result['success'] is False
    assert result['elapsed_seconds'] >= 0


def test_cap_cannot_be_raised_above_twenty_eight_or_changed_on_resume(tmp_path):
    with pytest.raises(ValueError, match='28'):
        api().RecordedPilotTransport(None, root=tmp_path, limit=29)
    api().RecordedPilotTransport(None, root=tmp_path, limit=3)
    with pytest.raises(ValueError, match='policy'):
        api().RecordedPilotTransport(None, root=tmp_path, limit=4)


def test_truncated_response_is_preserved_for_provider_diagnostics(tmp_path):
    raw = b'{"choices":'
    cap = api().RecordedPilotTransport(lambda request, timeout: io.BytesIO(raw), root=tmp_path, limit=1)
    with cap(Request('https://example.test/api', data=b'{}'), timeout=1) as response:
        assert response.read() == raw
    result = json.loads((tmp_path / 'http-001-result.json').read_text())
    assert result['success'] is True
    assert result['raw_response'] == '{"choices":'
    assert result['response_json_parse_error']
