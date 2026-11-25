"""Authenticated review routes with explicit key dataflow, no external calls."""
from copy import deepcopy
from http.client import HTTPConnection
import json
from pathlib import Path
import threading

from integration.test_review_provider_boundary_recovery import host
from sylph_tr.compiler.semantic_action_compilation import compile_semantic_action_plan
from sylph_tr.requirements.structured_requirement_review import IDS, decode_review_model_response, analyze
from sylph_tr.runtime.api.server import BenchmarkApiServer
from sylph_tr.runtime.api.security import ApiSecurityPolicy


def source_case():
    return json.loads((Path(__file__).resolve().parents[1] /
        'fixtures/carried_public_key/request.json').read_text(encoding='utf8'))


def inline_proposal(value):
    plan = deepcopy(value['requirement_semantic_plan']); source = value['source_text']
    for group in IDS:
        for row in plan.get(group, []):
            encoded = json.dumps(row, ensure_ascii=False)
            quotes = [line for line in source.splitlines() if line.endswith(': '+encoded)]
            assert len(quotes) == 1, (group, encoded)
            row['source_quotes'] = quotes
    return dict(review_version='sylph-tr.structured-requirement-review/1.0', semantic_plan=plan,
        issues=[], assumption_quotes={k: list(value['requirement_semantic_plan'][k])
            for k in ['threat_assumptions', 'modeling_abstractions']})


def test_http_carried_key_review_confirmation_and_actual_canonical_compile(host, tmp_path):
    runtime, transport = host; source = source_case()
    runtime._security = ApiSecurityPolicy.from_environment('offline-carried-key-review')
    server = BenchmarkApiServer(('127.0.0.1', 0), runtime)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start(); exchanges = []
    def call(path, body):
        connection = HTTPConnection('127.0.0.1', server.server_port, timeout=15)
        try:
            connection.request('POST', path, json.dumps(body), {'Content-Type':'application/json',
                'Authorization':'Bearer offline-carried-key-review', 'X-Sylph-TR-Client':'benchmark-console'})
            response = connection.getresponse(); value = json.loads(response.read())
            exchanges.append(dict(path=path, status=response.status, response=value)); return response.status, value
        finally: connection.close()
    try:
        transport.enqueue(inline_proposal(source))
        status, draft = call('/api/requirement-clarifications', dict(intent='extract_protocol_requirements',
            natural_language=source['source_text'], protocol_id=source['requirement_semantic_plan']['protocol_id'],
            task_mode='synthesize_new', provider='deepseek', model='public-fixture-model', confirm_model_calls=True))
        assert status == 200 and draft['status'] == 'needs_outline_confirmation', draft
        assert draft['semantic_plan'] == source['requirement_semantic_plan']
        assert not draft['accepted'] and not draft.get('generation_input')
        target = 'public_key_values/CarriedClientKey'
        assert target in draft['provenance'] and draft['provenance'][target]['source_spans']
        endpoint = '/api/requirement-clarifications/'+draft['clarification_id']+'/resolve'
        assert call(endpoint, dict(draft_sha256=draft['draft_sha256'], confirmed=False, patches=[]))[0] == 400
        status, confirmed = call(endpoint, dict(draft_sha256=draft['draft_sha256'], confirmed=True, patches=[]))
        assert status == 200 and confirmed['status'] == 'resolved_requires_fidelity_review', confirmed
        assert not confirmed['accepted'] and not confirmed['semantic_fidelity_passed']
        environment = confirmed['generation_input']['requirement_environment']
        key = next(v for v in environment['values'] if v['id'] == 'CarriedClientKey')
        assert key['source'] == 'derived' and key['public'] is False
        assert all('CarriedClientKey' not in r['initial_values'] for r in environment['roles'])
        contexts = {c['goal_id']: c['subject_verified_ref'] for c in environment['source_semantics']['goal_contexts']}
        assert contexts['IssuerAuthorization'] == 'TokenVerified' and contexts['RequestAgreement'] == 'ProofVerified'
        projection = compile_semantic_action_plan(source['semantic_action_plan'], environment)
        code = projection['compiled_protocol']['model_spthy']
        assert 'Eq(CarriedClientKey, registered_key_ProofVerified)' in code
        assert code.encode('utf8') == (Path(__file__).resolve().parents[1] /
            'fixtures/carried_public_key/model.spthy').read_bytes()
        assert len(transport.requests) == 1 and runtime.history_payload()['items'] == []
    finally:
        (tmp_path/'http-exchanges.json').write_text(json.dumps(exchanges, ensure_ascii=False, indent=2), encoding='utf8')
        server.shutdown(); thread.join(timeout=5); server.server_close()


def test_partial_carried_key_errors_do_not_hide_independent_schema_errors(monkeypatch):
    value = source_case(); wire = inline_proposal(value)
    plan = wire['semantic_plan']; plan['public_key_values'][0]['key_pair_id'] = 'UnknownKey'
    plan['threat_model']['network'] = 'passive_only'
    proposal = decode_review_model_response(wire, plan['protocol_id'])
    import sylph_tr.requirements.structured_requirement_review as review
    def forbidden(*_args, **_kwargs):
        raise AssertionError('schema-invalid proposal reached complete elaboration')
    monkeypatch.setattr(review, 'elaborate_requirement_semantic_plan', forbidden)
    issues, _provenance, elaboration = analyze(proposal, value['source_text'], plan['protocol_id'])
    assert elaboration is None
    assert {'requirement_plan.threat_unsupported', 'requirement_plan.public_key_identity'} <= {i.get('code') for i in issues}


def test_irrelevant_public_key_quote_is_diagnosed_without_entailment_authority():
    value = source_case(); wire = inline_proposal(value)
    wire['semantic_plan']['public_key_values'][0]['source_quotes'] = ['Role declaration: {"role_id": "Client"}']
    proposal = decode_review_model_response(wire, value['requirement_semantic_plan']['protocol_id'])
    issues, _provenance, _elaboration = analyze(proposal, value['source_text'], value['requirement_semantic_plan']['protocol_id'])
    diagnostic = next(i for i in issues if i.get('target') == 'public_key_values/CarriedClientKey')
    assert diagnostic['code'] == 'review.source_evidence_insufficient'
    assert diagnostic['evidence_review']['source_entailment_proved'] is False


def test_empty_public_key_provenance_remains_blocking():
    value = source_case(); wire = inline_proposal(value)
    proposal = decode_review_model_response(wire, value['requirement_semantic_plan']['protocol_id'])
    next(p for p in proposal['provenance'] if p['target'] == 'public_key_values/CarriedClientKey')['quotes'] = []
    issues, _provenance, _elaboration = analyze(proposal, value['source_text'], value['requirement_semantic_plan']['protocol_id'])
    assert any(i.get('code') == 'review.source_quote_missing' and i.get('blocking') for i in issues)
