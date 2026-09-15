"""Real authenticated HTTP routes; only the external chat service is scripted."""
import json
import threading
from http.client import HTTPConnection

from integration.test_review_provider_boundary_recovery import host
from integration.test_review_provenance_transport import inline_proposal
from unit.test_structured_requirement_review import semantic_proposal, review_request, SOURCE
from sylph_tr.runtime.api.server import BenchmarkApiServer
from sylph_tr.runtime.api.security import ApiSecurityPolicy


def test_authenticated_partial_save_correction_confirmation_chain(host, tmp_path):
    runtime, transport = host
    runtime._security = ApiSecurityPolicy.from_environment('isolated-review-test-token')
    httpd = BenchmarkApiServer(('127.0.0.1', 0), runtime)
    worker = threading.Thread(target=httpd.serve_forever, daemon=True)
    worker.start()
    exchanges = []
    def call(method, path, body=None, authorized=True):
        connection = HTTPConnection('127.0.0.1', httpd.server_port, timeout=10)
        headers = {'Content-Type':'application/json', 'X-Sylph-TR-Client':'benchmark-console'}
        if authorized: headers['Authorization'] = 'Bearer isolated-review-test-token'
        connection.request(method, path, json.dumps(body) if body is not None else None, headers)
        response = connection.getresponse()
        result = json.loads(response.read())
        exchanges.append(dict(method=method, path=path, request=body, status=response.status, response=result))
        connection.close()
        return response.status, result
    try:
        endpoint = '/api/requirement-clarifications'
        assert call('POST', endpoint, {}, authorized=False)[0] == 401
        proposal = semantic_proposal()
        proposal['semantic_plan']['authentications'][0]['message_ref'] = 'AuthenticationMessage'
        proposal['semantic_plan']['security_intents'][0]['verified_ref'] = None
        proposal['issues'] = [dict(target='states/PendingChallenge', kind='unsupported_semantics',
            question='Can linear state remain pending?', quotes=[SOURCE])]
        transport.enqueue(inline_proposal(proposal))
        status, parent = call('POST', endpoint, {**review_request(), 'provider':'deepseek', 'model':'public-fixture-model'})
        assert status == 200, parent
        assert parent['status'] == 'extraction_invalid' and parent['sections']['participants']['rows']
        assert call('POST', endpoint + '/' + parent['clarification_id'] + '/resolve',
            dict(draft_sha256=parent['draft_sha256'],confirmed=True,patches=[]))[0] == 400
        # Human local edit is saved, never sent to the provider or confirmed.
        status, child = call('POST', endpoint, dict(intent='patch_structured_review',
            clarification_id=parent['clarification_id'], draft_sha256=parent['draft_sha256'],
            patches=[dict(target='authentications/AliceAuthentication/message_ref', value='auth_transcript',
                source_quotes=[SOURCE], supplement_quotes=[])]))
        assert status == 200 and child['parent_draft_sha256'] == parent['draft_sha256']
        assert child['semantic_plan']['security_intents'][0]['verified_ref'] is None
        assert len(transport.requests) == 1
        # Fixed external response proposes only the separately authorized goal link.
        transport.enqueue({'patches':[dict(target='security_intents/InjectiveAgreement/verified_ref',value='verified_auth',
            source_quotes=[SOURCE],supplement_quotes=[])]})
        status, fixed = call('POST', endpoint, {**review_request(),'provider':'deepseek','model':'public-fixture-model',
            'correction_of':child['clarification_id'],'correction_draft_sha256':child['draft_sha256'],
            'correction_targets':['security_intents/InjectiveAgreement/verified_ref']})
        assert status == 200 and fixed['status'] == 'needs_outline_confirmation', fixed
        assert fixed['issues'][0]['authority'] == 'model_proposal'
        assert any(i['code'] == 'review.relation_confirmation_required' for i in fixed['issues'])
        # A model-proposed reference is not a user decision. Confirm the target
        # context through the same source-bound local transaction before final review.
        reason = 'I confirm Bob authenticates Alice on this transcript in PendingChallenge.'
        target = 'security_intents/InjectiveAgreement/verified_ref'
        status, fixed = call('POST', endpoint, dict(intent='patch_structured_review',
            clarification_id=fixed['clarification_id'],draft_sha256=fixed['draft_sha256'],
            patches=[dict(target=target,value='verified_auth',source_quotes=[],supplement_quotes=[reason])],
            supplement=reason,issue_decisions=[dict(issue_id='relation:'+target,decision='confirm_choice',
                target=target,value='verified_auth',reason=reason,relation_context=dict(producer_role='Alice',
                    verifier_role='Bob',kind='signature',message_ref='auth_transcript',state_id='PendingChallenge'))]))
        assert status == 200 and not fixed.get('correction_failed'), fixed
        issue = fixed['issues'][0]
        status, resolved = call('POST', endpoint + '/' + fixed['clarification_id'] + '/resolve',
            dict(draft_sha256=fixed['draft_sha256'],confirmed=True,patches=[],issue_decisions=[dict(
                issue_id=issue['issue_id'],decision='dismiss_as_model_error',
                reason='Independent test reviewer: linear state describes consumption on the guarded success transition, not unconditional failure consumption.')]))
        assert status == 200 and resolved['status'] == 'resolved_requires_fidelity_review', resolved
        assert not resolved['accepted'] and not resolved['semantic_fidelity_passed']
        assert call('GET', endpoint + '/' + parent['clarification_id'])[1] == parent
        assert len(transport.requests) == 2
        assert runtime.history_payload()['items'] == []  # no generation/proof jobs
        (tmp_path / 'http-exchanges.json').write_text(json.dumps(exchanges,indent=2,ensure_ascii=False),encoding='utf-8')
        (tmp_path / 'provider-requests.json').write_text(json.dumps(transport.requests,indent=2,ensure_ascii=False),encoding='utf-8')
    finally:
        httpd.shutdown()
        worker.join(timeout=5)
        httpd.server_close()
