"""Authenticated real HTTP import, with isolated storage and no model responses."""
import json
import threading
from http.client import HTTPConnection

from integration.test_review_provider_boundary_recovery import host
from integration.test_review_provenance_transport import inline_proposal
from unit.test_structured_requirement_review import review_request, SOURCE
from sylph_tr.runtime.api.runtime_clarification import _review_failure
from sylph_tr.runtime.api.server import BenchmarkApiServer
from sylph_tr.runtime.api.security import ApiSecurityPolicy


def test_http_import_stores_child_preserves_failure_and_supports_local_edit(host, tmp_path):
    runtime, transport = host
    parent = _review_failure(review_request(), 'extraction_invalid', 'Malformed JSON')
    parent['clarification_id'] = 'e' * 24
    runtime._contract_store.save_clarification(parent['clarification_id'], 'draft', parent)
    runtime._security = ApiSecurityPolicy.from_environment('isolated-import-test')
    server = BenchmarkApiServer(('127.0.0.1', 0), runtime)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    exchanges = []
    def call(method, path, body=None, authorized=True):
        conn = HTTPConnection('127.0.0.1', server.server_port, timeout=10)
        headers = {'Content-Type':'application/json','X-Sylph-TR-Client':'benchmark-console'}
        if authorized: headers['Authorization'] = 'Bearer isolated-import-test'
        conn.request(method,path,json.dumps(body) if body is not None else None,headers)
        res = conn.getresponse()
        status, value = res.status, json.loads(res.read())
        conn.close()
        exchanges.append(dict(method=method,path=path,request=body,status=status,response=value))
        return status,value
    try:
        endpoint = '/api/requirement-clarifications'
        payload = dict(intent='import_structured_review',clarification_id=parent['clarification_id'],
            draft_sha256=parent['draft_sha256'],source_sha256=parent['source_sha256'],wire_proposal=inline_proposal())
        assert call('POST',endpoint,payload,False)[0] == 401
        assert call('POST',endpoint,{**payload,'accepted':True})[0] == 400
        status, child = call('POST',endpoint,payload)
        assert status == 200, child
        assert child['status'] == 'needs_outline_confirmation'
        assert child['accepted'] is False and child['semantic_fidelity_passed'] is False
        assert not child.get('generation_input') and not child.get('resolution_sha256')
        assert call('GET',endpoint+'/'+child['clarification_id'])[1] == child
        assert call('GET',endpoint+'/'+parent['clarification_id'])[1] == parent
        status, edited = call('POST',endpoint,dict(intent='patch_structured_review',
            clarification_id=child['clarification_id'],draft_sha256=child['draft_sha256'],
            patches=[dict(target='messages/ChallengeMessage/fields',value=['challenge'],source_quotes=[SOURCE],supplement_quotes=[])]))
        assert status == 200 and edited['parent_clarification_id'] == child['clarification_id']
        assert not edited.get('correction_failed') and not edited['accepted']
        assert transport.requests == []
        assert runtime.history_payload()['items'] == []
        (tmp_path/'import-http-exchanges.json').write_text(json.dumps(exchanges,ensure_ascii=False,indent=2),encoding='utf-8')
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
