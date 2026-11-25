"""Real authenticated review routes; the external response is a public fixture."""
from copy import deepcopy
from pathlib import Path
from http.client import HTTPConnection
import json,threading
from integration.test_review_provider_boundary_recovery import host
from sylph_tr.requirements.structured_requirement_review import IDS
from sylph_tr.runtime.api.server import BenchmarkApiServer
from sylph_tr.runtime.api.security import ApiSecurityPolicy


def source_case():
    return json.loads((Path(__file__).resolve().parents[1]/'fixtures/encrypted_sign_and_mac/request.json').read_text(encoding='utf8'))


def inline_source_proposal(request):
    plan=deepcopy(request['requirement_semantic_plan']);source=request['source_text']
    for group in IDS:
        for row in plan.get(group,[]):
            quote=json.dumps(row,ensure_ascii=False)
            assert quote in source, group
            row['source_quotes']=[quote]
    return dict(review_version='sylph-tr.structured-requirement-review/1.0',semantic_plan=plan,issues=[],
        assumption_quotes={key:list(request['requirement_semantic_plan'][key]) for key in ['threat_assumptions','modeling_abstractions']})


def test_http_encrypted_sign_and_mac_preserves_dh_subjects_all_guards_and_fidelity_gate(host,tmp_path):
    runtime,transport=host;source=source_case()
    runtime._security=ApiSecurityPolicy.from_environment('offline-derived-aead-review')
    server=BenchmarkApiServer(('127.0.0.1',0),runtime)
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start();exchanges=[]
    def call(path,body):
        connection=HTTPConnection('127.0.0.1',server.server_port,timeout=15)
        try:
            connection.request('POST',path,json.dumps(body),{'Content-Type':'application/json',
                'Authorization':'Bearer offline-derived-aead-review','X-Sylph-TR-Client':'benchmark-console'})
            response=connection.getresponse();value=json.loads(response.read());exchanges.append(dict(path=path,status=response.status,response=value));return response.status,value
        finally:connection.close()
    try:
        transport.enqueue(inline_source_proposal(source))
        status,draft=call('/api/requirement-clarifications',dict(intent='extract_protocol_requirements',
            natural_language=source['source_text'],protocol_id=source['requirement_semantic_plan']['protocol_id'],
            task_mode='synthesize_new',provider='deepseek',model='public-fixture-model',confirm_model_calls=True))
        assert status==200 and draft['status']=='needs_outline_confirmation',draft
        assert draft['semantic_plan']==source['requirement_semantic_plan']
        assert not draft['accepted'] and not draft.get('generation_input')
        path='/api/requirement-clarifications/'+draft['clarification_id']+'/resolve'
        assert call(path,dict(draft_sha256=draft['draft_sha256'],confirmed=False,patches=[]))[0]==400
        status,confirmed=call(path,dict(draft_sha256=draft['draft_sha256'],confirmed=True,patches=[]))
        assert status==200 and confirmed['status']=='resolved_requires_fidelity_review',confirmed
        assert not confirmed['accepted'] and not confirmed['semantic_fidelity_passed']
        environment=confirmed['generation_input']['requirement_environment']
        key=next(k for k in environment['keys'] if k['id']=='MacKey')
        assert key['trust_source']=='derived' and key['derivation_ref']=='mac_key'
        assert 'initialization' not in key and environment['threat_model']['compromises']==[]
        assert next(k for k in environment['keys'] if k['id']=='EncryptionKey')['derivation_ref']=='enc_key'
        assert {g['session_ref'] for g in environment['source_semantics']['goal_contexts']}=={'alice_share','bob_share'}
        assert all(len(c['verified_refs'])==3 for c in environment['source_semantics']['behavior_constraints'] if c['kind']=='accept')
        assert len(transport.requests)==1 and runtime.history_payload()['items']==[]
        (tmp_path/'http-exchanges.json').write_text(json.dumps(exchanges,ensure_ascii=False,indent=2),encoding='utf8')
    finally:
        (tmp_path/'http-exchanges.json').write_text(json.dumps(exchanges,ensure_ascii=False,indent=2),encoding='utf8')
        server.shutdown();thread.join(timeout=5);server.server_close()
