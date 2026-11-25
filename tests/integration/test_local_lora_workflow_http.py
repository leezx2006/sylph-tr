"""HTTP -> scheduler -> actual compiler/lowering/kernel; offline model port only."""
from copy import deepcopy
from http.client import HTTPConnection
import json
import threading
import time
from pathlib import Path
import pytest

from integration.test_review_provider_boundary_recovery import host
from unit.test_v7_release import public_request, candidate
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.runtime.api import server
from sylph_tr.runtime.api.security import ApiSecurityPolicy
from sylph_tr.runtime.providers import local_lora_provider as lora
from sylph_tr.runtime.workflow import semantic_action_pipeline as pipeline


@pytest.mark.parametrize('changed', [False, True])
def test_health_source_guard_returns_explicit_restart_failure_without_claiming_readiness(host,monkeypatch,changed):
    runtime,_=host
    def health():
        if changed:
            raise RuntimeError('loaded sylph_tr benchmark server does not match repository source')
        return 200,{'status':'healthy','checks':{'sylph_tr':{'ok':True}}}
    monkeypatch.setattr(runtime,'health',health)
    runtime._security=ApiSecurityPolicy.from_environment('local-v7-http-token')
    httpd=server.BenchmarkApiServer(('127.0.0.1',0),runtime)
    worker=threading.Thread(target=httpd.serve_forever,daemon=True);worker.start()
    try:
        con=HTTPConnection('127.0.0.1',httpd.server_port,timeout=10)
        con.request('GET','/api/health',headers={'Authorization':'Bearer local-v7-http-token'})
        reply=con.getresponse();body=json.loads(reply.read());con.close()
        assert reply.status==(503 if changed else 200)
        assert body['checks']['sylph_tr']['ok'] is (not changed)
        if changed:
            assert body['error']=='runtime_restart_required' and body['accepted'] is False
            assert not body['checks']['sylph_tr']['ready']
    finally:
        httpd.shutdown();httpd.server_close();worker.join(timeout=5)


@pytest.mark.parametrize("outcome",["candidate","cancelled"])
def test_http_dispatches_v7_actual_candidate_without_paid_provider_or_acceptance(host,monkeypatch,tmp_path,outcome):
    runtime,external=host
    request=public_request()
    request['source_text']=request['source_text'].strip()
    env=elaborate_requirement_semantic_plan(request['requirement_semantic_plan'],source_text=request['source_text'])['requirement_environment']
    manifest=tmp_path/'base.json';manifest.write_text('{}')
    cfg={'configuration_sha256':'b'*64,'base_model':tmp_path,'base_manifest':manifest,
         'artifacts':tmp_path,'python_executable':Path(__import__('sys').executable),'execution_profile':'cpu_nf4','cpu_threads':4}
    monkeypatch.setattr(runtime,'_require_capability',lambda _:None)
    monkeypatch.setattr(lora,'runtime_status',lambda _:{'available_for_attempt':True,'blockers':[]})
    monkeypatch.setattr(lora,'load_runtime_config',lambda _:cfg)
    calls=[]
    def local(request,**options):
        calls.append(deepcopy(request))
        if outcome=='cancelled':
            for _ in range(200):
                if options['cancelled']():
                    return {'status':'cancelled','fresh_inference_attempts':1,'accepted':False}
                time.sleep(.025)
            pytest.fail('HTTP cancellation did not reach the local inference port')
        options['output'].mkdir(parents=True)
        (options['output']/'candidate.spthy').write_text(candidate(request),encoding='utf-8')
        return {'status':'candidate_generated_not_accepted','fresh_inference_attempts':1,'accepted':False,
                'usage':{'input_tokens':20,'output_tokens':30,'hit_token_limit':False}}
    monkeypatch.setattr(lora,'run_local_candidate',local)
    def unavailable(_):raise FileNotFoundError('explicit offline HTTP tool boundary')
    monkeypatch.setattr(pipeline,'resolve_tamarin_binary',unavailable)
    runtime._security=ApiSecurityPolicy.from_environment('local-v7-http-token')
    httpd=server.BenchmarkApiServer(('127.0.0.1',0),runtime)
    worker=threading.Thread(target=httpd.serve_forever,daemon=True);worker.start()
    def call(path,body=None,authorized=True,client=True):
        con=HTTPConnection('127.0.0.1',httpd.server_port,timeout=15)
        headers={'Content-Type':'application/json'}
        if authorized:headers['Authorization']='Bearer local-v7-http-token'
        if client:headers['X-Sylph-TR-Client']='benchmark-console'
        con.request('GET' if body is None else 'POST',path,None if body is None else json.dumps(body),headers)
        reply=con.getresponse();result=reply.status,json.loads(reply.read());con.close();return result
    payload={'workflow_kind':'semantic_action','natural_language':request['source_text'],'requirement_environment':env,
             'candidate_generation':{'provider':'v7_lora','max_repairs':0},
             'candidate_requirement_plan':request['requirement_semantic_plan'],'provider':'codex_app_cli',
             'semantic_action_checkpoint':server._make_semantic_action_checkpoint(request['semantic_action_plan'],env,source_text=request['source_text']),
             'executable_operator_mode':False,'operator_cegis_enabled':False,'text_rag_enabled':False,'retrieval_scope':'atomic_only'}
    try:
        assert call('/api/generation-workflows',payload,authorized=False)[0]==401
        assert call('/api/generation-workflows',payload,client=False)[0]==403
        for patch in ({'candidate_generation':{'provider':'v7_lora','max_repairs':True}},
                      {'candidate_requirement_plan':{}},{'operator_cegis_enabled':True}):
            assert call('/api/generation-workflows',{**payload,**patch})[0]==400
        assert not calls
        status,value=call('/api/generation-workflows',payload)
        assert status==202,value
        identity=value['workflow_id']
        for _ in range(200):
            status,value=call('/api/generation-workflows/'+identity)
            if outcome=='cancelled' and calls and value['state']=='running':
                assert call('/api/generation-workflows/'+identity+'/cancel',{})[0] in {200,202}
            if value['state'] not in {'queued','running','cancelling'}:break
            time.sleep(.05)
        assert len(calls)==1,value
        assert value['state']==('cancelled' if outcome=='cancelled' else 'rejected'),value
        if outcome=='candidate':
            assert value['terminal_reason']=='tool_unavailable',value
            assert value['canonical_kernel_check']['passed']
        assert value['lora_generation']['provider']=='v7_lora'
        assert not value['accepted'] and not value['unified_verdict']['accepted']
        assert not value['strict_acceptance']['passed']
        assert value['model_usage_summary']['call_count']==1 and not external.requests
        assert len([r for r in value['model_call_records'] if r['provider_called']])==1
        assert value['options']['candidate_generation']['provider']=='v7_lora'
        assert value['input']['candidate_requirement_plan']==request['requirement_semantic_plan']
    finally:
        httpd.shutdown();httpd.server_close();worker.join(timeout=5)
