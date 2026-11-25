"""Current public competition drafts through the existing authenticated API."""
from http.client import HTTPConnection
import builtins
import json
from pathlib import Path
import threading

from integration.test_review_provider_boundary_recovery import host
from sylph_tr.evaluation.competition_readiness import case_inputs
from sylph_tr.runtime.api.server import BenchmarkApiServer
from sylph_tr.runtime.api.security import ApiSecurityPolicy


def test_current_public_pairs_use_existing_http_admission_without_model_calls(host,monkeypatch):
    runtime,transport=host
    runtime._security=ApiSecurityPolicy.from_environment('competition-offline-token')
    original=builtins.__import__
    def forbidden_models(name,*args,**kwargs):
        if name.split('.')[0] in {'torch','transformers','peft','bitsandbytes'}:
            raise AssertionError('preparation initialized a model')
        return original(name,*args,**kwargs)
    monkeypatch.setattr(builtins,'__import__',forbidden_models)
    httpd=BenchmarkApiServer(('127.0.0.1',0),runtime)
    worker=threading.Thread(target=httpd.serve_forever,daemon=True);worker.start()
    def call(request,authorized=True):
        headers={'Content-Type':'application/json','X-Sylph-TR-Client':'benchmark-console'}
        if authorized:headers['Authorization']='Bearer competition-offline-token'
        con=HTTPConnection('127.0.0.1',httpd.server_port,timeout=15)
        con.request('POST','/api/lora/v7/prepare',json.dumps(request),headers)
        reply=con.getresponse();body=json.loads(reply.read());con.close()
        return reply.status,body
    try:
        _,inputs=case_inputs(Path(__file__).resolve().parents[2])
        assert call(inputs[0][1],authorized=False)[0]==401
        for declaration,request in inputs:
            status,body=call(request)
            if declaration['case_id'] in {'signed-challenge','unsigned-challenge','target-state-drift'}:
                assert status==200,body
                assert not body['accepted'] and not body['user_confirmed'] and not body['ready']
                assert body['external_calls']==0
            else:
                assert status==400,(declaration,body)
        # A source-only amendment must not disappear behind unchanged threat
        # metadata. This still uses the authenticated production preparation.
        changed = json.loads(json.dumps(inputs[0][1]))
        changed['source_text'] += '\nThe attacker can forge signatures.'
        status,body = call(changed)
        assert status == 400, body
        assert 'threat_unsupported' in json.dumps(body)
        assert not transport.requests
    finally:
        httpd.shutdown();httpd.server_close();worker.join(timeout=5)
