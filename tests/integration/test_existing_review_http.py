"""Real authenticated HTTP handoff; external extraction and scheduling isolated."""
import json
import threading
from http.client import HTTPConnection
from integration.test_review_provider_boundary_recovery import host
from integration.test_review_provenance_transport import inline_proposal
from unit.test_structured_requirement_review import review_request
from sylph_tr.runtime.api.server import BenchmarkApiServer
from sylph_tr.runtime.api.security import ApiSecurityPolicy
from sylph_tr.runtime.workflow.task_runtime import TaskControl


def test_existing_review_confirmation_to_canonical_http_entry(host, monkeypatch, tmp_path):
    runtime, provider = host
    runtime._security = ApiSecurityPolicy.from_environment('isolated-existing-review-token')
    monkeypatch.setattr(runtime, '_require_capability', lambda *args: None)
    submissions = []
    def leave_queued(key, work, *, public_metadata=None, on_complete=None):
        # Scheduling is isolated at the executor interface, with the same
        # keyword-only lifecycle contract as BoundedTaskExecutor.submit.
        assert callable(work)
        assert on_complete is None or callable(on_complete)
        submissions.append((key, public_metadata, on_complete))
        return TaskControl(key=key, public_metadata=dict(public_metadata or {}))
    httpd = BenchmarkApiServer(('127.0.0.1', 0), runtime)
    worker = threading.Thread(target=httpd.serve_forever, daemon=True)
    worker.start()
    exchanges = []
    def call(path, body, authorized=True):
        client = HTTPConnection('127.0.0.1', httpd.server_port, timeout=10)
        headers = {'Content-Type': 'application/json', 'X-Sylph-TR-Client': 'benchmark-console'}
        if authorized: headers['Authorization'] = 'Bearer isolated-existing-review-token'
        client.request('POST', path, json.dumps(body), headers)
        reply = client.getresponse()
        value = json.loads(reply.read())
        exchanges.append({'path':path,'request':body,'status':reply.status,'response':value})
        client.close()
        return reply.status, value
    try:
        endpoint = '/api/requirement-clarifications'
        assert call(endpoint, {}, authorized=False)[0] == 401
        provider.enqueue(inline_proposal())
        status, draft = call(endpoint, {**review_request(), 'task_mode':'model_existing',
            'provider':'deepseek', 'model':'public-fixture-model'})
        assert status == 200
        status, resolved = call(endpoint+'/'+draft['clarification_id']+'/resolve',
            {'draft_sha256':draft['draft_sha256'],'confirmed':True,'patches':[]})
        assert status == 200 and resolved['generation_input'], resolved
        # Extraction uses the real executor (also for synchronous requests).
        # Isolate only the subsequent workflow execution after confirmation.
        monkeypatch.setattr(runtime._task_executor, 'submit', leave_queued)
        # Same spread order as the browser: confirmed values override defaults.
        payload = {'workflow_kind':'semantic_action','executable_operator_mode':True,
            **resolved['generation_input'], 'clarification_id':resolved['clarification_id'],
            'provider':'deepseek','model':'public-fixture-model','text_rag_enabled':False}
        status, queued = call('/api/generation-workflows', payload)
        assert status == 202, queued
        job = runtime.get_generation_workflow(queued['workflow_id'])
        assert job.task_mode == 'model_existing' and job.fixed_semantic_action_plan is None
        assert job.document_contract == resolved['generation_input']['document_contract']
        assert job.executable_operator_mode is False and job.operator_cegis_enabled is False
        assert not queued['accepted']
        assert [row[0] for row in submissions] == [f'workflow:{queued["workflow_id"]}']
        assert call('/api/generation-workflows', {**payload,'task_mode':'synthesize_new'})[0] == 400
        assert len(provider.requests) == 1
        (tmp_path/'http-handoff.json').write_text(json.dumps(exchanges,ensure_ascii=False,indent=2),encoding='utf8')
    finally:
        httpd.shutdown()
        httpd.server_close()
        worker.join(timeout=5)
        assert not worker.is_alive()
