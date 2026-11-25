"""HTTP -> actual provider -> owned fixture process -> compiler/kernel/strict gate.

Artifact/runtime prechecks are explicit offline substitutes; no model is loaded.
"""
from copy import deepcopy
from http.client import HTTPConnection
import json
from pathlib import Path
import sys
import threading
import time
import pytest

from integration.test_review_provider_boundary_recovery import host
from unit.test_resident_worker import SCRIPT
from unit.test_v7_release import public_request, candidate
from sylph_tr.execution import resident_worker
from sylph_tr.requirements.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.runtime.api import server
from sylph_tr.runtime.api.security import ApiSecurityPolicy
from sylph_tr.runtime.providers import local_lora_provider as provider
from sylph_tr.runtime.workflow import semantic_action_pipeline as pipeline
from sylph_tr.training import local_candidate


@pytest.mark.parametrize('mutated', [False, True])
def test_resident_http_candidate_still_needs_independent_verification_and_acceptance(host, monkeypatch, tmp_path, mutated):
    runtime, external = host
    request = public_request()
    request['source_text'] = request['source_text'].strip()
    env = elaborate_requirement_semantic_plan(request['requirement_semantic_plan'], source_text=request['source_text'])['requirement_environment']
    text = candidate(request)
    if mutated:
        text = text.replace('PendingChallenge(', '!PendingChallenge(', 1)
    fixture_model = tmp_path / 'fixture.spthy'
    fixture_model.write_text(text, encoding='utf-8')
    fixture_worker = tmp_path / 'worker.py'
    fixture_worker.write_text(SCRIPT.replace("if packet.get('candidate_file'):",
        "if os.environ.get('SYLPH_RESIDENT_FIXTURE_CANDIDATE'):\n        packet['candidate_file'] = os.environ['SYLPH_RESIDENT_FIXTURE_CANDIDATE']\n    if packet.get('candidate_file'):"), encoding='utf-8')
    monkeypatch.setenv('SYLPH_RESIDENT_FIXTURE_CANDIDATE', str(fixture_model))
    original_worker = resident_worker.ResidentWorker
    monkeypatch.setattr(resident_worker, 'ResidentWorker', lambda python, path, **limits:
                        original_worker(python, fixture_worker, **limits))
    manifest = tmp_path / 'base.json'
    manifest.write_text('{}')
    cfg = {'configuration_sha256': 'b' * 64, 'base_model': tmp_path, 'base_manifest': manifest,
        'artifacts': tmp_path, 'python_executable': Path(sys.executable), 'execution_profile': 'cpu_nf4',
        'cpu_threads': 2, 'worker_mode': 'resident', 'resident_worker': {
            'memory_limit_mb': 1024, 'idle_seconds': 60, 'max_pending': 1, 'max_requests': 8}}
    monkeypatch.setattr(provider, 'load_runtime_config', lambda _: cfg)
    monkeypatch.setattr(provider, 'runtime_status', lambda _: {'available_for_attempt': True, 'blockers': []})
    monkeypatch.setattr(runtime, '_require_capability', lambda _: None)
    monkeypatch.setattr(local_candidate, 'verify_adapters', lambda _: None)
    monkeypatch.setattr(local_candidate, 'verify_local_base', lambda *args: {'files_sha256': 'a' * 64})
    monkeypatch.setattr(local_candidate, 'runtime_packages', lambda **kwargs: {'versions_match': True})
    def forbidden(*args, **kwargs): pytest.fail('resident configuration must not launch one-shot inference')
    monkeypatch.setattr(local_candidate, 'run_cancellable_process', forbidden)
    def deny_prover(_): raise FileNotFoundError('explicit offline HTTP prover boundary')
    monkeypatch.setattr(pipeline, 'resolve_tamarin_binary', deny_prover)
    runtime._security = ApiSecurityPolicy.from_environment('resident-http-fixture-token')
    httpd = server.BenchmarkApiServer(('127.0.0.1', 0), runtime)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    def call(path, payload=None):
        client = HTTPConnection('127.0.0.1', httpd.server_port, timeout=15)
        try:
            client.request('GET' if payload is None else 'POST', path,
                None if payload is None else json.dumps(payload), {
                    'Authorization': 'Bearer resident-http-fixture-token',
                    'Content-Type': 'application/json', 'X-Sylph-TR-Client': 'benchmark-console'})
            response = client.getresponse()
            return response.status, json.loads(response.read())
        finally:
            client.close()
    payload = {'workflow_kind': 'semantic_action', 'natural_language': request['source_text'],
        'requirement_environment': env, 'candidate_generation': {'provider': 'v7_lora', 'max_repairs': 0},
        'candidate_requirement_plan': request['requirement_semantic_plan'], 'provider': 'codex_app_cli',
        'semantic_action_checkpoint': server._make_semantic_action_checkpoint(request['semantic_action_plan'], env, source_text=request['source_text']),
        'executable_operator_mode': False, 'operator_cegis_enabled': False,
        'text_rag_enabled': False, 'retrieval_scope': 'atomic_only'}
    try:
        status, created = call('/api/generation-workflows', payload)
        assert status == 202, created
        deadline = time.monotonic() + 30
        while True:
            status, value = call('/api/generation-workflows/' + created['workflow_id'])
            assert status == 200
            if value['state'] not in {'queued', 'running', 'cancelling'}: break
            assert time.monotonic() < deadline, value
            time.sleep(.025)
        assert value['state'] == 'rejected', value
        assert not value['accepted'] and not value['strict_acceptance']['passed']
        assert value['input']['candidate_requirement_plan'] == request['requirement_semantic_plan']
        assert value['model_usage_summary']['call_count'] == 1 and not external.requests
        assert value['lora_generation']['attempts'][0]['worker_transport'] == 'owned_resident'
        assert runtime._lora_worker[1].snapshot()['process_starts'] == 1
        if not mutated:
            assert value['canonical_kernel_check']['passed'], value
            assert value['candidate_evidence_manifest']['proof_authority'] == 'none'
        else:
            assert value['lora_generation']['attempts'][0]['verification_status'] == 'compilation_evidence_rejected'
    finally:
        owned = runtime._lora_worker[1] if runtime._lora_worker is not None else None
        httpd.shutdown()
        httpd.server_close()
        thread.join(timeout=5)
        runtime.close()
        assert owned is not None and owned.snapshot()['closed'] and not owned.snapshot()['resident']
