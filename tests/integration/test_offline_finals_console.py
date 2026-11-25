"""Real HTTP with production compilation; model/prover calls are forbidden."""
from http.client import HTTPConnection
import json
from pathlib import Path
import threading

from integration.test_review_provider_boundary_recovery import host
from sylph_tr.evaluation.competition_readiness import case_inputs
from sylph_tr.runtime.api.server import BenchmarkApiServer
from sylph_tr.runtime.api.security import ApiSecurityPolicy


def test_offline_console_health_admission_and_three_public_cases(host, monkeypatch):
    runtime, transport = host
    runtime.offline_console = True
    runtime._security = ApiSecurityPolicy.from_environment("offline-console-test")
    def forbidden(*args, **kwargs):
        raise AssertionError("offline console attempted resource initialization or dispatch")
    for name in ("_rag_readiness", "_tamarin_readiness", "_codex_app_readiness",
                 "retrieve_rag", "run_capability_smoke", "start_run",
                 "start_generation_workflow", "prepare_requirement_clarification", "runtime_identity"):
        monkeypatch.setattr(runtime, name, forbidden)
    httpd = BenchmarkApiServer(("127.0.0.1", 0), runtime)
    worker = threading.Thread(target=httpd.serve_forever, daemon=True)
    worker.start()
    def call(path, method="GET", body=None, authorized=True):
        headers = {"Content-Type": "application/json", "X-Sylph-TR-Client": "benchmark-console"}
        if authorized:
            headers["Authorization"] = "Bearer offline-console-test"
        connection = HTTPConnection("127.0.0.1", httpd.server_port, timeout=15)
        try:
            connection.request(method, path, json.dumps(body or {}) if method == "POST" else None, headers)
            response = connection.getresponse()
            return response.status, json.loads(response.read())
        finally:
            connection.close()
    try:
        status, health = call("/api/health", authorized=False)
        assert status == 503 and health["status"] == "degraded"
        assert health["execution_mode"] == "offline_inspection" and not health["accepted"]
        assert health["capabilities"]["direct_generation_providers"] == []
        assert not health["checks"]["rag"]["probe_performed"]
        assert call("/api/health?probe=liveness")[1]["status"] == "alive"
        for path in ("/api/health?probe=rag", "/api/health?probe=rag&probe=liveness",
                     "/api/rag", "/api/lora/v7", "/api/runtime-identity", "/api/unreviewed-future-endpoint"):
            status, body = call(path)
            assert status == 403 and body["error"] == "offline_console_operation_disabled"
        for path in ("/api/generation-workflows", "/api/direct-generation-workflows", "/api/checks",
                     "/api/runs", "/api/candidate-runs", "/api/capability-smokes", "/api/rag/retrieve",
                     "/api/requirement-clarifications", "/api/generation-requests",
                     "/api/generation-workflows/" + "a"*24 + "/resume",
                     "/api/generation-requests/" + "a"*24 + "/agent-result"):
            status, body = call(path, "POST", {"paid_call_confirmed": True})
            assert status == 403 and not body["accepted"], (path, body)
        assert call("/api/runs", "POST", authorized=False)[0] == 401
        assert call("/api/history")[0] == 200
        _, inputs = case_inputs(Path(__file__).resolve().parents[2])
        selected = {d["case_id"]: request for d, request in inputs}
        for case, expected in (("signed-challenge", 200), ("missing-comparison", 400),
                               ("conditional-compromise", 400)):
            status, body = call("/api/lora/v7/prepare", "POST", selected[case])
            assert status == expected, (case, body)
            if expected == 200:
                assert not body["accepted"] and not body["user_confirmed"] and body["external_calls"] == 0
        assert not transport.requests and runtime._rag is None and runtime._lora_worker is None
        assert not runtime._workflow_jobs
    finally:
        httpd.shutdown()
        httpd.server_close()
        worker.join(timeout=5)


def test_offline_http_policy_is_deny_by_default_and_keeps_cancellation():
    from sylph_tr.runtime.api.offline_console import request_allowed
    for resource in ("generation-workflows", "direct-generation-workflows", "requirement-clarifications"):
        assert request_allowed(f"/api/{resource}/{'a'*24}/cancel", "POST", {})
        for action in ("resume", "retry", "semantic-fidelity"):
            assert not request_allowed(f"/api/{resource}/{'a'*24}/{action}", "POST", {})
    assert not request_allowed("/api/health", "POST", {})
    assert not request_allowed("/api/health", "GET", {"probe": [""]})
    assert not request_allowed("/api/future-route", "GET", {})
