"""Authenticated HTTP preparation uses current compiler, with no model dispatch."""
import builtins
import json
from http.client import HTTPConnection
import threading

from integration.test_review_provider_boundary_recovery import host
from unit.test_v7_release import public_request
from sylph_tr.runtime.api.server import BenchmarkApiServer
from sylph_tr.runtime.api.security import ApiSecurityPolicy


def test_release_and_preparation_http_preserve_authentication_and_authority(host, monkeypatch):
    runtime, provider = host
    runtime._security = ApiSecurityPolicy.from_environment("v7-offline-http-token")
    requests_before = len(provider.requests)
    original_import = builtins.__import__
    def no_models(name, *args, **kwargs):
        if name.split(".")[0] in {"torch", "transformers", "peft", "bitsandbytes"}:
            raise AssertionError("metadata and preparation must not initialize a model")
        return original_import(name, *args, **kwargs)
    monkeypatch.setattr(builtins, "__import__", no_models)
    server = BenchmarkApiServer(("127.0.0.1", 0), runtime)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    def call(path, payload=None, authorized=True, client=True):
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=15)
        headers = {"Content-Type": "application/json"}
        if authorized:
            headers["Authorization"] = "Bearer v7-offline-http-token"
        if client:
            headers["X-Sylph-TR-Client"] = "benchmark-console"
        connection.request("GET" if payload is None else "POST", path,
            body=None if payload is None else json.dumps(payload), headers=headers)
        response = connection.getresponse()
        result = response.status, json.loads(response.read())
        connection.close()
        return result
    try:
        assert call("/api/lora/v7", authorized=False)[0] == 401
        status, release = call("/api/lora/v7")
        assert status == 200
        assert release["aggregate"]["tuned"]["parse"] == 3
        assert release["compiler_fallback_cases"] == 6
        assert not release["adapter_loaded"]
        assert release["production_workflow_enabled"] == release["runtime"]["configured"]
        assert release["workflow_provider_implemented"]
        assert not release["accepted"] and not release["checkpoint_verified_by_this_status"]
        request = public_request()
        assert call("/api/lora/v7/prepare", request, authorized=False)[0] == 401
        assert call("/api/lora/v7/prepare", request, client=False)[0] == 403
        status, prepared = call("/api/lora/v7/prepare", request)
        assert status == 200, prepared
        assert not prepared["user_confirmed"] and not prepared["accepted"] and not prepared["ready"]
        assert prepared["external_calls"] == 0
        assert set(json.loads(prepared["messages"][1]["content"])) == {"requirement_semantic_plan", "semantic_action_plan"}
        for patch in ({"accepted": True}, {"task": "repair"}, {"semantic_action_plan": {}},
                      {"source_text": "x" * 256001}):
            status, rejected = call("/api/lora/v7/prepare", {**request, **patch})
            assert status in {400, 413}, (status, rejected)
        connection = HTTPConnection("127.0.0.1", server.server_port, timeout=15)
        connection.request("POST", "/api/lora/v7/prepare", body='{"deep":' + '[' * 1500 + '0' + ']' * 1500 + '}',
            headers={"Authorization": "Bearer v7-offline-http-token", "X-Sylph-TR-Client": "benchmark-console"})
        reply = connection.getresponse()
        assert reply.status == 400
        reply.read()
        connection.close()
        assert len(provider.requests) == requests_before
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()
