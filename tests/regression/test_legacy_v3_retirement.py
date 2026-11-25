"""Retired v3 routes stay readable but cannot schedule or execute work.

These are admission/HTTP tests, not LLM or Tamarin experiments. All histories
are newly fabricated in pytest temporary directories; no catalog is loaded.
"""
from copy import deepcopy
import json
from pathlib import Path
import threading
from types import SimpleNamespace
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import pytest

from sylph_tr.benchmark import server as api
from current_requirements import current_import_fixture


@pytest.fixture
def runtime(tmp_path, monkeypatch):
    # Runtime normally loads local environment files and configured trust stores.
    # Neither belongs in this isolated retirement test.
    monkeypatch.setattr(api, "_load_env_file", lambda _path: None)
    for name in ("SYLPH_TR_ENV_FILE", "SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE"):
        monkeypatch.setenv(name, "")
    root = Path(__file__).resolve().parents[2]
    value = api.BenchmarkApiRuntime(
        repository_root=root, cases_path=tmp_path / "unused-cases",
        artifacts_root=tmp_path / "runtime", tamarin=str(tmp_path / "NO_TAMARIN"),
        codex_cli_path=str(tmp_path / "NO_LLM"), console_token="retirement-test-token",
        host_task_registry={"schema_version": "sylph-tr.host-task-registry/1.0", "tasks": {}},
        benchmark_rag_manifest={}, trusted_public_rag_catalog=[],
        obligation_checker_token="isolated-test-checker", agent_token="isolated-test-agent",
        deepseek_api_key="DISABLED_NO_CALLS", task_queue_capacity=2,
    )
    attempts = []

    def external(name):
        def forbidden(*_args, **_kwargs):
            attempts.append(name)
            raise RuntimeError("external operation forbidden by retirement test")
        return forbidden

    # Suppress only external work: genuine runtime state and file writes remain
    # observable, so the former retry path fails before an actual job can run.
    monkeypatch.setattr(value._task_executor, "submit", lambda *_a, **_k: attempts.append("submit"))
    monkeypatch.setattr(value, "_call_generation_chat", external("model"))
    monkeypatch.setattr(value, "_tamarin_readiness", external("tamarin"))
    for name in ("run_semantic_v3_workflow", "get_semantic_protocol_sketch", "list_semantic_protocol_sketches"):
        if hasattr(api, name):
            monkeypatch.setattr(api, name, external(name))
    value._retirement_test_attempts = attempts
    try:
        yield value
    finally:
        value.close()


def saved_v3(runtime, *, state="succeeded"):
    job = api.CanonicalWorkflowJob("semantic_v3", api.SemanticV3WorkflowPayload(
        workflow_id="b" * 24, state=state, created_at="2026-09-08T00:00:00Z",
        updated_at="2026-09-08T00:00:00Z", pilot_id="public-test/v3",
        natural_language="Historical public test only", provider="codex_app_cli",
        model="gpt-5.6-sol", reasoning_effort="low", model_timeout_seconds=30,
        rule_seal_timeout_seconds=10, static_timeout_seconds=10, proof_timeout_seconds=10,
        blind_benchmark=False, excluded_family_ids=[], result={"accepted": True,
            "semantic_fidelity_passed": True, "executability_proved": True,
            "security_goal_proved": True, "compiled": {"model_spthy": "historical-text-only"}},
    ))
    runtime._workflow_jobs[job.workflow_id] = job
    runtime._update_workflow_job(job.workflow_id)
    return job


def snapshot(runtime, job):
    path = runtime.artifacts_root / "generation-workflows" / job.workflow_id / "workflow.json"
    return deepcopy(job.result), path.read_bytes(), sorted(runtime._workflow_jobs), deepcopy(runtime._model_call_ledgers)


@pytest.mark.parametrize("operation", ["create", "retry", "resume", "canonical_resume", "executor", "canonical_executor", "generic_executor"])
def test_retired_execution_boundaries_reject_without_side_effects(runtime, operation):
    job = saved_v3(runtime)
    before = snapshot(runtime, job)
    calls = {
        "create": lambda: runtime.start_semantic_v3_workflow({"pilot_id": "public-test/v3"}),
        "retry": lambda: runtime.retry_generation_workflow(job.workflow_id),
        "resume": lambda: runtime.resume_semantic_v3_workflow(job.workflow_id, {"proof_timeout_seconds": 20}),
        "canonical_resume": lambda: runtime.resume_semantic_action_workflow(job.workflow_id, {}),
        "executor": lambda: runtime._execute_semantic_v3_workflow(job.workflow_id, threading.Event()),
        "canonical_executor": lambda: runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event()),
        "generic_executor": lambda: runtime._execute_generation_workflow(job.workflow_id, threading.Event()),
    }
    with pytest.raises(ValueError) as error:
        calls[operation]()
    assert getattr(error.value, "code", None) == "legacy_v3_retired"
    assert snapshot(runtime, job) == before
    assert runtime._retirement_test_attempts == []


@pytest.fixture
def http_runtime(runtime):
    host = api.BenchmarkApiServer(("127.0.0.1", 0), runtime)
    worker = threading.Thread(target=host.serve_forever, daemon=True)
    worker.start()

    def request(path, *, payload=None, authenticated=True):
        headers = {"Content-Type": "application/json", "X-Sylph-TR-Client": "benchmark-console"}
        if authenticated:
            headers["Authorization"] = "Bearer retirement-test-token"
        req = Request(f"http://127.0.0.1:{host.server_port}{path}", headers=headers,
                      data=json.dumps(payload).encode() if payload is not None else None)
        try:
            response = urlopen(req, timeout=5)
        except HTTPError as error:
            response = error
        with response:
            return response.status, json.load(response)

    try:
        yield runtime, request
    finally:
        host.shutdown()
        worker.join(timeout=5)
        host.server_close()


@pytest.mark.parametrize("operation", ["create", "retry", "resume"])
def test_http_v3_execution_returns_retirement_code_and_does_not_queue(http_runtime, operation):
    runtime, request = http_runtime
    job = saved_v3(runtime)
    before = snapshot(runtime, job)
    path = "/api/generation-workflows" if operation == "create" else f"/api/generation-workflows/{job.workflow_id}/{operation}"
    payload = {"workflow_kind": "semantic_v3"} if operation == "create" else {}
    status, body = request(path, payload=payload)
    assert status == 410
    assert body["error"] == "legacy_v3_retired"
    assert snapshot(runtime, job) == before
    assert runtime._retirement_test_attempts == []


def test_catalog_keeps_unavailable_contract_without_reading_old_catalog(http_runtime):
    runtime, request = http_runtime
    status, body = request("/api/semantic-sketches-v3")
    assert status == 503
    assert body["error"] == "legacy_catalog_requires_hidden_oracle"
    assert body["sketches"] == [] and body["count"] == 0
    assert runtime._retirement_test_attempts == []


def test_retirement_does_not_bypass_http_authentication(http_runtime):
    runtime, request = http_runtime
    status, body = request("/api/generation-workflows", payload={"workflow_kind": "semantic_v3"}, authenticated=False)
    assert status == 401 and body["error"] == "authentication_required"
    assert runtime._retirement_test_attempts == []


def test_legacy_detail_remains_read_only_and_unverified(http_runtime):
    runtime, request = http_runtime
    job = saved_v3(runtime)
    before = snapshot(runtime, job)
    status, body = request(f"/api/generation-workflows/{job.workflow_id}")
    assert status == 200
    assert body["execution_state"] == "succeeded"
    assert body["accepted"] is False and body["unified_verdict"]["status"] == "needs_revalidation"
    assert body["compiled"]["model_spthy"] == "historical-text-only"
    assert snapshot(runtime, job) == before
    assert runtime._retirement_test_attempts == []


def test_current_semantic_action_http_create_and_retry_still_admit(http_runtime, monkeypatch):
    from unit.test_semantic_action_plan import base_environment
    runtime, request = http_runtime
    monkeypatch.setattr(runtime, "_require_capability", lambda _name: None)
    monkeypatch.setattr(runtime, "_codex_app_readiness", lambda: {"ready": True})
    status, body = request("/api/generation-workflows", payload={
        "workflow_kind": "semantic_action", "natural_language": "Authenticate Alice to Bob.",
        "requirement_environment": current_import_fixture(base_environment(), "Authenticate Alice to Bob."), "text_rag_enabled": False,
        "executable_operator_mode": False,
    })
    assert status == 202 and body["workflow_kind"] == "semantic_action"
    original_id = body["workflow_id"]
    runtime._update_workflow_job(original_id, state="failed")
    status, retried = request(f"/api/generation-workflows/{original_id}/retry", payload={})
    assert status == 202 and retried["workflow_kind"] == "semantic_action"
    assert retried["retry_of"] == original_id and retried["workflow_id"] != original_id
    assert retried["accepted"] is False
    assert runtime._retirement_test_attempts == ["submit", "submit"]


def test_health_does_not_advertise_retired_execution_even_with_historical_success(runtime, monkeypatch):
    saved_v3(runtime)
    def forbidden_legacy_verdict(_self):
        raise AssertionError("retired readiness must not evaluate historical success evidence")
    monkeypatch.setattr(api.SemanticV3WorkflowPayload, "public_dict", forbidden_legacy_verdict)
    # Only hardware/catalog readiness probes are external; policy composition is real.
    for name in ("_tamarin_readiness", "_rag_readiness", "_codex_app_readiness"):
        monkeypatch.setattr(runtime, name, lambda: {"ready": False, "ok": False})
    _, body = runtime.health()
    capability = body["capabilities"]["status_matrix"]["canonical_semantic_v3_workflow"]
    assert capability["supported"] is False
    assert capability["dependency_ready"] is False
    assert capability["functionally_verified"] is False
    assert capability["blockers"] == ["legacy_v3_retired"]
    assert runtime._retirement_test_attempts == []


def test_restart_preserves_historical_bytes_and_never_schedules_v3(runtime):
    job = saved_v3(runtime, state="running")
    path = runtime.artifacts_root / "generation-workflows" / job.workflow_id / "workflow.json"
    old_bytes = path.read_bytes()
    runtime._restore_runtime_state()
    restored = runtime.get_generation_workflow(job.workflow_id)
    public = restored.public_dict()
    assert public["state"] == "interrupted"
    assert public["accepted"] is False
    assert "retired" in public["error"]
    assert path.read_bytes() == old_bytes
    assert runtime._retirement_test_attempts == []


def test_current_paused_http_resume_keeps_candidate_contract_and_budget(http_runtime, monkeypatch):
    from unit.test_semantic_action_plan import base_environment, base_plan
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, validate_requirement_environment

    runtime, request = http_runtime
    environment, plan = validate_requirement_environment(current_import_fixture(base_environment(), "Authenticate Alice to Bob.")).normalized, base_plan()
    properties = compile_semantic_action_plan(plan, environment)["compiled_protocol"]["property_ast"]
    source = "Authenticate Alice to Bob."
    runtime._contract_store.registry["tasks"]["public-resume-test"] = {
        "natural_language": source, "requirement_environment": environment,
        "threat_model": {"network": "public test adversary"}, "property_ast": properties,
        "review_scope": ["resume admission only; no proof or fidelity claim"],
        "interpretation_status": "needs_review", "benchmark_mode": False,
    }
    monkeypatch.setattr(runtime, "_require_capability", lambda _name: None)
    monkeypatch.setattr(runtime, "_codex_app_readiness", lambda: {"ready": True})
    status, created = request("/api/generation-workflows", payload={
        "workflow_kind": "semantic_action", "host_task_id": "public-resume-test",
        "natural_language": source, "protocol_id": environment["protocol_id"],
        "text_rag_enabled": False, "executable_operator_mode": False,
        "proof_timeout_seconds": 60,
    })
    assert status == 202, created
    workflow_id = created["workflow_id"]
    prior_contract = runtime._contract_store.load(workflow_id)
    candidate = {"run_id": "same-candidate", "semantic_action_plan": plan}
    runtime._update_workflow_job(workflow_id, state="paused", result=candidate)
    validated_queue_ids = []
    # The authenticated queue read is the external proof dependency. No worker
    # executes, so this tests routing/admission and identity, not proof validity.
    queue = SimpleNamespace(_read=lambda run_id: validated_queue_ids.append(run_id))
    monkeypatch.setattr(runtime, "_queue_for_job", lambda _job: queue)
    status, resumed = request(f"/api/generation-workflows/{workflow_id}/resume", payload={})
    assert status == 202 and resumed["workflow_id"] == workflow_id
    assert resumed["workflow_kind"] == "semantic_action" and resumed["state"] == "running"
    assert resumed["options"]["proof_timeout_seconds"] == 60
    assert resumed["accepted"] is False
    assert runtime.get_generation_workflow(workflow_id).result["run_id"] == "same-candidate"
    assert runtime.get_generation_workflow(workflow_id).result["semantic_action_plan"] == plan
    assert runtime._contract_store.load(workflow_id) == prior_contract
    assert validated_queue_ids == ["same-candidate"]
    assert runtime._retirement_test_attempts == ["submit", "submit"]
