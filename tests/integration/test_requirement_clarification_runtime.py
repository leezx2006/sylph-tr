"""Use real HTTP/runtime persistence; do not run LLM or proof jobs."""
from copy import deepcopy
import json
import threading
from unittest.mock import patch
from urllib.request import Request, urlopen
from urllib.error import HTTPError
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from sylph_tr.benchmark.server import BenchmarkApiServer
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_requirement_clarification import draft_input, answer, SOURCE
from unit.test_semantic_action_plan import base_environment, base_plan
from current_requirements import current_import_fixture


@pytest.fixture(autouse=True)
def isolate_host_configuration(monkeypatch):
    monkeypatch.setattr("sylph_tr.benchmark.server._load_env_file", lambda _path: None)
    for key in ("SYLPH_TR_ENV_FILE", "SYLPH_TR_PUBLIC_RAG_CATALOG", "SYLPH_TR_PUBLIC_RAG_MANIFEST", "SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE"):
        monkeypatch.setenv(key, "")


@pytest.mark.parametrize("relative", [
    "generation/requirement_clarification.py", "benchmark/runtime_clarification.py",
    "requirements/structured_requirement_review.py",
    "requirements/requirement_review_correction.py",
    "compiler/semantic_evidence.py",
    "requirements/source_semantics.py",
    "requirements/atomic_behavior.py", "requirements/value_initialization.py", "compiler/symbols.py",
])
def test_clarification_implementation_is_bound_to_source_identities(relative, monkeypatch):
    from sylph_tr.benchmark import server as api
    from sylph_tr.source_layout import source_path
    target = source_path("sylph_tr." + relative.removesuffix(".py").replace("/", "."))
    original_hash, original_read = api._sha256_file, Path.read_bytes
    before_runtime = api._generation_runtime_code_sha256()
    before_verification = api._verification_semantics_sha256()
    monkeypatch.setattr(api, "_sha256_file", lambda path:
        "b" * 64 if Path(path).resolve() == target else original_hash(path))
    monkeypatch.setattr(Path, "read_bytes", lambda path:
        original_read(path) + (b"\n# simulated change\n" if path.resolve() == target else b""))
    assert api._generation_runtime_code_sha256() != before_runtime
    assert api._verification_semantics_sha256() != before_verification


def prepare(runtime):
    method = getattr(runtime, "prepare_requirement_clarification", None)
    assert callable(method), "runtime must expose the non-generating clarification preflight"
    return method(draft_input())


def resolve(runtime, draft):
    return runtime.resolve_requirement_clarification(draft["clarification_id"], answer(draft))


def queue(runtime, result, **extra):
    with patch.object(runtime, "_require_capability"), patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(runtime._task_executor, "submit"):
        return runtime.start_semantic_action_workflow({**result["generation_input"],
            "clarification_id": result["clarification_id"], "requirement_environment": current_import_fixture(base_environment(), result["generation_input"]["natural_language"]),
            "text_rag_enabled": False, "executable_operator_mode": False, **extra})


def test_pending_clarification_cannot_start_model_or_search(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        draft = prepare(runtime)
        with pytest.raises(ValueError, match="clarification"):
            runtime.start_semantic_action_workflow({"clarification_id": draft["clarification_id"], "natural_language": SOURCE})
        assert runtime.history_payload()["items"] == []
    finally:
        runtime.close()


def test_unresolved_document_is_rejected_even_without_using_the_tool(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(runtime._task_executor, "submit"):
            with pytest.raises(ValueError, match="clarification"):
                runtime.start_semantic_action_workflow({**draft_input(), "requirement_environment": base_environment()})
        assert runtime.history_payload()["items"] == []
    finally:
        runtime.close()


def test_confirmation_survives_restart_retry_and_reaches_provider_without_rag(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        draft = prepare(runtime)
        resolved = resolve(runtime, draft)
        job = queue(runtime, resolved)
        assert job.public_dict()["input"]["clarification_id"] == draft["clarification_id"]
        assert job.natural_language != SOURCE
        seen = []
        def provider(**kwargs):
            seen.append(kwargs)
            return base_plan()
        with patch.object(runtime, "_call_generation_chat", side_effect=provider), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline", return_value={"status": "semantic_fidelity_required", "accepted": False}
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        assert seen, job.error
        wire = json.loads(seen[0]["messages"][-1]["content"])
        assert wire["document_constraints"]["obligations"][-1]["expected"] == ["nonce", "alice", "bob"]
        assert "property_ast" not in json.dumps(wire["document_constraints"])
        assert not job.public_dict()["accepted"]
        runtime._update_workflow_job(job.workflow_id, state="rejected")
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    try:
        assert restored.get_requirement_clarification(draft["clarification_id"]) == resolved
        old = restored.get_generation_workflow(job.workflow_id)
        assert old.clarification_id == draft["clarification_id"]
        with patch.object(restored, "_require_capability"), patch.object(restored, "_codex_app_readiness", return_value={"ready": True}), patch.object(restored._task_executor, "submit"):
            retry = restored.retry_generation_workflow(job.workflow_id)
        assert retry.clarification_id == old.clarification_id
        assert retry.document_contract == old.document_contract
    finally:
        restored.close()


@pytest.mark.parametrize("change", ["source", "contract", "registered", "benchmark"])
def test_resolved_receipt_cannot_bind_a_different_request(tmp_path, change):
    runtime = _runtime(tmp_path)
    try:
        resolved = resolve(runtime, prepare(runtime))
        overrides = {"source": {"natural_language": SOURCE}, "contract": {"document_contract": draft_input()["document_contract"]},
                     "registered": {"host_task_id": "registered"}, "benchmark": {"benchmark_mode": True}}[change]
        with pytest.raises(ValueError, match="clarification|immutable"):
            queue(runtime, resolved, **overrides)
    finally:
        runtime.close()


def test_resolution_is_immutable_idempotent_and_detects_tampering(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        draft = prepare(runtime)
        resolved = resolve(runtime, draft)
        assert resolve(runtime, draft) == resolved
        with pytest.raises(ValueError, match="immutable"):
            runtime.resolve_requirement_clarification(draft["clarification_id"], answer(draft, "nonce"))
        path = runtime._contract_store.root / "clarifications" / draft["clarification_id"] / "resolution.json"
        raw = json.loads(path.read_text(encoding="utf-8"))
        raw["record"]["generation_input"]["natural_language"] = "weaker"
        path.write_text(json.dumps(raw), encoding="utf-8")
        with pytest.raises(ValueError, match="authentication"):
            queue(runtime, resolved)
    finally:
        runtime.close()


def test_http_preflight_requires_auth_and_confirmed_response(tmp_path):
    runtime = _runtime(tmp_path)
    runtime.security.console_token = "clarification-test-only"
    host = BenchmarkApiServer(("127.0.0.1", 0), runtime)
    thread = threading.Thread(target=host.serve_forever, daemon=True)
    thread.start()
    base = f"http://127.0.0.1:{host.server_port}"
    def request(path, body=None, *, authenticated=True):
        headers = {"Content-Type": "application/json", "X-Sylph-TR-Client": "benchmark-console"}
        if authenticated:
            headers["Authorization"] = "Bearer clarification-test-only"
        return urlopen(Request(base + path, data=json.dumps(body).encode() if body is not None else None, headers=headers), timeout=10)
    try:
        with pytest.raises(HTTPError) as caught:
            request("/api/requirement-clarifications", draft_input(), authenticated=False)
        assert caught.value.code == 401
        with request("/api/requirement-clarifications", draft_input()) as response:
            draft = json.load(response)
        assert draft["status"] == "needs_clarification"
        with request(f"/api/requirement-clarifications/{draft['clarification_id']}/resolve", answer(draft)) as response:
            result = json.load(response)
        with request(f"/api/requirement-clarifications/{draft['clarification_id']}") as response:
            assert json.load(response) == result
        assert result["accepted"] is False
        assert runtime.history_payload()["items"] == []
    finally:
        host.shutdown()
        host.server_close()
        thread.join(timeout=5)
        runtime.close()


def test_concurrent_confirmation_cannot_overwrite_a_different_answer(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        draft = prepare(runtime)
        barrier = threading.Barrier(2)
        def confirm(option):
            barrier.wait(timeout=5)
            try:
                return runtime.resolve_requirement_clarification(draft["clarification_id"], answer(draft, option))
            except ValueError as error:
                return str(error)
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(confirm, ["nonce", "bound"]))
        assert sum(isinstance(row, dict) for row in results) == 1
        assert "immutable" in next(row for row in results if isinstance(row, str))
        assert runtime.get_requirement_clarification(draft["clarification_id"]) == next(row for row in results if isinstance(row, dict))
    finally:
        runtime.close()


@pytest.mark.parametrize("provider", ["deepseek", "codex_app_cli"])
def test_full_provider_wire_retains_confirmed_contract_and_records_request_hash(tmp_path, provider):
    import io
    from pathlib import Path
    import subprocess
    from sylph_tr.hashing import canonical_sha256
    runtime = _runtime(tmp_path)
    requests = []
    try:
        resolved = resolve(runtime, prepare(runtime))
        job = queue(runtime, resolved, provider=provider)
        def http(request, **_kwargs):
            requests.append(json.loads(request.data))
            return io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps(base_plan())}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}).encode())
        def cli(command, **kwargs):
            requests.append(json.loads(kwargs["input"].split("\n", 1)[1]))
            Path(command[command.index("--output-last-message") + 1]).write_text(json.dumps({"result": base_plan()}), encoding="utf-8")
            return subprocess.CompletedProcess(command, 0, '{"type":"turn.completed","usage":{"input_tokens":0,"output_tokens":0}}\n', '')
        with patch("sylph_tr.benchmark.server.urlopen", side_effect=http), patch(
            "sylph_tr.benchmark.codex_cli_provider._run_cancellable_cli", side_effect=cli
        ), patch("sylph_tr.benchmark.server.run_semantic_action_pipeline", return_value={"status": "semantic_fidelity_required", "accepted": False}):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        assert len(requests) == 1, (job.error, job.result)
        wire = json.loads(requests[0]["messages"][-1]["content"])
        assert wire["document_constraints"]["obligations"][-1]["expected"] == ["nonce", "alice", "bob"]
        assert wire["natural_language_requirement"] == resolved["generation_input"]["natural_language"]
        assert wire["atomic_guidance"]["operators"] == []
        record = runtime._model_ledger_snapshot(job.workflow_id)["model_call_records"][0]
        # Each existing adapter binds its actual wire representation.
        digest_field = "prompt_sha256" if provider == "codex_app_cli" else "request_sha256"
        assert record[digest_field] == canonical_sha256(requests[0])
        assert not job.public_dict()["accepted"]
        (tmp_path / f"provider-{provider}-fixture.json").write_text(json.dumps({"fixture_only": True,
            "real_llm_calls": 0, "requests": requests, "record": record}, ensure_ascii=False, indent=2), encoding="utf-8")
    finally:
        runtime.close()


def test_actual_frontend_proxy_to_http_confirmation_and_canonical_submission(tmp_path):
    """Real proxy auth + HTTP + host storage; scheduling is deliberately inert."""
    from pathlib import Path
    import os
    import shutil
    import subprocess
    node = shutil.which("node")
    if not node:
        pytest.skip("Node is required for the actual frontend proxy integration test")
    runtime = _runtime(tmp_path)
    runtime.security.console_token = "proxy-backend-test-only"
    host = BenchmarkApiServer(("127.0.0.1", 0), runtime)
    worker = threading.Thread(target=host.serve_forever, daemon=True)
    worker.start()
    root = Path(__file__).resolve().parents[2]
    script = r'''
      import assert from 'node:assert/strict';
      const {POST, GET} = await import(process.env.CLARIFICATION_PROXY_URI);
      const input = JSON.parse(process.env.CLARIFICATION_INPUT);
      const environment = JSON.parse(process.env.CLARIFICATION_ENVIRONMENT);
      async function call(parts, body, local=true) {
        const origin=local?'http://127.0.0.1:3000':'https://untrusted.invalid';
        const url=origin+'/api/sylph/'+parts.join('/');
        const request=new Request(url,{method:body===undefined?'GET':'POST',headers:{
          Origin:origin,'Content-Type':'application/json'
        },...(body===undefined?{}:{body:JSON.stringify(body)})});
        const response=await (body===undefined?GET:POST)(request,{params:Promise.resolve({path:parts})});
        return {status:response.status,body:await response.json()};
      }
      // Current local mode has no browser login. Remote entry and unauthenticated
      // direct backend access remain forbidden; neither boundary is mocked.
      assert.equal((await call(['api','requirement-clarifications'],input,false)).status,403);
      const direct=await fetch(process.env.SYLPH_TR_BACKEND_URL+'/api/requirement-clarifications',{
        method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(input)});
      assert.equal(direct.status,401);
      const draftResponse=await call(['api','requirement-clarifications'],input);
      assert.equal(draftResponse.status,200);
      const draft=draftResponse.body;
      const pending=await call(['api','generation-workflows'],{workflow_kind:'semantic_action',clarification_id:draft.clarification_id});
      assert.equal(pending.status,400);
      const resolvedResponse=await call(['api','requirement-clarifications',draft.clarification_id,'resolve'],{
        draft_sha256:draft.draft_sha256,confirmed:true,answers:[{question_id:'coverage',option_id:'bound'}]});
      assert.equal(resolvedResponse.status,200);
      const resolved=resolvedResponse.body;
      assert.equal(resolved.accepted,false);
      const submitted=await call(['api','generation-workflows'],{workflow_kind:'semantic_action',
        clarification_id:resolved.clarification_id,requirement_environment:environment,
        executable_operator_mode:false,text_rag_enabled:false});
      assert.equal(submitted.status,202);
      assert.equal(submitted.body.accepted,false);
      assert.equal(submitted.body.input.clarification_id,resolved.clarification_id);
      const read=await call(['api','generation-workflows',submitted.body.workflow_id]);
      assert.equal(read.status,200);
      assert.equal(read.body.input.natural_language,resolved.generation_input.natural_language);
      process.stdout.write(JSON.stringify({scope:'real_proxy_http_inert_scheduling',real_llm_calls:0,real_tamarin_calls:0,
        draft,resolved,submitted:submitted.body}));
    '''
    try:
        from sylph_tr.requirements.requirement_clarification import prepare_clarification, resolve_clarification
        expected_draft = prepare_clarification(draft_input())
        expected_resolution = resolve_clarification(expected_draft, answer(expected_draft))
        env = {**os.environ, "SYLPH_TR_BACKEND_URL": f"http://127.0.0.1:{host.server_port}", "SYLPH_TR_PROXY_AUTH_MODE": "local",
            "SYLPH_TR_CONSOLE_TOKEN": "proxy-backend-test-only", "SYLPH_TR_LOCAL_SESSION_TOKEN": "proxy-session-test-only",
            "CLARIFICATION_PROXY_URI": (root / "apps/benchmark-web/app/api/sylph/[...path]/route.ts").as_uri(),
            "CLARIFICATION_INPUT": json.dumps(draft_input()), "CLARIFICATION_ENVIRONMENT": json.dumps(
                current_import_fixture(base_environment(), expected_resolution['generation_input']['natural_language']))}
        with patch.object(runtime, "_require_capability"), patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(runtime._task_executor, "submit"):
            process = subprocess.run([node, "--experimental-strip-types", "--input-type=module", "-e", script],
                env=env, capture_output=True, text=True, encoding="utf-8", timeout=30)
        assert process.returncode == 0, process.stderr
        result = json.loads(process.stdout)
        assert result["submitted"]["state"] == "queued"
        assert result["submitted"]["accepted"] is False
        (tmp_path / "actual-proxy-http.json").write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    finally:
        host.shutdown()
        host.server_close()
        worker.join(timeout=5)
        runtime.close()
