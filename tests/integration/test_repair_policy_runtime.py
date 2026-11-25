"""Canonical runtime integration with inert LLM/prover transports, real storage."""
from copy import deepcopy
import json
from pathlib import Path
import threading
from unittest.mock import patch

import pytest

from integration.test_semantic_action_server_adapter import _runtime
from unit.test_semantic_action_plan import base_environment, base_plan
from sylph_tr.generation.semantic_action_plan import SEMANTIC_ACTION_PLAN_PATCH_VERSION
from current_requirements import current_import_fixture


@pytest.fixture(autouse=True)
def isolate(monkeypatch):
    monkeypatch.setattr("sylph_tr.benchmark.server._load_env_file", lambda _: None)
    for name in ("SYLPH_TR_ENV_FILE", "SYLPH_TR_PUBLIC_RAG_CATALOG", "SYLPH_TR_PUBLIC_RAG_MANIFEST",
                 "SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE", "SYLPH_TR_HOST_TASK_REGISTRY", "SYLPH_TR_BENCHMARK_RAG_MANIFEST"):
        monkeypatch.setenv(name, "")


def submit(runtime, mode="linucb", **extra):
    with patch.object(runtime, "_require_capability"), patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(runtime._task_executor, "submit"):
        return runtime.start_semantic_action_workflow({"natural_language": "Authenticate Alice to Bob.",
            "requirement_environment": current_import_fixture(base_environment(), "Authenticate Alice to Bob."), "provider": "codex_app_cli", "text_rag_enabled": False,
            "repair_policy": {"mode": mode, "alpha": 0, "epsilon": 0}, **extra})


def invalid_verification_plan():
    plan = base_plan()
    plan['steps'][2]['operations'][3]['key_ref'] = 'alice_sk'
    return plan


def run_noop(runtime, job):
    patch_value = {"schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION,
        "protocol_id": "SignedChallenge", "step_id": "BobAccept",
        "operations": base_plan()["steps"][2]["operations"]}
    requests = []
    # A malformed first patch is a format failure, not a repeated semantic edit.
    # Its explicit feedback legitimately allows the second bounded attempt;
    # an identical no-op candidate must still stop under the stagnation guard.
    invalid_patch = {**deepcopy(patch_value), 'role': 'Bob'}
    outputs = [invalid_verification_plan(), invalid_patch, deepcopy(patch_value)]
    def chat(**kwargs):
        requests.append(kwargs)
        return outputs.pop(0)
    failure = {"status": "semantic_action_rejected", "accepted": False,
        "diagnostic": {"code": "type.verification_key", "path": "steps[2].operations[3]", "message": "fixture verification key failure"}}
    with patch.object(runtime, "_call_generation_chat", side_effect=chat), patch(
        "sylph_tr.benchmark.server.run_semantic_action_pipeline", return_value=failure):
        runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    return runtime.get_generation_workflow(job.workflow_id), requests


@pytest.mark.parametrize("mode", ["linucb", "shadow", "random", "rule"])
def test_policy_is_executed_by_real_local_repair_branch_and_never_awards_success(tmp_path, mode):
    runtime = _runtime(tmp_path)
    try:
        job = submit(runtime, mode)
        result, requests = run_noop(runtime, job)
        assert result.state == "rejected", result.error
        policy = result.public_dict().get("repair_policy")
        assert policy, "real repair branch must persist policy decisions"
        assert len(policy["decisions"]) == 2
        assert policy["update_count"] == 2
        assert all(d["executed"] == "local" for d in policy["decisions"])
        assert [d["feedback"]["label"] for d in policy["decisions"]] == ['regression', 'no_progress']
        assert policy['decisions'][0]['feedback']['evidence']['outcome'] == 'patch_rejected'
        assert all(d['feedback']['reward'] <= 0 for d in policy['decisions'])
        assert len(requests) == 3  # existing initial + two repair limit, not extra calls
        assert result.public_dict()["accepted"] is False
        assert result.public_dict()["semantic_fidelity_passed"] is False
    finally:
        runtime.close()


def test_off_keeps_existing_repair_behavior_without_policy_storage(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        job = submit(runtime, "off")
        result, requests = run_noop(runtime, job)
        assert result.state == "rejected"
        assert len(requests) == 3
        assert not (runtime.artifacts_root / "repair-policies").exists()
    finally:
        runtime.close()


@pytest.mark.parametrize("extra", [{"benchmark_mode": True}, {"task_mode": "model_existing"},
    {"fixed_semantic_action_plan": {"steps": []}}, {"repair_policy": {"mode": "invented"}}])
def test_policy_rejects_unsupported_modes_before_any_capability_or_model_work(tmp_path, extra):
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability", side_effect=AssertionError("too late")):
            with pytest.raises(ValueError, match="repair_policy"):
                runtime.start_semantic_action_workflow({"natural_language": "public fixture",
                    "repair_policy": {"mode": "linucb"}, **extra})
    finally:
        runtime.close()


def test_strategy_changes_actual_retrieval_request_not_only_a_log(tmp_path):
    runtime = _runtime(tmp_path)
    runtime.trusted_public_rag_catalog = []  # explicit empty public corpus, no default loader
    try:
        observed = {}
        for mode in ("linucb", "rule"):
            job = submit(runtime, mode, text_rag_enabled=True)
            result, _ = run_noop(runtime, job)
            assert result.state == "rejected", result.error
            observed[mode] = [row["binding"]["rag_enabled"] for row in runtime._retrieval_search_audit[job.workflow_id]
                              if row["binding"]["phase"] == "repair"]
        # With alpha=epsilon=0, the first tied choice is local. Its no-op
        # incurs a cost, so the second choice prefers the untried retrieval arm.
        assert observed["linucb"] == [False, True]
        assert observed["rule"] == [True, True]
    finally:
        runtime.close()


def test_completed_repair_cannot_be_reexecuted_under_same_workflow_id(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        job = submit(runtime)
        finished, _ = run_noop(runtime, job)
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("must not call model again")):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        restored = runtime.get_generation_workflow(job.workflow_id)
        assert "repair_policy" in str(restored.error)
        assert "must not call model again" not in str(restored.error)
    finally:
        runtime.close()


def test_retry_and_restore_retain_config_but_get_distinct_decision_identity(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        job = submit(runtime)
        finished, _ = run_noop(runtime, job)
        with patch.object(runtime, "_require_capability"), patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(runtime._task_executor, "submit"):
            retry = runtime.retry_generation_workflow(job.workflow_id)
        assert retry.public_dict()["options"].get("repair_policy") == {"mode": "linucb", "alpha": 0., "epsilon": 0., "seed": 0}
        assert retry.workflow_id != job.workflow_id
        before = finished.public_dict()["repair_policy"]["identity"]
        runtime._update_workflow_job(retry.workflow_id, state="interrupted")
    finally:
        runtime.close()
    restarted = _runtime(tmp_path)
    try:
        retry = restarted.get_generation_workflow(retry.workflow_id)
        assert retry.public_dict()["options"]["repair_policy"]["mode"] == "linucb"
        result, _ = run_noop(restarted, retry)
        assert result.public_dict()["repair_policy"]["identity"] == before
        assert result.public_dict()["repair_policy"]["update_count"] == 4
    finally:
        restarted.close()


def test_existing_typed_rag_policy_can_be_bound_without_loading_a_catalog(tmp_path):
    from sylph_tr.benchmark.runtime_repair_policy import RepairPolicySession
    from sylph_tr.generation.benchmark_rag_isolation import TrustedRagPolicy
    runtime = _runtime(tmp_path)
    try:
        job = submit(runtime)
        policy = TrustedRagPolicy("ordinary", '{"policy_version":"public-test"}')
        runtime._rag_policies[job.workflow_id] = policy
        session = RepairPolicySession(runtime, job)
        assert session.store.identity["binding"]["rag"][-1] == policy.policy_sha256
    finally:
        runtime.close()


@pytest.mark.parametrize("status", ["tool_error", "evidence_binding_rejected", "timeout", "unknown"])
def test_result_status_cannot_award_positive_reward(tmp_path, status):
    from sylph_tr.benchmark.runtime_repair_policy import RepairPolicySession
    runtime = _runtime(tmp_path)
    try:
        job = submit(runtime)
        session = RepairPolicySession(runtime, job)
        session.begin(phase="local", attempt=0, plan=base_plan(), result={"status": "semantic_action_rejected"},
            environment=base_environment(), cancelled=False, local_allowed=True)
        session.finish(plan=base_plan(), result={"status": status, "accepted": True}, environment=base_environment())
        reward = session.summary()["decisions"][0]["feedback"]["reward"]
        assert reward is None or reward <= 0
    finally:
        runtime.close()


def test_self_reported_verified_with_empty_proofs_is_not_a_positive_reward(tmp_path):
    from sylph_tr.benchmark.runtime_repair_policy import RepairPolicySession
    runtime = _runtime(tmp_path)
    try:
        job = submit(runtime)
        session = RepairPolicySession(runtime, job)
        session.begin(phase="local", attempt=0, plan=base_plan(), result={"status": "proof_rejected"},
            environment=base_environment(), cancelled=False, local_allowed=True)
        session.finish(plan=base_plan(), result={"status": "verified", "accepted": True,
            "executability_proved": True, "security_goal_proved": True, "proofs": []}, environment=base_environment())
        assert session.summary()["decisions"][0]["feedback"]["reward"] <= 0
        assert job.public_dict()["accepted"] is False
    finally:
        runtime.close()


@pytest.mark.parametrize("report", [
    {"proofs": [{"status": "tool_error", "return_code": 1}]},
    {"proofs": [{"status": "timeout"}]},
    {"proofs": [{"status": "unknown"}]},
    {"static_check": {"status": "tool_error", "return_code": 1}},
    {"rule_seal_report": {"rules": [{"check": {"status": "timeout"}}]}},
])
def test_nested_incomplete_verifier_results_never_reward_stage_advance(tmp_path, report):
    from sylph_tr.benchmark.runtime_repair_policy import RepairPolicySession
    runtime = _runtime(tmp_path)
    try:
        job = submit(runtime)
        session = RepairPolicySession(runtime, job)
        session.begin(phase="local", attempt=0, plan=base_plan(), result={"status": "semantic_action_rejected"},
            environment=base_environment(), cancelled=False, local_allowed=True)
        session.finish(plan=base_plan(), result={"status": "proof_rejected", **report}, environment=base_environment())
        feedback = session.summary()["decisions"][0]["feedback"]
        assert feedback["reward"] is None or feedback["reward"] <= 0
    finally:
        runtime.close()


def test_provider_exception_closes_pending_decision_without_training(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        job = submit(runtime)
        with patch.object(runtime, "_call_generation_chat", side_effect=[invalid_verification_plan(), RuntimeError("fixture provider unavailable")]), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline", return_value={"status": "semantic_action_rejected",
                "diagnostic": {"code": "type.verification_key", "path": "steps[2].operations[3]"}, "accepted": False}):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        result = runtime.get_generation_workflow(job.workflow_id)
        assert result.state == "failed"
        assert result.public_dict()["repair_policy"]["update_count"] == 0
        assert result.public_dict()["repair_policy"]["decisions"][0]["feedback"]["label"] == "tool_error"
    finally:
        runtime.close()


def test_existing_global_repair_uses_bound_checkpoint_strategy(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        job = submit(runtime)
        changed = deepcopy(base_plan())
        changed["steps"] = [changed["steps"][0], changed["steps"][2], changed["steps"][1]]
        with patch.object(runtime, "_call_generation_chat", side_effect=[base_plan(), changed]), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline", side_effect=[
                {"status": "semantic_action_rejected", "accepted": False, "diagnostic": {
                    "code": "plan.cyclic_step_dependencies", "path": "steps", "message": "cycle"}},
                {"status": "semantic_fidelity_required", "accepted": False, "executability_proved": True,
                 "security_goal_proved": True, "proofs": []}]):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        result = runtime.get_generation_workflow(job.workflow_id)
        assert result.state == "awaiting_fidelity", result.error
        decision = result.public_dict()["repair_policy"]["decisions"][0]
        assert decision["executed"] == "checkpoint"
        assert decision["eligible"] == ["checkpoint"]
        assert decision["feedback"]["reward"] <= 0  # fixture is not proof evidence
    finally:
        runtime.close()


@pytest.mark.parametrize("field", ["schema_version", "natural_language_sha256", "semantic_action_plan"])
def test_checkpoint_revalidates_full_payload_before_reservation(tmp_path, field):
    from sylph_tr.benchmark.runtime_repair_policy import RepairPolicySession
    from sylph_tr.benchmark.server import _make_semantic_action_checkpoint, _validated_semantic_action_checkpoint
    runtime = _runtime(tmp_path)
    try:
        job = submit(runtime)
        job.semantic_action_checkpoint = _make_semantic_action_checkpoint(base_plan(), base_environment(), source_text=job.natural_language)
        job.semantic_action_checkpoint[field] = "tampered"
        session = RepairPolicySession(runtime, job, checkpoint_validator=_validated_semantic_action_checkpoint)
        with pytest.raises(ValueError, match="checkpoint"):
            session.begin(phase="global", attempt=0, plan=base_plan(), environment=base_environment(),
                result={"status": "semantic_action_rejected"}, cancelled=False, checkpoint_allowed=True)
        assert session.summary()["decisions"] == []
    finally:
        runtime.close()


def test_changed_config_cannot_hide_existing_workflow_decisions(tmp_path):
    from sylph_tr.benchmark.runtime_repair_policy import RepairPolicySession
    runtime = _runtime(tmp_path)
    try:
        job = submit(runtime)
        run_noop(runtime, job)
        job.repair_policy["alpha"] = 2.0
        with pytest.raises(ValueError, match="reentry"):
            RepairPolicySession(runtime, job)
    finally:
        runtime.close()


def test_search_budget_stop_closes_pending_without_training(tmp_path):
    from sylph_tr.generation.search_budget import SearchStopped
    runtime = _runtime(tmp_path)
    try:
        job = submit(runtime)
        with patch.object(runtime, "_call_generation_chat", side_effect=[invalid_verification_plan(), SearchStopped("budget_exhausted", "fixture")]), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline", return_value={"status": "semantic_action_rejected",
                "diagnostic": {"code": "type.verification_key", "path": "steps[2].operations[3]"}, "accepted": False}):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        result = runtime.get_generation_workflow(job.workflow_id)
        assert result.state == "budget_exhausted"
        policy = result.public_dict()["repair_policy"]
        assert policy["update_count"] == 0
        assert policy["decisions"][0]["feedback"]["label"] == "interrupted"
    finally:
        runtime.close()


@pytest.mark.parametrize("relative", ["generation/repair_policy.py", "benchmark/runtime_repair_policy.py"])
def test_policy_code_is_bound_to_canonical_source_identities(relative, monkeypatch):
    from sylph_tr.benchmark import server as api
    from sylph_tr.source_layout import source_path
    target = source_path("sylph_tr." + relative.removesuffix(".py").replace("/", "."))
    original_hash, original_read = api._sha256_file, Path.read_bytes
    before_runtime = api._generation_runtime_code_sha256()
    before_verification = api._verification_semantics_sha256()
    monkeypatch.setattr(api, "_sha256_file", lambda path: "b" * 64 if Path(path).resolve() == target else original_hash(path))
    monkeypatch.setattr(Path, "read_bytes", lambda path: original_read(path) + (b"\n# simulated change\n" if path.resolve() == target else b""))
    assert api._generation_runtime_code_sha256() != before_runtime
    assert api._verification_semantics_sha256() != before_verification


def test_authenticated_http_admission_execution_and_readback(tmp_path):
    from urllib.error import HTTPError
    from urllib.request import Request, urlopen
    from sylph_tr.benchmark.server import BenchmarkApiServer
    runtime = _runtime(tmp_path)
    runtime.security.console_token = "repair-policy-test-only"
    host = BenchmarkApiServer(("127.0.0.1", 0), runtime)
    thread = threading.Thread(target=host.serve_forever, daemon=True)
    thread.start()
    def request(path, body=None, authenticated=True):
        headers = {"Content-Type": "application/json", "X-Sylph-TR-Client": "benchmark-console"}
        if authenticated:
            headers["Authorization"] = "Bearer repair-policy-test-only"
        return urlopen(Request(f"http://127.0.0.1:{host.server_port}" + path,
            data=json.dumps(body).encode() if body is not None else None, headers=headers), timeout=10)
    body = {"workflow_kind": "semantic_action", "natural_language": "Authenticate Alice to Bob.",
        "requirement_environment": current_import_fixture(base_environment(), "Authenticate Alice to Bob."), "provider": "codex_app_cli", "text_rag_enabled": False,
        "repair_policy": {"mode": "shadow"}}
    try:
        with pytest.raises(HTTPError) as unauthenticated:
            request("/api/generation-workflows", body, authenticated=False)
        assert unauthenticated.value.code == 401
        with patch.object(runtime, "_require_capability"), patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(runtime._task_executor, "submit"):
            with request("/api/generation-workflows", body) as response:
                queued = json.load(response)
            with pytest.raises(HTTPError) as frozen:
                request("/api/generation-workflows", {**body, "benchmark_mode": True})
            assert frozen.value.code == 400
        job = runtime.get_generation_workflow(queued["workflow_id"])
        assert job.repair_policy["mode"] == "shadow"
        run_noop(runtime, job)
        with request("/api/generation-workflows/" + job.workflow_id) as response:
            result = json.load(response)
        assert result["repair_policy"]["update_count"] == 2
        assert result["options"]["repair_policy"]["mode"] == "shadow"
        assert result["accepted"] is False
    finally:
        host.shutdown()
        host.server_close()
        thread.join(timeout=5)
        runtime.close()


def test_production_learning_identity_includes_canonical_code_fingerprints(tmp_path):
    import sqlite3
    from sylph_tr.benchmark import server as api
    runtime = _runtime(tmp_path)
    try:
        run_noop(runtime, submit(runtime))
        paths = list((runtime.artifacts_root / "repair-policies").glob("*/policy.sqlite3"))
        assert len(paths) == 1
        with sqlite3.connect(paths[0]) as db:
            identity = json.loads(db.execute("SELECT value FROM meta WHERE key='identity'").fetchone()[0])
        assert identity["binding"]["canonical_sources"] == {
            "runtime": api._generation_runtime_code_sha256(), "verification": api._verification_semantics_sha256()}
    finally:
        runtime.close()
