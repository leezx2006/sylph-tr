"""Service-boundary adversarial checks, never real proof-success substitutes.

Real Runtime, persistence, strict authority, contracts and RAG policy are used.
Only capability probing and task scheduling are suppressed: these tests inspect
admission/read paths, not worker execution. No LLM or Tamarin process is started.
"""
from copy import deepcopy
import importlib.util
import json
import os
from pathlib import Path
import sys

import pytest


def _forbid_hidden_reads(event, arguments):
    if event == "open" and arguments and isinstance(arguments[0], (str, bytes, os.PathLike)):
        if os.fsdecode(arguments[0]).replace("\\", "/").rsplit("/", 1)[-1].lower() == "blind-oracle.json":
            raise AssertionError("service boundary tests may not read or hash blind-oracle.json")


sys.addaudithook(_forbid_hidden_reads)

from sylph_tr.benchmark.server import BenchmarkApiRuntime
from sylph_tr.hashing import canonical_sha256
from unit.test_benchmark_rag_isolation import host_manifest, unit


def fixed_fixture():
    path = Path(__file__).resolve().parents[2] / "tools/evaluation/verify_canonical_trust_tamarin.py"
    spec = importlib.util.spec_from_file_location("canonical_server_fixture", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    payloads, registry = module.prepare_fixtures(60)
    return payloads["positive"], registry


@pytest.fixture
def runtime_factory(tmp_path, monkeypatch):
    root = Path(__file__).resolve().parents[2]
    runtimes = []
    # Do not borrow a user's trust key or hidden catalog configuration.
    for key in ("SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE", "SYLPH_TR_PUBLIC_RAG_CATALOG", "SYLPH_TR_ENV_FILE"):
        monkeypatch.setenv(key, "")

    def factory(*, benchmark=False, catalog=None, artifacts=None, explicit_catalog=False, rag=False):
        payload, registry = fixed_fixture()
        if rag:
            # A source-registered existing-protocol action-generation task may
            # consult advisory knowledge. A frozen supplied model must never
            # enable RAG, so it is not a valid fixture for these retrieval tests.
            payload.pop('fixed_semantic_action_plan')
            payload['text_rag_enabled'] = True
            payload['provider'] = 'deepseek'  # Configured test double; scheduling is suppressed below.
            registry['tasks']['positive'].update(task_mode=payload['task_mode'],
                document_contract=deepcopy(payload['document_contract']))
        payload["benchmark_mode"] = benchmark
        registry["tasks"]["positive"]["benchmark_mode"] = benchmark
        safe, excluded = unit(), unit("target-alias-case", "target-alias")
        rows = [safe, excluded] if catalog is None else catalog
        manifest = host_manifest(*rows)
        manifest["tasks"]["positive"] = manifest["tasks"].pop("blind-task")
        if not explicit_catalog:
            catalog_path = tmp_path / "public-test-catalog.json"
            catalog_path.write_text(json.dumps(rows), encoding="utf-8")
            monkeypatch.setenv("SYLPH_TR_PUBLIC_RAG_CATALOG", str(catalog_path))
        instance = BenchmarkApiRuntime(repository_root=root,
            cases_path=root / "benchmarks/sylph_tr_legacy/cases/smoke_executable",
            artifacts_root=artifacts or tmp_path / f"runtime-{len(runtimes)}", tamarin=sys.executable,
            deepseek_api_key="DISABLED_TEST_NO_LLM", codex_cli_path=str(tmp_path / "DISABLED_LLM.exe"),
            executable_operator_mode_default=False, host_task_registry=registry,
            benchmark_rag_manifest=manifest, **({"trusted_public_rag_catalog": rows} if explicit_catalog else {}))
        runtimes.append(instance)
        monkeypatch.setattr(instance, "_require_capability", lambda _capability: None)
        monkeypatch.setattr(instance._task_executor, "submit", lambda *_args, **_kwargs: None)
        return instance, payload

    yield factory
    for runtime in runtimes:
        runtime.close()


@pytest.mark.parametrize("key", ["frozen_security_contract", "host_task_registry", "trusted_fidelity_evaluators",
    "reviewer_public_key", "trust_store", "benchmark_rag_manifest", "strict_acceptance"])
def test_request_cannot_supply_host_contract_or_review_authority(runtime_factory, key):
    runtime, payload = runtime_factory()
    payload[key] = {"attacker": "self-approved"}
    with pytest.raises(ValueError, match="host authority"):
        runtime.start_semantic_action_workflow(payload)
    assert runtime.history_payload()["items"] == []


def test_pausing_crash_is_recoverable():
    assert BenchmarkApiRuntime._restored_state("pausing") == "interrupted"


def test_review_compare_and_swap_does_not_overwrite_newer_result(runtime_factory):
    runtime, payload = runtime_factory()
    job = runtime.start_semantic_action_workflow(payload)
    before = deepcopy(job.result)
    snapshot = runtime._workflow_job_dir(job.workflow_id) / "workflow.json"
    raw = snapshot.read_bytes()
    with pytest.raises(ValueError, match="changed before evidence commit"):
        runtime._update_workflow_job(job.workflow_id, result={"accepted": True}, _expected_result_sha256="0" * 64)
    assert job.result == before
    assert snapshot.read_bytes() == raw


def test_immediate_resume_worker_cannot_be_overwritten_as_running(runtime_factory, monkeypatch):
    import threading
    from types import SimpleNamespace
    runtime, request = runtime_factory()
    job = runtime.start_semantic_action_workflow(request)
    runtime._update_workflow_job(job.workflow_id, state="paused", result={
        "run_id": "saved-proof", "semantic_action_plan": request["fixed_semantic_action_plan"]})
    monkeypatch.setattr(runtime, "_queue_for_job", lambda _job: SimpleNamespace(_read=lambda _run: {}))
    monkeypatch.setattr(runtime, "_run_bound_semantic_pipeline", lambda *_args, **_kwargs: {
        "status": "semantic_fidelity_required", "accepted": False})
    monkeypatch.setattr(runtime._task_executor, "submit", lambda _key, work: work(threading.Event()))
    runtime.resume_semantic_action_workflow(job.workflow_id, {})
    assert job.state == "awaiting_fidelity"


def test_source_identity_includes_nonserver_dependencies(monkeypatch):
    from sylph_tr.benchmark import server
    recorded = deepcopy(server._LOADED_SOURCE_FILES)
    recorded["verification/nonexistent-loaded-module.py"] = "0" * 64
    monkeypatch.setattr(server, "_LOADED_SOURCE_FILES", recorded)
    result = server._server_source_identity(Path(__file__).resolve().parents[2])
    assert result["matches_repository"] is False
    assert "verification/nonexistent-loaded-module.py" in result["changed_source_files"]


@pytest.mark.parametrize("field,value", [("host_task_id", None), ("host_task_id", "unregistered"),
    ("excluded_family_ids", [None]), ("excluded_family_ids", "target-family"), ("excluded_family_ids", [" "])])
def test_benchmark_admission_rejects_missing_task_or_invalid_exclusion_values(runtime_factory, field, value):
    runtime, payload = runtime_factory(benchmark=True)
    payload["excluded_family_ids"] = ["pretend-target"]
    if value is None:
        payload.pop(field)
    else:
        payload[field] = value
    with pytest.raises(ValueError):
        runtime.start_semantic_action_workflow(payload)
    assert runtime.history_payload()["items"] == []


@pytest.mark.parametrize("client_excluded", [[], ["irrelevant-family"], ["target-alias"]])
def test_benchmark_policy_is_derived_even_when_client_omits_real_target(runtime_factory, client_excluded):
    runtime, payload = runtime_factory(benchmark=True)
    payload["excluded_family_ids"] = client_excluded
    job = runtime.start_semantic_action_workflow(payload)
    policy = runtime._rag_policy(job)
    assert {"target-family", "target-alias", "target-variant"} <= set(policy.excluded_family_ids)
    frozen = runtime._contract_store.load(job.workflow_id)
    assert frozen["task_id"] == "positive"
    assert frozen["property_ast"]["properties"][1]["id"] == "InjectiveAgreement"
    assert job.public_dict()["accepted"] is False


@pytest.mark.parametrize("label,phase", [("design_initial", "initial"), ("action_initial", "initial"),
                                        ("requirement_retry", "retry"), ("local_repair", "repair")])
def test_service_rag_wrapper_revalidates_each_generation_phase(runtime_factory, label, phase):
    runtime, payload = runtime_factory(benchmark=True, rag=True)
    payload["excluded_family_ids"] = ["irrelevant-family"]
    job = runtime.start_semantic_action_workflow(payload)
    packet = runtime._build_workflow_retrieval(job, phase=phase,
        natural_language="Signature authentication " + label,
        requirement_environment=job.requirement_environment, excluded_family_ids=["irrelevant-family"], atomic_only=False)
    assert packet["retrieved_pilot_ids"] == ["public-safe"]
    assert "target-alias-case" in packet["isolation_audit"]["blocked_document_ids"]
    assert packet["retrieved_target_family"] is False
    assert runtime._retrieval_packets[job.workflow_id] == [packet]
    assert runtime._validate_workflow_rag(job, {"retrieval_audit_packets": [packet]})["passed"] is True


@pytest.mark.parametrize("phase", ["initial", "cache", "retry", "repair", "context"])
def test_service_does_not_allow_previous_context_to_smuggle_a_reference(runtime_factory, phase):
    runtime, payload = runtime_factory(benchmark=True)
    job = runtime.start_semantic_action_workflow(payload)
    packet = runtime._build_workflow_retrieval(job, phase="initial", natural_language="Signature",
        excluded_family_ids=[], atomic_only=False)
    injected = deepcopy(packet)
    injected["retrieved_units"] = [unit("target-alias-case", "target-alias")]
    injected["retrieval_sha256"] = canonical_sha256({k: v for k, v in injected.items() if k != "retrieval_sha256"})
    runtime._retrieval_packets[job.workflow_id] = [injected]
    before = deepcopy(runtime._retrieval_packets[job.workflow_id])
    with pytest.raises(ValueError):
        runtime._build_workflow_retrieval(job, phase=phase, natural_language="Signature",
            excluded_family_ids=[], atomic_only=False)
    assert runtime._retrieval_packets[job.workflow_id] == before


def test_explicit_public_catalog_configuration_supports_real_safe_retrieval(runtime_factory):
    runtime, payload = runtime_factory(benchmark=True, explicit_catalog=True, rag=True)
    job = runtime.start_semantic_action_workflow(payload)
    packet = runtime._build_workflow_retrieval(job, phase="initial", natural_language="Signature",
        excluded_family_ids=[], atomic_only=False)
    assert packet["retrieved_pilot_ids"] == ["public-safe"]


def test_disabled_text_retrieval_stays_empty_with_a_configured_catalog(runtime_factory):
    runtime, payload = runtime_factory(benchmark=True, explicit_catalog=True, rag=True)
    payload["text_rag_enabled"] = False
    job = runtime.start_semantic_action_workflow(payload)
    packet = runtime._build_workflow_retrieval(job, phase="initial", natural_language="Signature authentication",
        excluded_family_ids=[], atomic_only=False)
    assert packet["retrieved_pilot_ids"] == []
    assert packet["retrieved_units"] == []


def test_frozen_model_cannot_turn_advisory_retrieval_on(runtime_factory):
    runtime, payload = runtime_factory(benchmark=True, explicit_catalog=True)
    payload['text_rag_enabled'] = True
    with pytest.raises(ValueError, match='frozen_model.no_search'):
        runtime.start_semantic_action_workflow(payload)


def test_self_reported_success_has_same_rejected_detail_history_and_export(runtime_factory):
    runtime, payload = runtime_factory()
    payload.pop("host_task_id")
    job = runtime.start_semantic_action_workflow(payload)
    fake = {"accepted": True, "semantic_fidelity_passed": True, "executability_proved": True,
            "security_goal_proved": True, "verification": {"status": "tool_error"}}
    runtime._update_workflow_job(job.workflow_id, state="succeeded", result=fake)
    current = runtime.get_generation_workflow(job.workflow_id)
    prior_result = deepcopy(current.result)
    detail = current.public_dict()
    exported = json.loads(json.dumps(detail))
    history = runtime.history_payload(types=("semantic_action_workflow",))["items"]
    assert detail["accepted"] is False
    assert detail["execution_state"] == "succeeded"
    assert detail["unified_verdict"]["status"] == "needs_revalidation"
    assert len(history) == 1
    assert history[0]["unified_verdict"] == exported["unified_verdict"] == detail["unified_verdict"]
    assert history[0]["accepted"] is False
    assert current.result == prior_result
    with pytest.raises(ValueError, match="strictly accepted"):
        runtime.download_generation_model(job.workflow_id)


def test_legacy_snapshot_restore_is_read_only_and_not_certified(runtime_factory, tmp_path):
    runtime, payload = runtime_factory(artifacts=tmp_path / "persisted")
    payload.pop("host_task_id")
    job = runtime.start_semantic_action_workflow(payload)
    runtime._update_workflow_job(job.workflow_id, state="succeeded", result={"accepted": True,
        "semantic_fidelity_passed": True, "executability_proved": True, "security_goal_proved": True})
    path = runtime.artifacts_root / "generation-workflows" / job.workflow_id / "workflow.json"
    old = json.loads(path.read_text(encoding="utf-8"))
    # Independent historical payload deliberately lacks every modern envelope.
    old.pop("_semantic_action_result", None)
    old.pop("_host_execution_receipt", None)
    old.pop("unified_verdict", None)
    old.pop("strict_acceptance", None)
    old["accepted"] = True
    old["semantic_fidelity_passed"] = old["executability_proved"] = old["security_goal_proved"] = True
    path.write_text(json.dumps(old, ensure_ascii=False), encoding="utf-8")
    before = path.read_bytes()
    runtime.close()
    restored, _ = runtime_factory(artifacts=tmp_path / "persisted")
    record = restored.get_generation_workflow(job.workflow_id)
    assert record is not None
    assert record.public_dict()["accepted"] is False
    assert record.public_dict()["unified_verdict"]["status"] == "needs_revalidation"
    assert restored.history_payload()["items"][0]["accepted"] is False
    with pytest.raises(ValueError):
        restored.download_generation_model(job.workflow_id)
    assert path.read_bytes() == before


def test_registered_task_cannot_use_self_signed_review_to_close_missing_proofs(runtime_factory):
    runtime, payload = runtime_factory()
    job = runtime.start_semantic_action_workflow(payload)
    runtime._update_workflow_job(job.workflow_id, state="awaiting_fidelity", result={
        "accepted": True, "semantic_fidelity_passed": True, "executability_proved": True,
        "security_goal_proved": True, "strict_fidelity_evidence": {"evaluator": "attacker", "signature": "fake"}})
    with pytest.raises(ValueError):
        runtime.submit_semantic_action_fidelity(job.workflow_id, {"review": {"interpretation_reviewed": True},
            "evidence": {"evaluator": "attacker", "public_key_pem": "self-selected", "signature": "fake"}})
    assert job.public_dict()["accepted"] is False
    with pytest.raises(ValueError):
        runtime.download_generation_model(job.workflow_id)
