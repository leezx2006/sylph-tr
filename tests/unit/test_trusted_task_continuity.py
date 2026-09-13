"""Real admission/contract boundaries; only scheduling and provider readiness are inert."""
from copy import deepcopy
from pathlib import Path
import sys
import json
import threading
from unittest.mock import patch

import pytest

from sylph_tr.benchmark.server import BenchmarkApiRuntime
from tools.evaluation.verify_canonical_trust_tamarin import prepare_fixtures
from unit.test_benchmark_rag_isolation import host_manifest, unit
from unit.test_semantic_action_plan import base_plan


@pytest.fixture
def trusted_runtime(tmp_path, monkeypatch):
    for name in ("SYLPH_TR_ENV_FILE", "SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE", "SYLPH_TR_PUBLIC_RAG_CATALOG"):
        monkeypatch.setenv(name, "")
    requests, registry = prepare_fixtures(60)
    registry["tasks"]["positive"]["requirement_version"] = "revision-1"
    manifest = host_manifest(unit())
    manifest["tasks"]["positive"] = manifest["tasks"].pop("blind-task")
    root = Path(__file__).resolve().parents[2]
    runtime = BenchmarkApiRuntime(repository_root=root,
        cases_path=root / "benchmarks/sylph_tr_legacy/cases/smoke_executable",
        artifacts_root=tmp_path / "runtime", tamarin=sys.executable,
        host_task_registry=registry, benchmark_rag_manifest=manifest, trusted_public_rag_catalog=[])
    with patch.object(runtime, "_require_capability"), patch.object(runtime._task_executor, "submit"), patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}):
        yield runtime, requests["positive"]
    runtime.close()


def nl_request(request):
    return {"host_task_id": "positive", "natural_language": request["natural_language"],
            "protocol_id": request["requirement_environment"]["protocol_id"],
            "requirement_version": "revision-1", "text_rag_enabled": False}


def test_registered_nl_uses_host_environment(trusted_runtime):
    runtime, request = trusted_runtime
    job = runtime.start_semantic_action_workflow(nl_request(request))
    assert job.requirement_environment == request["requirement_environment"]
    assert runtime._contract_store.load(job.workflow_id)["requirement_version"] == "revision-1"
    assert job.state == "queued"
    assert not job.public_dict()["accepted"]


@pytest.mark.parametrize("field,value", [("natural_language", "weaker"), ("protocol_id", "Different"), ("requirement_version", "revision-2")])
def test_registered_identity_mismatch_rejected(trusted_runtime, field, value):
    runtime, request = trusted_runtime
    payload = nl_request(request)
    payload[field] = value
    with pytest.raises(ValueError):
        runtime.start_semantic_action_workflow(payload)


@pytest.mark.parametrize("benchmark", [False, True])
def test_retry_inherits_frozen_contract_not_mutable_registry(trusted_runtime, benchmark):
    runtime, request = trusted_runtime
    request["benchmark_mode"] = benchmark
    runtime._contract_store.registry["tasks"]["positive"]["benchmark_mode"] = benchmark
    job = runtime.start_semantic_action_workflow(request)
    frozen = runtime._contract_store.load(job.workflow_id)
    runtime._update_workflow_job(job.workflow_id, state="rejected")
    runtime._contract_store.registry["tasks"]["positive"]["threat_model"] = {"weaker": True}
    retry = runtime.retry_generation_workflow(job.workflow_id)
    inherited = runtime._contract_store.load(retry.workflow_id)
    assert inherited is not None
    for key in ("task_id", "requirement_version", "threat_model", "property_ast", "registry_sha256", "benchmark_mode"):
        assert inherited[key] == frozen[key]
    assert inherited["parent_workflow_id"] == job.workflow_id
    assert retry.retry_of == job.workflow_id
    assert not retry.public_dict()["accepted"]
    if benchmark:
        assert runtime._rag_policy(retry) == runtime._rag_policy(job)


def test_disabled_document_rag_reaches_generation_without_hidden_payload(trusted_runtime):
    runtime, request = trusted_runtime
    job = runtime.start_semantic_action_workflow({**nl_request(request), "executable_operator_mode": False})
    observed = []
    def provider(**kwargs):
        observed.append(json.dumps(kwargs, ensure_ascii=False))
        return base_plan()
    with patch.object(runtime, "_call_generation_chat", side_effect=provider), patch(
        "sylph_tr.benchmark.server.run_semantic_action_pipeline", return_value={"status": "semantic_fidelity_required", "accepted": False}
    ):
        runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    assert observed, job.error
    assert job.state == "awaiting_fidelity", job.error
    for forbidden in ("formula_ast", "review_scope", "interpretation_status", "required_lemmas", "property_ast_sha256"):
        assert forbidden not in observed[0]
    assert not job.public_dict()["accepted"]
