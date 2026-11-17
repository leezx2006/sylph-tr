"""Behavioral boundaries for service delegation; no real model/prover calls."""
import importlib
import importlib.util
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest

from sylph_tr.benchmark import server as api
from regression.test_legacy_v3_retirement import runtime, saved_v3  # isolated runtime fixture


PARTS = (
    "recovery", "readiness", "requests", "prompts", "provider",
    "generation_strategies", "typed_generation", "retrieval", "workflow_store",
    "proof_control", "direct", "semantic_admission", "semantic_execution",
    "sketch", "workflow_lifecycle", "checks",
)
ROOT = Path(__file__).resolve().parents[2]


def service(part):
    name = f"sylph_tr.benchmark.runtime_{part}"
    assert importlib.util.find_spec(name) is not None, f"missing backend responsibility: {part}"
    return importlib.import_module(name)


@pytest.mark.parametrize("part", PARTS)
def test_each_service_imports_without_starting_or_importing_http_runtime(part):
    service(part)
    script = (
        "import importlib, sys; "
        f"importlib.import_module('sylph_tr.benchmark.runtime_{part}'); "
        "assert 'sylph_tr.benchmark.server' not in sys.modules; print('isolated')"
    )
    result = subprocess.run([sys.executable, "-B", "-c", script], cwd=ROOT,
                            env={**os.environ, "PYTHONPATH": str(ROOT / "src"), "PYTHONDONTWRITEBYTECODE": "1"},
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "isolated"


@pytest.mark.parametrize("part", PARTS)
def test_service_implementation_bytes_affect_both_source_identities(part, monkeypatch):
    module = service(part)
    path = Path(module.__file__).resolve()
    original_read = Path.read_bytes
    original_hash = api._sha256_file
    before_runtime = api._generation_runtime_code_sha256()
    before_verification = api._verification_semantics_sha256()
    def changed_hash(target):
        return "b" * 64 if Path(target).resolve() == path else original_hash(target)
    def changed_bytes(target):
        raw = original_read(target)
        return raw + b"\n# simulated backend implementation change\n" if target.resolve() == path else raw
    monkeypatch.setattr(api, "_sha256_file", changed_hash)
    monkeypatch.setattr(Path, "read_bytes", changed_bytes)
    assert api._generation_runtime_code_sha256() != before_runtime
    assert api._verification_semantics_sha256() != before_verification


def test_delegated_store_and_history_use_the_same_job_and_lock(runtime):
    service("workflow_store")
    job = saved_v3(runtime)
    jobs, lock = runtime._workflow_jobs, runtime._lock
    runtime._update_workflow_job(job.workflow_id, state="cancelled")
    assert runtime.get_generation_workflow(job.workflow_id) is job
    assert job.state == "cancelled"
    assert runtime._workflow_jobs is jobs and runtime._lock is lock
    snapshot = json.loads((runtime._workflow_job_dir(job.workflow_id) / "workflow.json").read_text(encoding="utf-8"))
    assert snapshot["state"] == "cancelled"
    assert snapshot["accepted"] is False


def test_existing_storage_injection_boundary_remains_live_after_construction(runtime, monkeypatch):
    service("workflow_store")
    job = saved_v3(runtime)
    path = runtime._workflow_job_dir(job.workflow_id) / "workflow.json"
    before = path.read_bytes()
    def unavailable_disk(*args, **kwargs):
        raise OSError("fixture storage unavailable")
    monkeypatch.setattr(api, "_atomic_write_json", unavailable_disk)
    with pytest.raises(OSError, match="fixture storage unavailable"):
        runtime._update_workflow_job(job.workflow_id, state="cancelled")
    assert path.read_bytes() == before


def test_agent_authorization_error_identity_remains_compatible(runtime):
    service("requests")
    runtime._authorize_agent("isolated-test-agent")
    with pytest.raises(api.AgentAuthorizationError):
        runtime._authorize_agent("wrong-token")


@pytest.mark.parametrize("state,expected", [("running", "interrupted"), ("queued", "interrupted"), ("succeeded", "succeeded")])
def test_static_restore_policy_retains_its_call_signature(state, expected):
    service("recovery")
    assert api.BenchmarkApiRuntime._restored_state(state) == expected


def test_retired_executor_still_rejects_without_a_runtime_or_work_queue():
    service("workflow_lifecycle")
    runtime = object.__new__(api.BenchmarkApiRuntime)
    with pytest.raises(api.LegacyV3RetiredError):
        runtime._execute_semantic_v3_workflow("missing", None)


DELEGATES = [
    (part, name)
    for part in PARTS
    for name, function in inspect.getmembers(service(part), inspect.isfunction)
    if function.__module__ == service(part).__name__
    # Only facade delegates receive the explicit dependency bundle. Service
    # helpers (including lock decorators) have no HTTP facade counterpart.
    and "_ports" in inspect.signature(function).parameters
]


@pytest.mark.parametrize("part,name", DELEGATES)
def test_every_facade_forwards_all_arguments_identity_and_return(part, name, monkeypatch):
    """Exercise each real facade; don't construct queues or execute the body."""
    module = service(part)
    implementation = getattr(module, name)
    runtime = object.__new__(api.BenchmarkApiRuntime)
    facade = getattr(runtime, name)
    signature = inspect.signature(facade)
    args, kwargs = [], {}
    for parameter in signature.parameters.values():
        if parameter.kind in (parameter.POSITIONAL_ONLY, parameter.POSITIONAL_OR_KEYWORD):
            args.append(object())
        elif parameter.kind == parameter.KEYWORD_ONLY:
            kwargs[parameter.name] = object()
        elif parameter.kind == parameter.VAR_POSITIONAL:
            args.extend((object(), object()))
        else:
            kwargs["fixture_extra"] = object()
    expected = signature.bind(*args, **kwargs).arguments
    result = object()
    calls = []
    def delegated(*received, **named):
        bound = inspect.signature(implementation).bind(*received, **named).arguments
        ports = bound.pop("_ports")
        assert isinstance(ports, module.Dependencies)
        for field_name in ports.__dataclass_fields__:
            assert getattr(ports, field_name) is getattr(api, field_name)
        if "self" in bound:
            assert bound.pop("self") is runtime
        assert bound == expected
        calls.append(True)
        return result
    monkeypatch.setattr(module, name, delegated)
    assert facade(*args, **kwargs) is result
    assert calls == [True]
