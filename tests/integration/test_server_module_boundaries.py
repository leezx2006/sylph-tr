"""Public data models remain usable without the HTTP execution module.

These use literal in-memory records only; no catalog, model provider, proof
queue, trusted key, or existing experiment is loaded.
"""

from copy import deepcopy
from dataclasses import replace
import importlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys

import pytest


ROOT = Path(__file__).resolve().parents[2]


def models():
    name = "sylph_tr.benchmark.workflow_models"
    assert importlib.util.find_spec(name) is not None, (
        "Workflow data models must be importable independently of HTTP execution"
    )
    return importlib.import_module(name)


COMMON = {
    "workflow_id": "public-fixture",
    "state": "succeeded",
    "created_at": "2026-09-10T00:00:00Z",
    "updated_at": "2026-09-10T00:01:00Z",
}


WORKFLOW_CASES = [
    (
        "TypedDslWorkflowPayload",
        {
            "input_packet": {"natural_language": "Alice sends a public nonce."},
            "max_rounds": 2,
            "timeout_seconds": 180,
            "model": "test-no-model-call",
            "reasoning_mode": "verifier_guided_search",
            "extra_instruction": "",
        },
        "1.0",
        "timeout_seconds",
    ),
    (
        "OnlineWorkflowPayload",
        {
            "theory_name": "PublicFixture",
            "natural_language": "Alice sends a public nonce.",
            "required_actions": [],
            "security_properties": [],
            "max_model_calls": 2,
            "max_rejected_proposals": 3,
            "timeout_seconds": 180,
            "provider": "test-no-model-call",
            "model": "test-no-model-call",
            "reasoning_effort": "low",
            "rag_enabled": False,
            "benchmark_mode": False,
            "evaluation_case_id": "public-fixture",
            "retrieval_excluded_source_sha256": [],
        },
        "sylph-tr.direct-generation-workflow/1.0",
        "timeout_seconds",
    ),
    (
        "SketchWorkflowPayload",
        {"sketch_id": "public-fixture", "completion": {}, "timeout_seconds": 180},
        "sylph-tr.sketch-workflow/1.0",
        "timeout_seconds",
    ),
    (
        "SemanticActionWorkflowPayload",
        {
            "natural_language": "Alice sends a public nonce.",
            "requirement_environment": {"public_version": "fixture-1"},
            "provider": "test-no-model-call",
            "model": "test-no-model-call",
            "reasoning_effort": "low",
            "model_timeout_seconds": 60,
            "rule_seal_timeout_seconds": 10,
            "static_timeout_seconds": 10,
            "proof_timeout_seconds": 180,
            "benchmark_mode": False,
            "excluded_family_ids": ["held-out-fixture"],
        },
        "sylph-tr.semantic-action-workflow/1.0",
        "proof_timeout_seconds",
    ),
    (
        "SemanticV3WorkflowPayload",
        {
            "pilot_id": "historical-fixture",
            "natural_language": "Historical display only.",
            "provider": "test-no-model-call",
            "model": "test-no-model-call",
            "reasoning_effort": "low",
            "model_timeout_seconds": 60,
            "rule_seal_timeout_seconds": 10,
            "static_timeout_seconds": 10,
            "proof_timeout_seconds": 180,
            "blind_benchmark": False,
            "excluded_family_ids": [],
        },
        "sylph-tr.semantic-v3-workflow/1.0",
        "proof_timeout_seconds",
    ),
]


def test_benchmark_job_wire_format_and_replace_remain_compatible():
    job = models().BenchmarkJob(
        job_id="check-fixture", state="running", created_at="created", updated_at="updated",
        include_variants=False, timeout_seconds=180, jobs=1,
        mode="check", candidate_filename="public.spthy",
    )
    completed = replace(job, state="failed", return_code=1, error="tool_error")
    assert completed.public_dict() == {
        "schema_version": "1.0", "job_id": "check-fixture", "state": "failed",
        "created_at": "created", "updated_at": "updated", "mode": "check",
        "case_id": None, "candidate_filename": "public.spthy",
        "options": {"include_variants": False, "timeout_seconds": 180, "jobs": 1},
        "return_code": 1, "error": "tool_error", "summary": None, "results": None,
    }
    assert job.state == "running"


def test_request_wire_format_retains_input_and_evidence_identity():
    request = models().GenerationRequest(
        request_id="request-fixture", state="queued", created_at="created", updated_at="updated",
        natural_language="Alice sends a nonce.", threat_model="public fixture",
        security_goals=["agreement"], modeling_notes="abstract",
        source_sha256="a" * 64, input_sha256="b" * 64,
        prompt_bundle={"version": "public-fixture"},
    )
    assert request.public_dict() == {
        "schema_version": "1.0", "request_id": "request-fixture", "state": "queued",
        "created_at": "created", "updated_at": "updated",
        "input": {"natural_language": "Alice sends a nonce.", "threat_model": "public fixture",
                  "security_goals": ["agreement"], "modeling_notes": "abstract"},
        "source_sha256": "a" * 64, "input_sha256": "b" * 64,
        "prompt_bundle": {"version": "public-fixture"}, "agent_result": None, "error": None,
    }


@pytest.mark.parametrize("name,kwargs,schema,timeout_key", WORKFLOW_CASES)
def test_all_workflow_views_keep_evidence_guard_and_nonmutating_history(name, kwargs, schema, timeout_key):
    source_result = {
        "accepted": True, "semantic_fidelity_passed": True,
        "executability_proved": True, "security_goal_proved": True,
        "verification": {"status": "tool_error", "return_code": 1},
    }
    original = deepcopy(source_result)
    job = getattr(models(), name)(**COMMON, **deepcopy(kwargs), result=source_result)
    body = job.public_dict()
    assert body["schema_version"] == schema
    assert body["state"] == body["execution_state"] == "succeeded"
    assert body["options"][timeout_key] == 180
    assert body["accepted"] is False
    assert body["unified_verdict"]["status"] == "needs_revalidation"
    assert body["strict_acceptance"]["passed"] is False
    for endpoint in ("semantic_fidelity_passed", "executability_proved", "security_goal_proved"):
        assert body[endpoint] is False
    assert job.result == original
    assert job.state == "succeeded"


@pytest.mark.parametrize("name", [
    "BenchmarkJob", "TypedDslWorkflowPayload", "OnlineWorkflowPayload", "SketchWorkflowPayload",
    "SemanticActionWorkflowPayload", "SemanticV3WorkflowPayload", "CanonicalWorkflowJob",
    "GenerationRequest", "GenerationWorkflowJob", "DirectGenerationWorkflowJob",
])
def test_old_server_imports_construct_the_same_runtime_type(name):
    data_models = models()
    server = importlib.import_module("sylph_tr.benchmark.server")
    assert getattr(server, name) is getattr(data_models, name)


def test_canonical_wrapper_keeps_mutable_payload_state_and_current_endpoint():
    data_models = models()
    name, kwargs, _, _ = WORKFLOW_CASES[3]
    payload = getattr(data_models, name)(**COMMON, **deepcopy(kwargs))
    canonical = data_models.CanonicalWorkflowJob("semantic_action", payload)
    payload.state = "awaiting_fidelity"
    assert canonical.state == "awaiting_fidelity"
    body = canonical.public_dict()
    assert body["canonical_endpoint"] == "/api/generation-workflows/public-fixture"
    assert body["canonical_schema_version"] == "sylph-tr.canonical-workflow/1.0"
    assert body["workflow_kind"] == "semantic_action"
    assert body["fidelity_review_available"] is True
    assert body["accepted"] is False


def test_semantic_public_inputs_do_not_alias_mutable_checkpoint_or_requirement():
    data_models = models()
    name, kwargs, _, _ = WORKFLOW_CASES[3]
    payload = getattr(data_models, name)(
        **COMMON, **deepcopy(kwargs), requirement_checkpoint={"data": {"revision": 1}},
    )
    body = payload.public_dict()
    body["input"]["requirement_environment"]["public_version"] = "changed"
    body["input"]["requirement_checkpoint"]["data"]["revision"] = 2
    body["options"]["excluded_family_ids"].clear()
    assert payload.requirement_environment == {"public_version": "fixture-1"}
    assert payload.requirement_checkpoint == {"data": {"revision": 1}}
    assert payload.excluded_family_ids == ["held-out-fixture"]


@pytest.mark.parametrize("reasoning,ablation,want", [
    ("verifier_guided_search", "single_generation", 1),
    ("verifier_guided_search", "full_verifier_guided_search", 3),
    ("low", "full_verifier_guided_search", 1),
])
def test_typed_options_preserve_effective_width_and_default_identity(reasoning, ablation, want):
    data_models = models()
    kwargs = deepcopy(WORKFLOW_CASES[0][1])
    kwargs["reasoning_mode"] = reasoning
    payload = data_models.TypedDslWorkflowPayload(**COMMON, **kwargs, search_ablation=ablation)
    body = payload.public_dict()
    assert body["options"]["beam_width"] == want
    assert body["options"]["reasoning_effort"] == "low"
    assert body["options"]["prompt_version"] == "phase4-typed-dsl-patch/2.0"


def test_data_serialization_does_not_import_http_executor():
    models()  # Clear failure instead of an opaque child-process import error.
    env = dict(os.environ, PYTHONPATH=str(ROOT / "src"), PYTHONDONTWRITEBYTECODE="1")
    script = """
import json, sys
from sylph_tr.benchmark.workflow_models import BenchmarkJob
job = BenchmarkJob('isolated', 'queued', 'created', 'updated', False, 180, 1)
print(json.dumps({'state': job.public_dict()['state'],
                  'server_loaded': 'sylph_tr.benchmark.server' in sys.modules}))
"""
    process = subprocess.run([sys.executable, "-B", "-c", script], cwd=ROOT, env=env,
                             capture_output=True, text=True, timeout=30, check=False)
    assert process.returncode == 0, process.stderr
    assert json.loads(process.stdout) == {"state": "queued", "server_loaded": False}


@pytest.mark.parametrize("source_filename", [
    "workflow_models.py",
    "semantic_action_types.py",
    "semantic_action_environment.py",
    "semantic_action_schema.py",
    "semantic_action_scheduling.py",
    "semantic_action_elaboration.py",
    "semantic_action_repairs.py",
])
def test_new_model_source_is_included_in_runtime_and_verifier_fingerprints(monkeypatch, source_filename):
    data_models = models()
    server = importlib.import_module("sylph_tr.benchmark.server")
    module_path = (
        Path(data_models.__file__).resolve()
        if source_filename == "workflow_models.py"
        else ROOT / "src" / "sylph_tr" / "generation" / source_filename
    )
    original_hash = server._sha256_file
    original_read = Path.read_bytes
    before_runtime = server._generation_runtime_code_sha256()
    before_verifier = server._verification_semantics_sha256()

    def changed_model_hash(path):
        return "f" * 64 if Path(path).resolve() == module_path else original_hash(path)

    def changed_model_bytes(path):
        raw = original_read(path)
        return raw + b"\n# in-memory source mutation\n" if path.resolve() == module_path else raw

    # Substitute the hash boundary, not production files or historical evidence.
    monkeypatch.setattr(server, "_sha256_file", changed_model_hash)
    monkeypatch.setattr(Path, "read_bytes", changed_model_bytes)
    assert server._generation_runtime_code_sha256() != before_runtime
    assert server._verification_semantics_sha256() != before_verifier
