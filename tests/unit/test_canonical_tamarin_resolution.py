"""Runtime path regressions using a fake executable, not cryptographic evidence."""

import threading
from copy import deepcopy
from pathlib import Path
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sylph_tr.benchmark.semantic_action_pipeline import (
    REQUIRED_SEMANTIC_FIDELITY_CHECKS,
    make_semantic_action_fidelity_evidence,
    semantic_action_fidelity_binding_for_candidate,
)
from integration.test_semantic_action_pipeline import adapter, _fixture_toolchain_identity  # noqa: F401
from current_requirements import current_import_fixture
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_signature_goal_llm_adapter import model_fixture
from unit.test_semantic_action_plan import base_environment, base_plan
from sylph_tr.benchmark.legacy_v3 import LegacyV3RetiredError
from regression.test_legacy_v3_retirement import runtime as retirement_runtime


def _start(runtime):
    # Only scheduling and the external model provider are replaced. Compilation,
    # executable resolution, subprocesses, result parsing and persistence run.
    with patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(
        runtime._task_executor, "submit"
    ):
        return runtime.start_semantic_action_workflow({
            "natural_language": "Authenticate Alice to Bob.",
            "signature_goal": model_fixture()[0],
            "executable_operator_mode": False,
            "text_rag_enabled": False,
        })


def _execute(runtime, job):
    _, design, plan = model_fixture()
    def model(**kwargs):
        return design if kwargs["schema_name"] == "requirement_semantic_plan" else plan
    with patch.object(runtime, "_call_generation_chat", side_effect=model):
        runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    return runtime.get_generation_workflow(job.workflow_id)


def _assert_executable(result, executable):
    assert result["executability_proved"] is True, result
    assert result["security_goal_proved"] is True, result
    assert result["static_check"]["status"] == "passed"
    commands = [result["static_check"]["command"]]
    commands += [row["command"] for row in result["proofs"]]
    commands += [row["check"]["command"] for row in result["rule_seal_report"]["checkpoints"]]
    assert commands
    assert all(Path(command[0]).resolve() == executable.resolve() for command in commands)


@pytest.mark.parametrize("explicit", [False, True])
def test_initial_run_uses_same_executable_as_readiness(tmp_path, monkeypatch, explicit):
    executable = adapter(tmp_path)
    runtime = _runtime(tmp_path)
    runtime.tamarin = str(executable) if explicit else None
    monkeypatch.setenv("TAMARIN_PROVER", "missing-environment-tool" if explicit else str(executable))
    try:
        readiness = runtime._tamarin_readiness()
        assert readiness['installed'] and not readiness['ready']
        assert not readiness['version_probe']['identity_matched']  # explicitly a fake tool
        finished = _execute(runtime, _start(runtime))
        assert finished.state == "awaiting_fidelity", finished.result
        assert finished.result["accepted"] is False
        _assert_executable(finished.result, executable)
    finally:
        runtime.close()


def test_legacy_fidelity_cannot_trigger_recheck_under_a_new_environment_executable(tmp_path, monkeypatch):
    executable = adapter(tmp_path)
    runtime = _runtime(tmp_path)
    runtime.tamarin = str(executable)
    monkeypatch.setenv("TAMARIN_PROVER", str(executable))
    try:
        finished = _execute(runtime, _start(runtime))
        assert finished.state == "awaiting_fidelity"
        runtime.tamarin = None
        key = Ed25519PrivateKey.generate()
        runtime._semantic_fidelity_trust = {"test-only": key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )}
        binding = semantic_action_fidelity_binding_for_candidate(
            requirement_environment=finished.requirement_environment,
            semantic_action_plan=finished.result["semantic_action_plan"],
        )
        evidence = make_semantic_action_fidelity_evidence(
            binding, checks={name: True for name in REQUIRED_SEMANTIC_FIDELITY_CHECKS},
            evaluator="test-only", evaluation_report_sha256="a" * 64,
            signing_private_key=key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()),
        )
        previous = deepcopy(finished.result)
        with patch("sylph_tr.benchmark.server.run_semantic_action_pipeline") as pipeline:
            with pytest.raises(ValueError, match="new host-frozen task"):
                runtime.submit_semantic_action_fidelity(finished.workflow_id, evidence)
        pipeline.assert_not_called()
        reviewed = runtime.get_generation_workflow(finished.workflow_id)
        assert reviewed.state == "awaiting_fidelity"
        assert reviewed.result == previous
        assert reviewed.public_dict()["accepted"] is False
        _assert_executable(reviewed.result, executable)
    finally:
        runtime.close()


def test_retry_frozen_goal_uses_environment_executable(tmp_path, monkeypatch):
    executable = adapter(tmp_path)
    runtime = _runtime(tmp_path)
    runtime.tamarin = str(executable)
    monkeypatch.setenv("TAMARIN_PROVER", str(executable))
    try:
        finished = _execute(runtime, _start(runtime))
        assert finished.state == "awaiting_fidelity"
        runtime.tamarin = None
        with patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(
            runtime._task_executor, "submit"
        ):
            retry = runtime.retry_generation_workflow(finished.workflow_id)
        retried = _execute(runtime, retry)
        assert retried.state == "awaiting_fidelity", retried.result
        assert retried.retry_of == finished.workflow_id
        _assert_executable(retried.result, executable)
    finally:
        runtime.close()


def test_semantic_v3_retirement_precedes_toolchain_resolution(retirement_runtime, monkeypatch):
    # An unavailable environment must not be probed for a retired workflow.
    monkeypatch.setenv("TAMARIN_PROVER", "NOT_A_REAL_TEST_EXECUTABLE")
    with pytest.raises(LegacyV3RetiredError):
        retirement_runtime.start_semantic_v3_workflow({
            "pilot_id": "public-test/v3", "natural_language": "Historical request."
        })
    assert retirement_runtime._retirement_test_attempts == []


def test_direct_actions_are_not_mistaken_for_an_unsupported_operator_composition(tmp_path):
    executable = adapter(tmp_path)
    runtime = _runtime(tmp_path)
    runtime.tamarin = str(executable)
    try:
        with patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(
            runtime._task_executor, "submit"
        ):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Authenticate Alice to Bob.",
                "requirement_environment": current_import_fixture(base_environment(), "Authenticate Alice to Bob."),
                "executable_operator_mode": False, "text_rag_enabled": False,
            })
        with patch.object(runtime, "_call_generation_chat", return_value=base_plan()):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished.state == "awaiting_fidelity", finished.result.get("diagnostic")
        _assert_executable(finished.result, executable)
        # Recheck must not reintroduce the presentation-only compatibility
        # marker as a purported executable composition.
        runtime._semantic_fidelity_trust = {"test-only": "invalid-test-key"}
        with patch("sylph_tr.benchmark.server.run_semantic_action_pipeline") as pipeline:
            with pytest.raises(ValueError, match="new host-frozen task"):
                runtime.submit_semantic_action_fidelity(job.workflow_id, {})
        pipeline.assert_not_called()
        reviewed = runtime.get_generation_workflow(job.workflow_id)
        assert reviewed.result["status"] == "semantic_fidelity_required", reviewed.result
        assert reviewed.result["accepted"] is False
        _assert_executable(reviewed.result, executable)
    finally:
        runtime.close()
