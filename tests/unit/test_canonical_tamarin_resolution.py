"""Runtime path regressions using a fake executable, not cryptographic evidence."""

import threading
import hashlib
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
from integration.test_semantic_action_pipeline import adapter
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_signature_goal_llm_adapter import model_fixture
from unit.test_semantic_action_plan import base_environment, base_plan
from sylph_tr.benchmark.legacy_v3 import LegacyV3RetiredError
from regression.test_legacy_v3_retirement import runtime as retirement_runtime


@pytest.fixture(autouse=True)
def _fake_toolchain_identity(monkeypatch):
    # This suite tests executable selection with a fake process, so supply a
    # stable test identity without weakening production proof admission.
    def fingerprint(executable):
        path = Path(executable).resolve()
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        return {
            "schema_version": "sylph-tr.proof-toolchain-fingerprint/1.0",
            "verified_identity": True, "adapter": "test-external-process",
            "launcher_chain": [{"path": str(path), "sha256": digest}],
            "runtime": {"tamarin_binary": str(path), "tamarin_binary_sha256": digest,
                        "tamarin_version": "1.12.0",
                        "maude_binary": "test-maude", "maude_binary_sha256": "1" * 64,
                        "maude_version": "3.2.1"},
            "diagnostics": [],
        }
    monkeypatch.setattr("sylph_tr.verification.resumable_proofs.collect_proof_toolchain_fingerprint", fingerprint)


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
        assert runtime._tamarin_readiness()["version"] == "tamarin-prover fake-1.0"
        finished = _execute(runtime, _start(runtime))
        assert finished.state == "awaiting_fidelity", {key: (finished.result or {}).get(key) for key in ("status", "diagnostic", "static_check", "proofs", "terminal_reason")}
        assert finished.result["accepted"] is False
        _assert_executable(finished.result, executable)
    finally:
        runtime.close()


def test_legacy_fidelity_recheck_rejects_unregistered_task(tmp_path, monkeypatch):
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
        with pytest.raises(ValueError, match="legacy/unregistered task"):
            runtime.submit_semantic_action_fidelity(finished.workflow_id, evidence)
        assert runtime.get_generation_workflow(finished.workflow_id).state == "awaiting_fidelity"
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
                "requirement_environment": base_environment(),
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
        with pytest.raises(ValueError, match="legacy/unregistered task"):
            runtime.submit_semantic_action_fidelity(job.workflow_id, {})
        assert runtime.get_generation_workflow(job.workflow_id).result["status"] == "semantic_fidelity_required"
    finally:
        runtime.close()
