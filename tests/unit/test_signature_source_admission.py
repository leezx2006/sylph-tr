"""A source preflight is a conservative guard, never an NL fidelity proof."""

import threading
from unittest.mock import patch

import pytest

from integration.test_semantic_action_server_adapter import _runtime
from unit.test_signature_goal_search import signature_goal


def _queue(runtime, **overrides):
    with patch.object(runtime, "_require_capability"), patch.object(
        runtime, "_codex_app_readiness", return_value={"ready": True}
    ), patch.object(runtime._task_executor, "submit"):
        return runtime.start_semantic_action_workflow({
            "natural_language": "Authenticate Applicant to Authority.",
            "signature_goal": signature_goal(), "executable_operator_mode": True,
            "text_rag_enabled": False, **overrides,
        })


@pytest.mark.parametrize("source", [
    "A signs the payload and encrypts it with B's public key.",
    "B decrypts the ciphertext before verifying the signature.",
    "Send aenc(<pkA,na>,pkB) and a signature over that ciphertext.",
    "消息需要先签名再加密，接收方解密后验签。",
    "The payload must remain confidential against the network adversary.",
    "The signing key may be compromised after the session.",
    "Verify the certificate chain and revocation status before accepting.",
])
@pytest.mark.parametrize("generated_goal", [False, True])
def test_source_requirements_cannot_be_erased_by_signature_only_goal(tmp_path, source, generated_goal):
    runtime = _runtime(tmp_path)
    try:
        job = _queue(runtime, natural_language=source,
            signature_goal=None if generated_goal else signature_goal(),
            signature_goal_mode=generated_goal)
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("must not call model")), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline", side_effect=AssertionError("must not prove a weakened model")
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        result = runtime.get_generation_workflow(job.workflow_id).public_dict()
        assert result["state"] == "rejected", result.get("error")
        assert result["diagnostic"]["code"] == "signature_source.unrepresented_requirement"
        admission = result["source_admission"]
        assert admission["allowed_to_search"] is False
        assert admission["semantic_fidelity_passed"] is False
        assert admission["review_required"] is True
        assert admission["signals"]
        for signal in admission["signals"]:
            assert source[signal["start"]:signal["end"]] == signal["quote"]
        assert result["accepted"] is False
        assert result["model_usage_summary"]["call_count"] == 0
    finally:
        runtime.close()


def test_existing_model_task_must_not_enter_design_search(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        with patch("sylph_tr.generation.search.retrieval_search.synthesize_signature_operator_graph", side_effect=AssertionError("must not redesign")):
            job = _queue(runtime, task_mode="model_existing")
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        result = runtime.get_generation_workflow(job.workflow_id).public_dict()
        assert result["options"]["task_mode"] == "model_existing"
        assert result["state"] == "rejected"
        assert result["diagnostic"]["code"] == "document_contract.required"
        assert result["source_admission"]["allowed_to_search"] is False
    finally:
        runtime.close()


@pytest.mark.parametrize("mode", [None, True, "", "repair_existing", {"mode": "model_existing"}])
def test_unknown_task_mode_does_not_default_to_design(tmp_path, mode):
    runtime = _runtime(tmp_path)
    try:
        with pytest.raises(ValueError, match="task_mode"):
            _queue(runtime, task_mode=mode)
    finally:
        runtime.close()


def test_design_mode_and_source_guard_survive_restart_and_retry(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        source = "Encrypt the signed message."
        job = _queue(runtime, task_mode="synthesize_new", natural_language=source)
        runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        original = runtime.get_generation_workflow(job.workflow_id).public_dict()
        assert original["options"]["task_mode"] == "synthesize_new"
        assert original["state"] == "rejected"
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    try:
        old = restored.get_generation_workflow(job.workflow_id).public_dict()
        assert old["source_admission"] == original["source_admission"]
        with patch.object(restored, "_require_capability"), patch.object(
            restored, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(restored._task_executor, "submit"):
            retry = restored.retry_generation_workflow(job.workflow_id)
        restored._execute_semantic_action_workflow(retry.workflow_id, threading.Event())
        result = restored.get_generation_workflow(retry.workflow_id).public_dict()
        assert result["options"]["task_mode"] == "synthesize_new"
        assert result["state"] == "rejected"
        assert result["source_admission"]["source_sha256"] == original["source_admission"]["source_sha256"]
    finally:
        restored.close()
