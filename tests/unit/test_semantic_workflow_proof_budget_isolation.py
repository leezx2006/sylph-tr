"""A semantic workflow must not inherit another workflow's prover budget."""
from __future__ import annotations

import threading
from unittest.mock import patch

import pytest

from integration.test_semantic_action_server_adapter import _runtime
from unit.test_semantic_action_plan import base_environment
from sylph_tr.runtime.workflow.semantic_action_pipeline import SemanticActionPipelineConfig


def test_semantic_workflow_resets_inherited_tamarin_usage_and_limit(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Authenticate the parties and protect the session key.",
                "requirement_environment": base_environment(),
                "provider": "codex_app_cli", "text_rag_enabled": False,
            })
        context = runtime._model_call_context
        context.workflow_id = "another-workflow"
        context.tamarin_call_usage = 4
        context.tamarin_call_budget = 1
        with patch(
            "sylph_tr.runtime.workflow.runtime_semantic_execution.validate_workflow_clarification",
            side_effect=RuntimeError("stop before prover"),
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        assert context.workflow_id == job.workflow_id
        assert context.tamarin_call_usage == 0
        assert context.tamarin_call_budget == 12
    finally:
        runtime.close()


@pytest.mark.parametrize("host_limit, expected", [(3, 3), (20, 7)])
def test_semantic_workflow_records_host_enforced_model_budget(tmp_path, host_limit, expected):
    runtime = _runtime(tmp_path)
    try:
        runtime.security.max_model_calls_per_workflow = host_limit
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Authenticate the parties and protect the session key.",
                "requirement_environment": base_environment(),
                "provider": "codex_app_cli", "text_rag_enabled": False,
            })
        assert job.public_dict()["options"]["model_call_budget"] == expected
        assert job.public_dict()["options"]["tamarin_call_budget"] == 12
        with patch(
            "sylph_tr.runtime.workflow.runtime_semantic_execution.validate_workflow_clarification",
            side_effect=RuntimeError("stop before model"),
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        assert runtime._model_call_context.model_call_budget == expected
        assert runtime.get_generation_workflow(job.workflow_id).public_dict()[
            "options"]["model_call_budget"] == expected
    finally:
        runtime.close()


def test_host_binds_one_proof_budget_across_candidate_runs(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Authenticate the parties and protect the session key.",
                "requirement_environment": base_environment(),
                "provider": "codex_app_cli", "text_rag_enabled": False,
            })
        with patch(
            "sylph_tr.runtime.workflow.runtime_proof_control.validate_workflow_clarification"
        ), patch(
            "sylph_tr.runtime.api.server.run_semantic_action_pipeline",
            side_effect=lambda **kwargs: kwargs["config"],
        ):
            bound = runtime._run_bound_semantic_pipeline(
                job, run_id=f"{job.workflow_id}-evaluation-001",
                config=SemanticActionPipelineConfig(
                    tamarin="unused-in-fixture", artifact_dir=tmp_path))
        assert bound.proof_attempt_budget == 12
        assert bound.proof_budget_group == job.workflow_id
    finally:
        runtime.close()


def test_native_budgets_survive_host_restart(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        runtime.security.max_model_calls_per_workflow = 3
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Authenticate the parties and protect the session key.",
                "requirement_environment": base_environment(),
                "provider": "codex_app_cli", "text_rag_enabled": False,
            })
            identity = job.workflow_id
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    try:
        options = restored.get_generation_workflow(identity).public_dict()["options"]
        assert options["model_call_budget"] == 3
        assert options["tamarin_call_budget"] == 12
    finally:
        restored.close()
