"""Regression: NL Goal extraction must not shadow canonical payload updates."""

from copy import deepcopy
import threading
from unittest.mock import patch

import pytest

from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
from sylph_tr.benchmark.semantic_action_pipeline import (
    SemanticActionPipelineConfig, _bind_executable_operator_provenance,
)
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_signature_goal_negative_contract import explicit_goal


def test_natural_goal_live_state_rechecks_the_same_compilable_candidate(tmp_path):
    # Break caught: writing attributes on CanonicalWorkflowJob shadows the later
    # payload update, so the live recheck sees pre-search state while GET does not.
    runtime = _runtime(tmp_path)
    try:
        goal = explicit_goal()
        goal.update(protocol_id="LiveFidelity", inputs=[], agreement_fields=[])
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime._task_executor, "submit"
        ):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Authenticate using a fresh signed challenge.",
                "protocol_id": "LiveFidelity", "signature_goal_mode": True,
                "executable_operator_mode": True, "text_rag_enabled": False,
            })
        model_hashes = []

        def compile_without_external_verifier(**kwargs):
            # The search, compiler and candidate binding are real. Only expensive
            # proof execution is omitted; this double never reports proof success.
            projection = _bind_executable_operator_provenance(
                compile_semantic_action_plan(
                    kwargs["semantic_action_plan"], kwargs["requirement_environment"]
                ), kwargs["semantic_action_plan"], kwargs["operator_composition"],
            )
            model_hashes.append(projection["compiled_protocol"]["model_sha256"])
            return {"status": "semantic_fidelity_required", "accepted": False,
                    "semantic_fidelity_passed": False, "executability_proved": False,
                    "security_goal_proved": False, "model_sha256": model_hashes[-1]}

        with patch.object(runtime, "_call_generation_chat", return_value=goal), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=compile_without_external_verifier,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
            ready = runtime.get_generation_workflow(job.workflow_id)
            assert ready.state == "awaiting_fidelity", ready.error
            public_before = deepcopy(ready.public_dict())
            runtime._semantic_fidelity_trust = {"test": "transport-test-only"}
            with pytest.raises(ValueError, match="legacy/unregistered task"):
                runtime.submit_semantic_action_fidelity(job.workflow_id, {})
            runtime._run_bound_semantic_pipeline(
                ready, run_id=f"{job.workflow_id}-binding-recheck",
                requirement_environment=ready.requirement_environment,
                semantic_action_plan=ready.result["semantic_action_plan"],
                operator_composition=ready.result["operator_composition"],
                document_contract=ready.document_contract,
                source_text=ready.natural_language,
                cancelled=lambda: False,
                config=SemanticActionPipelineConfig(tamarin=runtime.tamarin,
                    artifact_dir=tmp_path / "binding-recheck"),
            )
            done = runtime.get_generation_workflow(job.workflow_id)
        assert len(model_hashes) == 2
        assert model_hashes[0] == model_hashes[1]
        assert done.state == "awaiting_fidelity"
        assert done.requirement_environment == public_before["input"]["requirement_environment"]
        public_after = done.public_dict()
        for key in ("requirement_stage", "retrieval", "operator_composition", "operator_cegis"):
            assert public_before[key] is not None
            assert public_after[key] == public_before[key], key
        assert public_after["accepted"] is False  # never copy a prior proof endpoint
    finally:
        runtime.close()
