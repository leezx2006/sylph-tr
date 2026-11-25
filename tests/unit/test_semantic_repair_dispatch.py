from copy import deepcopy
import threading
from unittest.mock import patch

import pytest

from unit.test_signature_goal_llm_adapter import model_fixture
from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
from sylph_tr.hashing import canonical_sha256, text_sha256


@pytest.mark.parametrize("repair_valid", [True, False])
def test_unsupported_scope_failure_cannot_rewrite_requirements_or_reset_budget(tmp_path, repair_valid):
    goal, correct_design, correct_plan = model_fixture()
    original_goal = deepcopy(goal)
    initial_design = deepcopy(correct_design)
    # Keep the frozen, well-formed source obligations. Only the candidate is
    # malformed; a source declaration error would never reach repair dispatch.
    initial_plan = deepcopy(correct_plan)
    last = initial_plan["steps"][-1]
    last["operations"] = [op for op in last["operations"] if op["kind"] != "compare_bound_field"]
    for op in last["operations"]:
        if op["kind"] == "build_transcript": op["output_ref"] = "HostSignatureTranscript"
        if op["kind"] == "verify_registered_signature": op["message_ref"] = "HostSignatureTranscript"
    build = next(op for op in last["operations"] if op["kind"] == "build_transcript")
    last["operations"].remove(build)
    receive_index = next(i for i,op in enumerate(last["operations"]) if op["kind"] == "receive_message")
    last["operations"].insert(receive_index, build)
    local_plan = deepcopy(initial_plan)
    ops = local_plan["steps"][-1]["operations"]
    build = next(op for op in ops if op["kind"] == "build_transcript")
    ops.remove(build)
    receive_index = next(i for i,op in enumerate(ops) if op["kind"] == "receive_message")
    ops.insert(receive_index + 1, build)
    local_patch = {"schema_version":"sylph-tr.semantic-action-plan-patch/1.0",
        "protocol_id":goal["protocol_id"], "step_id":last["step_id"], "operations":ops}
    responses = [initial_design, initial_plan, local_patch,
        correct_design if repair_valid else initial_design,
        correct_plan if repair_valid else local_plan]
    offered_revision = deepcopy(responses[2:])
    source = "Authenticate Badge to Reader."
    schemas, diagnostics, evaluated_environments = [], [], []
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime,"_require_capability"), patch.object(runtime._task_executor,"submit"):
            job = runtime.start_semantic_action_workflow({"natural_language": source,
                "signature_goal":goal,"executable_operator_mode":False,"text_rag_enabled":False})
        def model(**kwargs):
            schemas.append(kwargs["schema_name"])
            assert len(schemas) <= 2, "an unsupported diagnostic grants no local patch or requirement rewrite budget"
            return deepcopy(responses.pop(0))
        def pipeline(**kwargs):
            # Real compiler/semantic checks; only external proof execution is replaced.
            evaluated_environments.append(deepcopy(kwargs["requirement_environment"]))
            try:
                compile_semantic_action_plan(kwargs["semantic_action_plan"], kwargs["requirement_environment"])
            except SemanticActionError as exc:
                diagnostics.append(exc.code)
                return {"status":"semantic_action_rejected","accepted":False,"semantic_fidelity_passed":False,
                    "executability_proved":False,"security_goal_proved":False,"diagnostic":exc.to_data()}
            raise AssertionError("this invalid candidate must never reach proof execution")
        with patch.object(runtime,"_call_generation_chat",side_effect=model), patch(
                "sylph_tr.benchmark.server.run_semantic_action_pipeline",side_effect=pipeline):
            runtime._execute_semantic_action_workflow(job.workflow_id,threading.Event())
        done = runtime.get_generation_workflow(job.workflow_id)
        assert schemas == ["requirement_semantic_plan", "semantic_action_plan"], (done.error, done.result)
        assert responses == offered_revision, "neither an apparently valid nor invalid redesign may be consumed without authority"
        assert diagnostics == ["scope.receive_fresh_conflict"]
        assert len(evaluated_environments) == 1
        assert done.signature_goal == original_goal
        assert done.natural_language == source
        assert done.state == "rejected", done.error
        assert done.result["accepted"] is False
        assert done.result["security_goal_proved"] is False
        assert done.result["terminal_reason"] == "semantic_action_rejected"
        assert done.result["repair_disposition"] == "unsupported_repair_diagnostic"
        authority = done.result["repair_authority"]
        assert authority["repair_allowed"] is False
        assert authority["binding"]["source_sha256"] == text_sha256(source)
        assert authority["binding"]["parent_candidate_sha256"] == canonical_sha256(initial_plan)
        assert authority["binding"]["requirement_sha256"] == canonical_sha256(evaluated_environments[0])
        repairs = done.result["semantic_action_repairs"]
        assert len(repairs) == 1 and repairs[0]["accepted"] is False
        assert repairs[0]["status"] == "unsupported_repair_diagnostic"
        assert done.result["semantic_action_global_repairs"] == []
        assert done.result["cross_layer_feedback"] == []
        assert done.result["patch_request_count"] == 0
        assert done.requirement_checkpoint["natural_language_sha256"] == text_sha256(source)
        assert done.requirement_checkpoint["requirement_semantic_plan"] == initial_design
        assert done.requirement_checkpoint["requirement_environment_sha256"] == canonical_sha256(evaluated_environments[0])
        assert done.semantic_action_checkpoint["semantic_action_plan"] == initial_plan
        assert done.result["common_goal_review"]["passed"] is False
    finally:
        runtime.close()
