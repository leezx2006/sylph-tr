from copy import deepcopy
import threading
from unittest.mock import patch

import pytest

from unit.test_signature_goal_llm_adapter import model_fixture
from integration.test_semantic_action_server_adapter import _runtime
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, SemanticActionError


@pytest.mark.parametrize("repair_valid", [True, False])
def test_local_repair_reenters_requirement_layer_without_resetting_budget_or_looping(tmp_path, repair_valid):
    goal, correct_design, correct_plan = model_fixture()
    original_goal = deepcopy(goal)
    initial_design = deepcopy(correct_design)
    initial_design["transcripts"] = [r for r in initial_design["transcripts"] if r["transcript_id"] == "HostSignatureTranscript"]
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
    schemas, diagnostics = [], []
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime,"_require_capability"), patch.object(runtime._task_executor,"submit"):
            job = runtime.start_semantic_action_workflow({"natural_language":"Authenticate Badge to Reader.",
                "signature_goal":goal,"executable_operator_mode":False,"text_rag_enabled":False})
        def model(**kwargs):
            schemas.append(kwargs["schema_name"])
            assert len(schemas) <= 5, "identical failed candidates must not trigger unlimited redispatch"
            return deepcopy(responses.pop(0))
        def pipeline(**kwargs):
            # Real compiler/semantic checks; only external proof execution is replaced.
            try:
                compile_semantic_action_plan(kwargs["semantic_action_plan"], kwargs["requirement_environment"])
            except SemanticActionError as exc:
                diagnostics.append(exc.code)
                return {"status":"semantic_action_rejected","accepted":False,"semantic_fidelity_passed":False,
                    "executability_proved":False,"security_goal_proved":False,"diagnostic":exc.to_data()}
            return {"status":"semantic_fidelity_required","accepted":False,"semantic_fidelity_passed":False,
                "executability_proved":True,"security_goal_proved":True,"proofs":[]}
        with patch.object(runtime,"_call_generation_chat",side_effect=model), patch(
                "sylph_tr.benchmark.server.run_semantic_action_pipeline",side_effect=pipeline):
            runtime._execute_semantic_action_workflow(job.workflow_id,threading.Event())
        done = runtime.get_generation_workflow(job.workflow_id)
        assert schemas == ["requirement_semantic_plan","semantic_action_plan","semantic_action_step_patch",
                           "requirement_semantic_plan","semantic_action_plan"], (done.error,done.result)
        assert diagnostics[:2] == ["scope.receive_fresh_conflict","requirement.transcript_alias_collision"]
        assert done.signature_goal == original_goal
        assert done.state == ("awaiting_fidelity" if repair_valid else "rejected"), done.error
        assert done.result["accepted"] is False
        assert len(done.result["semantic_action_repairs"]) == 1
        assert done.result["cross_layer_feedback"]
        if repair_valid:
            assert done.result["common_goal_review"]["passed"] is True
            assert done.requirement_checkpoint["requirement_semantic_plan"]["security_intents"] == correct_design["security_intents"]
    finally:
        runtime.close()
