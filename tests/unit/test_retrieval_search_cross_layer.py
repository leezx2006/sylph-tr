"""Cross-layer repair wire regression; real elaborator, offline transports only."""
from copy import deepcopy
import io
import json
import threading

import pytest

from sylph_tr.benchmark import server as api
from sylph_tr.generation.requirement_semantic_plan import elaborate_requirement_semantic_plan
from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
from sylph_tr.hashing import canonical_sha256
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan
from unit.test_semantic_action_plan import base_plan
from integration.test_retrieval_search_server import runtime  # noqa: F401 - isolated, empty host configuration


def split_challenge_fixture():
    requirement = signed_challenge_requirement_plan()
    environment = elaborate_requirement_semantic_plan(requirement, source_text="Alice authenticates to Bob.")["requirement_environment"]
    bad = base_plan()
    key_ids = {row["kind"]: row["id"] for row in environment["keys"]}
    event_ids = {row["kind"]: row["id"] for row in environment["events"]}
    for step in bad["steps"]:
        for operation in step["operations"]:
            if operation["kind"] == "sign_registered":
                operation["key_ref"] = key_ids["signing_private"]
            elif operation["kind"] == "verify_registered_signature":
                operation["key_ref"] = key_ids["verification_public"]
            elif operation["kind"] == "emit_running":
                operation["event_id"] = event_ids["running"]
            elif operation["kind"] == "emit_commit":
                operation["event_id"] = event_ids["commit"]
    response = bad["steps"][1]
    received = response["operations"].pop(0)
    assert received == {"kind": "receive_message", "message_id": "ChallengeMessage"}
    bad["steps"].insert(1, {"step_id": "AliceReceive", "role": "Alice", "operations": [received]})
    fixed_requirement = deepcopy(requirement)
    fixed_requirement["states"].append({"state_id": "AliceContinuation", "owner": "Alice",
        "access_roles": ["Alice"], "lifecycle": "linear", "initial": False, "fields": ["challenge"]})
    good = deepcopy(bad)
    good["steps"][1]["operations"].append({"kind": "create_state", "state_id": "AliceContinuation"})
    good["steps"][2]["operations"].insert(0, {"kind": "consume_state", "state_id": "AliceContinuation"})
    return requirement, bad, fixed_requirement, good


@pytest.mark.parametrize("enabled", [False, True])
def test_cross_layer_repair_delivers_current_candidate_context_and_matching_retrieval_ledger(runtime, monkeypatch, enabled):
    initial, bad, repaired, good = split_challenge_fixture()
    replies = [initial, bad, repaired, good]
    wire_calls, local_outcomes = [], []

    def transport(request, **kwargs):
        wire_calls.append({"request": json.loads(request.data),
                           "retrieval": deepcopy(runtime._model_call_context.retrieval_payload)})
        assert replies, "unexpected extra external dispatch"
        response = {"choices": [{"message": {"content": json.dumps(replies.pop(0))}, "finish_reason": "stop"}],
                    "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}
        return io.BytesIO(json.dumps(response).encode())

    def proof_fixture(**kwargs):
        try:
            compile_semantic_action_plan(kwargs["semantic_action_plan"], kwargs["requirement_environment"])
        except SemanticActionError as error:
            local_outcomes.append(error.code)
            return {"status": "semantic_action_rejected", "accepted": False, "semantic_fidelity_passed": False,
                    "executability_proved": False, "security_goal_proved": False, "diagnostic": error.to_data()}
        local_outcomes.append("compiled")
        # Interface-only proof fixture, never a real proof or strict success.
        return {"status": "semantic_fidelity_required", "accepted": False, "semantic_fidelity_passed": False,
                "executability_proved": True, "security_goal_proved": True, "proofs": []}

    monkeypatch.setattr(api, "urlopen", transport)
    monkeypatch.setattr(api, "run_semantic_action_pipeline", proof_fixture)
    job = runtime.start_semantic_action_workflow({"natural_language": "Alice authenticates to Bob across multiple transitions.",
        "protocol_id": "SignedChallenge", "provider": "deepseek", "executable_operator_mode": False,
        "text_rag_enabled": enabled})
    runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    done = runtime.get_generation_workflow(job.workflow_id)
    assert len(wire_calls) == 4 and not replies, (done.error, done.result)
    assert local_outcomes == ["lifecycle.missing_continuation_state", "compiled"]
    payload = json.loads(wire_calls[2]["request"]["messages"][-1]["content"])
    assert payload["rejected_semantic_action_plan"] == bad
    binding = payload["retrieval_search_binding"]
    assert binding["phase"] == "repair", "cross-layer request still reuses initial design guidance"
    context = next(row for row in done.result["retrieval_search_audit"]
                   if row.get("binding", {}).get("candidate_id") == binding["candidate_id"])
    assert context["binding"]["candidate_sha256"] == canonical_sha256(bad)
    assert payload["dependency_context"]["candidate_sha256"] == canonical_sha256(bad)
    assert payload["dependency_context"]["candidate_status"] == "failed_candidate"
    assert payload["dependency_context"]["local_check"]["code"] == "lifecycle.missing_continuation_state"
    assert payload["atomic_guidance"] == context["prompt_context"]["atomic_guidance"]
    assert binding["prompt_context_sha256"] == context["delivery"]["prompt_context_sha256"]
    assert wire_calls[2]["retrieval"] == context["retrieval"], "wire guidance and provider retrieval ledger diverged"
    assert bool(payload["atomic_guidance"]["operators"]) is enabled
    assert context["operator_priority"] == ([row["operator_id"] for row in payload["atomic_guidance"]["operators"]] if enabled else [])
    assert "search_root_sha256" not in json.dumps(payload)
    assert done.public_dict()["accepted"] is False
    from tools.evidence.verify_call_evidence import verify_workflow
    verification = verify_workflow(runtime.artifacts_root, job.workflow_id)
    assert verification["passed"], verification
    assert verification["model_call_count"] == 4
    assert verification["retrieval_delivery_reports"] == []  # This legacy fixture has no Layer1 handoff.
    assert verification["retrieval_delivery_status"] == "not_applicable_no_structured_calls"
