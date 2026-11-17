"""Exercise storage, admission, provider wire and restart with isolated host state."""
from copy import deepcopy
import hashlib
import io
import json
from pathlib import Path
import subprocess
import threading
from unittest.mock import patch

import pytest

from integration.test_requirement_clarification_runtime import isolate_host_configuration, queue
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_layer1_outline import payload, proposal as canonical_proposal, response
from layer1_cases import extraction_proposal
from unit.test_semantic_action_plan import base_plan


def proposal():
    return extraction_proposal(canonical_proposal())


def prepare(runtime):
    with patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(
        runtime, "_call_generation_chat", return_value={"choices": [{"message": {"content": json.dumps(proposal())}, "finish_reason": "stop"}]}):
        draft = runtime.prepare_requirement_clarification(payload())
    return runtime.resolve_requirement_clarification(draft["clarification_id"], response(draft))


def test_host_handoff_persists_and_cannot_be_supplied_without_review(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        resolved = prepare(runtime)
        job = queue(runtime, resolved)
        assert getattr(job, "layer1_output", None) is not None, "workflow discarded structured requirements"
        assert job.layer1_output == resolved["generation_input"]["layer1_output"]
        assert job.public_dict()["input"]["layer1_output"] == job.layer1_output
        with pytest.raises(ValueError, match="binding"):
            tampered = deepcopy(job.layer1_output); tampered["binding"]["protocol_id"] = "Other"
            queue(runtime, resolved, layer1_output=tampered)
        with pytest.raises(ValueError, match="host|clarification"):
            runtime.start_semantic_action_workflow({**resolved["generation_input"], "provider": "codex_app_cli"})
        workflow_id = job.workflow_id
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    try:
        job = restored.get_generation_workflow(workflow_id)
        assert job.layer1_output["binding"]["protocol_id"] == "SignedChallenge"
    finally:
        restored.close()


def test_structured_cross_layer_repair_wire_targets_previous_requirement_plan(tmp_path):
    """A rejected action plan must not replace the requirement repair target."""
    from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan, SemanticActionError
    from sylph_tr.generation.planning.semantic_action_plan import validate_requirement_environment
    from sylph_tr.runtime.api.server import _runtime_semantic_execution_dependencies
    from sylph_tr.runtime.providers.layer2_prompt import structured_layer2_messages
    from sylph_tr.runtime.workflow.stages.semantic_execution_cross_repair import run_cross_repair
    from sylph_tr.runtime.workflow.stages.semantic_execution_ports import GenerationHost

    class Captured(Exception):
        pass

    runtime = _runtime(tmp_path)
    try:
        job = queue(runtime, prepare(runtime), provider="deepseek")
        runtime._model_call_context.workflow_id = job.workflow_id
        previous = signed_challenge_requirement_plan()
        rejected = base_plan()
        received = rejected["steps"][1]["operations"].pop(0)
        rejected["steps"].insert(1, {"step_id": "AliceReceive", "role": "Alice", "operations": [received]})
        try:
            compile_semantic_action_plan(rejected, job.requirement_environment)
        except SemanticActionError as error:
            diagnostic = error.to_data()
        else:
            pytest.fail("fixture must fail the real action compiler")
        assert diagnostic["code"] == "lifecycle.missing_continuation_state"
        captured = {}

        def provider_boundary(**kwargs):
            captured["node"] = runtime._model_call_context.node
            captured["before"] = json.loads(kwargs["messages"][-1]["content"])
            captured["operation_contract"] = kwargs["response_schema"]
            actual = structured_layer2_messages(runtime, kwargs["messages"], kwargs["response_schema"])
            captured["packet"] = json.loads(actual[-1]["content"])
            raise Captured()

        host = GenerationHost(runtime._build_workflow_retrieval, provider_boundary,
            runtime._extract_deepseek_result, runtime._model_call_context,
            runtime._model_ledger_snapshot, runtime._search_workflow_candidate,
            runtime._update_workflow_job, runtime._workflow_prompt_guidance)
        with pytest.raises(Captured):
            run_cross_repair(host, action_diagnostic=diagnostic, action_retrieval={},
                atomic_only_retrieval=True, cancel_event=threading.Event(),
                cross_layer_failure_fingerprints=set(), cross_layer_feedback=[],
                cross_layer_repair_count=0, cross_layer_repairable_codes=frozenset({diagnostic["code"]}),
                environment=validate_requirement_environment(job.requirement_environment),
                evaluate=lambda *args: pytest.fail("unexpected verifier call"),
                job=job, max_cross_layer_repairs=1, operator_composition={}, operator_repair_decision=None,
                plan=rejected, public_environment={}, rag_isolation={},
                repair_deterministic_lifecycle_failures=lambda *args: pytest.fail("unexpected repair call"),
                requirement_elaboration=None, requirement_prompt={"protocol_id": "SignedChallenge"},
                requirement_semantic_plan=previous, requirement_semantic_plan_attempts=[],
                requirement_stage={}, result={"status": "semantic_action_rejected", "diagnostic": diagnostic},
                workflow_id=job.workflow_id, _ports=_runtime_semantic_execution_dependencies())
        assert captured["node"] == "requirement_semantic_plan_cross_layer_repair"
        assert captured["before"]["previous_candidate"] == previous
        packet = captured["packet"]
        context = packet["candidate_context"]
        assert packet["layer1_output"]["structure"]["modules"] == job.layer1_output["structure"]["modules"]
        assert context["candidate"] == previous
        assert context["candidate"]["schema_version"] == "sylph-tr.requirement-semantic-plan/1.0"
        assert context["public_diagnostics"] == [{"code": "lifecycle.missing_continuation_state",
                                                   "path": "steps"}]
        assert context["modification_scope"] == {"kind": "replace_requirement_semantic_plan"}
        assert context["dependencies"]["candidate_status"] == "failed_candidate"
        assert packet["operation_contract"] == captured["operation_contract"]
        assert "rejected_semantic_action_plan" not in json.dumps(context)
    finally:
        runtime.close()


def test_reviewed_six_module_input_rejects_a_competing_signature_goal(tmp_path):
    from unit.test_signature_goal_search import signature_goal

    runtime = _runtime(tmp_path)
    try:
        resolved = prepare(runtime)
        goal = signature_goal()
        goal["protocol_id"] = resolved["generation_input"]["layer1_output"]["binding"]["protocol_id"]
        with pytest.raises(ValueError, match="mutually exclusive|competing"):
            queue(runtime, resolved, requirement_environment=None, signature_goal=goal)
        with pytest.raises(ValueError, match="mutually exclusive|competing"):
            queue(runtime, resolved, requirement_environment=None, signature_goal_mode=True,
                  executable_operator_mode=True)
    finally:
        runtime.close()


def test_imported_environment_cannot_change_reviewed_protocol_identity(tmp_path):
    from unit.test_semantic_action_plan import base_environment
    runtime = _runtime(tmp_path)
    try:
        resolved = prepare(runtime)
        environment = base_environment(); environment["protocol_id"] = "OtherProtocol"
        with pytest.raises(ValueError, match="protocol"):
            queue(runtime, resolved, requirement_environment=environment)
    finally:
        runtime.close()


@pytest.mark.parametrize("provider", ["deepseek", "codex_app_cli"])
def test_actual_provider_wire_has_complete_layer2_input_without_audit_labels(tmp_path, provider):
    runtime = _runtime(tmp_path)
    wires = []
    cli_stdin = []
    def http(req, **kwargs):
        wires.append(json.loads(req.data))
        return io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps(base_plan())}, "finish_reason": "stop"}]}).encode())
    def cli(command, **kwargs):
        cli_stdin.append(kwargs["input"])
        wires.append(json.loads(kwargs["input"].decode("utf-8").split("\n", 1)[1]))
        Path(command[command.index("--output-last-message") + 1]).write_text(json.dumps({"result": base_plan()}), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, '{"type":"turn.completed","usage":{"input_tokens":0,"output_tokens":0}}\n', "")
    try:
        resolved = prepare(runtime)
        job = queue(runtime, resolved, provider=provider)
        with patch("sylph_tr.benchmark.server.urlopen", side_effect=http), patch(
            "sylph_tr.benchmark.codex_cli_provider.subprocess.run", side_effect=cli), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline", return_value={"status": "semantic_fidelity_required", "accepted": False}):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        assert wires, job.error
        sent = json.loads(wires[0]["messages"][-1]["content"])
        assert sent["schema_version"] == "sylph-tr.layer2-input/1.1"
        assert set(sent) >= {"layer1_output", "source_context", "operation_contract", "retrieval_context", "candidate_context"}
        assert len(sent["layer1_output"]["structure"]["modules"]) == 6
        assert sent["layer1_output"]["host_consistency"]["authority"] == "explicit_structural_relations_only_not_source_entailment"
        assert "semantic_fidelity_passed" not in sent["layer1_output"]["host_consistency"]
        assert sent["source_context"]["documents"][0]["text"].startswith("Alice and Bob")
        assert sent["candidate_context"] is None
        assert "field_reviews" not in json.dumps(sent)
        assert "structure_review" not in sent
        assert not job.public_dict()["accepted"]
        from tools.evidence.verify_call_evidence import verify_workflow
        verification = verify_workflow(runtime.artifacts_root, job.workflow_id)
        assert verification["passed"], verification
        assert verification["retrieval_delivery_reports"], verification
        assert verification["retrieval_delivery_status"] == "verified_for_observed_structured_calls"
        if provider == "codex_app_cli":
            record = job.result["model_call_records"][0]
            assert verification["retrieval_delivery_reports"][0]["model_call_id"] == record["call_id"]
            assert record["stdin_encoding"] == "utf-8"
            assert record["stdin_sha256"] == hashlib.sha256(cli_stdin[0]).hexdigest()
            assert record["stdin_utf8_bytes"] == len(cli_stdin[0])
            assert verification["call_reports"][0]["checks"]["stdin_sha256"]
            prompt_path = runtime.artifacts_root / "generation-model-calls" / record["artifact_dir"] / "prompt.json"
            original_prompt = prompt_path.read_bytes()
            try:
                prompt_path.write_text("[]", encoding="utf-8")
                assert not verify_workflow(runtime.artifacts_root, job.workflow_id)["passed"]
            finally:
                prompt_path.write_bytes(original_prompt)
    finally:
        runtime.close()


def test_corrupted_stored_review_is_not_rebound_as_host_authority(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        resolved = prepare(runtime)
        corrupt = deepcopy(resolved)
        corrupt["generation_input"]["layer1_output"]["sections"]["participants"]["text"] = "corrupt"
        original = runtime._contract_store.load_clarification
        with patch.object(runtime._contract_store, "load_clarification", side_effect=lambda identity, kind: corrupt if kind == "resolution" else original(identity, kind)):
            with pytest.raises(ValueError, match="binding|integrity"):
                runtime.get_requirement_clarification(resolved["clarification_id"])
    finally:
        runtime.close()


def test_model_can_request_a_located_clarification_without_invoking_the_prover(tmp_path):
    runtime = _runtime(tmp_path)
    answer = {"status": "needs_clarification", "items": [{"target": {"kind": "field", "id": "key_a", "field": "trust_basis"},
                                                       "reason": "How does Bob authenticate the public key?"}]}
    try:
        resolved = prepare(runtime)
        job = queue(runtime, resolved, provider="deepseek")
        with patch("sylph_tr.benchmark.server.urlopen", return_value=io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps(answer)}, "finish_reason": "stop"}]}).encode())), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline", side_effect=AssertionError("a question is not a plan")):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        assert job.result["status"] == "needs_clarification", job.error
        assert job.result["clarification_items"][0]["target"]["id"] == "key_a"
        assert job.result["clarification_items"][0]["source"]["spans"]
        assert job.public_dict().get("clarification_items"), "located questions must reach the console"
        assert not job.result["accepted"]
        assert job.error is None
    finally:
        runtime.close()


def test_structured_outline_uses_real_provider_schema_and_round_trips_source_positions(tmp_path):
    runtime = _runtime(tmp_path)
    wires = []
    def cli(command, **kwargs):
        wires.append(json.loads(kwargs["input"].decode("utf-8").split("\n", 1)[1]))
        Path(command[command.index("--output-last-message") + 1]).write_text(json.dumps({"result": proposal()}), encoding="utf-8")
        return subprocess.CompletedProcess(command, 0, '{"type":"turn.completed","usage":{"input_tokens":0,"output_tokens":0}}\n', "")
    try:
        with patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch("sylph_tr.benchmark.codex_cli_provider.subprocess.run", side_effect=cli):
            draft = runtime.prepare_requirement_clarification(payload())
        assert draft["structure"]["modules"]["cryptography"]["facts"][0]["id"] == "sign_m"
        assert draft["structure"]["objects"][0]["source"]["spans"][0]["start"] == 0
        assert wires
    finally:
        runtime.close()


def test_explicit_structure_conflict_stops_with_location_before_generation(tmp_path):
    runtime = _runtime(tmp_path)
    value = proposal()
    value["structure"]["modules"]["cryptography"]["facts"][0]["fields"]["actor"]["value"] = "bob"
    try:
        with patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(
            runtime, "_call_generation_chat", return_value={"choices": [{"message": {"content": json.dumps(value)}, "finish_reason": "stop"}]}):
            draft = runtime.prepare_requirement_clarification(payload())
        resolved = runtime.resolve_requirement_clarification(draft["clarification_id"], response(draft))
        job = queue(runtime, resolved)
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("unresolved structural conflict")):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        assert job.result["status"] == "needs_clarification", job.error
        assert job.result["clarification_items"][0]["target"]["id"] == "sign_m"
    finally:
        runtime.close()


def test_unsupported_source_statement_stops_before_provider_call(tmp_path):
    runtime = _runtime(tmp_path)
    value = proposal()
    value["structure"]["statements"][0]["status"] = "unsupported"
    value["structure"]["statements"][0]["note"] = "Time arithmetic is not represented by the current action contract."
    try:
        with patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(
            runtime, "_call_generation_chat", return_value={"choices": [{"message": {"content": json.dumps(value)}, "finish_reason": "stop"}]}):
            draft = runtime.prepare_requirement_clarification(payload())
        resolved = runtime.resolve_requirement_clarification(draft["clarification_id"], response(draft))
        job = queue(runtime, resolved)
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("unsupported source obligation")):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        assert job.result["status"] == "unsupported", job.error
        assert any(item["target"]["kind"] == "statement" and item["target"]["id"] == "statement_1"
                   and item["source"]["spans"] for item in job.result["clarification_items"])
        assert job.result["accepted"] is False
    finally:
        runtime.close()


def test_runtime_retrieval_uses_reviewed_structure_and_rejects_stale_handoff(tmp_path, monkeypatch):
    from sylph_tr.hashing import canonical_sha256
    runtime = _runtime(tmp_path)
    monkeypatch.setenv("SYLPH_TR_LAYER1_QUERY_STRATEGY", "B")
    try:
        resolved = prepare(runtime)
        job = queue(runtime, resolved, text_rag_enabled=True)
        packet = runtime._build_workflow_retrieval(job, phase="initial", natural_language=job.natural_language,
                                                   requirement_environment=job.requirement_environment, atomic_only=True)
        context = runtime._workflow_retrieval_context(job, packet)
        assert context["binding"].get("layer1_output_sha256") == job.layer1_output["content_sha256"]
        assert context["query_context"]["layer1"]["strategy"] == "B"
        job.layer1_output["sections"]["participants"]["text"] = "changed review"
        job.layer1_output["content_sha256"] = canonical_sha256({k: v for k, v in job.layer1_output.items() if k != "content_sha256"})
        with pytest.raises(ValueError, match="handoff|review|clarification"):
            runtime._workflow_retrieval_context(job, packet)
    finally:
        runtime.close()


def test_runtime_can_select_public_card_document_projection(tmp_path, monkeypatch):
    runtime = _runtime(tmp_path)
    monkeypatch.setenv("SYLPH_TR_PUBLIC_CARD_ANALYSIS_REVISION", "1.1")
    try:
        job = queue(runtime, prepare(runtime), text_rag_enabled=True)
        packet = runtime._build_workflow_retrieval(
            job, phase="initial", natural_language=job.natural_language,
            requirement_environment=job.requirement_environment, atomic_only=True)
        context = runtime._workflow_retrieval_context(job, packet)
        assert context["binding"]["document_analysis_revision"] == "1.1"
        assert context["ranking"]["schema_version"] == "sylph-tr.semantic-action-ranking/2.1"
    finally:
        runtime.close()


def test_runtime_retrieval_rejects_rehashed_review_revision_change(tmp_path):
    from sylph_tr.hashing import canonical_sha256
    runtime = _runtime(tmp_path)
    try:
        resolved = prepare(runtime)
        job = queue(runtime, resolved, text_rag_enabled=True)
        packet = runtime._build_workflow_retrieval(job, phase="initial", natural_language=job.natural_language,
                                                   requirement_environment=job.requirement_environment, atomic_only=True)
        job.layer1_output["binding"]["review_revision"] += 1
        job.layer1_output["content_sha256"] = canonical_sha256({
            k: v for k, v in job.layer1_output.items() if k != "content_sha256"})
        with pytest.raises(ValueError, match="handoff|review|clarification"):
            runtime._workflow_retrieval_context(job, packet)
    finally:
        runtime.close()


def test_structured_model_input_binds_the_actual_retrieval_evidence(tmp_path):
    from sylph_tr.generation.planning.semantic_action_plan import semantic_action_plan_contract
    from sylph_tr.runtime.providers.layer2_prompt import structured_layer2_messages
    from sylph_tr.runtime.providers.call_evidence import (
        build_model_call_record, derive_prompt_context, model_call_evidence_root,
        persist_model_call_evidence, retrieval_context_binding, verify_native_retrieval_message,
    )
    from tools.evidence.verify_call_evidence import verify_workflow
    from sylph_tr.hashing import canonical_sha256
    runtime = _runtime(tmp_path)
    try:
        resolved = prepare(runtime)
        job = queue(runtime, resolved, text_rag_enabled=True)
        packet = runtime._build_workflow_retrieval(job, phase="initial", natural_language=job.natural_language,
                                                   requirement_environment=job.requirement_environment, atomic_only=True)
        guidance = runtime._workflow_prompt_guidance(job, packet)
        runtime._model_call_context.workflow_id = job.workflow_id
        runtime._model_call_context.node = "generate"
        messages = structured_layer2_messages(runtime, [{"role": "system", "content": "Generate"},
            {"role": "user", "content": json.dumps(guidance)}], semantic_action_plan_contract(job.requirement_environment))
        prompt = json.loads(messages[-1]["content"])
        delivered = derive_prompt_context(messages)
        matched, ids = retrieval_context_binding(delivered, packet)
        assert ids and matched, "actual atomic guidance must be counted and checked against its source"
        assert prompt["retrieval_context_sha256"] == canonical_sha256(delivered)
        native = runtime._workflow_retrieval_context(job, packet)
        report = verify_native_retrieval_message(native, {"messages": messages}, packet)
        assert report["passed"], report
        changed_messages = deepcopy(messages)
        changed_packet = json.loads(changed_messages[-1]["content"])
        changed_packet["retrieval_context"]["retrieval_search_binding"]["candidate_id"] = "another-candidate"
        changed_packet["retrieval_context_sha256"] = canonical_sha256(changed_packet["retrieval_context"])
        changed_messages[-1]["content"] = json.dumps(changed_packet)
        assert not verify_native_retrieval_message(native, {"messages": changed_messages}, packet)["passed"]
        artifact_root = tmp_path / "call-evidence"
        request = {"model": "fixture", "messages": messages}
        response = {"choices": [{"message": {"content": "{}"}}]}
        record = build_model_call_record(model_call_id="call-1", workflow_id=job.workflow_id,
            round_index=1, langgraph_node="generate", purpose="semantic_actions", model="fixture",
            provider_attempt=1, request_payload=request, context_payload=delivered,
            retrieval_payload=packet, response_payload=response, source_text=job.natural_language,
            provider_called=True, success=True, usage={})
        record = persist_model_call_evidence(artifacts_root=artifact_root, record=record,
            request_payload=request, context_payload=delivered, retrieval_payload=packet,
            response_payload=response, source_text=job.natural_language)
        evidence_root = model_call_evidence_root([record])
        bindings = {"model_call_evidence_root_sha256": evidence_root}
        result = {"model_call_records": [record], "retrieval_search_audit": [native],
            "model_call_evidence_root_sha256": evidence_root,
            "artifact_bindings": bindings, "artifact_bindings_sha256": canonical_sha256(bindings),
            "certificate_evidence_chain": {},
            "certificate_evidence_chain_sha256": canonical_sha256({})}
        workflow_file = artifact_root / "generation-workflows" / job.workflow_id / "workflow.json"
        workflow_file.parent.mkdir(parents=True)
        workflow_file.write_text(json.dumps({"result": result}), encoding="utf-8")
        assert verify_workflow(artifact_root, job.workflow_id)["passed"]
        result["retrieval_search_audit"] = []
        workflow_file.write_text(json.dumps({"result": result}), encoding="utf-8")
        assert not verify_workflow(artifact_root, job.workflow_id)["passed"]
        result["retrieval_search_audit"] = [native]
        stripped_request = deepcopy(request)
        stripped_packet = json.loads(stripped_request["messages"][-1]["content"])
        stripped_packet["retrieval_context"].pop("retrieval_search_binding")
        stripped_packet["retrieval_context_sha256"] = canonical_sha256(stripped_packet["retrieval_context"])
        stripped_request["messages"][-1]["content"] = json.dumps(stripped_packet)
        stripped_context = stripped_packet["retrieval_context"]
        stripped_record = build_model_call_record(model_call_id="call-1", workflow_id=job.workflow_id,
            round_index=1, langgraph_node="generate", purpose="semantic_actions", model="fixture",
            provider_attempt=1, request_payload=stripped_request, context_payload=stripped_context,
            retrieval_payload=packet, response_payload=response, source_text=job.natural_language,
            provider_called=True, success=True, usage={})
        stripped_record = persist_model_call_evidence(artifacts_root=artifact_root, record=stripped_record,
            request_payload=stripped_request, context_payload=stripped_context,
            retrieval_payload=packet, response_payload=response, source_text=job.natural_language)
        stripped_root = model_call_evidence_root([stripped_record])
        stripped_bindings = {"model_call_evidence_root_sha256": stripped_root}
        result.update(model_call_records=[stripped_record], model_call_evidence_root_sha256=stripped_root,
            artifact_bindings=stripped_bindings,
            artifact_bindings_sha256=canonical_sha256(stripped_bindings))
        workflow_file.write_text(json.dumps({"result": result}), encoding="utf-8")
        assert not verify_workflow(artifact_root, job.workflow_id)["passed"]
        modified = deepcopy(delivered)
        modified["atomic_guidance"]["operators"][0]["contract"]["preconditions"] = ["silently changed semantics"]
        assert retrieval_context_binding(modified, packet)[0] is False
    finally:
        runtime.close()


def test_no_rag_structured_model_input_has_native_empty_public_delivery(tmp_path):
    from sylph_tr.generation.planning.semantic_action_plan import semantic_action_plan_contract
    from sylph_tr.rag.actual_end_to_end_acceptance import _verify_delivery
    from sylph_tr.runtime.providers.layer2_prompt import structured_layer2_messages

    runtime = _runtime(tmp_path)
    try:
        resolved = prepare(runtime)
        job = queue(runtime, resolved, text_rag_enabled=False)
        packet = runtime._build_workflow_retrieval(
            job, phase="initial", natural_language=job.natural_language,
            requirement_environment=job.requirement_environment, atomic_only=True)
        guidance = runtime._workflow_prompt_guidance(job, packet)
        runtime._model_call_context.workflow_id = job.workflow_id
        runtime._model_call_context.node = "generate"
        messages = structured_layer2_messages(
            runtime, [{"role": "system", "content": "Generate"},
                      {"role": "user", "content": json.dumps(guidance)}],
            semantic_action_plan_contract(job.requirement_environment))
        native = runtime._workflow_retrieval_context(job, packet)
        directory = tmp_path / "no-rag-call"
        directory.mkdir()
        (directory / "request.json").write_text(
            json.dumps({"model": "fixture", "messages": messages}), encoding="utf-8")
        (directory / "retrieval.json").write_text(json.dumps(packet), encoding="utf-8")
        context_file = tmp_path / "no-rag-native-context.json"
        context_file.write_text(json.dumps(native), encoding="utf-8")
        _verify_delivery(
            {"model_call_directory": str(directory),
             "native_context": {"path": str(context_file),
                                "sha256": hashlib.sha256(context_file.read_bytes()).hexdigest()}},
            directories=[str(directory)],
            workflow={"options": {"provider": "deepseek"},
                      "input": {"layer1_output": job.layer1_output}},
            release_sha256="a" * 64, host_config_sha256="b" * 64,
            require_rag=False)
    finally:
        runtime.close()


def test_structured_model_input_rejects_private_task_context_added_at_transport(tmp_path):
    from sylph_tr.runtime.providers.layer2_prompt import structured_layer2_messages

    runtime = _runtime(tmp_path)
    try:
        job = queue(runtime, prepare(runtime))
        runtime._model_call_context.workflow_id = job.workflow_id
        runtime._model_call_context.node = "generate"
        user_packet = {"protocol_id": job.layer1_output["binding"]["protocol_id"],
                       "goal_interface": {"property_ast": {"hidden_goal": "PRIVATE_TARGET_SENTINEL"}}}
        with pytest.raises(ValueError, match="layer2.private_input: property_ast"):
            structured_layer2_messages(runtime, [
                {"role": "system", "content": "Generate"},
                {"role": "user", "content": json.dumps(user_packet)},
            ], {"type": "object"})
    finally:
        runtime.close()


def test_requirement_plan_repair_wire_keeps_previous_candidate_and_public_feedback(tmp_path):
    from sylph_tr.runtime.providers.layer2_prompt import structured_layer2_messages

    runtime = _runtime(tmp_path)
    try:
        job = queue(runtime, prepare(runtime))
        runtime._model_call_context.workflow_id = job.workflow_id
        runtime._model_call_context.node = "requirement_semantic_plan_repair"
        previous = {"schema_version": "sylph-tr.requirement-semantic-plan/1.0",
                    "protocol_id": job.layer1_output["binding"]["protocol_id"], "messages": []}
        original = {"protocol_id": previous["protocol_id"], "previous_candidate": previous,
                    "host_diagnostic": {"code": "semantic.field", "path": "messages[0]",
                                        "message": "PRIVATE_PROVER_SENTINEL"},
                    "repair_instruction": "Fix the public diagnostic while retaining other choices."}
        messages = structured_layer2_messages(runtime, [
            {"role": "system", "content": "Repair requirements"},
            {"role": "user", "content": json.dumps(original)},
        ], {"type": "object"})
        sent = json.loads(messages[-1]["content"])
        assert sent["candidate_context"]["candidate"] == previous
        assert sent["candidate_context"]["public_diagnostics"] == [
            {"code": "semantic.field", "path": "messages[0]"}]
        assert sent["candidate_context"]["modification_scope"] == {"kind": "replace_requirement_semantic_plan"}
        assert sent["task_context"]["repair_instruction"] == original["repair_instruction"]
        assert "PRIVATE_PROVER_SENTINEL" not in json.dumps(messages)
        without_candidate = {key: value for key, value in original.items() if key != "previous_candidate"}
        with pytest.raises(ValueError, match="previous plan"):
            structured_layer2_messages(runtime, [
                {"role": "system", "content": "Repair requirements"},
                {"role": "user", "content": json.dumps(without_candidate)},
            ], {"type": "object"})
    finally:
        runtime.close()


def test_structured_local_repair_wire_preserves_full_candidate_and_other_steps(tmp_path):
    runtime = _runtime(tmp_path)
    broken = base_plan()
    broken["steps"][1]["operations"].pop(1)
    patch_result = {"schema_version": "sylph-tr.semantic-action-plan-patch/1.0", "protocol_id": "SignedChallenge",
                    "step_id": "AliceResponse", "operations": base_plan()["steps"][1]["operations"]}
    answers, wires, evaluated = [broken, patch_result], [], []

    def http(request, **kwargs):
        wires.append(json.loads(request.data))
        return io.BytesIO(json.dumps({"choices": [{"message": {"content": json.dumps(answers.pop(0))}, "finish_reason": "stop"}]}).encode())

    def pipeline(**kwargs):
        evaluated.append(deepcopy(kwargs["semantic_action_plan"]))
        if len(evaluated) == 1:
            return {"status": "semantic_action_rejected", "accepted": False,
                    "diagnostic": {"code": "scope.unbound_value", "path": "steps[1].operations[1]", "message": "private diagnostic text"}}
        return {"status": "semantic_fidelity_required", "accepted": False, "semantic_fidelity_passed": False,
                "executability_proved": True, "security_goal_proved": True}

    try:
        job = queue(runtime, prepare(runtime), provider="deepseek")
        with patch("sylph_tr.benchmark.server.urlopen", side_effect=http), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline", side_effect=pipeline):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        assert len(wires) == 2, job.error
        actual = json.loads(wires[1]["messages"][-1]["content"])
        assert actual["candidate_context"]["candidate"] == broken
        assert actual["candidate_context"]["modification_scope"] == {"kind": "replace_step_operations", "step_id": "AliceResponse"}
        assert len(actual["layer1_output"]["structure"]["modules"]) == 6
        assert "private diagnostic text" not in json.dumps(actual)
        assert evaluated == [broken, base_plan()]
        assert job.state == "awaiting_fidelity", job.error
        attempts = [a for a in job.result["semantic_action_repairs"] if "proposed_patch" in a]
        assert attempts[0]["immutable_steps_preserved"] is True
    finally:
        runtime.close()


def test_host_passes_reviewed_handoff_to_every_verification_and_exposes_alignment(tmp_path):
    from sylph_tr.runtime.workflow.semantic_action_pipeline import SemanticActionPipelineConfig
    runtime = _runtime(tmp_path)
    try:
        job = queue(runtime, prepare(runtime))
        alignment = {"status": "needs_review", "has_definite_conflicts": False, "facts": [], "coverage": {"statements": []}}
        with patch("sylph_tr.benchmark.server.run_semantic_action_pipeline", return_value={"status": "semantic_fidelity_required", "accepted": False,
                                                                                          "layer1_output_alignment": alignment}) as verify:
            result = runtime._run_bound_semantic_pipeline(job, run_id="alignment-adapter", requirement_environment=job.requirement_environment,
                semantic_action_plan=base_plan(), config=SemanticActionPipelineConfig(tamarin="unused", artifact_dir=tmp_path))
        assert verify.call_args.kwargs.get("layer1_output") == job.layer1_output
        runtime._update_workflow_job(job.workflow_id, result=result)
        assert job.public_dict().get("layer1_output_alignment") == alignment
        stored = json.loads((runtime._workflow_job_dir(job.workflow_id) / "workflow.json").read_text(encoding="utf-8"))
        assert stored["layer1_output_alignment"] == alignment
    finally:
        runtime.close()


@pytest.mark.parametrize("raw_environment", [False, True])
def test_structured_frozen_review_reaches_checks_without_generation_and_survives_retry(tmp_path, raw_environment):
    from unit.test_layer1_outline import frozen_review_input
    from integration.test_frozen_document_model_workflow import start
    from integration.test_semantic_action_pipeline import adapter
    request = frozen_review_input()
    if raw_environment:
        from unit.test_semantic_action_plan import base_environment
        request["requirement_environment"] = base_environment()
    runtime = _runtime(tmp_path)
    runtime.tamarin = str(adapter(tmp_path))
    try:
        with patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(
            runtime, "_call_generation_chat", return_value={"choices": [{"message": {"content": json.dumps(proposal())}, "finish_reason": "stop"}]}):
            draft = runtime.prepare_requirement_clarification(request)
        resolved = runtime.resolve_requirement_clarification(draft["clarification_id"], response(draft))
        job = start(runtime, {"clarification_id": resolved["clarification_id"]})
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("frozen review invoked generation")), patch.object(
            runtime, "_build_workflow_retrieval", side_effect=AssertionError("frozen review invoked RAG")):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        done = runtime.get_generation_workflow(job.workflow_id)
        assert done.natural_language == request["natural_language"]
        assert done.result["source_admission"]["allowed_to_search"] is False
        assert done.result["layer1_output_alignment"]["binding"]["layer1_output_sha256"] == job.layer1_output["content_sha256"]
        assert done.result["model_call_records"] == []
        assert done.result["semantic_action_repairs"] == []
        assert done.fixed_semantic_action_plan == request["fixed_semantic_action_plan"]
        assert not done.public_dict()["accepted"]
        from sylph_tr.runtime.api.runtime_clarification import validate_workflow_clarification
        job.payload.fixed_semantic_action_plan = deepcopy(job.fixed_semantic_action_plan)
        job.payload.fixed_semantic_action_plan["steps"][0]["operations"].pop()
        with pytest.raises(ValueError, match="clarification.binding"):
            validate_workflow_clarification(runtime, job)
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    try:
        old = restored.get_generation_workflow(job.workflow_id)
        with patch.object(restored, "_require_capability"), patch.object(restored._task_executor, "submit"):
            retry = restored.retry_generation_workflow(old.workflow_id)
        assert retry.layer1_output == old.layer1_output
        assert retry.document_contract == request["document_contract"]
        assert retry.fixed_semantic_action_plan == request["fixed_semantic_action_plan"]
    finally:
        restored.close()
