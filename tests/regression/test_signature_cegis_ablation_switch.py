"""C/D must share the canonical path without silently enabling feedback in C."""

import threading
from unittest.mock import patch

import pytest

from integration.test_semantic_action_server_adapter import (
    _runtime,
    _synthetic_bound_counterexample,
    search_design_contract,
)
from unit.test_signature_goal_search import signature_goal


@pytest.mark.parametrize("enabled", [False, True])
def test_operator_feedback_switch_controls_research_and_survives_restore_retry(tmp_path, enabled):
    runtime = _runtime(tmp_path)
    try:
        source = "Authenticate Applicant to Authority."
        goal = signature_goal()
        contract = search_design_contract(goal, source)
        with patch.object(runtime, "_require_capability"), patch.object(runtime, "_codex_app_readiness", return_value={"ready":True}), patch.object(runtime._task_executor,"submit"):
            job=runtime.start_semantic_action_workflow({"natural_language": source,
                "signature_goal": goal, "document_contract": contract, "executable_operator_mode":True,
                "text_rag_enabled":False, "operator_cegis_enabled":enabled})
        candidates=[]
        def pipeline(**kwargs):
            candidates.append(kwargs["operator_composition"]["search"]["accepted_candidate_id"])
            if len(candidates)==1:
                # Offline transport double with real compiler/model bindings;
                # this authorizes no proof result or final acceptance.
                return _synthetic_bound_counterexample(kwargs, "HostInjectiveAgreement")
            return {"status":"semantic_fidelity_required","accepted":False,"semantic_fidelity_passed":False,
                    "executability_proved":True,"security_goal_proved":True,"proofs":[]}
        with patch.object(runtime,"_call_generation_chat",side_effect=AssertionError("No LLM fallback in C or D")), patch(
                "sylph_tr.benchmark.server.run_semantic_action_pipeline",side_effect=pipeline):
            runtime._execute_semantic_action_workflow(job.workflow_id,threading.Event())
        done=runtime.get_generation_workflow(job.workflow_id)
        assert len(candidates)==(2 if enabled else 1)
        assert done.state==("awaiting_fidelity" if enabled else "rejected")
        assert done.result["accepted"] is False
        assert done.public_dict()["options"]["operator_cegis_enabled"] is enabled
        history=done.result["operator_cegis"]
        assert ("blocking_constraint" in history[0]) is enabled
        if not enabled:
            assert history[0]["terminal_reason"]=="operator_cegis_disabled"
        else:
            assert candidates[0] != candidates[1]
            analyses = history[0].get("attack_slices", [])
            assert len(analyses) == 1, "CEGIS must bind its blocking constraint to an audited attack slice"
            assert analyses[0]["actions"] and analyses[0]["rollback"] is None
            assert history[0]["blocking_constraint"]["attack_slice_sha256s"] == [analyses[0]["analysis_sha256"]]
        original_id=job.workflow_id
    finally:
        runtime.close()
    restored=_runtime(tmp_path)
    try:
        original=restored.get_generation_workflow(original_id)
        assert original.public_dict()["options"]["operator_cegis_enabled"] is enabled
        with patch.object(restored,"_require_capability"), patch.object(restored,"_codex_app_readiness",return_value={"ready":True}), patch.object(restored._task_executor,"submit"):
            retried=restored.retry_generation_workflow(original_id)
        assert retried.public_dict()["options"]["operator_cegis_enabled"] is enabled
        assert retried.signature_goal==original.signature_goal
        assert retried.document_contract==original.document_contract
    finally:
        restored.close()


@pytest.mark.parametrize("invalid", ["false", 0, None, []])
def test_feedback_switch_rejects_nonboolean_values(tmp_path,invalid):
    runtime=_runtime(tmp_path)
    try:
        with patch.object(runtime,"_require_capability"), patch.object(runtime,"_codex_app_readiness",return_value={"ready":True}), patch.object(runtime._task_executor,"submit"):
            with pytest.raises(ValueError,match="operator_cegis_enabled"):
                runtime.start_semantic_action_workflow({"natural_language":"Authenticate.",
                    "signature_goal":signature_goal(),"executable_operator_mode":True,
                    "text_rag_enabled":False,"operator_cegis_enabled":invalid})
    finally:
        runtime.close()


def test_unbound_falsified_label_cannot_trigger_operator_research(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        source = "Authenticate Applicant to Authority."
        goal = signature_goal()
        with patch.object(runtime, "_require_capability"), patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({"natural_language": source,
                "signature_goal": goal, "document_contract": search_design_contract(goal, source), "executable_operator_mode": True,
                "text_rag_enabled": False, "operator_cegis_enabled": True})
        candidates = []
        def pipeline(**kwargs):
            candidates.append(kwargs["operator_composition"]["search"]["accepted_candidate_id"])
            return {"status": "counterexample", "accepted": False, "semantic_fidelity_passed": False,
                    "executability_proved": True, "security_goal_proved": False,
                    "proofs": [{"lemma": "HostInjectiveAgreement", "trace_quantifier": "all-traces", "status": "falsified"}]}
        with patch("sylph_tr.benchmark.server.run_semantic_action_pipeline", side_effect=pipeline):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        done = runtime.get_generation_workflow(job.workflow_id)
        assert len(candidates) == 1
        history = done.result["operator_cegis"]
        assert history[0]["terminal_reason"] == "operator_counterexample_evidence_invalid"
        assert "blocking_constraint" not in history[0]
        assert done.result["accepted"] is False
    finally:
        runtime.close()


def test_bound_counterexample_without_design_authority_cannot_trigger_research(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        goal = signature_goal()
        with patch.object(runtime, "_require_capability"), patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({"natural_language": "Authenticate Applicant to Authority.",
                "signature_goal": goal, "executable_operator_mode": True,
                "text_rag_enabled": False, "operator_cegis_enabled": True})
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("no unauthorized redesign")), patch(
                "sylph_tr.benchmark.server.run_semantic_action_pipeline",
                side_effect=lambda **kwargs: _synthetic_bound_counterexample(kwargs, "HostInjectiveAgreement")) as pipeline:
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        done = runtime.get_generation_workflow(job.workflow_id)
        assert pipeline.call_count == 1
        assert done.signature_goal == goal
        assert done.state == "rejected"
        assert done.result["accepted"] is False
        assert done.result["repair_disposition"] == "needs_authorized_revision"
        history = done.result["operator_cegis"]
        assert history[0]["terminal_reason"] == "needs_authorized_revision"
        assert "blocking_constraint" not in history[0]
    finally:
        runtime.close()
