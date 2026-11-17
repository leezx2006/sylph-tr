from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import threading
from unittest.mock import patch

import pytest

from sylph_tr.benchmark.server import (
    BenchmarkApiRuntime,
    _make_requirement_checkpoint,
    _make_semantic_action_checkpoint,
    _validated_requirement_checkpoint,
    _validated_semantic_action_checkpoint,
)
from sylph_tr.generation.requirement_semantic_plan import (
    elaborate_requirement_semantic_plan,
)
from sylph_tr.generation.semantic_action_plan import SEMANTIC_ACTION_PLAN_PATCH_VERSION
from sylph_tr.generation.signature_operator_search import (
    SIGNATURE_OPERATOR_SEARCH_VERSION,
)
from sylph_tr.hashing import canonical_sha256

from unit.test_semantic_action_plan import base_environment, base_plan, session_secret_fixture
from unit.test_requirement_semantic_plan import signed_challenge_requirement_plan
from unit.test_signature_goal_search import signature_goal


class _OfflineBenchmarkApiRuntime(BenchmarkApiRuntime):
    """Exercise semantic workflows without requesting an unconfigured RAG catalog."""

    def start_semantic_action_workflow(self, payload, **kwargs):
        return super().start_semantic_action_workflow(
            {"text_rag_enabled": False, **payload}, **kwargs
        )


def _runtime(tmp_path: Path) -> BenchmarkApiRuntime:
    root = Path(__file__).resolve().parents[2]
    return _OfflineBenchmarkApiRuntime(
        repository_root=root,
        cases_path=root / "benchmarks" / "sylph_tr_legacy" / "cases" / "smoke_executable",
        artifacts_root=tmp_path / "artifacts",
        tamarin=__import__("sys").executable,
        deepseek_api_key="fixture",
        codex_cli_path=__import__("sys").executable,
        executable_operator_mode_default=False,
    )


def _synthetic_bound_counterexample(kwargs, lemma):
    """Transport double with real compiler bindings, not a Tamarin proof."""
    from sylph_tr.benchmark.semantic_action_pipeline import _bind_executable_operator_provenance
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan
    from sylph_tr.verification.proofs import extract_attack_trace

    projection = _bind_executable_operator_provenance(
        compile_semantic_action_plan(kwargs["semantic_action_plan"], kwargs["requirement_environment"]),
        kwargs["semantic_action_plan"], kwargs["operator_composition"],
    )
    stdout = f"case case_1\nSOLVED // trace found\n{lemma} (all-traces): falsified (4 steps)\n"
    return {"status": "counterexample", "accepted": False, "semantic_fidelity_passed": False,
            "executability_proved": True, "security_goal_proved": False,
            "model_sha256": projection["compiled_protocol"]["model_sha256"],
            "projection_sha256": projection["projection_sha256"], "typed_action_ir": projection["typed_action_ir"],
            "proofs": [{"lemma": lemma, "status": "falsified", "return_code": 0,
                        "output_truncated": False, "stdout": stdout, "stderr": "",
                        "attack_trace": extract_attack_trace(lemma, stdout)}]}


@pytest.mark.parametrize("construction", ["flat", "staged"])
@pytest.mark.parametrize("key_mode", ["registered", "derived_pinned"])
def test_signature_goal_uses_canonical_search_without_model_action_generation(tmp_path, construction, key_mode):
    runtime = _runtime(tmp_path)
    try:
        goal = signature_goal()
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Authenticate Applicant to Authority and agree on scope and context.",
                "signature_goal": goal, "executable_operator_mode": True,
                "text_rag_enabled": False,
                "synthesis_constraints": {"transcript_construction_order": [construction], "public_key_mode": key_mode},
            })
        assert job.public_dict()["input"]["signature_goal"] == goal
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("No model action generation permitted")), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            return_value={"status": "semantic_fidelity_required", "accepted": False, "semantic_fidelity_passed": False, "executability_proved": True, "security_goal_proved": True, "proofs": []},
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished.state == "awaiting_fidelity", finished.error
        composition = finished.result["operator_composition"]
        message_count = composition["goal_search"]["accepted_design"]["message_count"]
        assert 0 < message_count <= goal["max_messages"]
        assert message_count == len(composition["augmented_requirement_environment"]["messages"])
        assert composition["signature_goal"] == goal
        assert composition["goal_search"]["accepted_design"]["transcript_construction"] == construction
        assert composition["goal_search"]["public_key_mode"] == key_mode
        assert finished.public_dict()["semantic_fidelity_passed"] is False
    finally:
        runtime.close()


@pytest.mark.parametrize("goal_version, key_available, expected_state", [
    ("sylph-tr.signature-goal/3.0", True, "awaiting_fidelity"),
    ("sylph-tr.signature-goal/3.0", False, "failed"),
    ("sylph-tr.signature-goal/2.0", True, "failed"),
    ("sylph-tr.signature-goal/2.0", False, "failed"),
    ("sylph-tr.signature-goal/1.0", None, "failed"),
])
def test_signature_goal_mode_asks_model_only_for_closed_goal_then_searches(tmp_path, goal_version, key_available, expected_state):
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Authority authenticates Applicant and agrees on scope.",
                "protocol_id": "NaturalSignature", "provider": "codex_app_cli",
                "signature_goal_mode": True, "executable_operator_mode": True,
                "text_rag_enabled": False,
            })
        returned = signature_goal()
        returned["protocol_id"] = "NaturalSignature"
        returned["schema_version"] = goal_version
        if key_available is not None:
            returned["signing_key_available"] = key_available
        if goal_version == "sylph-tr.signature-goal/3.0":
            returned.update(commit_order="after_verification", anonymity_required=False, unavailable_verifier_fields=[])
        calls = []
        pipeline_inputs = []
        def fake_chat(**kwargs):
            calls.append(kwargs)
            assert set(kwargs["response_schema"]["properties"]).isdisjoint({"messages", "transcripts", "events", "states"})
            return deepcopy(returned)
        def fake_pipeline(**kwargs):
            pipeline_inputs.append(kwargs)
            assert kwargs["operator_composition"]["search"]["lowering_mode"] == "knowledge_witness_direct"
            return {"status": "semantic_fidelity_required", "accepted": False,
                    "semantic_fidelity_passed": False, "executability_proved": True,
                    "security_goal_proved": True}
        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline", side_effect=fake_pipeline
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        public = runtime.get_generation_workflow(job.workflow_id).public_dict()
        assert len(calls) == 1
        assert public["state"] == expected_state, public.get("error")
        if expected_state == "failed":
            assert pipeline_inputs == []
            return
        assert public["input"]["signature_goal"] == returned
        assert public["options"]["signature_goal_mode"] is True
        assert public["requirement_stage"]["mode"] == "model_generated_signature_goal"
        assert public["state"] == "awaiting_fidelity"
    finally:
        runtime.close()


def test_signature_owner_order_reaches_canonical_generation(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        goal = signature_goal()
        goal["inputs"], goal["agreement_fields"] = [], []
        with patch.object(runtime, "_require_capability"), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Applicant authenticates to Authority.",
                "signature_goal": goal, "executable_operator_mode": True, "text_rag_enabled": False,
                "synthesis_constraints": {"challenge_owner_order": ["Applicant", "Authority"]},
            })
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("No model needed")), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            return_value={"status": "semantic_fidelity_required", "accepted": False,
                          "semantic_fidelity_passed": False, "executability_proved": True,
                          "security_goal_proved": True, "proofs": []},
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished.result["operator_composition"]["goal_search"]["accepted_design"]["challenge_owner"] == "Applicant"
        assert finished.public_dict()["semantic_fidelity_passed"] is False
    finally:
        runtime.close()


@pytest.mark.parametrize("change,decision", [
    ({"commit_order": "before_verification"}, "unsatisfiable_in_grammar"),
    ({"freshness_allowed": False}, "unsatisfiable_in_grammar"),
    ({"unavailable_verifier_fields": ["scope"]}, "unsatisfiable_in_grammar"),
    ({"signing_key_available": False}, "unsatisfiable_in_grammar"),
    ({"anonymity_required": True}, "unsupported"),
])
def test_model_negative_goal_retains_rejection_evidence_without_verifier_calls(tmp_path, change, decision):
    from unit.test_signature_goal_negative_contract import explicit_goal
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(runtime, "_codex_app_readiness", return_value={"ready": True}), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Controlled negative goal adapter test.", "protocol_id": "NegativeAdapter",
                "provider": "codex_app_cli", "signature_goal_mode": True,
                "executable_operator_mode": True, "text_rag_enabled": False,
            })
        goal = explicit_goal()
        goal.update(protocol_id="NegativeAdapter", **change)
        with patch.object(runtime, "_call_generation_chat", return_value=goal), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=AssertionError("negative goal must not reach verifier"),
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        public = runtime.get_generation_workflow(job.workflow_id).public_dict()
        assert public["state"] == "failed"
        assert public["input"]["signature_goal"] == goal
        rejection = public["requirement_stage"]["goal_admission"]
        assert rejection["decision"] == decision
        assert rejection["goal_search"]["goal_sha256"] == canonical_sha256(goal)
        assert public["accepted"] is False
        assert not list((tmp_path / "artifacts" / "semantic-action-workflows").glob("**/model.spthy"))
    finally:
        runtime.close()


def test_signature_field_order_reaches_canonical_generation(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        goal = signature_goal()
        goal["inputs"].append({"value_id": "tag", "kind": "payload", "source": "public", "source_role": None})
        with patch.object(runtime, "_require_capability"), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Authenticate with optional tag.", "signature_goal": goal,
                "executable_operator_mode": True, "text_rag_enabled": False,
                "synthesis_constraints": {"signature_field_order": "maximal_first"},
            })
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("No model needed")), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            return_value={"status": "semantic_fidelity_required", "accepted": False,
                          "semantic_fidelity_passed": False, "executability_proved": True,
                          "security_goal_proved": True, "proofs": []},
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished.result["operator_composition"]["goal_search"]["accepted_design"]["additional_signed_fields"] == ["tag"]
    finally:
        runtime.close()


@pytest.mark.parametrize("policy", ["eager_closure", "interleaved"])
def test_canonical_retry_can_select_another_history_without_changing_goal(tmp_path, policy):
    """Workflow control test with a synthetic verifier response, not an attack experiment."""
    runtime = _runtime(tmp_path)
    try:
        goal = signature_goal()
        goal.update(injective=False, freshness_allowed=False, inputs=[], agreement_fields=[], max_messages=2)
        with patch.object(runtime, "_require_capability"), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Noninjective signature agreement without protocol nonces.",
                "signature_goal": goal, "executable_operator_mode": True, "text_rag_enabled": False,
                "synthesis_constraints": {"derivation_policy": policy},
            })
        plans = []
        def verifier_boundary(**kwargs):
            plans.append(deepcopy(kwargs["requirement_environment"]))
            if len(plans) == 1:
                return _synthetic_bound_counterexample(kwargs, "HostNoninjectiveAgreement")
            return {"status": "semantic_fidelity_required", "accepted": False,
                    "semantic_fidelity_passed": False, "executability_proved": True, "security_goal_proved": True}
        with patch.object(runtime, "_call_generation_chat", side_effect=AssertionError("No model needed")), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline", side_effect=verifier_boundary
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished.state == "awaiting_fidelity", finished.error
        assert len(plans) == 2
        assert plans[0]["messages"] != plans[1]["messages"]
        assert all(0 < len(row["messages"]) <= goal["max_messages"] for row in plans)
        assert plans[0]["semantic_relations"] == plans[1]["semantic_relations"]
        assert plans[0]["security_goals"] == plans[1]["security_goals"]
        assert finished.result["operator_composition"]["goal_search"]["knowledge_witness_rank"] == 1
        assert finished.result["operator_composition"]["goal_search"]["knowledge_plan"]["derivation_policy"] == policy
    finally:
        runtime.close()


def test_signature_goal_rejects_a_second_competing_requirement_input(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            with pytest.raises(ValueError, match="mutually exclusive"):
                runtime.start_semantic_action_workflow({
                    "natural_language": "Authenticate.", "signature_goal": signature_goal(),
                    "requirement_environment": base_environment(), "executable_operator_mode": True,
                })
    finally:
        runtime.close()


def test_signature_goal_retry_preserves_goal_not_a_generated_action_checkpoint(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow({
                "natural_language": "Authenticate Applicant to Authority.",
                "signature_goal": signature_goal(), "executable_operator_mode": True,
                "text_rag_enabled": False,
            })
            runtime._update_workflow_job(job.workflow_id, state="interrupted")
            retried = runtime.retry_generation_workflow(job.workflow_id)
        assert retried.public_dict()["input"]["signature_goal"] == signature_goal()
        assert retried.public_dict()["input"]["semantic_action_checkpoint"] is None
        assert retried.public_dict()["options"]["text_rag_enabled"] is False
    finally:
        runtime.close()


def test_semantic_action_job_is_the_host_elaborated_canonical_contract(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob using the registered signing key.",
                    "requirement_environment": base_environment(),
                    "provider": "codex_app_cli",
                    "model": "gpt-5.6-sol",
                    "reasoning_effort": "low",
                }
            )
        public = job.public_dict()
        assert public["workflow_kind"] == "semantic_action"
        assert public["options"]["model_output_authority"] == "semantic_actions_only"
        assert public["strict_endpoint"] == (
            "semantic_fidelity_passed AND executability_proved AND security_goal_proved"
        )
        assert public["input"]["requirement_environment"]["protocol_id"] == "SignedChallenge"
    finally:
        runtime.close()


def test_semantic_action_adapter_prompts_for_actions_only_and_fails_closed_on_fidelity(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob using the registered signing key.",
                    "requirement_environment": base_environment(),
                    "provider": "codex_app_cli",
                }
            )

        captured: dict = {}

        def fake_chat(**kwargs):
            captured.update(kwargs)
            return base_plan()

        def fake_pipeline(**kwargs):
            assert kwargs["semantic_action_plan"] == base_plan()
            return {
                "schema_version": "sylph-tr.semantic-action-pipeline-result/1.0",
                "run_id": job.workflow_id,
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
                "typed_action_ir": {"typed_action_ir_sha256": "a" * 64},
                "rule_seal_report": {"passed": True},
                "static_check": {"status": "passed"},
                "proofs": [{"status": "verified"}, {"status": "verified"}],
                "semantic_fidelity": {"passed": False},
                "result_sha256": "b" * 64,
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        public = finished.public_dict()
        assert public["state"] == "awaiting_fidelity", public.get("error")
        assert public["accepted"] is False
        # The fake pipeline's self-reported proof flags are not public proof authority.
        assert finished.result["executability_proved"] is True
        assert finished.result["security_goal_proved"] is True
        assert public["executability_proved"] is False
        assert public["security_goal_proved"] is False
        assert public["semantic_fidelity_passed"] is False
        schema_text = json.dumps(captured["response_schema"], sort_keys=True)
        for forbidden in (
            "requires_knowledge",
            "let_bindings",
            "state_arguments",
            "raw_tamarin",
            "model_spthy",
        ):
            assert forbidden not in schema_text
        prompt = captured["messages"][1]["content"]
        assert '"security_goals":' not in prompt
        assert "hidden_contract" not in prompt
    finally:
        runtime.close()


def test_executable_operator_mode_skips_free_form_action_generation(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": (
                        "Authenticate Alice to Bob using a registered signing key "
                        "and one fresh challenge."
                    ),
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                    "executable_operator_mode": True,
                }
            )

        model_calls: list[dict] = []

        def fake_chat(**kwargs):
            model_calls.append(kwargs)
            return signed_challenge_requirement_plan()

        def fake_pipeline(**kwargs):
            composition = kwargs["operator_composition"]
            assert composition["supported"] is True
            assert composition["schema_version"] == SIGNATURE_OPERATOR_SEARCH_VERSION
            assert composition["search"]["algorithm"] == "deterministic_best_first"
            assert kwargs["semantic_action_plan"] == composition["semantic_action_plan"]
            assert len(composition["action_origins"]) == sum(
                len(step["operations"])
                for step in composition["semantic_action_plan"]["steps"]
            )
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ), patch(
            "sylph_tr.generation.executable_protocol_operator.compose_signed_challenge_vertical_slice",
            side_effect=AssertionError("legacy vertical slice must not run"),
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        assert len(model_calls) == 1
        assert finished.result["operator_composition"]["supported"] is True
        assert finished.result["rag_isolation"]["retrieved_operator_ids"] == []
        assert finished.result["rag_isolation"]["retrieval_scope"] == "atomic_only"
        assert finished.result["rag_isolation"]["retrieved_atomic_operator_ids"] == []
        assert finished.result["rag_isolation"][
            "atomic_operator_catalog_sha256"
        ]
    finally:
        runtime.close()


def test_operator_workflow_persists_frozen_topology_semantic_constraints(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": (
                        "The verifier confirms the session only after signature "
                        "verification."
                    ),
                    "protocol_id": "ConfirmedSignature",
                    "provider": "codex_app_cli",
                    "executable_operator_mode": True,
                    "synthesis_constraints": {
                        "require_post_verification_confirmation": True,
                        "confirmation_fields": ["session_id"],
                    },
                }
            )

        assert job.synthesis_constraints == {
            "require_post_verification_confirmation": True,
            "confirmation_fields": ["session_id"],
        }
        assert job.public_dict()["options"]["synthesis_constraints"] == (
            job.synthesis_constraints
        )
    finally:
        runtime.close()


def test_executable_operator_mode_researches_after_tamarin_counterexample(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": (
                        "Authenticate Alice to Bob using a registered signing key "
                        "and one fresh challenge."
                    ),
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                    "executable_operator_mode": True,
                }
            )

        pipeline_candidate_ids: list[str] = []
        pipeline_run_ids: list[str] = []

        def fake_pipeline(**kwargs):
            pipeline_run_ids.append(kwargs["run_id"])
            candidate_id = kwargs["operator_composition"]["search"][
                "accepted_candidate_id"
            ]
            pipeline_candidate_ids.append(candidate_id)
            if len(pipeline_candidate_ids) == 1:
                return _synthetic_bound_counterexample(kwargs, "InjectiveAgreement")
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
                "proofs": [{"lemma": "InjectiveAgreement", "status": "verified"}],
            }

        with patch.object(
            runtime,
            "_call_generation_chat",
            return_value=signed_challenge_requirement_plan(),
        ), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        assert len(pipeline_candidate_ids) == 2
        assert pipeline_candidate_ids[0] != pipeline_candidate_ids[1]
        assert len(set(pipeline_run_ids)) == 2
        assert all(
            run_id.startswith(f"{job.workflow_id}-evaluation-")
            for run_id in pipeline_run_ids
        )
        history = finished.result["operator_cegis"]
        assert [row["verification_status"] for row in history] == [
            "counterexample",
            "semantic_fidelity_required",
        ]
        assert history[0]["blocking_constraint"]["kind"] == (
            "exclude_candidate_graph"
        )
        assert history[0]["blocking_constraint"]["claim"] == (
            "conservative_candidate_exclusion_not_root_cause"
        )
        assert finished.public_dict()["operator_cegis"] == history
    finally:
        runtime.close()


def test_public_natural_language_uses_closed_requirement_plan_before_actions(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob using a registered signing key and fresh challenge.",
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                }
            )
        assert job.requirement_environment == {}

        action_plan = base_plan()
        action_plan["steps"][1]["operations"][2]["key_ref"] = "AliceAuthenticationSigningPrivateKey"
        action_plan["steps"][1]["operations"][3]["event_id"] = "InjectiveAgreementRunning"
        action_plan["steps"][2]["operations"][3]["key_ref"] = "AliceAuthenticationVerificationKey"
        action_plan["steps"][2]["operations"][4]["event_id"] = "InjectiveAgreementCommit"
        chats = [signed_challenge_requirement_plan(), action_plan]
        captured: list[dict] = []

        def fake_chat(**kwargs):
            captured.append(kwargs)
            return chats.pop(0)

        def fake_pipeline(**kwargs):
            environment = kwargs["requirement_environment"]
            assert environment["provenance"]["source_kind"] == "model_candidate"
            assert kwargs["semantic_action_plan"] == action_plan
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        assert finished.requirement_environment["protocol_id"] == "SignedChallenge"
        assert finished.result["requirement_stage"]["authority"] == (
            "candidate_until_independent_fidelity_signature"
        )
        assert finished.result["requirement_elaboration"]["deterministic"] is True
        assert captured[0]["schema_name"] == "requirement_semantic_plan"
        assert captured[1]["schema_name"] == "semantic_action_plan"
        requirement_prompt = captured[0]["messages"][1]["content"]
        assert "hidden_contract" not in requirement_prompt
        assert "Property AST" in requirement_prompt
        action_prompt = captured[1]["messages"][1]["content"]
        assert '"security_goals":' not in action_prompt
    finally:
        runtime.close()


def test_rejected_requirement_plan_gets_one_audited_bounded_repair(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob using a registered signing key and fresh challenge.",
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                }
            )

        invalid_requirement = signed_challenge_requirement_plan()
        invalid_requirement["base_values"][0]["source_role"] = "Alice"
        valid_requirement = signed_challenge_requirement_plan()
        action_plan = deepcopy(base_plan())
        action_plan["steps"][1]["operations"][2]["key_ref"] = (
            "AliceAuthenticationSigningPrivateKey"
        )
        action_plan["steps"][1]["operations"][3]["event_id"] = (
            "InjectiveAgreementRunning"
        )
        action_plan["steps"][2]["operations"][3]["key_ref"] = (
            "AliceAuthenticationVerificationKey"
        )
        action_plan["steps"][2]["operations"][4]["event_id"] = (
            "InjectiveAgreementCommit"
        )
        chats = [invalid_requirement, valid_requirement, action_plan]
        captured: list[dict] = []

        def fake_chat(**kwargs):
            captured.append(kwargs)
            return chats.pop(0)

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            return_value={
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
            },
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        attempts = finished.result["requirement_semantic_plan_attempts"]
        assert [row["accepted"] for row in attempts] == [False, True]
        assert attempts[0]["diagnostic"]["code"] == "requirement_plan.public_owner"
        assert captured[0]["schema_name"] == "requirement_semantic_plan"
        assert captured[1]["schema_name"] == "requirement_semantic_plan"
        repair_prompt = json.loads(captured[1]["messages"][1]["content"])
        assert repair_prompt["host_diagnostic"]["code"] == "requirement_plan.public_owner"
        assert repair_prompt["previous_candidate"] == invalid_requirement
        assert captured[2]["schema_name"] == "semantic_action_plan"
    finally:
        runtime.close()


def test_public_requirement_retry_preserves_protocol_id_without_validating_empty_environment(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            original = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Public blind protocol requirement.",
                    "protocol_id": "BlindProtocol",
                    "provider": "codex_app_cli",
                }
            )
        runtime._update_workflow_job(original.workflow_id, state="failed")
        with patch.object(
            runtime, "start_semantic_action_workflow", return_value=original
        ) as start:
            runtime.retry_generation_workflow(original.workflow_id)
        submitted = start.call_args.args[0]
        assert submitted["protocol_id"] == "BlindProtocol"
        assert "requirement_environment" not in submitted
        assert start.call_args.kwargs["retry_of"] == original.workflow_id
    finally:
        runtime.close()


def test_retry_does_not_promote_model_requirement_candidate_to_external_truth(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            original = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Model-derived public requirement.",
                    "protocol_id": "ModelCandidateProtocol",
                    "provider": "codex_app_cli",
                }
            )
        runtime._update_workflow_job(
            original.workflow_id,
            state="rejected",
            requirement_environment=base_environment(),
            result={
                **dict(original.result or {}),
                "requirement_stage": {
                    "mode": "constrained_model_candidate",
                    "protocol_id": "ModelCandidateProtocol",
                    "complete": True,
                },
            },
        )
        with patch.object(
            runtime, "start_semantic_action_workflow", return_value=original
        ) as start:
            runtime.retry_generation_workflow(original.workflow_id)
        submitted = start.call_args.args[0]
        assert submitted["protocol_id"] == "ModelCandidateProtocol"
        assert "requirement_environment" not in submitted
    finally:
        runtime.close()


def test_retry_reuses_a_hash_bound_requirement_candidate_checkpoint(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    source = "Authenticate Alice to Bob using a signed fresh challenge."
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            original = runtime.start_semantic_action_workflow(
                {
                    "natural_language": source,
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                }
            )
        plan = signed_challenge_requirement_plan()
        runtime._update_workflow_job(
            original.workflow_id,
            state="failed",
            requirement_environment=base_environment(),
            result={
                **dict(original.result or {}),
                "requirement_stage": {
                    "mode": "constrained_model_candidate",
                    "protocol_id": "SignedChallenge",
                    "complete": True,
                },
                "requirement_semantic_plan": plan,
            },
        )
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            retried = runtime.retry_generation_workflow(original.workflow_id)

        assert retried.requirement_environment == {}
        assert retried.requirement_checkpoint is not None
        assert retried.requirement_checkpoint["requirement_semantic_plan"] == plan
        assert retried.requirement_checkpoint["natural_language_sha256"]
        assert retried.result["requirement_stage"]["mode"] == (
            "constrained_model_candidate_checkpoint"
        )
        public = retried.public_dict()
        assert public["input"]["requirement_environment"] == {}
        assert public["input"]["requirement_checkpoint"][
            "requirement_semantic_plan_sha256"
        ]
    finally:
        runtime.close()


def test_checkpoint_resume_skips_requirement_model_call_and_revalidates_hashes(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    source = "Authenticate Alice to Bob using a signed fresh challenge."
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            original = runtime.start_semantic_action_workflow(
                {
                    "natural_language": source,
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                }
        )
        requirement_plan = signed_challenge_requirement_plan()
        action_plan = deepcopy(base_plan())
        action_plan["steps"][1]["operations"][2]["key_ref"] = (
            "AliceAuthenticationSigningPrivateKey"
        )
        action_plan["steps"][1]["operations"][3]["event_id"] = (
            "InjectiveAgreementRunning"
        )
        action_plan["steps"][2]["operations"][3]["key_ref"] = (
            "AliceAuthenticationVerificationKey"
        )
        action_plan["steps"][2]["operations"][4]["event_id"] = (
            "InjectiveAgreementCommit"
        )
        runtime._update_workflow_job(
            original.workflow_id,
            state="failed",
            requirement_environment=base_environment(),
            result={
                **dict(original.result or {}),
                "requirement_stage": {
                    "mode": "constrained_model_candidate",
                    "protocol_id": "SignedChallenge",
                    "complete": True,
                },
                "requirement_semantic_plan": requirement_plan,
                "semantic_action_plan": action_plan,
            },
        )
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            resumed = runtime.retry_generation_workflow(original.workflow_id)

        schemas: list[str] = []

        def fake_chat(**kwargs):
            schemas.append(kwargs["schema_name"])
            raise AssertionError("a replayable action checkpoint must skip the model")

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            return_value={
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
            },
        ):
            runtime._execute_semantic_action_workflow(
                resumed.workflow_id, threading.Event()
            )

        finished = runtime.get_generation_workflow(resumed.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        assert schemas == []
        assert resumed.semantic_action_checkpoint is not None
        assert finished.result["requirement_semantic_plan_attempts"][0][
            "trigger"
        ] == "validated_retry_checkpoint"
        assert finished.result["requirement_stage"]["authority"].startswith(
            "revalidated_candidate_checkpoint"
        )

        tampered = deepcopy(resumed.requirement_checkpoint)
        assert tampered is not None
        tampered["requirement_environment_sha256"] = "0" * 64
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            try:
                runtime.start_semantic_action_workflow(
                    {
                        "natural_language": source,
                        "protocol_id": "SignedChallenge",
                        "provider": "codex_app_cli",
                    },
                    requirement_checkpoint=tampered,
                )
            except ValueError as exc:
                assert "environment hash mismatch" in str(exc)
            else:  # pragma: no cover - fail-closed assertion
                raise AssertionError("tampered Requirement checkpoint was accepted")
    finally:
        runtime.close()


def test_local_restore_migrates_only_hash_bound_legacy_checkpoint_pair() -> None:
    source = "Authenticate Alice to Bob using a signed fresh challenge."
    requirement_plan = signed_challenge_requirement_plan()
    elaboration = elaborate_requirement_semantic_plan(
        requirement_plan, source_text=source
    )
    requirement_checkpoint = _make_requirement_checkpoint(
        requirement_plan, elaboration, source_text=source
    )
    action_checkpoint = _make_semantic_action_checkpoint(
        base_plan(),
        elaboration["requirement_environment"],
        source_text=source,
    )
    legacy_environment_sha256 = "1" * 64
    requirement_checkpoint["requirement_environment_sha256"] = (
        legacy_environment_sha256
    )
    action_checkpoint["requirement_environment_sha256"] = (
        legacy_environment_sha256
    )

    with pytest.raises(ValueError, match="environment hash mismatch"):
        _validated_requirement_checkpoint(
            requirement_checkpoint, source_text=source
        )

    migrated_requirement, migrated_elaboration = (
        _validated_requirement_checkpoint(
            requirement_checkpoint,
            source_text=source,
            allow_environment_migration=True,
        )
    )
    assert migrated_requirement["requirement_environment_sha256"] == (
        migrated_elaboration["requirement_environment_sha256"]
    )

    with pytest.raises(ValueError, match="environment hash mismatch"):
        _validated_semantic_action_checkpoint(
            action_checkpoint,
            source_text=source,
            requirement_environment=migrated_elaboration[
                "requirement_environment"
            ],
        )

    migrated_action = _validated_semantic_action_checkpoint(
        action_checkpoint,
        source_text=source,
        requirement_environment=migrated_elaboration["requirement_environment"],
        accepted_legacy_environment_sha256=legacy_environment_sha256,
    )
    assert migrated_action["semantic_action_plan"] == base_plan()
    assert migrated_action["requirement_environment_sha256"] == (
        migrated_requirement["requirement_environment_sha256"]
    )

    with pytest.raises(ValueError, match="environment hash mismatch"):
        _validated_semantic_action_checkpoint(
            action_checkpoint,
            source_text=source,
            requirement_environment=migrated_elaboration[
                "requirement_environment"
            ],
            accepted_legacy_environment_sha256="2" * 64,
        )


def test_runtime_restore_projects_fail_closed_checkpoint_migration_without_rewriting_snapshot(
    tmp_path: Path,
) -> None:
    source = "Authenticate Alice to Bob using a signed fresh challenge."
    requirement_plan = signed_challenge_requirement_plan()
    elaboration = elaborate_requirement_semantic_plan(
        requirement_plan, source_text=source
    )
    requirement_checkpoint = _make_requirement_checkpoint(
        requirement_plan, elaboration, source_text=source
    )
    action_checkpoint = _make_semantic_action_checkpoint(
        base_plan(), elaboration["requirement_environment"], source_text=source
    )
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": source,
                    "provider": "codex_app_cli",
                },
                requirement_checkpoint=requirement_checkpoint,
                semantic_action_checkpoint=action_checkpoint,
            )
        workflow_path = (
            tmp_path
            / "artifacts"
            / "generation-workflows"
            / job.workflow_id
            / "workflow.json"
        )
        snapshot = json.loads(workflow_path.read_text(encoding="utf-8"))
        legacy_environment_sha256 = "1" * 64
        snapshot["input"]["requirement_checkpoint"][
            "requirement_environment_sha256"
        ] = legacy_environment_sha256
        snapshot["input"]["semantic_action_checkpoint"][
            "requirement_environment_sha256"
        ] = legacy_environment_sha256
        snapshot.update(
            {
                "state": "succeeded",
                "accepted": True,
                "semantic_fidelity_passed": True,
                "executability_proved": True,
                "security_goal_proved": True,
                "result_sha256": "f" * 64,
            }
        )
        workflow_path.write_text(
            json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    finally:
        runtime.close()

    restored_runtime = _runtime(tmp_path)
    try:
        restored = restored_runtime.get_generation_workflow(job.workflow_id)
        assert restored is not None
        public = restored.public_dict()
        assert public["state"] == "interrupted"
        assert public["accepted"] is False
        assert public["semantic_fidelity_passed"] is False
        assert public["executability_proved"] is False
        assert public["security_goal_proved"] is False
        assert public["result_sha256"] is None
        assert public["checkpoint_migration"] == {
            **public["checkpoint_migration"],
            "schema_version": "sylph-tr.checkpoint-migration/1.0",
            "from_requirement_environment_sha256": legacy_environment_sha256,
            "to_requirement_environment_sha256": elaboration[
                "requirement_environment_sha256"
            ],
            "prior_state": "succeeded",
            "prior_result_sha256": "f" * 64,
            "prior_proofs_reusable": False,
        }
        assert public["input"]["requirement_environment"] == elaboration[
            "requirement_environment"
        ]
        persisted = json.loads(workflow_path.read_text(encoding="utf-8"))
        assert persisted["checkpoint_migration"] is None
        assert persisted["state"] == "succeeded"
    finally:
        restored_runtime.close()


def test_runtime_migrates_legacy_root_semantic_action_job_snapshot(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob using a signed challenge.",
                    "requirement_environment": base_environment(),
                    "provider": "codex_app_cli",
                }
            )
        canonical = (
            tmp_path
            / "artifacts"
            / "generation-workflows"
            / job.workflow_id
            / "workflow.json"
        )
        snapshot = json.loads(canonical.read_text(encoding="utf-8"))
        legacy_dir = tmp_path / "artifacts" / "legacy-semantic-action-run"
        legacy_dir.mkdir()
        (legacy_dir / "job.json").write_text(
            json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        canonical.unlink()
    finally:
        runtime.close()

    restored_runtime = _runtime(tmp_path)
    try:
        restored = restored_runtime.get_generation_workflow(job.workflow_id)
        assert restored is not None
        assert restored.workflow_kind == "semantic_action"
        assert restored.state == "interrupted"
        assert restored_runtime._recovery_diagnostics == []
        assert (
            tmp_path
            / "artifacts"
            / "generation-workflows"
            / job.workflow_id
            / "workflow.json"
        ).is_file()
    finally:
        restored_runtime.close()


def test_runtime_invalidates_legacy_action_checkpoint_bound_to_snapshot_environment(
    tmp_path: Path,
) -> None:
    source = "Authenticate Alice to Bob using a signed fresh challenge."
    requirement_plan = signed_challenge_requirement_plan()
    elaboration = elaborate_requirement_semantic_plan(
        requirement_plan, source_text=source
    )
    requirement_checkpoint = _make_requirement_checkpoint(
        requirement_plan, elaboration, source_text=source
    )
    action_checkpoint = _make_semantic_action_checkpoint(
        base_plan(), elaboration["requirement_environment"], source_text=source
    )
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {"natural_language": source, "provider": "codex_app_cli"},
                requirement_checkpoint=requirement_checkpoint,
                semantic_action_checkpoint=action_checkpoint,
            )
        workflow_path = (
            tmp_path
            / "artifacts"
            / "generation-workflows"
            / job.workflow_id
            / "workflow.json"
        )
        snapshot = json.loads(workflow_path.read_text(encoding="utf-8"))
        snapshot_environment = base_environment()
        snapshot["input"]["requirement_environment"] = snapshot_environment
        snapshot["input"]["semantic_action_checkpoint"] = (
            _make_semantic_action_checkpoint(
                base_plan(), snapshot_environment, source_text=source
            )
        )
        workflow_path.write_text(
            json.dumps(snapshot, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    finally:
        runtime.close()

    restored_runtime = _runtime(tmp_path)
    try:
        restored = restored_runtime.get_generation_workflow(job.workflow_id)
        assert restored is not None
        public = restored.public_dict()
        assert public["state"] == "interrupted"
        assert public["accepted"] is False
        assert public["checkpoint_migration"][
            "from_requirement_environment_sha256"
        ] == canonical_sha256(snapshot_environment)
        assert public["checkpoint_migration"][
            "to_requirement_environment_sha256"
        ] == elaboration["requirement_environment_sha256"]
        assert public["checkpoint_migration"]["prior_proofs_reusable"] is False
        assert restored_runtime._recovery_diagnostics == []
    finally:
        restored_runtime.close()


def test_generic_check_admission_does_not_run_expensive_full_health(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "health", side_effect=AssertionError("must not run")):
            runtime._require_capability("generic_check")
    finally:
        runtime.close()


def test_benchmark_mode_requires_registered_host_task(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ):
            try:
                runtime.start_semantic_action_workflow(
                    {
                        "natural_language": "Blind benchmark case.",
                        "requirement_environment": base_environment(),
                        "provider": "codex_app_cli",
                        "benchmark_mode": True,
                    }
                )
            except ValueError as exc:
                assert "registered host_task_id" in str(exc)
            else:  # pragma: no cover - fail-closed assertion
                raise AssertionError("benchmark isolation must be explicit")
    finally:
        runtime.close()


def test_legacy_signed_fidelity_submission_cannot_authorize_unregistered_task(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob.",
                    "requirement_environment": base_environment(),
                    "provider": "codex_app_cli",
                }
            )
        runtime._semantic_fidelity_trust = {"independent": "public-key-pem"}
        runtime._update_workflow_job(
            job.workflow_id,
            state="awaiting_fidelity",
            result={
                "status": "semantic_fidelity_required",
                "accepted": False,
                "executability_proved": True,
                "security_goal_proved": True,
                "semantic_fidelity_passed": False,
                "semantic_action_plan": base_plan(),
                "model_call_records": [{"call_id": "fixture"}],
                "model_usage_summary": {"call_count": 1},
                "rag_isolation": {"hidden_contract_in_prompt": False},
            },
        )
        with patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=AssertionError("legacy submission must not re-run proof"),
        ):
            with pytest.raises(ValueError, match="legacy/unregistered task"):
                runtime.submit_semantic_action_fidelity(
                    job.workflow_id, {"signed": "evidence"}
                )
        assert runtime.get_generation_workflow(job.workflow_id).public_dict()["accepted"] is False
    finally:
        runtime.close()


def test_semantic_failure_can_only_replace_the_diagnosed_step(tmp_path: Path) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob.",
                    "requirement_environment": base_environment(),
                    "provider": "codex_app_cli",
                }
            )
        broken = base_plan()
        broken["steps"][1]["operations"].pop(1)
        local_patch = {
            "schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION,
            "protocol_id": "SignedChallenge",
            "step_id": "AliceResponse",
            "operations": base_plan()["steps"][1]["operations"],
        }
        chats = [broken, local_patch]
        schemas: list[dict] = []

        def fake_chat(**kwargs):
            schemas.append(kwargs["response_schema"])
            return chats.pop(0)

        pipeline_calls: list[dict] = []

        def fake_pipeline(**kwargs):
            pipeline_calls.append(dict(kwargs["semantic_action_plan"]))
            if len(pipeline_calls) == 1:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "diagnostic": {
                        "code": "scope.unbound_value",
                        "path": "steps[1].operations[1]",
                        "message": "auth_transcript is not derivable",
                    },
                }
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        public = finished.public_dict()
        assert public["state"] == "awaiting_fidelity"
        assert len(pipeline_calls) == 2
        assert pipeline_calls[1] == base_plan()
        assert set(schemas[1]["properties"]) == {
            "schema_version", "protocol_id", "step_id", "operations"
        }
        attempts = finished.result["semantic_action_repairs"]
        local_attempts = [
            row for row in attempts if "proposed_patch" in row
        ]
        assert len(local_attempts) == 1
        assert local_attempts[0]["failed_step_id"] == "AliceResponse"
        assert local_attempts[0]["immutable_steps_preserved"] is True
    finally:
        runtime.close()


def test_identical_local_patch_is_rejected_without_repeating_tamarin(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob.",
                    "requirement_environment": base_environment(),
                    "provider": "codex_app_cli",
                }
            )
        no_op_patch = {
            "schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION,
            "protocol_id": "SignedChallenge",
            "step_id": "AliceResponse",
            "operations": base_plan()["steps"][1]["operations"],
        }
        chats = [base_plan(), no_op_patch, no_op_patch]
        pipeline_calls = 0

        def fake_chat(**_kwargs):
            return chats.pop(0)

        def fake_pipeline(**_kwargs):
            nonlocal pipeline_calls
            pipeline_calls += 1
            return {
                "status": "proof_rejected",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": False,
                "security_goal_proved": False,
                "proofs": [
                    {
                        "lemma": "InjectiveAgreement",
                        "status": "falsified",
                        "diagnostic": "counterexample",
                    }
                ],
                "repair_scope": {
                    "claim": "conservative_related_range_not_root_cause",
                    "candidate_step_ids": ["AliceResponse"],
                    "selected_step_id": "AliceResponse",
                    "failed_lemmas": ["InjectiveAgreement"],
                    "repair_allowed": True,
                    "scope_sha256": "b" * 64,
                },
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(
                job.workflow_id, threading.Event()
            )

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "rejected"
        assert pipeline_calls == 1
        attempts = finished.result["semantic_action_repairs"]
        assert len(attempts) == 2
        assert all(row["accepted"] is False for row in attempts)
        assert all(row["status"] == "stalled_identical_candidate" for row in attempts)
        assert all("counterfactual_reverification" not in row for row in attempts)
    finally:
        runtime.close()


def test_local_repair_commits_progress_and_uses_next_host_diagnostic(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob.",
                    "requirement_environment": base_environment(),
                    "provider": "codex_app_cli",
                }
            )
        alice_patch = {
            "schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION,
            "protocol_id": "SignedChallenge",
            "step_id": "AliceResponse",
            "operations": [
                base_plan()["steps"][1]["operations"][0],
                {
                    "kind": "compare_bound_field",
                    "left_ref": "challenge",
                    "right_ref": "challenge",
                },
                *base_plan()["steps"][1]["operations"][1:],
            ],
        }
        bob_patch = {
            "schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION,
            "protocol_id": "SignedChallenge",
            "step_id": "BobAccept",
            "operations": [
                *base_plan()["steps"][2]["operations"][:2],
                {
                    "kind": "compare_bound_field",
                    "left_ref": "challenge",
                    "right_ref": "challenge",
                },
                *base_plan()["steps"][2]["operations"][2:],
            ],
        }
        chats = [base_plan(), alice_patch, bob_patch]

        def fake_chat(**_kwargs):
            return chats.pop(0)

        calls = 0

        def fake_pipeline(**_kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "diagnostic": {
                        "code": "scope.first",
                        "path": "steps[1].operations[1]",
                        "message": "first independent failure",
                    },
                }
            if calls == 2:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "diagnostic": {
                        "code": "scope.second",
                        "path": "steps[2].operations[2]",
                        "message": "second independent failure",
                    },
                }
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(
                job.workflow_id, threading.Event()
            )

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        assert calls == 3
        attempts = finished.result["semantic_action_repairs"]
        assert [row["failed_step_id"] for row in attempts] == [
            "AliceResponse",
            "BobAccept",
        ]
        assert all(row["accepted"] is True for row in attempts)
        assert [
            row["counterfactual_reverification"][
                "original_stage_failure_eliminated"
            ]
            for row in attempts
        ] == [True, True]
    finally:
        runtime.close()


def test_model_patch_reenters_deterministic_repair_fixed_point(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        environment = base_environment()
        environment["semantic_relations"] = {
            "transcripts": {
                "auth_transcript": ["alice_id", "bob_id", "challenge"],
            },
            "hash_bindings": {},
            "authentications": {
                "verified_auth": {
                    "kind": "signature",
                    "producer_role": "Alice",
                    "verifier_role": "Bob",
                    "message_ref": "auth_transcript",
                    "evidence_ref": "alice_signature",
                }
            },
            "dh_exchanges": {},
        }
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob.",
                    "requirement_environment": environment,
                    "provider": "codex_app_cli",
                }
            )
        broken = base_plan()
        broken["steps"][2]["operations"][2]["components"] = [
            "alice_id",
            "bob_id",
        ]
        alice_patch = {
            "schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION,
            "protocol_id": "SignedChallenge",
            "step_id": "AliceResponse",
            "operations": [
                base_plan()["steps"][1]["operations"][0],
                {
                    "kind": "compare_bound_field",
                    "left_ref": "challenge",
                    "right_ref": "challenge",
                },
                *base_plan()["steps"][1]["operations"][1:],
            ],
        }
        chats = [broken, alice_patch]

        def fake_chat(**_kwargs):
            return chats.pop(0)

        calls = 0

        def fake_pipeline(**_kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "diagnostic": {
                        "code": "scope.first",
                        "path": "steps[1].operations[1]",
                        "message": "first independent failure",
                    },
                }
            if calls == 2:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "diagnostic": {
                        "code": "requirement.transcript_component_mismatch",
                        "path": "steps[2].operations[2]",
                        "message": json.dumps(
                            {
                                "authority": (
                                    "host_requirement_semantic_relation"
                                ),
                                "output_ref": "auth_transcript",
                                "required_components": [
                                    "alice_id",
                                    "bob_id",
                                    "challenge",
                                ],
                                "observed_components": [
                                    "alice_id",
                                    "bob_id",
                                ],
                            },
                            sort_keys=True,
                        ),
                    },
                }
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(
                job.workflow_id, threading.Event()
            )

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        assert calls == 3
        assert chats == []
        attempts = finished.result["semantic_action_repairs"]
        assert len(attempts) == 2
        assert attempts[0]["failed_step_id"] == "AliceResponse"
        assert attempts[0]["accepted"] is True
        assert attempts[1]["failed_step_id"] == "BobAccept"
        assert attempts[1]["operation"] == (
            "enforce_requirement_transcript_components"
        )
        assert attempts[1]["authority"].startswith(
            "host_deterministic_requirement_elaboration"
        )
    finally:
        runtime.close()


def test_tamarin_counterexample_repairs_only_the_selected_related_step(
    tmp_path: Path,
) -> None:
    # Control-flow fixture, not an actual Tamarin counterexample or rollback.
    from sylph_tr.generation.semantic_action_plan import compile_semantic_action_plan

    initial = base_plan()
    # Both candidate documents must already declare the comparison event.
    # Adding the first such event changes the frozen event map and is not a
    # valid fixture for an obligation-preserving local repair.
    initial["steps"][0]["operations"].insert(1, {
        "kind": "compare_bound_field", "left_ref": "alice_id", "right_ref": "alice_id",
    })
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate Alice to Bob.",
                    "requirement_environment": base_environment(),
                    "provider": "codex_app_cli",
                }
            )
        local_patch = {
            "schema_version": SEMANTIC_ACTION_PLAN_PATCH_VERSION,
            "protocol_id": "SignedChallenge",
            "step_id": "AliceResponse",
            "operations": [
                base_plan()["steps"][1]["operations"][0],
                {
                    "kind": "compare_bound_field",
                    "left_ref": "challenge",
                    "right_ref": "challenge",
                },
                *base_plan()["steps"][1]["operations"][1:],
            ],
        }
        chats = [initial, local_patch]
        captured_prompts: list[str] = []

        def fake_chat(**kwargs):
            captured_prompts.append(kwargs["messages"][1]["content"])
            return chats.pop(0)

        calls = 0

        def fake_pipeline(**kwargs):
            nonlocal calls
            calls += 1
            projection = compile_semantic_action_plan(
                kwargs["semantic_action_plan"], kwargs["requirement_environment"]
            )
            compiled = projection["compiled_protocol"]
            proof_rows = []
            for prop in compiled["property_ast"]["properties"]:
                lemma, quantifier = prop["id"], prop["trace_quantifier"]
                status = "falsified" if calls == 1 and lemma == "InjectiveAgreement" else "verified"
                proof_rows.append({
                    "lemma": lemma, "trace_quantifier": quantifier, "property_kind": prop["kind"],
                    "status": status, "return_code": 0, "output_truncated": False,
                    "stdout": f"{lemma} ({quantifier}): {status} (3 steps)\n", "stderr": "",
                    "authority": "synthetic_control_flow_fixture_not_proof",
                    **({"attack_trace": {"verdict": "falsified", "rule_case_sequence": [
                        "Step_AliceResponse", "Step_BobAccept"]}} if status == "falsified" else {}),
                })
            bindings = {
                "model_sha256": compiled["model_sha256"],
                "projection_sha256": projection["projection_sha256"],
                "typed_action_ir": projection["typed_action_ir"], "proofs": proof_rows,
            }
            if calls == 1:
                return {
                    **bindings,
                    "status": "proof_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": True,
                    "security_goal_proved": False,
                    "repair_scope": {
                        "claim": "conservative_related_range_not_root_cause",
                        "candidate_step_ids": ["AliceResponse", "BobAccept"],
                        "selected_step_id": "AliceResponse",
                        "failed_lemmas": ["InjectiveAgreement"],
                        "repair_allowed": True,
                        "scope_sha256": "a" * 64,
                    },
                }
            return {
                **bindings,
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        attempts = finished.result["semantic_action_repairs"]
        assert len(attempts) == 1
        attempt = attempts[0]
        assert attempt["failed_step_id"] == "AliceResponse"
        assert attempt["immutable_steps_preserved"] is True
        assert attempt["proof_progress"]["allowed"] is True
        assert attempt["proof_progress"]["complete"] is True
        assert finished.public_dict()["accepted"] is False
        assert attempt["conservative_repair_scope"]["claim"].endswith("not_root_cause")
        counterfactual = attempt["counterfactual_reverification"]
        assert counterfactual["original_stage_failure_eliminated"] is True
        assert counterfactual["original_failed_lemma_statuses"] == {
            "InjectiveAgreement": "verified"
        }
        assert counterfactual["semantic_preservation_authority"].startswith("structural_only")
        assert "conservative_repair_scope" in captured_prompts[1]
    finally:
        runtime.close()


def test_missing_continuation_state_triggers_one_bounded_requirement_repair(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Alice authenticates to Bob across multiple transitions.",
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                }
            )

        initial_requirement = signed_challenge_requirement_plan()
        repaired_requirement = deepcopy(initial_requirement)
        repaired_requirement["states"].append(
            {
                "state_id": "AliceContinuation",
                "owner": "Alice",
                "access_roles": ["Alice"],
                "lifecycle": "linear",
                "initial": False,
                "fields": ["challenge", "auth_transcript"],
            }
        )
        chats = [
            initial_requirement,
            base_plan(),
            repaired_requirement,
            base_plan(),
        ]
        schemas: list[str] = []

        def fake_chat(**kwargs):
            schemas.append(kwargs["schema_name"])
            return chats.pop(0)

        pipeline_calls = 0

        def fake_pipeline(**kwargs):
            nonlocal pipeline_calls
            pipeline_calls += 1
            if pipeline_calls == 1:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "diagnostic": {
                        "code": "lifecycle.missing_continuation_state",
                        "path": "steps[2].operations[0]",
                        "message": (
                            "challenge was available to Alice in step AliceResponse but is not "
                            "carried by an explicit state into step AliceFinish"
                        ),
                    },
                }
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
                "proofs": [],
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        assert schemas == [
            "requirement_semantic_plan",
            "semantic_action_plan",
            "requirement_semantic_plan",
            "semantic_action_plan",
        ]
        assert pipeline_calls == 2
        feedback = finished.result["cross_layer_feedback"]
        assert len(feedback) == 1
        assert feedback[0]["accepted"] is True
        assert feedback[0]["authority"].startswith("bounded_cross_layer_repair")
        assert any(
            row["id"] == "AliceContinuation"
            for row in finished.requirement_environment["states"]
        )
        attempts = finished.result["requirement_semantic_plan_attempts"]
        assert attempts[-1]["trigger"] == "action_scope_feedback"
        assert attempts[-1]["accepted"] is True
        assert finished.requirement_checkpoint is not None
        assert finished.requirement_checkpoint[
            "requirement_semantic_plan"
        ] == repaired_requirement
        assert finished.semantic_action_checkpoint is not None
        assert finished.semantic_action_checkpoint[
            "semantic_action_plan"
        ] == base_plan()
    finally:
        runtime.close()


def test_distinct_cross_layer_failures_can_trigger_multiple_requirement_repairs(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": (
                        "Alice authenticates to Bob across multiple transitions and "
                        "must receive all cross-role binding fields."
                    ),
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                }
            )

        initial_requirement = signed_challenge_requirement_plan()
        first_repaired_requirement = deepcopy(initial_requirement)
        first_repaired_requirement["states"].append(
            {
                "state_id": "AliceContinuation",
                "owner": "Alice",
                "access_roles": ["Alice"],
                "lifecycle": "linear",
                "initial": False,
                "fields": ["challenge", "auth_transcript"],
            }
        )
        second_repaired_requirement = deepcopy(first_repaired_requirement)
        second_repaired_requirement["messages"][1]["fields"].append("challenge")
        chats = [
            initial_requirement,
            base_plan(),
            first_repaired_requirement,
            base_plan(),
            second_repaired_requirement,
            base_plan(),
        ]
        schemas: list[str] = []

        def fake_chat(**kwargs):
            schemas.append(kwargs["schema_name"])
            return chats.pop(0)

        pipeline_calls = 0

        def fake_pipeline(**kwargs):
            nonlocal pipeline_calls
            pipeline_calls += 1
            if pipeline_calls == 1:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "diagnostic": {
                        "code": "lifecycle.missing_continuation_state",
                        "path": "steps",
                        "message": json.dumps(
                            {
                                "requirements": [
                                    {
                                        "role": "Alice",
                                        "consumer_step_id": "AliceFinish",
                                        "missing_value_refs": ["challenge", "auth_transcript"],
                                    }
                                ]
                            }
                        ),
                    },
                }
            if pipeline_calls == 2:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "diagnostic": {
                        "code": "requirement.message_field_missing",
                        "path": "steps",
                        "message": json.dumps(
                            {
                                "requirements": [
                                    {
                                        "role": "Bob",
                                        "consumer_step_id": "BobAccept",
                                        "message_id": "AuthenticationMessage",
                                        "missing_field_refs": ["challenge"],
                                    }
                                ]
                            }
                        ),
                    },
                }
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
                "proofs": [],
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        assert pipeline_calls == 3
        assert schemas == [
            "requirement_semantic_plan",
            "semantic_action_plan",
            "requirement_semantic_plan",
            "semantic_action_plan",
            "requirement_semantic_plan",
            "semantic_action_plan",
        ]
        feedback = finished.result["cross_layer_feedback"]
        assert len(feedback) == 2
        assert all(row["accepted"] is True for row in feedback)
        assert finished.requirement_checkpoint is not None
        assert finished.requirement_checkpoint[
            "requirement_semantic_plan"
        ] == second_repaired_requirement
        assert finished.semantic_action_checkpoint is not None
        assert finished.semantic_action_checkpoint["semantic_action_plan"] == base_plan()
    finally:
        runtime.close()


def test_requirement_cycle_repair_reenters_cross_layer_fixed_point(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": (
                        "Alice and Bob authenticate with an acyclic event schedule and "
                        "explicit cross-transition state."
                    ),
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                }
            )

        initial_requirement = signed_challenge_requirement_plan()
        cycle_repaired_requirement = deepcopy(initial_requirement)
        cycle_repaired_requirement["states"].append(
            {
                "state_id": "BobCycleContinuation",
                "owner": "Bob",
                "access_roles": ["Bob"],
                "lifecycle": "linear",
                "initial": False,
                "fields": ["challenge", "auth_transcript"],
            }
        )
        continuation_repaired_requirement = deepcopy(cycle_repaired_requirement)
        continuation_repaired_requirement["states"].append(
            {
                "state_id": "AliceFinishContinuation",
                "owner": "Alice",
                "access_roles": ["Alice"],
                "lifecycle": "linear",
                "initial": False,
                "fields": ["challenge", "auth_transcript"],
            }
        )
        chats = [
            initial_requirement,
            base_plan(),
            cycle_repaired_requirement,
            base_plan(),
            continuation_repaired_requirement,
            base_plan(),
        ]
        schemas: list[str] = []

        def fake_chat(**kwargs):
            schemas.append(kwargs["schema_name"])
            return chats.pop(0)

        pipeline_calls = 0

        def fake_pipeline(**kwargs):
            nonlocal pipeline_calls
            pipeline_calls += 1
            if pipeline_calls == 1:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "diagnostic": {
                        "code": "plan.cyclic_step_dependencies",
                        "path": "steps",
                        "message": json.dumps(
                            {
                                "blocked_step_ids": ["AliceResponse", "BobAccept"],
                                "edges": [
                                    {
                                        "source": "BobAccept",
                                        "target": "AliceResponse",
                                        "reason": "running_before_commit",
                                    }
                                ],
                            }
                        ),
                    },
                }
            if pipeline_calls == 2:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "diagnostic": {
                        "code": "lifecycle.missing_continuation_state",
                        "path": "steps",
                        "message": json.dumps(
                            {
                                "requirements": [
                                    {
                                        "role": "Alice",
                                        "consumer_step_id": "AliceFinish",
                                        "missing_value_refs": [
                                            "challenge",
                                            "auth_transcript",
                                        ],
                                    }
                                ]
                            }
                        ),
                    },
                }
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
                "proofs": [],
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        assert pipeline_calls == 3
        assert schemas == [
            "requirement_semantic_plan",
            "semantic_action_plan",
            "requirement_semantic_plan",
            "semantic_action_plan",
            "requirement_semantic_plan",
            "semantic_action_plan",
        ]
        feedback = finished.result["cross_layer_feedback"]
        assert len(feedback) == 2
        assert all(row["accepted"] is True for row in feedback)
        assert feedback[0]["action_diagnostic"]["code"] == (
            "plan.cyclic_step_dependencies"
        )
        assert feedback[1]["action_diagnostic"]["code"] == (
            "lifecycle.missing_continuation_state"
        )
        assert finished.result["semantic_action_global_repairs"] == []
        assert finished.requirement_checkpoint is not None
        assert finished.requirement_checkpoint["requirement_semantic_plan"] == (
            continuation_repaired_requirement
        )
    finally:
        runtime.close()


def test_cross_layer_regeneration_preserves_prior_deterministic_repair_audit(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": (
                        "Authenticate with explicit continuation state and preserve repair audit."
                    ),
                    "protocol_id": "SignedChallenge",
                    "provider": "codex_app_cli",
                }
            )

        initial_requirement = signed_challenge_requirement_plan()
        repaired_requirement = deepcopy(initial_requirement)
        repaired_requirement["states"].append(
            {
                "state_id": "AliceContinuation",
                "owner": "Alice",
                "access_roles": ["Alice"],
                "lifecycle": "linear",
                "initial": False,
                "fields": ["challenge", "auth_transcript"],
            }
        )
        terminal_plan = deepcopy(base_plan())
        terminal_plan["steps"][0]["operations"].append({"kind": "terminate"})
        chats = [
            initial_requirement,
            terminal_plan,
            repaired_requirement,
            base_plan(),
        ]

        def fake_chat(**_kwargs):
            return chats.pop(0)

        pipeline_calls = 0

        def fake_pipeline(**_kwargs):
            nonlocal pipeline_calls
            pipeline_calls += 1
            if pipeline_calls == 1:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "diagnostic": {
                        "code": "lifecycle.terminal_state_output",
                        "path": "steps[0].operations[3]",
                        "message": "PendingChallenge",
                    },
                }
            if pipeline_calls == 2:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "diagnostic": {
                        "code": "lifecycle.missing_continuation_state",
                        "path": "steps",
                        "message": json.dumps(
                            {
                                "requirements": [
                                    {
                                        "role": "Alice",
                                        "consumer_step_id": "AliceFinish",
                                        "missing_value_refs": ["challenge"],
                                    }
                                ]
                            }
                        ),
                    },
                }
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
                "proofs": [],
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        assert pipeline_calls == 3
        assert len(finished.result["cross_layer_feedback"]) == 1
        repairs = finished.result["semantic_action_repairs"]
        assert len(repairs) == 1
        assert repairs[0]["diagnostic"]["code"] == (
            "lifecycle.terminal_state_output"
        )
        assert repairs[0]["operation"] == (
            "remove_contradictory_terminate_after_create_state"
        )
    finally:
        runtime.close()


def test_global_dependency_cycle_gets_bounded_complete_plan_repair(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Authenticate without a cyclic event schedule.",
                    "requirement_environment": base_environment(),
                    "provider": "codex_app_cli",
                }
            )
        cyclic = deepcopy(base_plan())
        repaired = deepcopy(base_plan())
        repaired["steps"] = [
            repaired["steps"][0],
            repaired["steps"][2],
            repaired["steps"][1],
        ]
        chats = [cyclic, repaired]
        schemas: list[str] = []

        def fake_chat(**kwargs):
            schemas.append(kwargs["schema_name"])
            return chats.pop(0)

        pipeline_calls: list[dict] = []

        def fake_pipeline(**kwargs):
            pipeline_calls.append(dict(kwargs["semantic_action_plan"]))
            if len(pipeline_calls) == 1:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "diagnostic": {
                        "code": "plan.cyclic_step_dependencies",
                        "path": "steps",
                        "message": json.dumps({"blocked_step_ids": ["AliceResponse", "BobAccept"], "edges": []}),
                    },
                }
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
                "proofs": [],
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        assert pipeline_calls == [cyclic, repaired]
        assert schemas == ["semantic_action_plan", "semantic_action_plan"]
        attempts = finished.result["semantic_action_global_repairs"]
        assert len(attempts) == 1
        assert attempts[0]["post_repair_status"] == "semantic_fidelity_required"
        assert attempts[0]["authority"].startswith("model_global_semantic_repair")
    finally:
        runtime.close()


def test_terminal_state_outputs_are_repaired_deterministically_across_steps(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Carry explicit continuation state.",
                    "requirement_environment": base_environment(),
                    "provider": "codex_app_cli",
                }
            )
        broken = deepcopy(base_plan())
        broken["steps"][0]["operations"] = [
            {"kind": "create_state", "state_id": "FirstContinuation"},
            {"kind": "terminate"},
        ]
        broken["steps"][1]["operations"] = [
            {"kind": "create_state", "state_id": "SecondContinuation"},
            {"kind": "terminate"},
        ]
        chat_calls = 0

        def fake_chat(**_kwargs):
            nonlocal chat_calls
            chat_calls += 1
            return broken

        pipeline_calls: list[dict] = []

        def fake_pipeline(**kwargs):
            candidate = deepcopy(dict(kwargs["semantic_action_plan"]))
            pipeline_calls.append(candidate)
            if len(pipeline_calls) == 1:
                path = "steps[0].operations[1]"
            elif len(pipeline_calls) == 2:
                path = "steps[1].operations[1]"
            else:
                return {
                    "status": "semantic_fidelity_required",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": True,
                    "security_goal_proved": True,
                    "proofs": [],
                }
            return {
                "status": "semantic_action_rejected",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": False,
                "security_goal_proved": False,
                "diagnostic": {
                    "code": "lifecycle.terminal_state_output",
                    "path": path,
                    "message": "continuation state",
                },
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        assert chat_calls == 1
        assert len(pipeline_calls) == 3
        assert pipeline_calls[1]["steps"][0]["operations"] == [
            {"kind": "create_state", "state_id": "FirstContinuation"}
        ]
        assert pipeline_calls[2]["steps"][1]["operations"] == [
            {"kind": "create_state", "state_id": "SecondContinuation"}
        ]
        attempts = finished.result["semantic_action_repairs"]
        assert len(attempts) == 2
        assert all(row["authority"].startswith("host_deterministic") for row in attempts)
        assert all(row["immutable_steps_preserved"] is True for row in attempts)
    finally:
        runtime.close()


def test_same_transition_linear_state_is_split_without_model_patch(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Consume a linear state only in a later transition.",
                    "requirement_environment": base_environment(),
                    "provider": "codex_app_cli",
                }
            )
        broken = deepcopy(base_plan())
        broken["steps"][2]["operations"].insert(
            0, {"kind": "create_state", "state_id": "PendingChallenge"}
        )
        chat_calls = 0

        def fake_chat(**_kwargs):
            nonlocal chat_calls
            chat_calls += 1
            return broken

        pipeline_calls: list[dict] = []

        def fake_pipeline(**kwargs):
            candidate = deepcopy(dict(kwargs["semantic_action_plan"]))
            pipeline_calls.append(candidate)
            if len(pipeline_calls) == 1:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "diagnostic": {
                        "code": "lifecycle.same_transition_linear_state",
                        "path": "steps[2].operations[1]",
                        "message": (
                            "PendingChallenge cannot be created and consumed "
                            "in the same transition"
                        ),
                    },
                }
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
                "proofs": [],
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        assert chat_calls == 1
        assert len(pipeline_calls) == 2
        assert [row["step_id"] for row in pipeline_calls[1]["steps"]][-2:] == [
            "BobAccept_produce_PendingChallenge",
            "BobAccept",
        ]
        attempts = finished.result["semantic_action_repairs"]
        assert len(attempts) == 1
        assert attempts[0]["operation"] == (
            "split_linear_state_producer_and_consumer_transitions"
        )
        assert attempts[0]["immutable_steps_preserved"] is True
    finally:
        runtime.close()


def test_secret_events_are_relocated_after_confirmation_without_model_patch(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        environment, plan = session_secret_fixture()
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": (
                        "Emit session secrecy only after explicit key confirmation."
                    ),
                    "requirement_environment": environment,
                    "provider": "codex_app_cli",
                }
            )
        chat_calls = 0

        def fake_chat(**_kwargs):
            nonlocal chat_calls
            chat_calls += 1
            return deepcopy(plan)

        pipeline_calls: list[dict] = []

        def fake_pipeline(**kwargs):
            candidate = deepcopy(dict(kwargs["semantic_action_plan"]))
            pipeline_calls.append(candidate)
            if len(pipeline_calls) == 1:
                return {
                    "status": "semantic_action_rejected",
                    "accepted": False,
                    "semantic_fidelity_passed": False,
                    "executability_proved": False,
                    "security_goal_proved": False,
                    "diagnostic": {
                        "code": "event.secret_before_key_confirmation",
                        "path": "steps[1].operations[1]",
                        "message": "session_key",
                    },
                }
            for step in candidate["steps"][1:]:
                operations = step["operations"]
                confirm_index = next(
                    index
                    for index, operation in enumerate(operations)
                    if operation.get("kind") == "confirm_session_key"
                )
                secret_index = next(
                    index
                    for index, operation in enumerate(operations)
                    if operation.get("kind") == "emit_secret"
                )
                assert secret_index == confirm_index + 1
            return {
                "status": "semantic_fidelity_required",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": True,
                "security_goal_proved": True,
                "proofs": [],
            }

        with patch.object(runtime, "_call_generation_chat", side_effect=fake_chat), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(
                job.workflow_id, threading.Event()
            )

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "awaiting_fidelity"
        assert chat_calls == 1
        assert len(pipeline_calls) == 2
        attempts = finished.result["semantic_action_repairs"]
        assert len(attempts) == 1
        assert attempts[0]["operation"] == (
            "relocate_secret_events_after_session_key_confirmation"
        )
        assert attempts[0]["immutable_steps_preserved"] is True
        assert attempts[0]["authority"].startswith(
            "host_deterministic_security_event_repair"
        )
    finally:
        runtime.close()


def test_rejected_workflow_public_payload_retains_host_diagnostic(
    tmp_path: Path,
) -> None:
    runtime = _runtime(tmp_path)
    try:
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_semantic_action_workflow(
                {
                    "natural_language": "Reject an unauditable action plan.",
                    "requirement_environment": base_environment(),
                    "provider": "codex_app_cli",
                }
            )

        def fake_pipeline(**_kwargs):
            return {
                "status": "semantic_action_rejected",
                "accepted": False,
                "semantic_fidelity_passed": False,
                "executability_proved": False,
                "security_goal_proved": False,
                "diagnostic": {
                    "code": "plan.unordered_steps",
                    "path": "steps",
                    "message": "host could not derive a unique schedule",
                },
                "repair_scope": {"repair_allowed": False},
            }

        with patch.object(runtime, "_call_generation_chat", return_value=base_plan()), patch(
            "sylph_tr.benchmark.server.run_semantic_action_pipeline",
            side_effect=fake_pipeline,
        ):
            runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())

        finished = runtime.get_generation_workflow(job.workflow_id)
        assert finished is not None
        assert finished.state == "rejected"
        public = finished.public_dict()
        assert public["diagnostic"] == {
            "code": "plan.unordered_steps",
            "path": "steps",
            "message": "host could not derive a unique schedule",
        }
        assert public["repair_scope"] == {"repair_allowed": False}
    finally:
        runtime.close()
