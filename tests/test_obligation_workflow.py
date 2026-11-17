from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from sylph_tr.obligations.runtime import ObligationService
from sylph_tr.obligations import GATE_ORDER
from sylph_tr.obligations.workflow import (
    ObligationGuidedLangGraph,
    generation_constraint_report,
)
from sylph_tr.generation import VostSearchStore, patch_signature, source_sha256, validate_requirement_analysis


GOAL = "Bob only accepts messages sent by Alice"
REACHABILITY_GOAL = "At least one complete honest execution trace exists"
MODEL = f'''theory WorkflowExample
begin

rule Honest:
  [ Fr(~x) ]
  --[ Sent(~x), Done(~x) ]->
  [ Out(~x) ]

lemma executable:
  exists-trace
  "Ex x #i. Sent(x) @ i & Done(x) @ i"

lemma authentication:
  "All x #i. Done(x) @ i ==> Ex #j. Sent(x) @ j & j < i"

end
'''


def confirmed_ir() -> dict:
    return {
        "messages": [{"sender": "Alice", "receiver": "Bob", "action": "Sent"}],
        "parameter_classes": ["default"],
        "witness_lemma_map": {"default": "executable"},
        "honest_trace_actions": ["Sent", "Done"],
        "goal_lemma_map": [{"goal": GOAL, "lemma": "authentication"}],
    }


def report(*, property_status: str = "verified") -> dict:
    return {
        "return_code": 0 if property_status == "verified" else 1,
        "checker": {
            "name": "fake-tamarin",
            "version": "1.0",
            "command": "tamarin-prover WorkflowExample.spthy",
        },
        "summary": {"property_total": 1},
        "results": [
            {
                "overall_outcome": "passed" if property_status == "verified" else "failed",
                "stages": [
                    {
                        "name": "syntax_wellformed",
                        "outcome": "passed",
                        "details": {
                            "syntax_ok": True,
                            "wellformed_ok": True,
                            "action_arities": {"Sent": [1], "Done": [1]},
                            "obligations": [],
                        },
                    },
                    {
                        "name": "executability",
                        "outcome": "passed",
                        "details": {
                            "obligations": [
                                {
                                    "lemma": "executable",
                                    "category": "executability",
                                    "observed": "verified",
                                }
                            ]
                        },
                    },
                    {
                        "name": "property_verification",
                        "outcome": "passed" if property_status == "verified" else "failed",
                        "details": {
                            "obligations": [
                                {
                                    "lemma": "authentication",
                                    "category": "declared_property",
                                    "observed": property_status,
                                }
                            ]
                        },
                    },
                ],
            }
        ],
    }


class ObligationGuidedWorkflowTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.service = ObligationService(
            Path(self.temp.name), checker_token="workflow-checker-token"
        )
        self.input_packet = {
            "natural_language": "Alice sends a fresh message to Bob.",
            "threat_model": "Dolev-Yao",
            "security_goals": [GOAL],
            "modeling_notes": "Use action facts.",
        }

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _valid_requirement_analysis(self) -> dict:
        return {
            "schema_version": "1.0",
            "roles": ["Alice", "Bob"],
            "ordered_steps": [{"step": 1, "sender": "Alice", "receiver": "Bob", "summary": "Alice sends a fresh message.", "security_bindings": ["freshness"]}],
            "fresh_values": [{"name": "message", "creator": "Alice"}],
            "security_goals": [{"goal": GOAL, "kind": "authentication"}],
            "threat_assumptions": ["Dolev-Yao"], "ambiguities": [],
            "modeling_decisions": ["Use explicit actions"],
            "retrieval_plan": [
                {"purpose": "protocol_structure", "query": "Tamarin one message protocol structure", "obligation_ids": ["O_sim"]},
                {"purpose": "security_property", "query": "Tamarin authentication action lemma", "obligation_ids": ["O_pres_snd"]},
            ],
        }

    def test_retrieval_request_never_exposes_raw_tamarin_output(self) -> None:
        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=lambda _payload: {},
            verifier=lambda _model: report(),
        )
        request = workflow._retrieval_request({
            "workflow_id": "e" * 24,
            "input_packet": self.input_packet,
            "required_obligations": [{"id": "O_sim"}],
            "proof_state": {
                "obligation_status": {},
                "structured_failure": {"raw_output_evidence": {"stderr_tail": "nested raw"}},
            },
            "verification": {
                "return_code": 2,
                "stderr": "raw Tamarin stderr",
                "stdout": "raw Tamarin stdout",
            },
            "feedback": [{
                "obligation_id": "Tamarin_check",
                "verdict": "failed",
                "facts": {"stderr": "feedback raw", "return_code": 2},
            }],
        }, round_index=1)

        serialized = json.dumps(request, ensure_ascii=False)
        self.assertEqual(request["failure_types"], ["TOOL_FAILURE"])
        self.assertNotIn("raw Tamarin", serialized)
        self.assertNotIn("feedback raw", serialized)
        self.assertNotIn("nested raw", serialized)

    def test_generate_preserves_requirement_artifacts_when_generator_omits_or_returns_empty(self) -> None:
        analysis = self._valid_requirement_analysis()
        validation = validate_requirement_analysis(analysis, self.input_packet)
        workflow = ObligationGuidedLangGraph(
            service=self.service, checker_token="workflow-checker-token",
            generator=lambda _payload: {"model_spthy": MODEL, "confirmed_ir": confirmed_ir(), "requirement_analysis": {}, "requirement_validation": {}, "retrieval_plan": []},
            verifier=lambda _model: report(),
        )
        update = workflow._generate_node({
            "workflow_id": "f" * 24, "input_packet": self.input_packet,
            "round_index": 0, "requirement_analysis": analysis,
            "requirement_validation": validation,
            "retrieval_plan": analysis["retrieval_plan"], "model_calls": 0,
            "model_usage": [], "failed_patch_signatures": [], "retrieval": {},
        })
        self.assertEqual(update["requirement_analysis"], analysis)
        self.assertEqual(update["requirement_validation"], validation)
        self.assertEqual(update["retrieval_plan"], analysis["retrieval_plan"])

    def test_generate_rejects_drifted_requirement_replacement(self) -> None:
        analysis = self._valid_requirement_analysis()
        validation = validate_requirement_analysis(analysis, self.input_packet)
        changed = {**analysis, "modeling_decisions": ["drifted"]}
        workflow = ObligationGuidedLangGraph(
            service=self.service, checker_token="workflow-checker-token",
            generator=lambda _payload: {"model_spthy": MODEL, "confirmed_ir": confirmed_ir(), "requirement_analysis": changed, "requirement_validation": validation},
            verifier=lambda _model: report(),
        )
        with self.assertRaisesRegex(ValueError, "drifted requirement"):
            workflow._generate_node({
                "workflow_id": "e" * 24, "input_packet": self.input_packet,
                "round_index": 0, "requirement_analysis": analysis,
                "requirement_validation": validation,
                "retrieval_plan": analysis["retrieval_plan"], "model_calls": 0,
                "model_usage": [], "failed_patch_signatures": [], "retrieval": {},
            })

    def test_generate_replays_analysis_with_graph_specific_obligations(self) -> None:
        analysis = self._valid_requirement_analysis()
        analysis["retrieval_plan"] = [
            {
                "purpose": "protocol_structure",
                "query": "Tamarin requirement anchoring structure",
                "obligation_ids": ["O_anchor"],
            },
            {
                "purpose": "security_property",
                "query": "Tamarin coverage and authentication lemma",
                "obligation_ids": ["O_cov"],
            },
        ]
        required = [{"id": "O_anchor"}, {"id": "O_cov"}]
        validation = validate_requirement_analysis(
            analysis,
            self.input_packet,
            allowed_obligations=["O_anchor", "O_cov"],
        )
        self.assertTrue(validation["passed"])
        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=lambda _payload: {
                "model_spthy": MODEL,
                "confirmed_ir": confirmed_ir(),
                "requirement_analysis": analysis,
                "requirement_validation": validation,
            },
            verifier=lambda _model: report(),
        )
        update = workflow._generate_node(
            {
                "workflow_id": "a" * 24,
                "input_packet": self.input_packet,
                "round_index": 0,
                "requirement_analysis": analysis,
                "requirement_validation": validation,
                "retrieval_plan": analysis["retrieval_plan"],
                "required_obligations": required,
                "model_calls": 0,
                "model_usage": [],
                "failed_patch_signatures": [],
                "retrieval": {},
            }
        )
        self.assertEqual(update["requirement_analysis"], analysis)
        self.assertEqual(update["requirement_validation"], validation)

    def test_full_search_routes_duplicate_source_to_next_strategy(self) -> None:
        store = VostSearchStore(Path(self.temp.name) / "dedup.sqlite3")
        generator_payloads: list[dict] = []

        def generator(payload):
            generator_payloads.append(dict(payload))
            return {
                "model_spthy": MODEL,
                "confirmed_ir": confirmed_ir(),
            }

        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=generator,
            verifier=lambda _model: report(property_status="falsified"),
            search_store=store,
            search_ablation="full_verifier_guided_search",
        )
        update = workflow._generate_node({
            "workflow_id": "7" * 24,
            "input_packet": self.input_packet,
            "max_rounds": 4,
            "round_index": 1,
            "model_spthy": MODEL,
            "search_dag": {"nodes": [{"source_sha256": source_sha256(MODEL)}]},
            "search_tree": [],
            "requirement_analysis": self._valid_requirement_analysis(),
            "requirement_validation": validate_requirement_analysis(
                self._valid_requirement_analysis(), self.input_packet
            ),
            "retrieval_plan": [],
            "model_calls": 0,
            "model_usage": [],
            "failed_patch_signatures": [],
            "retrieval": {},
        })

        self.assertEqual(update["route"], "retry_or_repair")
        self.assertEqual(update["remaining_budget"], 2)
        self.assertEqual(update["candidate_pool"], [])
        self.assertEqual(update["feedback"][-1]["code"], "duplicate_candidate")
        self.assertEqual(len(update["duplicate_candidates"]), 1)
        self.assertTrue(update["failed_patch_signatures"])
        diversification = generator_payloads[0]["diversification"]
        self.assertIn(source_sha256(MODEL), diversification["forbidden_source_sha256"])
        self.assertTrue(
            diversification["required_structural_delta"]["property_ast_must_be_preserved"]
        )

    def test_classified_patch_exhaustion_continues_search_without_exception(self) -> None:
        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=lambda _payload: {
                "generation_failure": {
                    "classification_status": "classified",
                    "category": "structured_patch_search_failure",
                    "code": "protocol_dsl_patch.operation_duplicate",
                    "terminal_reason": "protocol_dsl_patch.operation_duplicate",
                    "retryable": True,
                    "next_repair_template": "state_lifecycle_structure",
                    "tried_repair_templates": ["message_flow_structure"],
                    "patch_attempt_count": 2,
                },
                "patch_attempt_events": [
                    {
                        "classification_status": "classified",
                        "outcome": "failed",
                        "category": "patch_operation_duplicate",
                        "failure_code": "protocol_dsl_patch.operation_duplicate",
                        "termination_reason": "protocol_dsl_patch.operation_duplicate",
                        "retry_action": "switch_search_branch",
                        "operation_signature": "a" * 64,
                        "ast_diff_signature": "b" * 64,
                    }
                ],
                "cegis": {
                    "tried_repair_templates": ["message_flow_structure"],
                },
                "generation_pipeline": {
                    "mode": "typed_protocol_dsl_patch",
                },
                "model_calls": 2,
                "model_usage": [],
                "model_call_records": [],
                "candidates": [],
            },
            verifier=lambda _model: report(property_status="falsified"),
            search_ablation="full_verifier_guided_search",
        )
        analysis = self._valid_requirement_analysis()
        update = workflow._generate_node(
            {
                "workflow_id": "p" * 24,
                "input_packet": self.input_packet,
                "max_rounds": 4,
                "round_index": 1,
                "requirement_analysis": analysis,
                "requirement_validation": validate_requirement_analysis(
                    analysis, self.input_packet
                ),
                "retrieval_plan": [],
                "model_calls": 1,
                "model_usage": [],
                "failed_patch_signatures": [],
                "duplicate_candidates": [],
                "search_metrics": {"candidate_generation_count": 1},
                "retrieval": {},
                "feedback": [{"code": "fixture_failure"}],
                "cegis": {},
            }
        )
        self.assertEqual(update["route"], "retry_or_repair")
        self.assertEqual(update["remaining_budget"], 2)
        self.assertEqual(update["candidate_pool"], [])
        self.assertEqual(
            update["feedback"][-1]["code"],
            "protocol_dsl_patch.operation_duplicate",
        )
        self.assertEqual(
            update["feedback"][-1]["facts"]["branch_action"],
            "continue_search",
        )
        self.assertIn("a" * 64, update["failed_patch_signatures"])
        self.assertEqual(update["model_calls"], 3)

    def test_no_candidate_dedup_ablation_allows_repeated_source(self) -> None:
        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=lambda _payload: {
                "model_spthy": MODEL,
                "confirmed_ir": confirmed_ir(),
            },
            verifier=lambda _model: report(property_status="falsified"),
            search_ablation="no_candidate_dedup",
        )
        update = workflow._generate_node({
            "workflow_id": "8" * 24,
            "input_packet": self.input_packet,
            "round_index": 1,
            "model_spthy": MODEL,
            "search_dag": {"nodes": [{"source_sha256": source_sha256(MODEL)}]},
            "search_tree": [],
            "requirement_analysis": self._valid_requirement_analysis(),
            "requirement_validation": validate_requirement_analysis(
                self._valid_requirement_analysis(), self.input_packet
            ),
            "retrieval_plan": [],
            "model_calls": 0,
            "model_usage": [],
            "failed_patch_signatures": [],
            "retrieval": {},
        })
        self.assertEqual(update["model_spthy"], MODEL)
        self.assertEqual(len(update["candidate_pool"]), 1)
        self.assertEqual(
            update["duplicate_candidates"][0]["category"],
            "model_generation_duplicate",
        )
        self.assertEqual(
            update["duplicate_candidates"][0]["action"],
            "allowed_by_ablation",
        )

    def test_audit_only_dag_source_is_not_a_duplicate_candidate(self) -> None:
        current_model = MODEL.replace(
            "theory WorkflowExample", "theory WorkflowExampleCurrent", 1
        )
        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=lambda _payload: {
                "model_spthy": MODEL,
                "confirmed_ir": confirmed_ir(),
            },
            verifier=lambda _model: report(property_status="falsified"),
            search_ablation="full_verifier_guided_search",
        )
        update = workflow._generate_node({
            "workflow_id": "9" * 24,
            "input_packet": self.input_packet,
            "round_index": 1,
            "model_spthy": current_model,
            "search_dag": {
                "nodes": [{
                    "source_sha256": source_sha256(MODEL),
                    "phase": "closed",
                }]
            },
            "search_tree": [{"source_sha256": source_sha256(current_model)}],
            "requirement_analysis": self._valid_requirement_analysis(),
            "requirement_validation": validate_requirement_analysis(
                self._valid_requirement_analysis(), self.input_packet
            ),
            "retrieval_plan": [],
            "model_calls": 0,
            "model_usage": [],
            "failed_patch_signatures": [],
            "retrieval": {},
        })

        self.assertEqual(len(update["candidate_pool"]), 1)
        self.assertEqual(update["duplicate_candidates"], [])

    def test_split_ablations_disable_exactly_one_search_capability(self) -> None:
        store = VostSearchStore(Path(self.temp.name) / "split-ablations.sqlite3")
        feature_by_condition = {
            "no_candidate_dedup": "candidate_dedup",
            "no_transposition_table": "transposition_table",
            "no_verification_cache": "verification_cache",
            "no_trajectory_retrieval": "trajectory_retrieval",
        }
        for index, (condition, disabled_feature) in enumerate(
            feature_by_condition.items(), start=1
        ):
            workflow = ObligationGuidedLangGraph(
                service=self.service,
                checker_token="workflow-checker-token",
                generator=lambda _payload: {
                    "model_spthy": MODEL,
                    "confirmed_ir": confirmed_ir(),
                },
                verifier=lambda _model: report(property_status="falsified"),
                search_store=store,
                search_ablation=condition,
            )
            state = workflow._initial_state(
                workflow_id=f"{index}" * 24,
                input_packet=self.input_packet,
                max_rounds=2,
            )
            config = state["search_config"]
            for feature in feature_by_condition.values():
                self.assertEqual(
                    config[feature],
                    feature != disabled_feature,
                    msg=f"{condition} unexpectedly changed {feature}",
                )

    def test_disabled_transposition_table_persists_equal_states_separately(self) -> None:
        store = VostSearchStore(Path(self.temp.name) / "no-transposition.sqlite3")
        workflow_id = "a" * 24
        store.register_workflow(
            workflow_id,
            protocol_ir_sha256="b" * 64,
            required_obligations=["O_proof"],
        )
        base = {
            "parent_id": None,
            "depth": 1,
            "phase": "open",
            "protocol_ir_sha256": "b" * 64,
            "source_sha256": source_sha256(MODEL),
            "open_obligations": ["O_proof"],
            "failure_codes": [],
            "score": [],
        }
        first, first_merged = store.upsert_node(
            workflow_id=workflow_id,
            proof_state={**base, "node_id": "1" * 24},
            source=MODEL,
            obligation_status={"O_proof": {"status": "open"}},
            transposition_enabled=False,
        )
        second, second_merged = store.upsert_node(
            workflow_id=workflow_id,
            proof_state={**base, "node_id": "2" * 24},
            source=MODEL,
            obligation_status={"O_proof": {"status": "open"}},
            transposition_enabled=False,
        )
        self.assertFalse(first_merged)
        self.assertFalse(second_merged)
        self.assertNotEqual(first, second)
        self.assertEqual(len(store.snapshot(workflow_id)["nodes"]), 2)

    def test_no_verification_cache_bypasses_a_real_cached_certificate(self) -> None:
        store = VostSearchStore(Path(self.temp.name) / "cache-ablation.sqlite3")
        store.put_cached_verification(
            source_sha256=source_sha256(MODEL),
            verifier_key="fixture-verifier",
            report=report(),
        )
        calls = 0

        def verifier(_model):
            nonlocal calls
            calls += 1
            return report()

        static_report = generation_constraint_report(
            source=MODEL,
            confirmed_ir=confirmed_ir(),
            input_packet=self.input_packet,
        )
        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=lambda _payload: {},
            verifier=verifier,
            search_store=store,
            verifier_key="fixture-verifier",
            search_ablation="no_verification_cache",
        )
        state = workflow._initial_state(
            workflow_id="c" * 24,
            input_packet=self.input_packet,
            max_rounds=1,
        )
        state.update(
            {
                "round_index": 1,
                "candidate_pool": [
                    {
                        "model_spthy": MODEL,
                        "source_sha256": source_sha256(MODEL),
                        "static_report": static_report,
                        "confirmed_ir": confirmed_ir(),
                        "candidate_event_id": "candidate-cache-test",
                    }
                ],
                "ir_validation": {"protocol_ir_sha256": "d" * 64},
            }
        )
        update = workflow._check_node(state)
        self.assertEqual(calls, 1)
        self.assertFalse(update["search_tree"][0]["verification_cache_hit"])

    def test_real_graph_recovers_after_duplicate_candidate(self) -> None:
        store = VostSearchStore(Path(self.temp.name) / "recover-duplicate.sqlite3")
        different_model = MODEL.replace("theory WorkflowExample", "theory WorkflowExampleDiversified")
        proposed_models = iter([MODEL, MODEL, different_model])
        generator_calls = 0
        verifier_calls = 0

        def generator(_payload):
            nonlocal generator_calls
            generator_calls += 1
            return {
                "model_spthy": next(proposed_models),
                "confirmed_ir": confirmed_ir(),
            }

        def verifier(_model):
            nonlocal verifier_calls
            verifier_calls += 1
            return report(
                property_status="falsified" if verifier_calls == 1 else "verified"
            )

        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=generator,
            verifier=verifier,
            search_store=store,
            search_ablation="full_verifier_guided_search",
        )
        state = workflow.invoke(
            workflow_id="6" * 24,
            input_packet=self.input_packet,
            max_rounds=3,
        )

        self.assertTrue(state["accepted"])
        self.assertEqual(generator_calls, 3)
        self.assertEqual(verifier_calls, 2)
        self.assertEqual(len(state["duplicate_candidates"]), 1)
        self.assertEqual(
            state["duplicate_candidates"][0]["reason"],
            "previously_rejected_source",
        )
        self.assertNotEqual(source_sha256(state["model_spthy"]), source_sha256(MODEL))

    def test_protocol_semantic_graph_is_forwarded_to_repair_retrieval(self) -> None:
        workflow = ObligationGuidedLangGraph(
            service=self.service, checker_token="workflow-checker-token",
            generator=lambda _payload: {"model_spthy": MODEL, "confirmed_ir": confirmed_ir()},
            verifier=lambda _model: report(),
        )
        request = workflow._retrieval_request({
            "workflow_id": "d" * 24, "input_packet": self.input_packet,
            "rag_evidence": {"protocol_semantic_graph": {"graph_hash": "a" * 64, "nodes": [], "edges": []}, "protocol_semantic_graph_hash": "a" * 64},
            "dsl_validation": {"protocol_dsl_sha256": "b" * 64},
            "feedback": [{"code": "lifecycle.dropped_future_variable"}],
        }, round_index=2)
        self.assertEqual(request["protocol_semantic_graph_hash"], "a" * 64)
        self.assertEqual(request["protocol_dsl_sha256"], "b" * 64)
        self.assertTrue(request["feedback"])

    def test_real_langgraph_repairs_then_certifies_closure(self) -> None:
        generator_calls: list[dict] = []
        verifier_calls = 0

        def generator(payload):
            generator_calls.append(dict(payload))
            repaired = (
                MODEL.replace("WorkflowExample", "WorkflowExampleRepaired", 1)
                if payload.get("feedback")
                else MODEL
            )
            return {"model_spthy": repaired, "confirmed_ir": confirmed_ir()}

        def verifier(_model):
            nonlocal verifier_calls
            verifier_calls += 1
            return report(
                property_status="falsified" if verifier_calls == 1 else "verified"
            )

        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=generator,
            verifier=verifier,
        )
        state = workflow.invoke(
            workflow_id="a" * 24,
            input_packet=self.input_packet,
            max_rounds=3,
        )

        self.assertTrue(state["accepted"])
        self.assertEqual(state["route"], "accept")
        self.assertEqual(state["round_index"], 2)
        self.assertEqual(len(state["history"]), 2)
        self.assertEqual(len(state["attempt_ids"]), 2)
        self.assertTrue(generator_calls[1]["feedback"])
        self.assertTrue(state["attempt"]["certification"]["accepted"])
        self.assertTrue(state["layered_constraint_report"]["passed"])
        self.assertEqual(
            state["artifact_bindings_sha256"],
            state["certificate_evidence_chain"]["artifact_bindings_sha256"],
        )
        self.assertEqual(
            [gate["gate_id"] for gate in state["constraint_gates"]],
            list(GATE_ORDER),
        )
        self.assertEqual(state["attempt"]["missing_leaf_obligations"], [])
        self.assertEqual(len(state["candidate_verification_events"]), 2)
        self.assertEqual(
            state["candidate_verification_events"][0]["round"], 1
        )
        self.assertTrue(
            state["candidate_verification_events"][0]["parser_accepted"]
        )
        self.assertTrue(
            state["candidate_verification_events"][0][
                "executability_passed"
            ]
        )
        self.assertFalse(
            state["candidate_verification_events"][0][
                "property_verification_passed"
            ]
        )
        statuses = {
            item["id"]: item["status"] for item in state["attempt"]["obligations"]
        }
        self.assertTrue(all(status == "discharged" for status in statuses.values()))
        self.assertIn("langgraph", type(workflow.graph).__module__)

    def test_paper_a_failure_drives_bounded_paper_b_repair_feedback(self) -> None:
        generator_calls: list[dict] = []
        certification_calls = 0

        def generator(payload):
            generator_calls.append(dict(payload))
            model = (
                MODEL
                if len(generator_calls) == 1
                else MODEL.replace("WorkflowExample", "WorkflowSemanticRepaired", 1)
            )
            return {"model_spthy": model, "confirmed_ir": confirmed_ir()}

        def paper_a_certifier(candidate):
            nonlocal certification_calls
            certification_calls += 1
            self.assertIn("model_spthy", candidate)
            self.assertIn("verification", candidate)
            passed = certification_calls > 1
            return {
                "schema_version": "sylph-tr.paper-a-native-certification/1.0",
                "decision": "pass" if passed else "fail",
                "accepted": passed,
                "diagnostics": [] if passed else [{"code": "native.binding_drift"}],
                "certification_sha256": ("b" if passed else "a") * 64,
            }

        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=generator,
            verifier=lambda _model: report(),
            paper_a_certifier=paper_a_certifier,
            paper_a_feedback_enabled=True,
        )
        state = workflow.invoke(
            workflow_id="1" * 24,
            input_packet=self.input_packet,
            max_rounds=2,
        )

        self.assertTrue(state["accepted"])
        self.assertEqual(state["round_index"], 2)
        self.assertEqual(certification_calls, 2)
        safe_feedback = generator_calls[1]["feedback"]
        self.assertTrue(any(
            row.get("code") == "native.binding_drift"
            for row in safe_feedback
        ))
        self.assertTrue(state["paper_a_certification"]["accepted"])
        self.assertTrue(state["attempt"]["paper_a_passed"])

    def test_paper_a_detect_only_rejects_verified_model_without_repair(self) -> None:
        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=lambda _payload: {
                "model_spthy": MODEL,
                "confirmed_ir": confirmed_ir(),
            },
            verifier=lambda _model: report(),
            paper_a_certifier=lambda _candidate: {
                "schema_version": "sylph-tr.paper-a-native-certification/1.0",
                "decision": "fail",
                "accepted": False,
                "diagnostics": [{"code": "native.binding_drift"}],
                "certification_sha256": "c" * 64,
            },
        )
        state = workflow.invoke(
            workflow_id="2" * 24,
            input_packet=self.input_packet,
            max_rounds=1,
        )

        self.assertFalse(state["accepted"])
        self.assertEqual(state["route"], "reject")
        self.assertEqual(
            state["terminal_reason"],
            "Paper A certification rejected the Paper B candidate",
        )
        self.assertFalse(state["attempt"]["paper_a_passed"])
        self.assertTrue(state["attempt"]["service_closure_accepted"])

    def test_failed_requirement_analysis_blocks_every_downstream_stage(self) -> None:
        downstream_calls: list[str] = []

        def analyzer(_payload):
            return {
                "requirement_analysis": {"retrieval_plan": []},
                "requirement_validation": {
                    "passed": False,
                    "violations": [{"code": "missing_security_goal"}],
                },
            }

        def forbidden(name):
            def call(*_args, **_kwargs):
                downstream_calls.append(name)
                raise AssertionError(f"{name} must not run")

            return call

        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            requirement_analyzer=analyzer,
            retriever=forbidden("retriever"),
            generator=forbidden("generator"),
            verifier=forbidden("verifier"),
        )

        with self.assertRaisesRegex(ValueError, "requirement analysis"):
            workflow.invoke(
                workflow_id="r" * 24,
                input_packet=self.input_packet,
                max_rounds=1,
            )
        self.assertEqual(downstream_calls, [])

    def test_vost_beam_runs_verifier_on_survivors_and_selects_verified_branch(self) -> None:
        bad = MODEL.replace("theory WorkflowExample", "theory WorkflowExample\n// branch-bad")
        good = MODEL.replace("theory WorkflowExample", "theory WorkflowExample\n// branch-good")
        verifier_inputs: list[str] = []

        def generator(_payload):
            return {
                "model_spthy": bad,
                "confirmed_ir": confirmed_ir(),
                "candidates": [
                    {
                        "model_spthy": bad,
                        "confirmed_ir": confirmed_ir(),
                        "patch_signature": "a" * 64,
                    },
                    {
                        "model_spthy": good,
                        "confirmed_ir": confirmed_ir(),
                        "patch_signature": "b" * 64,
                    },
                ],
                "generation_pipeline": {"mode": "vost_cot"},
            }

        def verifier(model):
            verifier_inputs.append(model)
            return report(
                property_status="verified" if "branch-good" in model else "falsified"
            )

        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=generator,
            verifier=verifier,
            beam_width=2,
        )
        state = workflow.invoke(
            workflow_id="f" * 24,
            input_packet=self.input_packet,
            max_rounds=2,
        )

        self.assertTrue(state["accepted"])
        self.assertEqual(len(verifier_inputs), 2)
        self.assertIn("branch-good", state["model_spthy"])
        self.assertEqual(len(state["search_tree"]), 2)
        self.assertEqual(state["proof_state"]["phase"], "closed")
        self.assertEqual(state["search_config"]["beam_width"], 2)

    def test_persistent_dag_cache_and_repair_trajectory_are_connected(self) -> None:
        store = VostSearchStore(Path(self.temp.name) / "vost-search.sqlite3")
        bad = MODEL.replace("theory WorkflowExample", "theory WorkflowExample\n// bad")
        good = MODEL.replace("theory WorkflowExample", "theory WorkflowExample\n// good")
        calls = 0
        targeted_calls: list[list[str]] = []

        def generator(_payload):
            nonlocal calls
            calls += 1
            if calls == 1:
                return {"model_spthy": bad, "confirmed_ir": confirmed_ir()}
            patch = {
                "schema_version": "1.0",
                "target_obligation": "O_pres_snd",
                "base_source_sha256": source_sha256(bad),
                "changes": [
                    {
                        "operation": "replace_lemma",
                        "target_name": "authentication",
                        "content": 'lemma authentication:\n  "All x #i. Done(x) @ i ==> Ex #j. Sent(x) @ j & j < i"',
                    }
                ],
                "expected_effects": ["repair authentication"],
            }
            return {
                "model_spthy": good,
                "confirmed_ir": confirmed_ir(),
                "typed_patch": patch,
                "patch_signature": patch_signature(patch),
            }

        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=generator,
            verifier=lambda model: report(
                property_status="verified" if "// good" in model else "falsified"
            ),
            targeted_verifier=lambda _model, lemmas: (
                targeted_calls.append(list(lemmas))
                or report(property_status="verified")
            ),
            beam_width=1,
            search_store=store,
            verifier_key="fake-tamarin-1.0",
        )
        workflow_id = "9" * 24
        state = workflow.invoke(
            workflow_id=workflow_id,
            input_packet=self.input_packet,
            max_rounds=2,
        )

        self.assertTrue(state["accepted"])
        self.assertEqual(state["search_dag"]["algorithm"], "persistent_and_or_dag")
        self.assertGreaterEqual(len(state["search_dag"]["nodes"]), 2)
        self.assertGreaterEqual(len(state["search_dag"]["edges"]), 1)
        self.assertEqual(state["verification_cache"]["misses"], 2)
        self.assertEqual(targeted_calls, [["authentication"]])
        self.assertEqual(state["verification_cache"]["targeted_calls"], 1)
        self.assertEqual(state["verification_cache"]["full_calls"], 2)
        hits = store.search_trajectories(
            "property falsified",
            obligation_ids=["O_pres_snd"],
            failure_codes=["vost.verification.falsified"],
        )
        self.assertTrue(hits)
        self.assertEqual(hits[0]["context_type"], "repair_trajectory")

    def test_budget_exhaustion_rejects_without_false_certificate(self) -> None:
        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=lambda _payload: {
                "model_spthy": MODEL,
                "confirmed_ir": confirmed_ir(),
            },
            verifier=lambda _model: report(property_status="falsified"),
        )
        state = workflow.invoke(
            workflow_id="b" * 24,
            input_packet=self.input_packet,
            max_rounds=2,
        )

        self.assertFalse(state["accepted"])
        self.assertEqual(state["route"], "reject")
        self.assertEqual(state["round_index"], 2)
        self.assertEqual(state["remaining_budget"], 0)
        self.assertFalse(state["attempt"]["certification"]["accepted"])
        self.assertIn("budget exhausted", state["terminal_reason"])

    def test_reachability_goal_can_map_to_verified_exists_trace_lemma(self) -> None:
        packet = {
            **self.input_packet,
            "security_goals": [REACHABILITY_GOAL, GOAL],
        }
        ir = confirmed_ir()
        ir["goal_lemma_map"] = [
            {"goal": REACHABILITY_GOAL, "lemma": "executable"},
            {"goal": GOAL, "lemma": "authentication"},
        ]
        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=lambda _payload: {"model_spthy": MODEL, "confirmed_ir": ir},
            verifier=lambda _model: report(property_status="verified"),
        )

        state = workflow.invoke(
            workflow_id="c" * 24,
            input_packet=packet,
            max_rounds=1,
        )

        self.assertTrue(state["accepted"])
        statuses = {
            item["id"]: item["status"] for item in state["attempt"]["obligations"]
        }
        self.assertEqual(statuses["O_pres_snd"], "discharged")

    def test_constraint_gate_repairs_before_tamarin_is_invoked(self) -> None:
        bad_model = MODEL.replace("Sent(x) @ i & Done(x) @ i", "Sent(x) & Done(x)")
        generator_calls: list[dict] = []
        verifier_calls = 0

        def generator(payload):
            generator_calls.append(dict(payload))
            return {
                "model_spthy": bad_model if len(generator_calls) == 1 else MODEL,
                "confirmed_ir": confirmed_ir(),
            }

        def verifier(_model):
            nonlocal verifier_calls
            verifier_calls += 1
            return report(property_status="verified")

        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=generator,
            verifier=verifier,
        )
        state = workflow.invoke(
            workflow_id="d" * 24,
            input_packet=self.input_packet,
            max_rounds=2,
        )

        self.assertTrue(state["accepted"])
        self.assertEqual(state["round_index"], 2)
        self.assertEqual(verifier_calls, 1)
        self.assertEqual(len(state["attempt_ids"]), 1)
        self.assertEqual(len(state["constraint_history"]), 2)
        self.assertFalse(state["constraint_history"][0]["passed"])
        self.assertTrue(state["constraint_history"][1]["passed"])
        self.assertTrue(state["constraint_report"]["closed"])
        self.assertEqual(
            state["constraint_report"]["failed_generation_obligations"], []
        )
        feedback_codes = {
            item["facts"].get("constraint_code")
            for item in generator_calls[1]["feedback"]
        }
        self.assertIn("source.witness_action_timepoint", feedback_codes)

    def test_constraint_gate_rejects_without_spending_tamarin(self) -> None:
        bad_ir = confirmed_ir()
        bad_ir["honest_trace_actions"] = ["Sent(x)", "Done(x)"]
        verifier_calls = 0
        generated_models = iter([
            MODEL,
            MODEL.replace(
                "theory WorkflowExample", "theory WorkflowExampleStillInvalid", 1
            ),
        ])

        def verifier(_model):
            nonlocal verifier_calls
            verifier_calls += 1
            return report(property_status="verified")

        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=lambda _payload: {
                "model_spthy": next(generated_models),
                "confirmed_ir": bad_ir,
            },
            verifier=verifier,
        )
        state = workflow.invoke(
            workflow_id="e" * 24,
            input_packet=self.input_packet,
            max_rounds=2,
        )

        self.assertFalse(state["accepted"])
        self.assertEqual(state["route"], "reject")
        self.assertEqual(state["current_node"], "constraint_gate")
        self.assertEqual(verifier_calls, 0)
        self.assertEqual(state["attempt_ids"], [])
        self.assertEqual(len(state["constraint_history"]), 2)
        self.assertFalse(state["constraint_report"]["closed"])
        self.assertIn(
            "O_cov",
            state["constraint_report"]["failed_generation_obligations"],
        )
        self.assertIn("constraint budget exhausted", state["terminal_reason"])

    def test_failed_ir_validation_never_reaches_tamarin(self) -> None:
        verifier_calls = 0

        def verifier(_model):
            nonlocal verifier_calls
            verifier_calls += 1
            return report(property_status="verified")

        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=lambda _payload: {
                "model_spthy": MODEL,
                "confirmed_ir": confirmed_ir(),
                "ir_validation": {
                    "passed": False,
                    "violations": [
                        {
                            "code": "ir.fixture",
                            "message": "deterministic IR validation failed",
                        }
                    ],
                },
            },
            verifier=verifier,
        )
        state = workflow.invoke(
            workflow_id="8" * 24,
            input_packet=self.input_packet,
            max_rounds=1,
        )

        self.assertFalse(state["accepted"])
        self.assertEqual(state["current_node"], "constraint_gate")
        self.assertEqual(verifier_calls, 0)
        self.assertTrue(
            any(
                item["code"] == "protocol_ir.ir.fixture"
                for item in state["constraint_report"]["violations"]
            )
        )

    def test_constraint_report_enforces_exact_goal_bijection(self) -> None:
        ir = confirmed_ir()
        ir["goal_lemma_map"] = []
        result = generation_constraint_report(
            source=MODEL,
            confirmed_ir=ir,
            input_packet=self.input_packet,
        )

        self.assertFalse(result["passed"])
        codes = {item["code"] for item in result["violations"]}
        self.assertIn("ir.goal_bijection", codes)

    def test_retrieval_is_injected_again_after_failed_obligations(self) -> None:
        retrieval_calls: list[dict] = []
        generator_calls: list[dict] = []
        verifier_calls = 0

        def retriever(payload):
            retrieval_calls.append(dict(payload))
            return {
                "schema_version": "1.0",
                "retriever": "test-obligation-rag",
                "corpus_hash": "1" * 64,
                "query_sha256": str(len(retrieval_calls)) * 64,
                "obligation_ids": [
                    item.get("obligation_id")
                    for item in payload.get("feedback", [])
                ]
                or ["O_sim", "O_live_theta", "O_pres_snd"],
                "routed": [],
                "hits": [
                    {
                        "chunk_id": f"chunk-{len(retrieval_calls)}",
                        "source_path": "benchmark/cases/example/reference.spthy",
                        "source_sha256": "2" * 64,
                        "kind": "lemma",
                        "title": "example",
                        "score": 1.0,
                        "matched_terms": ["lemma"],
                        "obligation_id": "O_pres_snd",
                        "text": "lemma example: ...",
                    }
                ],
            }

        def generator(payload):
            generator_calls.append(dict(payload))
            repaired = (
                MODEL.replace("WorkflowExample", "WorkflowExampleRetrieved", 1)
                if payload.get("feedback")
                else MODEL
            )
            return {"model_spthy": repaired, "confirmed_ir": confirmed_ir()}

        def verifier(_model):
            nonlocal verifier_calls
            verifier_calls += 1
            return report(
                property_status="falsified" if verifier_calls == 1 else "verified"
            )

        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=generator,
            verifier=verifier,
            retriever=retriever,
        )
        state = workflow.invoke(
            workflow_id="f" * 24,
            input_packet=self.input_packet,
            max_rounds=2,
        )

        self.assertTrue(state["accepted"])
        self.assertEqual(len(retrieval_calls), 2)
        self.assertEqual(len(state["retrieval_history"]), 2)
        self.assertEqual(
            generator_calls[0]["retrieval_context"]["hits"][0]["chunk_id"],
            "chunk-1",
        )
        self.assertEqual(
            generator_calls[1]["retrieval_context"]["hits"][0]["chunk_id"],
            "chunk-2",
        )
        self.assertTrue(retrieval_calls[1]["feedback"])


if __name__ == "__main__":
    unittest.main()
