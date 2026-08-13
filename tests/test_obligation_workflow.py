from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from sylph_tr.obligations.runtime import ObligationService
from sylph_tr.obligations.workflow import (
    ObligationGuidedLangGraph,
    generation_constraint_report,
)
from sylph_tr.generation import VostSearchStore, patch_signature, source_sha256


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

    def test_real_langgraph_repairs_then_certifies_closure(self) -> None:
        generator_calls: list[dict] = []
        verifier_calls = 0

        def generator(payload):
            generator_calls.append(dict(payload))
            return {"model_spthy": MODEL, "confirmed_ir": confirmed_ir()}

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
        self.assertEqual(state["attempt"]["missing_leaf_obligations"], [])
        statuses = {
            item["id"]: item["status"] for item in state["attempt"]["obligations"]
        }
        self.assertTrue(all(status == "discharged" for status in statuses.values()))
        self.assertIn("langgraph", type(workflow.graph).__module__)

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

        def verifier(_model):
            nonlocal verifier_calls
            verifier_calls += 1
            return report(property_status="verified")

        workflow = ObligationGuidedLangGraph(
            service=self.service,
            checker_token="workflow-checker-token",
            generator=lambda _payload: {
                "model_spthy": MODEL,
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
            return {"model_spthy": MODEL, "confirmed_ir": confirmed_ir()}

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
