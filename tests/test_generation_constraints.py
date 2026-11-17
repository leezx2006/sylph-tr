from __future__ import annotations

import json
import unittest

from sylph_tr.benchmark.server import BenchmarkApiRuntime
from sylph_tr.generation import (
    REPAIR_REGISTRY,
    allowed_repair_templates_for_failures,
    build_generation_constraint_set,
    evaluate_generation_hard_constraints,
    exact_goal_coverage,
    protocol_dsl_contract,
    protocol_intent_from_requirement_analysis,
    score_generation_soft_constraints,
)
from sylph_tr.obligations import build_tamarin_certificate_graph


REQUIREMENTS = {
    "natural_language": "Alice sends a fresh nonce to Bob and Bob authenticates Alice.",
    "security_goals": ["Bob authenticates Alice"],
}
ANALYSIS = {
    "schema_version": "1.0",
    "roles": ["Alice", "Bob"],
    "ordered_steps": [
        {
            "step": 1,
            "sender": "Alice",
            "receiver": "Bob",
            "summary": "Alice sends a fresh nonce",
            "security_bindings": ["nonce"],
        }
    ],
    "fresh_values": [{"name": "Na", "creator": "Alice"}],
    "security_goals": [{"goal": "Bob authenticates Alice", "kind": "authentication"}],
    "threat_assumptions": ["Dolev-Yao"],
    "ambiguities": [],
    "modeling_decisions": [],
    "retrieval_plan": [],
}


class GenerationConstraintSetTests(unittest.TestCase):
    def build(self, **overrides):
        intent = protocol_intent_from_requirement_analysis(ANALYSIS, REQUIREMENTS)
        values = {
            "user_requirements": REQUIREMENTS,
            "protocol_intent": intent,
            "dsl_contract": protocol_dsl_contract(),
            "retrieval_context": {},
            "obligation_graph": build_tamarin_certificate_graph(),
            "required_obligations": ["O_sim", "O_proof"],
            "known_symbols": {"roles": ["Alice", "Bob"]},
            "previous_failures": [],
            "allowed_repair_templates": [],
        }
        values.update(overrides)
        return build_generation_constraint_set(**values)

    def test_three_constraint_classes_have_distinct_enforcement(self) -> None:
        result = self.build()
        self.assertTrue(result["hard_constraints"])
        self.assertTrue(result["verification_obligations"])
        self.assertTrue(all(row["enforcement"] == "reject_candidate" for row in result["hard_constraints"]))
        self.assertTrue(all(row["enforcement"] == "require_trusted_evidence" for row in result["verification_obligations"]))
        self.assertTrue(all(row["evidence_status"] == "pending" for row in result["verification_obligations"]))
        self.assertTrue(all(not row["evidence_refs"] for row in result["verification_obligations"]))

    def test_retrieval_is_soft_design_context_and_never_verification_evidence(self) -> None:
        result = self.build(
            retrieval_context={
                "hits": [{
                    "chunk_id": "template-1",
                    "context_type": "verified_model",
                    "text": "A useful state-machine pattern",
                    "source_sha256": "a" * 64,
                    "verification_hash": "b" * 64,
                }]
            }
        )
        row = result["soft_constraints"][0]
        self.assertEqual(row["constraint_id"], "generation.retrieval.design_hint")
        self.assertEqual(row["enforcement"], "rank_candidate_only")
        self.assertEqual(row["authority"], "untrusted_retrieval_design_context")
        self.assertEqual(row["evidence_refs"], [])
        self.assertEqual(row["facts"]["proof_authority"], "none")
        self.assertFalse(result["authority_policy"]["retrieval_may_close_obligation"])

    def test_exact_goal_coverage_allows_decomposition_but_not_rewording(self) -> None:
        goal = REQUIREMENTS["security_goals"][0]
        decomposed = exact_goal_coverage([goal], [goal, goal])
        self.assertTrue(decomposed["passed"])
        weakened = exact_goal_coverage([goal], [goal, "Bob may authenticate Alice"])
        self.assertFalse(weakened["passed"])
        self.assertEqual(weakened["unexpected"], ["Bob may authenticate Alice"])

    def test_soft_constraints_rank_only_and_cannot_supply_evidence(self) -> None:
        result = self.build(
            retrieval_context={"hits": [{"chunk_id": "hint", "text": "nonce challenge response"}]}
        )
        aligned = score_generation_soft_constraints(
            result,
            protocol_intent={"protocol_family": "nonce_challenge"},
            protocol_dsl={"transitions": [{"id": "response"}]},
        )
        unrelated = score_generation_soft_constraints(
            result,
            protocol_intent={"protocol_family": "password"},
            protocol_dsl={},
        )
        self.assertGreater(aligned["score"], unrelated["score"])
        self.assertTrue(aligned["ranking_only"])
        self.assertFalse(aligned["may_satisfy_verification_obligation"])
        self.assertTrue(all(not row["evidence_refs"] for row in aligned["evaluations"]))

    def test_previous_failure_is_hard_and_only_registered_repairs_are_exposed(self) -> None:
        failure = {
            "code": "lifecycle.dropped_future_variable",
            "message": "state dropped Na",
            "facts": {"variables": ["Na"]},
        }
        allowed = allowed_repair_templates_for_failures([failure])
        self.assertEqual(allowed, ["state_payload.append_unique_v1"])
        result = self.build(previous_failures=[failure], allowed_repair_templates=allowed)
        row = next(item for item in result["hard_constraints"] if item["constraint_id"] == failure["code"])
        self.assertEqual(row["repair_templates"], allowed)
        self.assertTrue(set(row["repair_templates"]) <= set(REPAIR_REGISTRY))

    def test_unregistered_repair_template_fails_closed(self) -> None:
        with self.assertRaises(ValueError):
            self.build(allowed_repair_templates=["free_form_patch.v1"])

    def test_hard_constraint_evaluator_rejects_model_verdict_and_threat_expansion(self) -> None:
        constraints = self.build()
        intent = dict(constraints["generation_context"]["protocol_intent"])
        intent["threat_model"] = [*intent["threat_model"], "silent_key_compromise"]
        report = evaluate_generation_hard_constraints(
            constraints,
            user_requirements=REQUIREMENTS,
            protocol_intent=intent,
            protocol_dsl={},
            model_output={"protocol_intent": intent, "protocol_dsl": {}, "verification_success": True},
        )
        codes = {row["constraint_id"] for row in report["violations"]}
        self.assertFalse(report["passed"])
        self.assertIn("generation.output.scope", codes)
        self.assertIn("generation.threat_model.no_expansion", codes)
        self.assertTrue(report["model_verdict_ignored"])

    def test_constraint_set_is_deterministic_and_hash_bound(self) -> None:
        first = self.build()
        second = self.build()
        self.assertEqual(first, second)
        self.assertEqual(len(first["constraint_set_sha256"]), 64)
        self.assertEqual(
            first["generation_context"]["protocol_intent"]["security_goals"],
            REQUIREMENTS["security_goals"],
        )

    def test_typed_dsl_prompt_contains_pre_generation_constraint_set(self) -> None:
        runtime = object.__new__(BenchmarkApiRuntime)
        messages, _evidence = runtime._typed_dsl_prompt_messages(
            input_packet=REQUIREMENTS,
            requirement_analysis=ANALYSIS,
            retrieval_context={"hits": []},
            previous_dsl=None,
            feedback=[],
            extra_instruction="",
        )
        prompt = json.loads(messages[1]["content"])
        constraints = prompt["generation_constraints"]
        self.assertTrue(constraints["hard_constraints"])
        self.assertTrue(constraints["verification_obligations"])
        self.assertFalse(constraints["authority_policy"]["model_may_declare_verification_success"])


if __name__ == "__main__":
    unittest.main()
