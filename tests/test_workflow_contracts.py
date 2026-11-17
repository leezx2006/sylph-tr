from __future__ import annotations

import unittest

from sylph_tr.generation import (
    DEFAULT_OBLIGATIONS,
    build_repair_diagnosis,
    normalize_requirement_local_endpoint,
    tamarin_plan_source_report,
    validate_requirement_analysis,
    validate_tamarin_plan,
)

GOAL = "Alice authenticates Bob."
PACKET = {
    "natural_language": "Alice sends a nonce and Bob signs it.",
    "threat_model": "Dolev-Yao",
    "security_goals": [GOAL],
    "modeling_notes": "",
}


def valid_ir() -> dict:
    return {
        "schema_version": "1.0",
        "theory_name": "TwoStageDemo",
        "roles": [
            {"name": "Alice", "kind": "honest-role"},
            {"name": "Bob", "kind": "honest-role"},
        ],
        "builtins": ["signing", "hashing"],
        "functions": [],
        "action_facts": [
            {"name": "AliceSend", "arity": 2, "parameters": ["alice", "nonce"]},
            {"name": "BobAccept", "arity": 2, "parameters": ["bob", "nonce"]},
        ],
        "state_facts": [],
        "messages": [
            {
                "step": 1, "sender": "Alice", "receiver": "Bob",
                "payload": "fresh nonce", "fresh": ["nonce"], "reads": [],
                "input_state": [], "output_state": [], "action": "AliceSend",
            },
            {
                "step": 2, "sender": "Bob", "receiver": "Alice",
                "payload": "signature over nonce", "fresh": [],
                "reads": ["nonce", "Bob signing key"], "input_state": [],
                "output_state": [], "action": "BobAccept",
            },
        ],
        "compromises": [],
        "security_properties": [
            {
                "goal": GOAL, "lemma": "authentication", "kind": "authentication",
                "trigger_action": "BobAccept", "peer_action": "AliceSend",
            }
        ],
        "parameter_classes": ["honest-default"],
        "witness_lemma_map": {"honest-default": "executable"},
        "honest_trace_actions": ["AliceSend", "BobAccept"],
        "goal_lemma_map": [{"goal": GOAL, "lemma": "authentication"}],
        "assumptions": [],
        "invariants": [],
    }


def valid_analysis() -> dict:
    return {
        "schema_version": "1.0",
        "roles": ["Alice", "Bob"],
        "ordered_steps": [
            {
                "step": 1,
                "sender": "Alice",
                "receiver": "Bob",
                "summary": "Alice sends a fresh nonce.",
                "security_bindings": ["nonce creator"],
            },
            {
                "step": 2,
                "sender": "Bob",
                "receiver": "Alice",
                "summary": "Bob returns a signature over the nonce.",
                "security_bindings": ["nonce and Bob identity"],
            },
        ],
        "fresh_values": [{"name": "nonce", "creator": "Alice"}],
        "security_goals": [{"goal": GOAL, "kind": "authentication"}],
        "threat_assumptions": ["Dolev-Yao network attacker"],
        "ambiguities": [],
        "modeling_decisions": ["Use explicit send and accept actions"],
        "retrieval_plan": [
            {
                "purpose": "protocol_structure",
                "query": "signed nonce challenge response Tamarin protocol",
                "obligation_ids": ["O_sim"],
            },
            {
                "purpose": "security_property",
                "query": "Tamarin authentication lemma action correspondence",
                "obligation_ids": ["O_pres_snd", "O_proof"],
            },
        ],
    }


def valid_plan() -> dict:
    ir = valid_ir()
    return {
        "schema_version": "1.0",
        "theory_name": ir["theory_name"],
        "builtins": ir["builtins"],
        "action_facts": ir["action_facts"],
        "state_facts": ir["state_facts"],
        "rules": [
            {
                "name": "Alice_1",
                "covers_steps": [1],
                "consumes_state": [],
                "produces_state": [],
                "emits_actions": ["AliceSend"],
                "fresh_values": ["nonce"],
                "network_inputs": [],
                "network_outputs": ["nonce"],
            },
            {
                "name": "Bob_1",
                "covers_steps": [2],
                "consumes_state": [],
                "produces_state": [],
                "emits_actions": ["BobAccept"],
                "fresh_values": [],
                "network_inputs": ["nonce"],
                "network_outputs": ["signature"],
            },
        ],
        "lemmas": [
            {
                "name": "executable",
                "kind": "exists-trace",
                "goal": None,
                "uses_actions": ["AliceSend", "BobAccept"],
            },
            {
                "name": "authentication",
                "kind": "security",
                "goal": GOAL,
                "uses_actions": ["BobAccept", "AliceSend"],
            },
        ],
        "obligation_map": [
            {
                "obligation_id": obligation,
                "evidence_source": (
                    "tamarin_prover" if obligation in {"O_live_theta", "O_proof", "Tamarin_check"}
                    else "tamarin_plan_validator"
                ),
                "plan_elements": ["Alice_1", "Bob_1", "executable"],
            }
            for obligation in DEFAULT_OBLIGATIONS
        ],
        "repair_policy": {
            "immutable": ["protocol_ir_sha256", "message_order", "goal_lemma_map"],
            "strategy": "minimal change restricted to failed obligations",
        },
    }


class WorkflowContractTests(unittest.TestCase):
    def test_requirement_analysis_is_exact_and_hash_bound(self) -> None:
        report = validate_requirement_analysis(valid_analysis(), PACKET)
        self.assertTrue(report["passed"], report["violations"])
        self.assertEqual(len(report["requirement_analysis_sha256"]), 64)

    def test_requirement_analysis_rejects_goal_paraphrase_and_unresolved_blocker(self) -> None:
        value = valid_analysis()
        value["security_goals"][0]["goal"] = "Bob is authentic."
        value["ambiguities"] = [
            {"severity": "blocking", "issue": "Unknown key owner", "resolution": ""}
        ]
        report = validate_requirement_analysis(value, PACKET)
        codes = {item["code"] for item in report["violations"]}
        self.assertIn("cot.requirements.goal_bijection", codes)
        self.assertIn("cot.requirements.blocking_ambiguity", codes)

    def test_compound_goal_may_map_to_multiple_exact_typed_obligations(self) -> None:
        value = valid_analysis()
        value["security_goals"].append(
            {"goal": GOAL, "kind": "agreement"}
        )
        report = validate_requirement_analysis(value, PACKET)
        self.assertTrue(report["passed"], report["violations"])

        value["security_goals"].append(
            {"goal": "A weakened paraphrase", "kind": "authentication"}
        )
        report = validate_requirement_analysis(value, PACKET)
        self.assertFalse(report["passed"])
        self.assertIn(
            "cot.requirements.goal_bijection",
            {row["code"] for row in report["violations"]},
        )

    def test_explicit_local_event_null_endpoint_has_one_safe_normalization(self) -> None:
        value = valid_analysis()
        value["ordered_steps"][1]["receiver"] = None
        value["ambiguities"] = [
            {
                "severity": "non_blocking",
                "issue": "local accept event has no network receiver",
                "resolution": "Represent it as a local event for Bob.",
            }
        ]
        normalized, evidence = normalize_requirement_local_endpoint(value)
        self.assertEqual(normalized["ordered_steps"][1]["receiver"], "Bob")
        self.assertEqual(evidence[0]["code"], "cot.normalize.local_endpoint")
        self.assertTrue(validate_requirement_analysis(normalized, PACKET)["passed"])

        ambiguous = valid_analysis()
        ambiguous["ordered_steps"][1]["receiver"] = None
        untouched, evidence = normalize_requirement_local_endpoint(ambiguous)
        self.assertIsNone(untouched["ordered_steps"][1]["receiver"])
        self.assertEqual(evidence, [])

    def test_tamarin_plan_covers_ir_and_obligations(self) -> None:
        report = validate_tamarin_plan(valid_plan(), valid_ir())
        self.assertTrue(report["passed"], report["violations"])
        self.assertEqual(len(report["tamarin_plan_sha256"]), 64)

    def test_tamarin_plan_rejects_missing_transition_and_witness_action(self) -> None:
        value = valid_plan()
        value["rules"][1]["covers_steps"] = []
        value["lemmas"][0]["uses_actions"] = ["AliceSend"]
        report = validate_tamarin_plan(value, valid_ir())
        codes = {item["code"] for item in report["violations"]}
        self.assertIn("cot.tamarin_plan.step_bijection", codes)
        self.assertIn("cot.tamarin_plan.witness_actions", codes)

    def test_source_binding_and_repair_diagnosis_are_machine_checkable(self) -> None:
        source = """theory TwoStageDemo
begin
rule Alice_1: [ Fr(~n) ] --[ AliceSend($A,~n) ]-> [ Out(~n) ]
rule Bob_1: [ In(n) ] --[ BobAccept($B,n) ]-> [ ]
lemma executable: exists-trace \"Ex A B n #i #j. AliceSend(A,n)@i & BobAccept(B,n)@j\"
lemma authentication: \"All B n #i. BobAccept(B,n)@i ==> Ex A #j. AliceSend(A,n)@j\"
end
"""
        source_report = tamarin_plan_source_report(source, valid_plan())
        self.assertTrue(source_report["passed"])
        diagnosis = build_repair_diagnosis(
            [{
                "obligation_id": "Tamarin_check",
                "failure_type": "TAMARIN_PARSE_ERROR",
                "facts": {
                    "failure_type": "TAMARIN_PARSE_ERROR",
                    "verification_report_sha256": "c" * 64,
                    "stderr": "provider-specific parse prose",
                },
            }],
            protocol_ir_sha256="a" * 64,
            tamarin_plan_sha256="b" * 64,
        )
        self.assertEqual(diagnosis["error_classes"], ["parse_error"])
        self.assertEqual(diagnosis["failure_types"], ["TAMARIN_PARSE_ERROR"])
        self.assertNotIn("provider-specific parse prose", str(diagnosis))
        self.assertTrue(diagnosis["must_preserve"]["message_order"])


if __name__ == "__main__":
    unittest.main()
