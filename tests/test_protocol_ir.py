from __future__ import annotations

import unittest

from sylph_tr.generation import validate_protocol_ir
from sylph_tr.obligations import generation_constraint_report


def valid_ir(goal: str = "Alice authenticates Bob.") -> dict:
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
                "step": 1,
                "sender": "Alice",
                "receiver": "Bob",
                "payload": "fresh nonce",
                "fresh": ["nonce"],
                "reads": [],
                "input_state": [],
                "output_state": [],
                "action": "AliceSend",
            },
            {
                "step": 2,
                "sender": "Bob",
                "receiver": "Alice",
                "payload": "signature over nonce",
                "fresh": [],
                "reads": ["nonce", "Bob signing key"],
                "input_state": [],
                "output_state": [],
                "action": "BobAccept",
            },
        ],
        "compromises": [],
        "security_properties": [
            {
                "goal": goal,
                "lemma": "authentication",
                "kind": "authentication",
                "trigger_action": "BobAccept",
                "peer_action": "AliceSend",
            }
        ],
        "parameter_classes": ["honest-default"],
        "witness_lemma_map": {"honest-default": "executable"},
        "honest_trace_actions": ["AliceSend", "BobAccept"],
        "goal_lemma_map": [{"goal": goal, "lemma": "authentication"}],
        "assumptions": [],
        "invariants": [],
    }


class ProtocolIRTests(unittest.TestCase):
    def setUp(self) -> None:
        self.packet = {
            "natural_language": "Alice sends a nonce and Bob signs it.",
            "threat_model": "Dolev-Yao",
            "security_goals": ["Alice authenticates Bob."],
            "modeling_notes": "",
        }

    def test_valid_ir_is_hash_bound_to_exact_input(self) -> None:
        first = validate_protocol_ir(valid_ir(), self.packet)
        second = validate_protocol_ir(valid_ir(), self.packet)
        self.assertTrue(first["passed"])
        self.assertEqual(first["protocol_ir_sha256"], second["protocol_ir_sha256"])
        self.assertEqual(first["input_packet_sha256"], second["input_packet_sha256"])

    def test_goal_paraphrase_is_rejected(self) -> None:
        ir = valid_ir()
        ir["goal_lemma_map"][0]["goal"] = "Bob is authenticated."
        report = validate_protocol_ir(ir, self.packet)
        self.assertFalse(report["passed"])
        self.assertIn("ir.goal_bijection", {item["code"] for item in report["violations"]})

    def test_message_order_and_unknown_action_are_rejected(self) -> None:
        ir = valid_ir()
        ir["messages"][1]["step"] = 4
        ir["messages"][1]["action"] = "Undeclared"
        report = validate_protocol_ir(ir, self.packet)
        codes = {item["code"] for item in report["violations"]}
        self.assertIn("ir.message_order", codes)
        self.assertIn("ir.message_action", codes)

    def test_unsupported_builtin_is_rejected(self) -> None:
        ir = valid_ir()
        ir["builtins"].append("made-up-crypto")
        report = validate_protocol_ir(ir, self.packet)
        self.assertIn(
            "ir.builtin_unsupported",
            {item["code"] for item in report["violations"]},
        )

    def test_unproducible_linear_state_is_rejected(self) -> None:
        ir = valid_ir()
        ir["state_facts"] = [
            {
                "name": "BobState",
                "arity": 1,
                "parameters": ["bob"],
                "persistent": False,
                "initially_available": False,
            }
        ]
        ir["messages"][1]["input_state"] = ["BobState"]
        report = validate_protocol_ir(ir, self.packet)
        self.assertIn(
            "ir.state_fact_unproducible",
            {item["code"] for item in report["violations"]},
        )

    def test_source_gate_rejects_state_fact_invented_after_ir(self) -> None:
        ir = valid_ir()
        source = """theory TwoStageDemo
begin
rule First:
  [ Fr(~n) ] --[ AliceSend($A, ~n) ]-> [ Out(~n) ]
rule Invented:
  [ BobState($B) ] --[ BobAccept($B, 'n') ]-> [ ]
lemma executable:
  exists-trace
  \"Ex A B n #i #j. AliceSend(A,n) @ i & BobAccept(B,n) @ j & i < j\"
lemma authentication:
  \"All B n #i. BobAccept(B,n) @ i ==> Ex A #j. AliceSend(A,n) @ j & j < i\"
end
"""
        report = generation_constraint_report(
            source=source,
            confirmed_ir=ir,
            input_packet=self.packet,
        )
        violation = next(
            item
            for item in report["violations"]
            if item["code"] == "source.state_fact_symbol_table"
        )
        self.assertEqual(
            violation["facts"]["undeclared_state_facts"], ["BobState"]
        )

    def test_source_gate_accepts_timed_actions_with_nested_crypto_terms(self) -> None:
        source = """theory TwoStageDemo
begin
rule First:
  [ Fr(~n) ] --[ AliceSend($A, ~n) ]-> [ Out(~n) ]
rule Second:
  [ In(<n,sk>) ] --[ BobAccept($B, sign(n, sk)) ]-> [ ]
lemma executable:
  exists-trace
  \"Ex A B n sk #i #j. AliceSend(A,n) @ i & BobAccept(B,sign(n,sk)) @ j\"
lemma authentication:
  \"All B n sk #i. BobAccept(B,sign(n,sk)) @ i ==> Ex A #j. AliceSend(A,n) @ j\"
end
"""
        report = generation_constraint_report(
            source=source,
            confirmed_ir=valid_ir(),
            input_packet=self.packet,
        )
        self.assertTrue(report["passed"], report["violations"])

    def test_source_gate_rejects_unbound_rule_variables(self) -> None:
        source = """theory TwoStageDemo
begin
rule First:
  [ Fr(~n) ] --[ AliceSend(Alice, ~n) ]-> [ Out(~n) ]
rule Second:
  [ In(n) ] --[ BobAccept($B, n) ]-> [ ]
lemma executable:
  exists-trace
  \"Ex A B n #i #j. AliceSend(A,n) @ i & BobAccept(B,n) @ j\"
lemma authentication:
  \"All B n #i. BobAccept(B,n) @ i ==> Ex A #j. AliceSend(A,n) @ j\"
end
"""
        report = generation_constraint_report(
            source=source,
            confirmed_ir=valid_ir(),
            input_packet=self.packet,
        )
        self.assertIn(
            "source.rule_variable_binding",
            {item["code"] for item in report["violations"]},
        )

    def test_source_gate_rejects_witness_actions_on_same_timepoint(self) -> None:
        source = """theory TwoStageDemo
begin
rule First:
  [ Fr(~n) ] --[ AliceSend($A, ~n) ]-> [ Out(~n) ]
rule Second:
  [ In(n) ] --[ BobAccept($B, n) ]-> [ ]
lemma executable:
  exists-trace
  \"Ex A B n #i. AliceSend(A,n) @ i & BobAccept(B,n) @ i\"
lemma authentication:
  \"All B n #i. BobAccept(B,n) @ i ==> Ex A #j. AliceSend(A,n) @ j\"
end
"""
        report = generation_constraint_report(
            source=source,
            confirmed_ir=valid_ir(),
            input_packet=self.packet,
        )
        self.assertIn(
            "source.witness_distinct_timepoints",
            {item["code"] for item in report["violations"]},
        )


if __name__ == "__main__":
    unittest.main()
