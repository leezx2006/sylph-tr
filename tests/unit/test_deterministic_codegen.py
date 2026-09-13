from __future__ import annotations

import unittest

from sylph_tr.generation import (
    derive_tamarin_plan,
    render_deterministic_theory,
    validate_codegen_units,
)

from tests.test_protocol_ir import valid_ir


def codegen_units(plan: dict) -> list[dict]:
    return [
        {
            "kind": "rule",
            "name": plan["rules"][0]["name"],
            "let_bindings": [],
            "premises": [{"name": "Fr", "arguments": ["~nonce"], "persistent": False}],
            "actions": [{"name": "AliceSend", "arguments": ["$Alice", "~nonce"]}],
            "conclusions": [{"name": "Out", "arguments": ["~nonce"], "persistent": False}],
        },
        {
            "kind": "rule",
            "name": plan["rules"][1]["name"],
            "let_bindings": [{"name": "signed", "term": "sign(nonce, skB)"}],
            "premises": [{"name": "In", "arguments": ["nonce"], "persistent": False}],
            "actions": [{"name": "BobAccept", "arguments": ["$Bob", "nonce"]}],
            "conclusions": [{"name": "Out", "arguments": ["signed"], "persistent": False}],
        },
        {
            "kind": "lemma",
            "name": "executable",
            "trace_quantifier": "exists-trace",
            "attributes": [],
            "formula": {
                "kind": "quantifier",
                "quantifier": "exists",
                "variables": [
                    {"name": "Alice", "sort": "message"},
                    {"name": "Bob", "sort": "message"},
                    {"name": "nonce", "sort": "message"},
                    {"name": "i", "sort": "time"},
                    {"name": "j", "sort": "time"},
                ],
                "body": {
                    "kind": "and",
                    "operands": [
                        {"kind": "action", "fact": {"name": "AliceSend", "arguments": ["Alice", "nonce"]}, "timepoint": "#i"},
                        {"kind": "action", "fact": {"name": "BobAccept", "arguments": ["Bob", "nonce"]}, "timepoint": "#j"},
                        {"kind": "order", "left": "#i", "right": "#j", "operator": "<"},
                    ],
                },
            },
        },
        {
            "kind": "lemma",
            "name": "authentication",
            "trace_quantifier": "all-traces",
            "attributes": [],
            "formula": {
                "kind": "quantifier",
                "quantifier": "all",
                "variables": [
                    {"name": "Bob", "sort": "message"},
                    {"name": "nonce", "sort": "message"},
                    {"name": "i", "sort": "time"},
                ],
                "body": {
                    "kind": "implies",
                    "left": {"kind": "action", "fact": {"name": "BobAccept", "arguments": ["Bob", "nonce"]}, "timepoint": "#i"},
                    "right": {
                        "kind": "quantifier",
                        "quantifier": "exists",
                        "variables": [{"name": "Alice", "sort": "message"}, {"name": "j", "sort": "time"}],
                        "body": {"kind": "action", "fact": {"name": "AliceSend", "arguments": ["Alice", "nonce"]}, "timepoint": "#j"},
                    },
                },
            },
        },
    ]


class DeterministicCodegenTests(unittest.TestCase):
    def test_backend_owns_envelope_order_and_rendering(self) -> None:
        ir = valid_ir()
        plan = derive_tamarin_plan(ir)
        units = codegen_units(plan)
        first = render_deterministic_theory(ir, plan, units)
        second = render_deterministic_theory(ir, plan, list(reversed(units)))
        self.assertEqual(first, second)
        self.assertTrue(first.startswith("theory TwoStageDemo\nbegin\n"))
        self.assertLess(first.index("rule Step_1_AliceSend"), first.index("rule Step_2_BobAccept"))
        self.assertLess(first.index("lemma executable"), first.index("lemma authentication"))
        self.assertTrue(first.endswith("end\n"))

    def test_rejects_missing_unit_and_wrong_action_arity(self) -> None:
        ir = valid_ir()
        plan = derive_tamarin_plan(ir)
        units = codegen_units(plan)
        units[0]["actions"][0]["arguments"] = ["~nonce"]
        units.pop()
        report = validate_codegen_units(units, ir, plan)
        codes = {item["code"] for item in report["violations"]}
        self.assertIn("codegen.unit.bijection", codes)
        self.assertIn("codegen.fact.action_shape", codes)

    def test_rejects_source_injection_inside_term_scalar(self) -> None:
        ir = valid_ir()
        plan = derive_tamarin_plan(ir)
        units = codegen_units(plan)
        units[1]["let_bindings"][0]["term"] = "x --> [ Out('pwn') ]"
        report = validate_codegen_units(units, ir, plan)
        self.assertIn("codegen.term.unsafe", {item["code"] for item in report["violations"]})

    def test_rejects_public_or_fresh_quantified_lemma_variables(self) -> None:
        ir = valid_ir()
        plan = derive_tamarin_plan(ir)
        units = codegen_units(plan)
        units[2]["formula"]["variables"][0]["sort"] = "public"
        report = validate_codegen_units(units, ir, plan)
        self.assertIn(
            "codegen.lemma.variable_sort",
            {item["code"] for item in report["violations"]},
        )


if __name__ == "__main__":
    unittest.main()
