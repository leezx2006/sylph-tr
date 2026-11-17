from __future__ import annotations

import unittest

from sylph_tr.benchmark.capability_smoke import (
    broken_state_payload_dsl,
    capability_smoke_analysis,
    capability_smoke_dsl,
    capability_smoke_input,
    capability_smoke_intent,
    falsified_property_dsl,
)
from sylph_tr.generation.dsl_repair import enumerate_dsl_repairs
from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.generation.protocol_dsl import (
    compile_protocol_dsl,
    protocol_intent_contract,
    validate_protocol_dsl,
    validate_protocol_intent,
)
from sylph_tr.generation.workflow_contracts import validate_requirement_analysis


class CapabilitySmokeFixtureTests(unittest.TestCase):
    def test_valid_and_counterfactual_fixtures_are_deterministic(self) -> None:
        input_packet = capability_smoke_input()
        self.assertTrue(
            validate_requirement_analysis(
                capability_smoke_analysis(), input_packet
            )["passed"]
        )
        self.assertTrue(
            validate_protocol_intent(capability_smoke_intent(), input_packet)[
                "passed"
            ]
        )
        self.assertTrue(
            validate_json_schema(
                capability_smoke_intent(), protocol_intent_contract()
            )["passed"]
        )
        good = compile_protocol_dsl(capability_smoke_dsl())
        falsified = compile_protocol_dsl(falsified_property_dsl())
        self.assertNotEqual(good["model_sha256"], falsified["model_sha256"])

    def test_broken_fixture_has_one_machine_unique_repair(self) -> None:
        report = validate_protocol_dsl(broken_state_payload_dsl())
        self.assertFalse(report["passed"])
        enumeration = enumerate_dsl_repairs(
            report["protocol_dsl"], report["violations"]
        )
        self.assertEqual(len(enumeration["options"]), 1)
        option = enumeration["options"][0]
        self.assertTrue(option["machine_unique"])
        self.assertEqual(option["template_id"], "state_payload.append_unique_v1")


if __name__ == "__main__":
    unittest.main()
