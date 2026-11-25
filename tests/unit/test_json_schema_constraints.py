import copy
import unittest

from sylph_tr.generation import (
    PROTOCOL_DSL_PROPERTY_KINDS,
    TERM_KINDS,
    protocol_dsl_contract,
    protocol_generation_schema,
    protocol_intent_contract,
    repair_json_structure,
    validate_json_schema,
)
from unit.test_protocol_dsl import challenge_response


def protocol_intent() -> dict:
    return {
        "schema_version": "1.0",
        "protocol_family": "challenge_response",
        "roles": ["Alice", "Bob"],
        "message_topology": [],
        "primitives": [],
        "threat_model": ["dolev_yao"],
        "security_goals": [],
        "ambiguities": [],
    }


class JsonSchemaConstraintTests(unittest.TestCase):
    def test_protocol_contracts_are_closed_reusable_json_schemas(self) -> None:
        intent = protocol_intent_contract()
        dsl = protocol_dsl_contract()
        self.assertEqual(intent["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertFalse(intent["additionalProperties"])
        self.assertEqual(set(intent["required"]), set(intent["properties"]))
        self.assertFalse(dsl["additionalProperties"])
        # Legacy DSL inputs omit both extensions; supplying a mode still uses
        # a closed enum and independently bound source contract.
        self.assertEqual(set(dsl["required"]), set(dsl["properties"]) - {"shared_associations", "task_mode"})
        self.assertEqual(dsl['properties']['task_mode'], {'type':'string','enum':['model_existing','synthesize_new']})
        self.assertFalse(dsl["properties"]["shared_associations"]["items"]["additionalProperties"])
        term_branches = dsl["$defs"]["term"]["oneOf"]
        observed_kinds = {
            branch["properties"]["kind"]["enum"][0]
            for branch in term_branches
        }
        self.assertEqual(observed_kinds, set(TERM_KINDS))
        property_branches = dsl["properties"]["security_properties"]["items"]["oneOf"]
        observed_property_kinds = set()
        for branch in property_branches:
            self.assertFalse(branch["additionalProperties"])
            self.assertIn("kind", branch["required"])
            self.assertTrue(set(branch["required"]) <= set(branch["properties"]))
            kind_schema = branch["properties"]["kind"]
            branch_kinds = {kind_schema["const"]} if "const" in kind_schema else set(kind_schema["enum"])
            self.assertTrue(branch_kinds)
            self.assertTrue(observed_property_kinds.isdisjoint(branch_kinds))
            observed_property_kinds.update(branch_kinds)
        self.assertEqual(observed_property_kinds, set(PROTOCOL_DSL_PROPERTY_KINDS))

    def test_generation_schema_accepts_existing_typed_dsl(self) -> None:
        report = validate_json_schema(
            {"protocol_intent": protocol_intent(), "protocol_dsl": challenge_response()},
            protocol_generation_schema(),
        )
        self.assertTrue(report["passed"], report["violations"])

    def test_local_validation_emits_stable_machine_codes(self) -> None:
        candidate = {"protocol_intent": protocol_intent(), "protocol_dsl": challenge_response()}
        del candidate["protocol_intent"]["roles"]
        candidate["protocol_intent"]["schema_version"] = "unsupported"
        candidate["protocol_dsl"]["security_properties"][0]["kind"] = "authentication"
        candidate["protocol_dsl"]["unexpected"] = True
        report = validate_json_schema(candidate, protocol_generation_schema())
        codes = {row["constraint_id"] for row in report["violations"]}
        self.assertIn("schema.required", codes)
        self.assertIn("schema.enum", codes)
        self.assertIn("schema.additional_property", codes)
        self.assertIn("schema.one_of", codes)
        self.assertTrue(any(row["constraint_id"] == "schema.enum"
                            and row["target"] == "$.protocol_intent.schema_version"
                            for row in report["violations"]))
        self.assertTrue(any(row["constraint_id"] == "schema.one_of"
                            and row["target"] == "$.protocol_dsl.security_properties[0]"
                            for row in report["violations"]))

    def test_structural_repair_only_removes_forbidden_properties(self) -> None:
        candidate = {"protocol_intent": protocol_intent(), "protocol_dsl": challenge_response(), "commentary": "drop"}
        candidate["protocol_dsl"]["roles"][0]["commentary"] = "drop"
        repaired = repair_json_structure(candidate, protocol_generation_schema(), max_passes=2)
        self.assertTrue(repaired["validation"]["passed"], repaired["validation"]["violations"])
        self.assertNotIn("commentary", repaired["value"])
        self.assertNotIn("commentary", repaired["value"]["protocol_dsl"]["roles"][0])
        self.assertEqual(len(repaired["history"]), 2)

        invalid = copy.deepcopy(candidate)
        del invalid["protocol_intent"]["roles"]
        invalid["protocol_dsl"]["security_properties"][0]["kind"] = "authentication"
        rejected = repair_json_structure(invalid, protocol_generation_schema(), max_passes=2)
        self.assertFalse(rejected["validation"]["passed"])
        self.assertNotIn("roles", rejected["value"]["protocol_intent"])
        self.assertEqual(
            rejected["value"]["protocol_dsl"]["security_properties"][0]["kind"],
            "authentication",
        )


if __name__ == "__main__":
    unittest.main()
