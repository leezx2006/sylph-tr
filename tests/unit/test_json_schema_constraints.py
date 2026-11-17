import copy
import unittest
import pytest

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


def test_maximum_is_enforced_for_emitted_generation_schemas():
    schema = {'type': 'integer', 'minimum': 1, 'maximum': 8}
    assert validate_json_schema(3, schema)['passed']
    rejected = validate_json_schema(9, schema)
    assert not rejected['passed']
    assert [row['constraint_id'] for row in rejected['violations']] == ['schema.maximum']


def test_unknown_validation_keyword_fails_closed_instead_of_accepting_value():
    with pytest.raises(ValueError, match='unsupported JSON Schema keyword: multipleOf'):
        validate_json_schema(9, {'type': 'integer', 'multipleOf': 2})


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
    def test_any_of_branch_details_are_opt_in_diagnostics(self) -> None:
        schema = {
            "anyOf": [
                {"type": "object", "required": ["object_id"]},
                {"type": "string", "pattern": "^[a-z_]+$"},
            ]
        }
        default = validate_json_schema("jti values", schema)
        explained = validate_json_schema("jti values", schema, explain_any_of=True)
        self.assertEqual([row["constraint_id"] for row in default["violations"]], ["schema.any_of"])
        self.assertFalse(explained["passed"])
        self.assertEqual(explained["violations"][0]["constraint_id"], "schema.any_of")
        self.assertEqual(explained["violations"][1]["constraint_id"], "schema.pattern")
        self.assertTrue(explained["violations"][1]["facts"]["closest_branch_diagnostic_only"])

    def test_protocol_contracts_are_closed_reusable_json_schemas(self) -> None:
        intent = protocol_intent_contract()
        dsl = protocol_dsl_contract()
        self.assertEqual(intent["$schema"], "https://json-schema.org/draft/2020-12/schema")
        self.assertFalse(intent["additionalProperties"])
        self.assertEqual(set(intent["required"]), set(intent["properties"]))
        self.assertFalse(dsl["additionalProperties"])
        self.assertEqual(set(dsl["required"]), set(dsl["properties"]))
        term_branches = dsl["$defs"]["term"]["oneOf"]
        observed_kinds = {
            branch["properties"]["kind"]["enum"][0]
            for branch in term_branches
        }
        self.assertEqual(observed_kinds, set(TERM_KINDS))
        property_branches = dsl["properties"]["security_properties"]["items"]["oneOf"]
        property_kinds = {kind for branch in property_branches
                          for kind in branch["properties"]["kind"].get("enum",
                              [branch["properties"]["kind"].get("const")])}
        self.assertEqual(property_kinds, set(PROTOCOL_DSL_PROPERTY_KINDS))

    def test_generation_schema_accepts_existing_typed_dsl(self) -> None:
        report = validate_json_schema(
            {"protocol_intent": protocol_intent(), "protocol_dsl": challenge_response()},
            protocol_generation_schema(),
        )
        self.assertTrue(report["passed"], report["violations"])

    def test_local_validation_emits_stable_machine_codes(self) -> None:
        candidate = {"protocol_intent": protocol_intent(), "protocol_dsl": challenge_response()}
        del candidate["protocol_intent"]["roles"]
        candidate["protocol_dsl"]["security_properties"][0]["kind"] = "authentication"
        candidate["protocol_dsl"]["unexpected"] = True
        report = validate_json_schema(candidate, protocol_generation_schema())
        codes = {row["constraint_id"] for row in report["violations"]}
        self.assertIn("schema.required", codes)
        self.assertIn("schema.one_of", codes)
        self.assertIn("schema.additional_property", codes)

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
