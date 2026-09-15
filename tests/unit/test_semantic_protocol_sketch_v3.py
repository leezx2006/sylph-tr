from __future__ import annotations

import copy
import unittest

from sylph_tr.generation.certified_protocol_sketch import list_certified_protocol_sketches
from sylph_tr.generation.semantic_protocol_sketch import (
    DECISION_VERSION,
    PROOF_AUTHORITY,
    SemanticSketchError,
    build_semantic_decision_request,
    compile_semantic_protocol_sketch,
    default_semantic_decision,
    default_semantic_selection,
    elaborate_semantic_selection,
    get_semantic_protocol_sketch,
    list_semantic_protocol_sketches,
    semantic_decision_contract,
    semantic_selection_contract,
    semantic_rag_catalog,
    semantic_rag_unit,
    validate_semantic_decision,
)


class SemanticProtocolSketchV3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.rows = list_semantic_protocol_sketches()
        cls.pilot_ids = tuple(row["pilot_id"] for row in cls.rows)

    def test_catalog_exactly_covers_all_signed_v2_families(self) -> None:
        signed = {row["source_family_id"] for row in list_certified_protocol_sketches()}
        semantic = {row["family_id"] for row in self.rows}
        self.assertEqual(len(self.rows), 15)
        self.assertEqual(semantic, signed)
        self.assertEqual(sum(len(row["decision_holes"]) for row in self.rows), 46)
        self.assertTrue(all(len(row["decision_holes"]) >= 3 for row in self.rows))
        for row in self.rows:
            self.assertEqual(row["retrieval_scope"], "public_generation")
            self.assertNotIn("diagnostic_profiles", row)
            self.assertNotIn("evidence_bindings", row)

    def test_decision_contract_is_compositional_and_forbids_extra_fields(self) -> None:
        for pilot_id in self.pilot_ids:
            with self.subTest(pilot_id=pilot_id):
                contract = semantic_decision_contract(pilot_id)
                private = get_semantic_protocol_sketch(pilot_id, public_only=False)
                choices = contract["properties"]["semantic_choices"]
                self.assertFalse(contract["additionalProperties"])
                self.assertEqual(contract["properties"]["schema_version"]["const"], DECISION_VERSION)
                self.assertEqual(set(choices["required"]), {row["id"] for row in private["decision_holes"]})

    def test_llm_selection_contract_exposes_only_choices_and_host_fills_skeleton(self) -> None:
        for pilot_id in self.pilot_ids:
            with self.subTest(pilot_id=pilot_id):
                contract = semantic_selection_contract(pilot_id)
                self.assertNotIn("message_fields", contract["properties"])
                self.assertNotIn("authenticated_bindings", contract["properties"])
                selection = default_semantic_selection(pilot_id)
                decision = elaborate_semantic_selection(selection)
                private = get_semantic_protocol_sketch(pilot_id, public_only=False)
                self.assertEqual(decision["message_fields"], private["message_fields"])
                self.assertEqual(decision["authenticated_bindings"], private["authenticated_bindings"])
                self.assertEqual(decision["semantic_choices"], selection["semantic_choices"])

        forged = default_semantic_selection(self.pilot_ids[0])
        forged["message_fields"] = {"forged": ["attacker"]}
        with self.assertRaisesRegex(SemanticSketchError, "extra"):
            elaborate_semantic_selection(forged)

    def test_all_secure_profiles_compile_deterministically(self) -> None:
        for pilot_id in self.pilot_ids:
            with self.subTest(pilot_id=pilot_id):
                decision = default_semantic_decision(pilot_id)
                first = compile_semantic_protocol_sketch(decision)
                second = compile_semantic_protocol_sketch(copy.deepcopy(decision))
                self.assertEqual(first["instance_sha256"], second["instance_sha256"])
                self.assertEqual(first["variant"], "correct")
                self.assertEqual(first["proof_authority"], PROOF_AUTHORITY)
                self.assertFalse(first["dsl_validation"]["raw_llm_code_accepted"])
                self.assertTrue(first["semantic_validation"]["security_contract_frozen"])
                self.assertTrue(first["compiler_report"]["template_refinement"]["passed"])
                composition = first["semantic_validation"]["composition"]
                self.assertEqual(composition["decision_count"], composition["secure_decision_count"])
                self.assertEqual(composition["fault_decision_count"], 0)

    def test_every_evidence_backed_attack_and_repair_replays(self) -> None:
        diagnostic_count = 0
        for pilot_id in self.pilot_ids:
            private = get_semantic_protocol_sketch(pilot_id, public_only=False)
            for diagnostic in private["diagnostic_profiles"]:
                diagnostic_count += 1
                diagnostic_id = diagnostic["diagnostic_id"]
                with self.subTest(pilot_id=pilot_id, diagnostic_id=diagnostic_id):
                    attack = default_semantic_decision(
                        pilot_id, intent="attack_evaluation", diagnostic_id=diagnostic_id
                    )
                    with self.assertRaisesRegex(SemanticSketchError, "online constraints"):
                        validate_semantic_decision(attack)
                    admitted = validate_semantic_decision(attack, benchmark_mode=True)
                    self.assertTrue(admitted["attack_profile_admitted"])
                    self.assertEqual(admitted["composition"]["fault_decision_count"], 1)
                    mutant = compile_semantic_protocol_sketch(attack, benchmark_mode=True)
                    self.assertEqual(mutant["variant"], "mutant")
                    self.assertTrue(mutant["compiler_report"]["template_refinement"]["passed"])

                    repair = compile_semantic_protocol_sketch(
                        default_semantic_decision(
                            pilot_id, intent="repair", diagnostic_id=diagnostic_id
                        )
                    )
                    self.assertEqual(repair["variant"], "repair")
                    self.assertTrue(repair["compiler_report"]["repair_replayed_from_mutant"])
                    self.assertFalse(repair["compiler_report"]["reference_correct_model_used_as_repair_input"])
                    self.assertTrue(repair["compiler_report"]["template_refinement"]["passed"])
        self.assertEqual(diagnostic_count, 23)

    def test_unbacked_or_multi_fault_combinations_fail_closed(self) -> None:
        for pilot_id in self.pilot_ids:
            private = get_semantic_protocol_sketch(pilot_id, public_only=False)
            base = default_semantic_decision(pilot_id)
            first = private["decision_holes"][0]
            base["semantic_choices"][first["id"]] = first["fault_value"]
            with self.subTest(pilot_id=pilot_id):
                with self.assertRaisesRegex(SemanticSketchError, "online constraints"):
                    validate_semantic_decision(base)

        multi = default_semantic_decision(
            "tls13-certificate-handshake/v3",
            intent="attack_evaluation",
            diagnostic_id="handshake-key-exposure",
        )
        private = get_semantic_protocol_sketch("tls13-certificate-handshake/v3", public_only=False)
        other = next(row for row in private["decision_holes"] if row["id"] == "server_certificate_key_source")
        multi["semantic_choices"][other["id"]] = other["fault_value"]
        with self.assertRaisesRegex(SemanticSketchError, "online constraints"):
            validate_semantic_decision(multi, benchmark_mode=True)

    def test_online_rejects_unknown_fields_contract_weakening_and_non_linear_state(self) -> None:
        unknown = default_semantic_decision("tls13-certificate-handshake/v3")
        unknown["transcript_components"].append("invented_field")
        with self.assertRaisesRegex(SemanticSketchError, "unknown fields"):
            validate_semantic_decision(unknown)

        weakened = default_semantic_decision("mls-group-rekey/v3")
        weakened["security_contract"].pop()
        with self.assertRaisesRegex(SemanticSketchError, "security_contract"):
            validate_semantic_decision(weakened)

        nonlinear = default_semantic_decision("oauth-dpop-resource-access/v3")
        nonlinear["state_lifecycle"]["linear"] = False
        with self.assertRaisesRegex(SemanticSketchError, "state"):
            validate_semantic_decision(nonlinear)

    def test_raw_tamarin_or_rule_authority_is_rejected(self) -> None:
        decision = default_semantic_decision(self.pilot_ids[0])
        decision["raw_tamarin"] = "rule Forged"
        with self.assertRaises(SemanticSketchError):
            validate_semantic_decision(decision)

    def test_public_rag_has_composable_decisions_and_no_oracle_material(self) -> None:
        for pilot_id in self.pilot_ids:
            unit = semantic_rag_unit(pilot_id)
            self.assertGreaterEqual(len(unit["semantic_decision_layer"]["decision_holes"]), 3)
            self.assertEqual(len(unit["verified_operator_layer"]), 1)
            self.assertEqual(
                unit["verified_operator_layer"][0]["authority"],
                "proposal_only_cannot_bypass_validator",
            )
            self.assertFalse(unit["forbidden_oracle_material_present"])

    def test_blind_request_excludes_target_family_and_hides_labels(self) -> None:
        target = "ikev2/v3"
        request = build_semantic_decision_request(target, blind_benchmark=True)
        self.assertTrue(request["blind_benchmark"])
        self.assertIn("ikev2", request["benchmark_excluded_family_ids"])
        retrieved = {row["pilot_id"] for row in request["retrieved_knowledge"]}
        self.assertNotIn(target, retrieved)
        self.assertEqual(len(retrieved), 14)
        target_holes = request["target_unlabeled_semantic_space"]["semantic_decision_layer"]["decision_holes"]
        self.assertTrue(target_holes)
        for hole in target_holes:
            self.assertNotIn("secure_value", hole)
            self.assertNotIn("fault_value", hole)
            self.assertNotIn("constraint_id", hole)
        self.assertEqual(request["target_unlabeled_semantic_space"]["verified_operator_layer"], [])

    def test_family_exclusion_is_fail_closed_outside_blind_mode(self) -> None:
        rows = semantic_rag_catalog(excluded_family_ids=["needham-schroeder-lowe"])
        self.assertNotIn("needham-schroeder-lowe/v3", {row["pilot_id"] for row in rows})
        self.assertEqual(len(rows), 14)
        with self.assertRaisesRegex(SemanticSketchError, "excluded"):
            build_semantic_decision_request(
                "needham-schroeder-lowe/v3",
                excluded_family_ids=["needham-schroeder-lowe"],
            )


if __name__ == "__main__":
    unittest.main()
