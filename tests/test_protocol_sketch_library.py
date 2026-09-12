import unittest

from sylph_tr.generation import (
    PROTOCOL_SKETCH_LLM_SELECTION_SCHEMA_VERSION,
    ProtocolSketchLibraryError,
    build_llm_sketch_request,
    canonical_sketch_workflow_payload,
    compile_llm_sketch_selection,
    protocol_sketch_selection_contract,
    validate_llm_sketch_selection,
    verified_sketch_library,
)


def signed_selection(**overrides):
    value = {
        "schema_version": PROTOCOL_SKETCH_LLM_SELECTION_SCHEMA_VERSION,
        "sketch_id": "signed_one_pass_authentication/v2",
        "completion": {
            "theory_name": "LlmSelectedSignedOnePass",
            "public_A": "SelectedSigner",
            "public_B": "SelectedVerifier",
        },
        "selected_pattern_ids": ["identity_bound_transcript_signature/v1"],
        "requirement_coverage": ["signed delivery", "peer agreement"],
        "uncovered_requirements": [],
        "rationale": "The frozen transcript binds both peers and the fresh payload.",
    }
    value.update(overrides)
    return value


class ProtocolSketchLibraryTests(unittest.TestCase):
    def test_library_separates_executable_sketches_from_design_evidence(self) -> None:
        library = verified_sketch_library()
        self.assertEqual(library["counts"]["executable_sketches"], 15)
        self.assertGreaterEqual(library["counts"]["security_patterns"], 8)
        self.assertEqual(
            library["authority_separation"]["security_patterns"],
            "design_evidence_only",
        )
        self.assertFalse(
            library["authority_separation"]["retrieval_can_satisfy_proof_endpoint"]
        )
        self.assertEqual(len(library["library_sha256"]), 64)

    def test_selection_contract_is_discriminated_by_host_sketch_id(self) -> None:
        contract = protocol_sketch_selection_contract()
        ids = {
            branch["properties"]["sketch_id"]["const"]
            for branch in contract["oneOf"]
            if "sketch_id" in branch["properties"]
        }
        self.assertIn("needham_schroeder_lowe/v2", ids)
        self.assertIn("signed_one_pass_authentication/v2", ids)
        for branch in contract["oneOf"]:
            self.assertFalse(branch["additionalProperties"])
            if "completion" in branch["properties"]:
                self.assertFalse(
                    branch["properties"]["completion"]["additionalProperties"]
                )

    def test_no_applicable_sketch_is_valid_but_not_compilable(self) -> None:
        selection = {
            "decision": "no_applicable_sketch",
            "uncovered_requirements": ["three-party group rekey"],
            "reason": "No certified sketch represents dynamic group membership.",
        }
        accepted = validate_llm_sketch_selection(selection)
        self.assertTrue(accepted["passed"])
        self.assertEqual(accepted["decision"], "no_applicable_sketch")
        with self.assertRaisesRegex(ProtocolSketchLibraryError, "cannot be compiled"):
            compile_llm_sketch_selection(selection)

    def test_llm_request_exposes_no_raw_generation_authority(self) -> None:
        request = build_llm_sketch_request(
            "Alice signs a fresh value for Bob and Bob authenticates Alice.",
            security_goals=["agreement"],
        )
        system = request["messages"][0]["content"]
        self.assertIn("Never emit Protocol DSL, Tamarin", system)
        self.assertIn("design evidence only", system)
        self.assertNotIn("model_spthy", request["messages"][1]["content"])

    def test_valid_selection_is_host_validated_and_compiled_deterministically(self) -> None:
        validated = validate_llm_sketch_selection(signed_selection())
        self.assertTrue(validated["passed"])
        first = compile_llm_sketch_selection(signed_selection())
        second = compile_llm_sketch_selection(signed_selection())
        self.assertEqual(
            first["compiled"]["model_sha256"], second["compiled"]["model_sha256"]
        )
        self.assertEqual(first["proof_authority"], "none_until_real_tamarin_reverification")
        self.assertFalse(first["retrieval_evidence_accepted_as_proof"])
        payload = canonical_sketch_workflow_payload(signed_selection())
        self.assertEqual(payload["workflow_kind"], "sketch")
        self.assertEqual(payload["sketch_id"], "signed_one_pass_authentication/v2")
        self.assertEqual(payload["llm_selection"]["sketch_id"], "signed_one_pass_authentication/v2")
        self.assertNotIn("selection_sha256", payload["llm_selection"])
        self.assertEqual(
            payload["benchmark_isolation"]["evaluation_case_id"], "development"
        )

    def test_raw_dsl_or_undeclared_hole_fails_closed(self) -> None:
        bad = signed_selection()
        bad["completion"]["raw_tamarin"] = "theory Escape"
        with self.assertRaises(ProtocolSketchLibraryError):
            validate_llm_sketch_selection(bad)
        duplicate = signed_selection(
            selected_pattern_ids=[
                "identity_bound_transcript_signature/v1",
                "identity_bound_transcript_signature/v1",
            ]
        )
        with self.assertRaises(ProtocolSketchLibraryError):
            validate_llm_sketch_selection(duplicate)
        bad = signed_selection(raw_protocol_dsl={"protocol_id": "Escape"})
        with self.assertRaises(ProtocolSketchLibraryError):
            validate_llm_sketch_selection(bad)
        partial = signed_selection(uncovered_requirements=["dynamic group membership"])
        with self.assertRaisesRegex(ProtocolSketchLibraryError, "no_applicable_sketch"):
            validate_llm_sketch_selection(partial)

    def test_benchmark_isolation_removes_sketches_and_pattern_sources(self) -> None:
        isolation = {
            "evaluation_case_id": "hidden-case-01",
            "excluded_sketch_ids": ["signed_one_pass_authentication/v2"],
            "excluded_source_ids": ["diodon-artifact"],
        }
        library = verified_sketch_library(isolation=isolation)
        self.assertNotIn(
            "signed_one_pass_authentication/v2",
            {row["sketch_id"] for row in library["executable_sketches"]},
        )
        self.assertFalse(any(
            source["source_id"] == "diodon-artifact"
            for row in library["security_patterns"]
            for source in row["provenance"]
        ))
        request = build_llm_sketch_request("hidden benchmark requirement", isolation=isolation)
        serialized = request["messages"][1]["content"]
        self.assertNotIn("signed_one_pass_authentication/v2", serialized)
        self.assertNotIn("signed_diffie_hellman_transcript/v1", serialized)
        with self.assertRaises(ProtocolSketchLibraryError):
            validate_llm_sketch_selection(signed_selection(), isolation=isolation)


if __name__ == "__main__":
    unittest.main()
