import copy
import unittest

from sylph_tr.generation import (
    ProtocolSketchError,
    compile_protocol_sketch,
    get_protocol_sketch,
    list_protocol_sketches,
    protocol_sketch_completion_contract,
    validate_sketch_completion,
)
from sylph_tr.benchmark.server import BenchmarkApiRuntime


class ProtocolSketchTests(unittest.TestCase):
    def test_registry_exposes_frozen_skeleton_typed_holes_and_certificate(self) -> None:
        sketches = list_protocol_sketches()
        self.assertGreaterEqual(len(sketches), 2)
        signed = get_protocol_sketch("signed_delivery/v1")
        self.assertIn("frozen_skeleton", signed)
        self.assertIn("holes", signed)
        self.assertIn("certificate", signed)
        self.assertNotIn("builder", signed)
        self.assertEqual(
            signed["completion_contract"]["additionalProperties"], False
        )

    def test_completion_defaults_are_normalized_and_hashed(self) -> None:
        result = validate_sketch_completion("signed_delivery/v1", {})
        self.assertTrue(result["passed"])
        self.assertEqual(result["completion"]["payload_type"], "nonce")
        self.assertEqual(
            result["completion"]["authentication_kind"],
            "noninjective_agreement",
        )
        self.assertEqual(len(result["completion_sha256"]), 64)

    def test_undeclared_or_out_of_domain_holes_fail_closed(self) -> None:
        with self.assertRaises(ProtocolSketchError):
            validate_sketch_completion(
                "signed_delivery/v1", {"raw_tamarin": "theory Escape"}
            )
        with self.assertRaises(ProtocolSketchError):
            validate_sketch_completion(
                "signed_delivery/v1", {"authentication_kind": "trust_me"}
            )
        with self.assertRaises(ProtocolSketchError):
            validate_sketch_completion(
                "signed_delivery/v1", {"protocol_id": "../Escape"}
            )

    def test_compilation_is_deterministic_and_typed_dsl_valid(self) -> None:
        completion = {
            "protocol_id": "SignedNonceDelivery",
            "payload_type": "nonce",
            "authentication_kind": "injective_agreement",
        }
        first = compile_protocol_sketch("signed_delivery/v1", completion)
        second = compile_protocol_sketch(
            "signed_delivery/v1", copy.deepcopy(completion)
        )
        self.assertTrue(first["dsl_validation"]["passed"])
        self.assertEqual(first["instance_sha256"], second["instance_sha256"])
        self.assertEqual(first["model_sha256"], second["model_sha256"])
        self.assertIn("builtins: signing", first["model_spthy"])
        self.assertIn("lemma executable", first["model_spthy"])

    def test_symmetric_sketch_contains_authentication_and_secrecy(self) -> None:
        result = compile_protocol_sketch(
            "symmetric_confidential_delivery/v1",
            {"authentication_kind": "noninjective_agreement"},
        )
        kinds = {
            row["kind"] for row in result["protocol_dsl"]["security_properties"]
        }
        self.assertEqual(
            kinds, {"exists_trace", "noninjective_agreement", "secrecy"}
        )
        self.assertIn("symmetric-encryption", result["model_spthy"])

    def test_reference_backed_nsl_sketch_freezes_lowe_identity_binding(self) -> None:
        result = compile_protocol_sketch("needham_schroeder_lowe/v1", {})
        self.assertTrue(result["dsl_validation"]["passed"])
        self.assertIn("asymmetric-encryption", result["model_spthy"])
        self.assertIn("'Bob'", result["model_spthy"])
        self.assertEqual(
            {row["kind"] for row in result["protocol_dsl"]["security_properties"]},
            {"exists_trace", "injective_agreement", "secrecy"},
        )
        sketch = get_protocol_sketch("needham_schroeder_lowe/v1")
        self.assertEqual(
            sketch["provenance"]["reference_path"],
            "examples/classic/NSLPK3.spthy",
        )

    def test_completion_contract_requires_every_host_owned_hole(self) -> None:
        contract = protocol_sketch_completion_contract("signed_delivery/v1")
        self.assertEqual(
            set(contract["required"]),
            {"protocol_id", "payload_type", "authentication_kind"},
        )

    def test_canonical_endpoint_reads_nested_generic_tamarin_stages(self) -> None:
        endpoint = BenchmarkApiRuntime._sketch_proof_endpoint({
            "results": [{
                "overall_outcome": "passed",
                "stages": [
                    {"name": "syntax_wellformed", "outcome": "passed", "observed_status": "passed"},
                    {"name": "executability", "outcome": "passed", "observed_status": "verified"},
                    {"name": "property_verification", "outcome": "passed", "observed_status": "verified"},
                ],
            }],
        })
        self.assertEqual(endpoint, {
            "syntax_wellformed_passed": True,
            "executability_proved": True,
            "security_goal_proved": True,
            "proof_accepted": True,
        })


if __name__ == "__main__":
    unittest.main()
