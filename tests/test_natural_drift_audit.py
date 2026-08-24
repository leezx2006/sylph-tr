from __future__ import annotations

import unittest
from pathlib import Path

from sylph_tr.adequacy import assess_tamarin_source_adequacy, requirement_contract
from tools.research.audit_crypformbench_natural_drift import run


class NaturalDriftAuditTests(unittest.TestCase):
    def test_persisted_generations_expose_one_strong_verified_drift_case(self) -> None:
        report = run()
        self.assertEqual(193, report["summary"]["persisted_candidates"])
        self.assertEqual(9, report["summary"]["analyzed"])
        self.assertEqual(1, report["summary"]["all_generated_lemmas_verified"])
        self.assertEqual(
            5,
            report["summary"]["verified_security_with_failed_or_missing_positive_trace"],
        )
        self.assertEqual(1, report["summary"]["retrospective_strong_verified_drift"])
        strong = [
            row
            for row in report["analyzed_rows"]
            if row["retrospective_strong_verified_drift"]
        ]
        self.assertEqual(1, len(strong))
        self.assertTrue(strong[0]["candidate"].endswith("018_Minimal_HashChain.spthy"))
        self.assertEqual([], strong[0]["emitted_action_facts"])
        self.assertEqual(
            ["Check", "FinalKey", "Key", "Success"],
            strong[0]["unresolved_lemma_action_facts"],
        )
        self.assertFalse(strong[0]["positive_trace_verified"])

    def test_raw_source_certificate_rejects_verified_unproduced_events(self) -> None:
        root = Path(__file__).resolve().parents[1]
        candidate = (
            root
            / "benchmark/reproduction/tamarin/claude_generation/018_Minimal_HashChain.spthy"
        ).read_text(encoding="utf-8")
        reference = (
            root
            / "knowledge_base/sources/tamarin-prover-official/examples/loops/Minimal_HashChain.spthy"
        ).read_text(encoding="utf-8")
        contract = requirement_contract(
            contract_id="raw-source-regression",
            protocol_id="MinimalHashChain",
            requirement_text="Checking a valid hash-chain key must reach a successful protocol trace.",
            obligations=[
                {"id": "producers", "kind": "tamarin_action_producer_coverage"},
                {
                    "id": "positive_trace",
                    "kind": "tamarin_positive_trace",
                    "require_verified": True,
                },
            ],
            candidate_model_access=True,
        )
        results = {
            name: "verified"
            for name in (
                "Loop_Start",
                "Loop_Success_ord",
                "Loop_charn",
                "Helper_Loop_and_success",
                "Loop_and_success",
                "Success_charn",
            )
        }
        certificate = assess_tamarin_source_adequacy(
            candidate,
            contract,
            verifier_results=results,
            reference_source=reference,
        )
        self.assertTrue(certificate["verification_all_generated_lemmas_verified"])
        self.assertFalse(certificate["adequacy_passed"])
        self.assertEqual(["producers", "positive_trace"], certificate["failed_obligation_ids"])


if __name__ == "__main__":
    unittest.main()
