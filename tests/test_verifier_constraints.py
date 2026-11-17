from __future__ import annotations

import unittest

from sylph_tr.constraints import (
    CONSTRAINT_CATEGORIES,
    VerifierConstraint,
    make_verifier_constraint,
    normalize_verifier_constraint,
    verifier_constraint_contract,
)
from sylph_tr.generation import classify_verifier_failure, validate_protocol_dsl
from sylph_tr.verification.checker import CheckResult
from sylph_tr.verification.proofs import ProofResult


REQUIRED_FIELDS = {
    "constraint_id",
    "category",
    "severity",
    "phase",
    "source",
    "target",
    "message",
    "expected",
    "actual",
    "allowed_values",
    "related_symbols",
    "related_obligations",
    "repair_templates",
    "evidence_refs",
}


class VerifierConstraintTests(unittest.TestCase):
    def test_contract_has_all_finite_categories_and_required_fields(self) -> None:
        contract = verifier_constraint_contract()
        self.assertEqual(set(contract["properties"]["category"]["enum"]), set(CONSTRAINT_CATEGORIES))
        self.assertEqual(set(contract["required"]), REQUIRED_FIELDS)

    def test_factory_preserves_legacy_keys_during_incremental_migration(self) -> None:
        row = make_verifier_constraint(
            "dsl.state.arity",
            "state arity mismatch",
            target="transitions[0].pre_state",
            expected=2,
            actual=1,
            related_symbols=["Waiting"],
            related_obligations=["O_sim"],
            repair_templates=["rule.correct_fact_arity.v1"],
            evidence_refs=["dsl_sha256:abc"],
            facts={"state": "Waiting"},
        )
        self.assertTrue(REQUIRED_FIELDS <= set(row))
        self.assertEqual(row["constraint_id"], row["code"])
        self.assertEqual(row["category"], "type")
        self.assertEqual(row["path"], row["target"])
        self.assertEqual(row["obligation_id"], "O_sim")
        self.assertEqual(row["facts"]["observed"], 1)

    def test_legacy_violation_is_upgraded_without_changing_error_code(self) -> None:
        row = normalize_verifier_constraint(
            {
                "code": "knowledge.unknown_term",
                "path": "transitions[1].send",
                "message": "term is unavailable",
                "facts": {"term": "Na", "observed": "unknown"},
                "obligation_id": "O_sim",
            }
        )
        self.assertEqual(row["constraint_id"], "knowledge.unknown_term")
        self.assertEqual(row["category"], "knowledge_flow")
        self.assertEqual(row["actual"], "unknown")
        self.assertEqual(row["related_obligations"], ["O_sim"])

    def test_invalid_or_unstable_constraint_ids_are_rejected(self) -> None:
        with self.assertRaises(ValueError):
            VerifierConstraint(
                constraint_id="free form error",
                category="schema",
                severity="error",
                phase="static_validation",
                source="test",
                target=None,
                message="bad id",
            )

    def test_protocol_dsl_errors_use_unified_constraint_shape(self) -> None:
        report = validate_protocol_dsl({})
        self.assertFalse(report["passed"])
        self.assertTrue(report["violations"])
        for row in report["violations"]:
            self.assertTrue(REQUIRED_FIELDS <= set(row))
            self.assertEqual(row["constraint_id"], row["code"])

    def test_tamarin_failure_classifier_emits_constraints(self) -> None:
        report = {
            "return_code": 1,
            "stderr": "parse error",
            "results": [{"stages": [{"name": "syntax_wellformed", "outcome": "failed", "details": {"syntax_ok": False}}]}],
        }
        classified = classify_verifier_failure(report)
        self.assertIn("parse_error", classified["failure_codes"])
        constraint = next(
            row for row in classified["constraints"] if row["constraint_id"] == "parse_error"
        )
        self.assertEqual(constraint["category"], "syntax")
        self.assertTrue(constraint["evidence_refs"])

    def test_checker_and_proof_results_structure_non_successes(self) -> None:
        check = CheckResult(
            path="candidate.spthy", source_sha256="a" * 64, status="parse_error",
            syntax_ok=False, wellformed_ok=False, return_code=1, duration_seconds=0.1,
            command=["tamarin-prover"], diagnostic="parse error", stdout="", stderr="",
            output_truncated=False,
        )
        proof = ProofResult(
            lemma="secret", trace_quantifier="all-traces", status="falsified",
            return_code=0, duration_seconds=0.1, steps=3, command=["tamarin-prover"],
            diagnostic="secret: falsified", stdout="", stderr="", output_truncated=False,
        )
        self.assertEqual(check.constraints[0]["constraint_id"], "tamarin.parse_error")
        self.assertEqual(proof.constraints[0]["category"], "proof_obligation")
        self.assertEqual(proof.constraints[0]["related_obligations"], ["lemma:secret"])


if __name__ == "__main__":
    unittest.main()
