import unittest

from sylph_tr.obligations import (
    GATE_ORDER,
    append_evidence_constraint_gate,
    append_tamarin_constraint_gates,
    build_static_constraint_gates,
    generation_constraint_report,
    layered_constraint_summary,
)
from sylph_tr.hashing import canonical_sha256
from integration.test_obligation_workflow import MODEL, confirmed_ir, report


class LayeredConstraintGateTests(unittest.TestCase):
    def _static(self):
        candidate = {"model_spthy": MODEL, "confirmed_ir": confirmed_ir()}
        static = generation_constraint_report(
            source=MODEL,
            confirmed_ir=confirmed_ir(),
            input_packet={"security_goals": ["Bob only accepts messages sent by Alice"]},
        )
        return candidate, build_static_constraint_gates(candidate, static)

    def test_all_gate_reports_share_required_machine_shape(self) -> None:
        candidate, gates = self._static()
        gates = append_tamarin_constraint_gates(gates, candidate, report())
        strict = {
            "checks": {
                "obligation_closure_complete": True,
                "certificate_source_bound": True,
                "complete_hash_chain": True,
                "real_tamarin_success": True,
                "tamarin_version_recorded": True,
            }
        }
        gates = append_evidence_constraint_gate(
            gates,
            candidate,
            service_accepted=True,
            strict_acceptance=strict,
            artifact_bindings={"model_sha256": gates[0]["candidate_hash"]},
            certificate_evidence_chain={"verification_report_sha256": "a" * 64},
        )
        self.assertEqual([gate["gate_id"] for gate in gates], list(GATE_ORDER))
        for gate in gates:
            self.assertEqual(
                set(("passed", "constraints_checked", "violations", "evidence", "candidate_hash")) - set(gate),
                set(),
            )
            self.assertTrue(gate["constraints_checked"])
            self.assertTrue(gate["evidence"])
            self.assertTrue(gate["passed"], gate["violations"])
        self.assertTrue(layered_constraint_summary(gates)["passed"])

    def test_failed_property_or_missing_gate_cannot_accept(self) -> None:
        candidate, gates = self._static()
        gates = append_tamarin_constraint_gates(
            gates, candidate, report(property_status="falsified")
        )
        summary = layered_constraint_summary(gates)
        self.assertFalse(summary["passed"])
        self.assertIn("gate_7_security_liveness_properties", summary["failed_gates"])
        self.assertIn("gate_8_obligation_evidence_provenance", summary["missing_gates"])
        self.assertIn(
            "tamarin_failure.lemma_falsified",
            {row["constraint_id"] for row in gates[-1]["violations"]},
        )

    def test_candidate_hash_drift_fails_closed(self) -> None:
        candidate, gates = self._static()
        gates = append_tamarin_constraint_gates(gates, candidate, report())
        gates[-1] = {**gates[-1], "candidate_hash": "0" * 64}
        summary = layered_constraint_summary(gates)
        self.assertFalse(summary["passed"])
        self.assertFalse(summary["candidate_hash_consistent"])

    def test_gate8_binds_registered_repair_to_all_rerun_gates(self) -> None:
        candidate, gates = self._static()
        gates = append_tamarin_constraint_gates(gates, candidate, report())
        decision = {
            "template_id": "rule.bind_fresh_variable.v1",
            "target": "Send",
            "arguments": {"slot": "allowed"},
            "justification": "audit only",
        }
        candidate.update({
            "tamarin_plan": {},
            "property_ast": {},
            "repair_decision": decision,
            "typed_patch": {
                "repair_decision_sha256": canonical_sha256({
                    "template_id": decision["template_id"],
                    "target": decision["target"],
                    "arguments": decision["arguments"],
                }),
                "candidate_hash": gates[0]["candidate_hash"],
                "compiled_child_source_sha256": gates[0]["candidate_hash"],
                "required_revalidation_gates": [3, 4, 5, 6, 7, 8],
                "compiler_checks": {
                    "template_registered": True,
                    "target_exists": True,
                    "dynamic_arguments_valid": True,
                    "protected_semantics_passed": True,
                    "introduced_origin_or_lifecycle_violation_count": 0,
                },
                "protected_artifacts": {
                    "protocol_ir_sha256": canonical_sha256(candidate["confirmed_ir"]),
                    "tamarin_plan_sha256": canonical_sha256({}),
                    "property_ast_sha256": None,
                },
            },
        })
        strict = {"checks": {
            "obligation_closure_complete": True,
            "certificate_source_bound": True,
            "complete_hash_chain": True,
            "real_tamarin_success": True,
            "tamarin_version_recorded": True,
        }}
        completed = append_evidence_constraint_gate(
            gates, candidate, service_accepted=True, strict_acceptance=strict,
            artifact_bindings={}, certificate_evidence_chain={},
        )
        self.assertTrue(completed[-1]["passed"], completed[-1]["violations"])
        self.assertIn("repair_revalidation", {row.get("kind") for row in completed[-1]["evidence"]})
        candidate["typed_patch"]["required_revalidation_gates"] = [3, 4, 5, 6, 7]
        rejected = append_evidence_constraint_gate(
            gates, candidate, service_accepted=True, strict_acceptance=strict,
            artifact_bindings={}, certificate_evidence_chain={},
        )
        self.assertIn(
            "gate8.repair.revalidation_plan",
            {row["constraint_id"] for row in rejected[-1]["violations"]},
        )


if __name__ == "__main__":
    unittest.main()
