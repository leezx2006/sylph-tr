from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from sylph_tr.generation import (
    ConstrainedRepairDecisionEngine,
    FailureNormalizer,
    RepairTemplateRegistry,
    SearchBudget,
    VerifierGuidedTestTimeSearch,
    VostSearchStore,
    apply_typed_patch,
    source_sha256,
)


SOURCE = """theory RepairDemo
begin

rule Send:
  [ ]
  --[ Sent(~n) ]->
  [ Out(~n) ]

lemma safe:
  "All n #i. Sent(n) @ #i ==> not (K(n) @ #i)"

end
"""

RULE = {
    "kind": "rule",
    "name": "Send",
    "let_bindings": [],
    "premises": [],
    "actions": [{"name": "Sent", "arguments": ["~n"], "persistent": False}],
    "conclusions": [{"name": "Out", "arguments": ["~n"], "persistent": False}],
}
LEMMA = {
    "kind": "lemma",
    "name": "safe",
    "trace_quantifier": None,
    "attributes": [],
    "formula": "All n #i. Sent(n) @ #i ==> not (K(n) @ #i)",
}
IR = {
    "schema_version": "1.0",
    "theory_name": "RepairDemo",
    "action_facts": [{"name": "Sent", "arity": 1, "parameters": ["n"]}],
    "state_facts": [],
    "messages": [{"step": 1, "action": "Sent"}],
    "goal_lemma_map": [{"goal": "secret", "lemma": "safe"}],
}
PLAN = {
    "schema_version": "1.0",
    "theory_name": "RepairDemo",
    "rules": [{"name": "Send", "fresh_values": ["n"], "network_inputs": [], "consumes_state": [], "produces_state": [], "emits_actions": ["Sent"]}],
    "lemmas": [{"name": "safe", "kind": "security"}],
}


def parent(*, codes=None, rule=None) -> dict:
    return {
        "source": SOURCE,
        "source_sha256": source_sha256(SOURCE),
        "open_obligations": ["lemma:safe"],
        "target_obligation": "lemma:safe",
        "failure_codes": list(codes or ["source.rule_variable_binding"]),
        "codegen_units": [dict(rule or RULE), dict(LEMMA)],
        "verification_report": {},
    }


def prepare(engine: ConstrainedRepairDecisionEngine, *, node=None, ir=None, plan=None, strategy="minimal_diagnostic_repair") -> dict:
    return engine.prepare(
        parent_node=node or parent(), protocol_ir=ir or IR, tamarin_plan=plan or PLAN,
        property_ast=None, machine_diagnostics={}, target_obligation="lemma:safe",
        frozen_lemmas=["safe"], strategy=strategy,
    )


def first_decision(prepared: dict) -> dict:
    row = prepared["available_templates"][0]
    option = row["options"][0]
    return {
        "schema_version": "1.0", "decision": "apply_template",
        "template_id": row["template"]["template_id"],
        "target_unit": option["target_unit"], "slots": {"option_id": option["option_id"]},
        "reason_codes": ["source.rule_variable_binding"],
        "public_explanation": "Bind the declared fresh variable.",
    }


class RepairDecisionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.engine = ConstrainedRepairDecisionEngine()

    def test_registry_has_eight_versioned_templates(self) -> None:
        rows = RepairTemplateRegistry().all()
        self.assertGreaterEqual(len(rows), 8)
        self.assertEqual(len({row["template_id"] for row in rows}), len(rows))
        self.assertTrue(all(row["mutation_footprint"] for row in rows))

    def test_registry_is_sample_independent(self) -> None:
        self.assertEqual(RepairTemplateRegistry().all(), RepairTemplateRegistry().all())

    def test_failure_normalizer_deduplicates(self) -> None:
        result = FailureNormalizer().normalize(["vost.patch.schema", "vost.patch.schema"])
        self.assertEqual(result["failure_codes"], ["vost.patch.schema"])

    def test_ir_failure_routes_upstream(self) -> None:
        result = prepare(self.engine, node=parent(codes=["ir.message_order"]))
        self.assertEqual(result["automatic_decision"]["decision"], "upstream_regeneration_required")
        self.assertEqual(result["automatic_decision"]["upstream_stage"], "protocol_ir")

    def test_plan_failure_routes_to_plan(self) -> None:
        result = prepare(self.engine, node=parent(codes=["cot.tamarin_plan"]))
        self.assertEqual(result["automatic_decision"]["upstream_stage"], "tamarin_plan")

    def test_timeout_has_no_safe_template(self) -> None:
        result = prepare(self.engine, node=parent(codes=["verifier.safe.timeout"]))
        self.assertEqual(result["automatic_decision"]["decision"], "no_safe_template")

    def test_dynamic_schema_contains_only_machine_option_ids(self) -> None:
        result = prepare(self.engine)
        row = result["available_templates"][0]
        option_ids = {item["option_id"] for item in row["options"]}
        branch = next(item for item in result["decision_schema"]["oneOf"] if item.get("properties", {}).get("template_id", {}).get("const") == row["template"]["template_id"])
        self.assertEqual(set(branch["properties"]["slots"]["properties"]["option_id"]["enum"]), option_ids)

    def test_fresh_candidate_comes_from_plan(self) -> None:
        result = prepare(self.engine)
        options = [option for row in result["available_templates"] for option in row["options"]]
        self.assertIn("~n", {row.get("term") for row in options})

    def test_plain_variable_is_not_relabelled_as_fresh(self) -> None:
        unsafe = {**RULE, "actions": [{"name": "Sent", "arguments": ["n"], "persistent": False}], "conclusions": [{"name": "Out", "arguments": ["n"], "persistent": False}]}
        result = prepare(self.engine, node=parent(rule=unsafe))
        self.assertNotIn("rule.bind_fresh_variable.v1", {row["template"]["template_id"] for row in result["available_templates"]})

    def test_metadata_failures_are_classified_as_backend_repairs(self) -> None:
        result = FailureNormalizer().normalize(["vost.patch.base_hash"])
        self.assertEqual(result["backend_repair"]["template_id"], "patch.rebind_parent_metadata.v1")
        self.assertEqual(result["backend_repair"]["changed_source_units"], 0)

    def test_input_binding_requires_declared_network_input(self) -> None:
        without = prepare(self.engine)
        self.assertNotIn("rule.bind_input_variable.v1", {row["template"]["template_id"] for row in without["available_templates"]})
        plan = {**PLAN, "rules": [{**PLAN["rules"][0], "fresh_values": [], "network_inputs": ["message_1"]}]}
        with_input = prepare(self.engine, plan=plan)
        self.assertIn("rule.bind_input_variable.v1", {row["template"]["template_id"] for row in with_input["available_templates"]})

    def test_unknown_template_is_rejected(self) -> None:
        prepared = prepare(self.engine)
        decision = first_decision(prepared)
        decision["template_id"] = "rule.unknown.v1"
        report = self.engine.validate_decision(decision, prepared)
        self.assertIn("repair.template.unknown", {row["code"] for row in report["violations"]})

    def test_ineligible_template_is_rejected(self) -> None:
        prepared = prepare(self.engine)
        decision = first_decision(prepared)
        decision["template_id"] = "rule.correct_fact_arity.v1"
        report = self.engine.validate_decision(decision, prepared)
        self.assertIn("repair.template.ineligible", {row["code"] for row in report["violations"]})

    def test_out_of_enum_slot_is_rejected(self) -> None:
        prepared = prepare(self.engine)
        decision = first_decision(prepared)
        decision["slots"] = {"option_id": "invented"}
        report = self.engine.validate_decision(decision, prepared)
        self.assertIn("repair.slot.enum", {row["code"] for row in report["violations"]})

    def test_extra_slot_is_rejected(self) -> None:
        prepared = prepare(self.engine)
        decision = first_decision(prepared)
        decision["slots"]["variable"] = "attacker_choice"
        report = self.engine.validate_decision(decision, prepared)
        self.assertIn("repair.slot.extra", {row["code"] for row in report["violations"]})

    def test_model_patch_fields_are_rejected(self) -> None:
        prepared = prepare(self.engine)
        decision = first_decision(prepared)
        decision["typed_patch"] = {"changes": []}
        report = self.engine.validate_decision(decision, prepared)
        self.assertIn("repair.decision.forbidden", {row["code"] for row in report["violations"]})

    def test_target_must_match_machine_option(self) -> None:
        prepared = prepare(self.engine)
        decision = first_decision(prepared)
        decision["target_unit"] = "Other"
        report = self.engine.validate_decision(decision, prepared)
        self.assertIn("repair.target.diagnostic_mismatch", {row["code"] for row in report["violations"]})

    def test_decision_signature_ignores_explanation(self) -> None:
        prepared = prepare(self.engine)
        left = first_decision(prepared)
        right = {**left, "public_explanation": "different prose"}
        self.assertEqual(self.engine.decision_signature(left), self.engine.decision_signature(right))

    def test_compiler_is_deterministic(self) -> None:
        prepared = prepare(self.engine)
        decision = first_decision(prepared)
        args = (decision, prepared, parent(), IR, PLAN, None, {})
        self.assertEqual(self.engine.compile_repair_decision(*args), self.engine.compile_repair_decision(*args))

    def test_compiler_owns_hash_obligation_and_effects(self) -> None:
        prepared = prepare(self.engine)
        patch = self.engine.compile_repair_decision(first_decision(prepared), prepared, parent(), IR, PLAN, None, {})
        self.assertEqual(patch["base_source_sha256"], source_sha256(SOURCE))
        self.assertEqual(patch["target_obligation"], "lemma:safe")
        self.assertTrue(patch["expected_effects"])

    def test_compiled_fresh_repair_applies_to_source(self) -> None:
        prepared = prepare(self.engine)
        patch = self.engine.compile_repair_decision(first_decision(prepared), prepared, parent(), IR, PLAN, None, {})
        repaired = apply_typed_patch(SOURCE, patch)
        self.assertIn("Fr(~n)", repaired)

    def test_diff_gate_accepts_exact_template_footprint(self) -> None:
        prepared = prepare(self.engine)
        decision = first_decision(prepared)
        patch = self.engine.compile_repair_decision(decision, prepared, parent(), IR, PLAN, None, {})
        report = self.engine.diff_invariant_report(decision=decision, patch=patch, parent_node=parent(), protocol_ir=IR, tamarin_plan=PLAN, frozen_lemmas=["safe"])
        self.assertTrue(report["passed"], report["violations"])

    def test_diff_gate_rejects_action_change_outside_footprint(self) -> None:
        prepared = prepare(self.engine)
        decision = first_decision(prepared)
        patch = self.engine.compile_repair_decision(decision, prepared, parent(), IR, PLAN, None, {})
        patch["changes"][0]["unit_ast"]["actions"] = []
        report = self.engine.diff_invariant_report(decision=decision, patch=patch, parent_node=parent(), protocol_ir=IR, tamarin_plan=PLAN, frozen_lemmas=["safe"])
        self.assertIn("repair.diff.outside_footprint", {row["code"] for row in report["violations"]})

    def test_arity_template_never_invents_missing_variables(self) -> None:
        broken = {**RULE, "premises": [{"name": "Fr", "arguments": ["~n"], "persistent": False}], "actions": [{"name": "Pair", "arguments": [], "persistent": False}]}
        ir = {**IR, "action_facts": [{"name": "Pair", "arity": 2, "parameters": []}]}
        result = prepare(self.engine, node=parent(codes=["source.fact_arity"], rule=broken), ir=ir)
        rows = [row for row in result["available_templates"] if row["template"]["template_id"] == "rule.correct_fact_arity.v1"]
        self.assertEqual(rows, [])

    def test_frozen_lemma_has_no_property_template(self) -> None:
        result = prepare(self.engine, node=parent(codes=["source.lemma_mapping"]), strategy="property_mapping_repair")
        self.assertEqual(result["available_templates"], [])

    def test_search_deduplicates_equivalent_decisions(self) -> None:
        calls = []
        def proposer(request):
            row = request["available_templates"][0]
            option = row["options"][0]
            calls.append(request)
            return {"repair_decision": {"schema_version": "1.0", "decision": "apply_template", "template_id": row["template"]["template_id"], "target_unit": option["target_unit"], "slots": {"option_id": option["option_id"]}, "reason_codes": ["source.rule_variable_binding"], "public_explanation": "same"}}
        search = VerifierGuidedTestTimeSearch(
            proposer=proposer, verifier=lambda source: {"return_code": 0 if "Fr(~n)" in source else 1, "results": [{"stages": [{"name": "property_verification", "outcome": "passed" if "Fr(~n)" in source else "failed", "details": {"obligations": [{"lemma": "safe", "observed": "verified" if "Fr(~n)" in source else "falsified"}]}}]}]},
            static_checker=lambda _source: {"passed": True, "violations": []}, semantic_checker=lambda _source: {"passed": True, "violations": [], "constraint_count": 1},
            budget=SearchBudget(beam_width=2, candidates_per_node=4, max_depth=1, max_model_calls=4, max_tamarin_calls=3, max_wall_seconds=10, per_tamarin_timeout=2),
        )
        result = search.run(workflow_id="decision-dedup", protocol_ir=IR, tamarin_plan=PLAN, initial_source=SOURCE, initial_codegen_units=[RULE, LEMMA], required_obligations=["lemma:safe"], frozen_lemmas=["safe"], initial_machine_diagnostics={"violations": [{"code": "source.rule_variable_binding"}]})
        self.assertTrue(result["verified_success"])
        self.assertEqual(len(result["search_dag"]["edges"]), 1)
        self.assertEqual(result["repair_mode"], "failure_code_guided_constrained_templates")

    def test_store_persists_repair_audit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            store = VostSearchStore(Path(directory) / "audit.sqlite3")
            store.register_workflow("w", protocol_ir_sha256="ir", required_obligations=["o"])
            state = {"depth": 0, "phase": "verification", "protocol_ir_sha256": "ir", "open_obligations": ["o"], "failure_codes": [], "score": []}
            parent_id, _ = store.upsert_node(workflow_id="w", proof_state=state, source=SOURCE, obligation_status={})
            child_id, _ = store.upsert_node(workflow_id="w", proof_state={**state, "depth": 1}, source=SOURCE + "\n", obligation_status={})
            store.add_edge(workflow_id="w", parent_id=parent_id, child_id=child_id, patch={}, patch_signature="p", target_obligation="o", outcome="no_progress", repair_audit={"template_id": "rule.bind_fresh_variable.v1"})
            snapshot = store.snapshot("w")
            self.assertEqual(snapshot["edges"][0]["repair_audit"]["template_id"], "rule.bind_fresh_variable.v1")

    def test_constrained_training_export_uses_decision_not_patch_as_label(self) -> None:
        from sylph_tr.generation import export_training_data

        prepared = prepare(self.engine)
        decision = first_decision(prepared)
        rows = export_training_data([{
            "parent_id": "p", "typed_patch": {"schema_version": "2.0"},
            "patch_signature": "p", "target_obligation": "lemma:safe",
            "parent_state": {}, "machine_diagnostics": {}, "outcome": "improved",
            "closed_delta": 1, "regression_count": 0, "score": [1],
            "repair_audit": {"repair_mode": "constrained_template", "decision": decision},
        }])
        self.assertEqual(rows["patch_proposer_sft"][0]["output"], {"repair_decision": decision})


if __name__ == "__main__":
    unittest.main()
