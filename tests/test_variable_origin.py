from __future__ import annotations

from copy import deepcopy
import unittest

from sylph_tr.generation import (
    ConstrainedRepairDecisionEngine,
    SearchBudget,
    VerifierGuidedTestTimeSearch,
    analyze_rule_variable_origins,
    analyze_state_lifecycle,
    analyze_theory_variable_origins,
    apply_typed_patch,
    compile_origin_repair,
    extract_term_variables,
    render_term,
    source_sha256,
    validate_typed_patch,
)


def fixture() -> tuple[dict, dict, list[dict]]:
    message_term = {
        "kind": "tuple",
        "items": [
            {"kind": "variable", "name": "I", "sort": "public"},
            {"kind": "variable", "name": "nonce_i", "sort": "message"},
            {
                "kind": "function",
                "name": "senc",
                "arguments": [
                    {"kind": "variable", "name": "payload", "sort": "message"},
                    {"kind": "variable", "name": "ltk_i", "sort": "message"},
                ],
            },
        ],
    }
    ir = {
        "schema_version": "1.0", "theory_name": "OriginDemo",
        "roles": [{"name": "Initiator", "kind": "honest-role"}, {"name": "Responder", "kind": "honest-role"}],
        "action_facts": [
            {"name": "Started", "arity": 3, "parameters": ["session", "nonce_r", "ltk_i"]},
            {"name": "Accepted", "arity": 3, "parameters": ["session", "nonce_r", "ltk_i"]},
        ],
        "state_facts": [
            {"name": "Ltk", "arity": 2, "parameters": ["agent", "ltk_i"], "persistent": True, "initially_available": True},
            {"name": "St_R_1", "arity": 3, "parameters": ["session", "nonce_r", "ltk_i"], "persistent": False, "initially_available": False},
        ],
        "messages": [
            {"message_id": "message_1", "step": 1, "sender": "Initiator", "receiver": "Responder", "payload": "encrypted payload", "message_term": message_term, "fresh": [], "reads": ["ltk_i"], "input_state": [], "output_state": [], "action": "Started"},
            {"message_id": "message_2", "step": 2, "sender": "Responder", "receiver": "Initiator", "payload": "reply", "message_term": {"kind": "variable", "name": "nonce_r", "sort": "message"}, "fresh": ["nonce_r"], "reads": ["ltk_i"], "input_state": [], "output_state": ["St_R_1"], "action": "Started"},
            {"message_id": "message_3", "step": 3, "sender": "Initiator", "receiver": "Responder", "payload": "finish", "message_term": {"kind": "variable", "name": "payload", "sort": "message"}, "fresh": [], "reads": [], "input_state": ["St_R_1"], "output_state": [], "action": "Accepted"},
        ],
        "variable_provenance": {
            "nonce_i": {"sort": "message", "role": "Responder", "origin": "network", "message_id": "message_1"},
            "payload": {"sort": "message", "role": "Responder", "origin": "network", "message_id": "message_1"},
            "nonce_r": {"sort": "fresh", "role": "Responder", "origin": "fresh", "introduced_at": "step_2", "term": "~nonce_r"},
            "ltk_i": {"sort": "message", "role": "Responder", "origin": "persistent_fact", "fact": "Ltk", "argument_index": 1, "semantic_argument": "ltk_i", "term": "ltk_i"},
            "R": {"sort": "public", "role": "Responder", "origin": "public", "fact": "Ltk", "argument_index": 0, "semantic_argument": "agent", "term": "$R"},
            "session": {"sort": "message", "role": "Responder", "origin": "linear_state", "fact": "St_R_1", "argument_index": 0, "semantic_argument": "session"},
        },
        "goal_lemma_map": [{"goal": "safe", "lemma": "safe"}],
    }
    plan = {
        "schema_version": "1.0", "theory_name": "OriginDemo",
        "rules": [
            {"name": "Responder_Receive", "role": "Responder", "covers_steps": [1], "fresh_values": [], "network_inputs": [message_term], "network_outputs": [], "consumes_state": ["Ltk"], "produces_state": [], "emits_actions": ["Started"]},
            {"name": "Responder_Start", "role": "Responder", "covers_steps": [2], "fresh_values": ["nonce_r"], "network_inputs": [], "network_outputs": [], "consumes_state": ["Ltk"], "produces_state": ["St_R_1"], "emits_actions": ["Started"]},
            {"name": "Responder_Finish", "role": "Responder", "covers_steps": [3], "fresh_values": [], "network_inputs": [{"kind": "variable", "name": "payload", "sort": "message"}], "network_outputs": [], "consumes_state": ["St_R_1"], "produces_state": [], "emits_actions": ["Accepted"]},
        ],
        "lemmas": [{"name": "safe", "kind": "security"}],
    }
    receive = {"kind": "rule", "name": "Responder_Receive", "let_bindings": [], "premises": [{"name": "Ltk", "arguments": ["$R", "ltk_i"], "persistent": True}], "actions": [{"name": "Started", "arguments": ["nonce_i", "payload", "ltk_i"], "persistent": False}], "conclusions": []}
    start = {"kind": "rule", "name": "Responder_Start", "let_bindings": [], "premises": [{"name": "Ltk", "arguments": ["$R", "ltk_i"], "persistent": True}], "actions": [{"name": "Started", "arguments": ["session", "~nonce_r", "ltk_i"], "persistent": False}], "conclusions": [{"name": "St_R_1", "arguments": ["session", "~nonce_r", "ltk_i"], "persistent": False}]}
    finish = {"kind": "rule", "name": "Responder_Finish", "let_bindings": [], "premises": [{"name": "St_R_1", "arguments": ["session", "~nonce_r", "ltk_i"], "persistent": False}, {"name": "In", "arguments": [{"kind": "variable", "name": "payload", "sort": "message"}], "persistent": False}], "actions": [{"name": "Accepted", "arguments": ["session", "~nonce_r", "ltk_i"], "persistent": False}], "conclusions": []}
    return ir, plan, [receive, start, finish]


def report(rule, ir, plan):
    return analyze_rule_variable_origins(rule, protocol_ir=ir, tamarin_plan=plan, fact_signatures={}, predecessor_rules=[])


class VariableOriginTests(unittest.TestCase):
    def test_action_unbound_has_exact_path(self) -> None:
        ir, plan, units = fixture()
        row = report(units[0], ir, plan)
        self.assertIn("source.network.missing", row["failure_codes"])
        self.assertIn("actions[0].arguments[0]", row["variables"]["nonce_i"]["used_at"])

    def test_conclusion_unbound_has_exact_path(self) -> None:
        ir, plan, units = fixture()
        rule = deepcopy(units[1]); rule["conclusions"][0]["arguments"][0] = "unknown"
        row = report(rule, ir, plan)
        self.assertIn("source.variable.unbound", row["failure_codes"])
        self.assertIn("conclusions[0].arguments[0]", row["variables"]["unknown"]["used_at"])

    def test_let_rhs_unbound_dependency(self) -> None:
        ir, plan, units = fixture()
        rule = deepcopy(units[1]); rule["let_bindings"] = [{"name": "derived", "term": "h(missing)"}]; rule["actions"][0]["arguments"][0] = "derived"
        row = report(rule, ir, plan)
        self.assertIn("source.let.dependency_unbound", row["failure_codes"])

    def test_let_fixed_point_closes_out_of_order_dependencies(self) -> None:
        ir, plan, units = fixture()
        rule = deepcopy(units[1]); rule["let_bindings"] = [{"name": "b", "term": "h(a)"}, {"name": "a", "term": "h(ltk_i)"}]; rule["actions"][0]["arguments"][0] = "b"
        row = report(rule, ir, plan)
        self.assertEqual(row["variables"]["a"]["status"], "bound")
        self.assertEqual(row["variables"]["b"]["status"], "bound")

    def test_nested_typed_term_variables_are_recursive(self) -> None:
        ir, _, _ = fixture()
        names = {row.variable for row in extract_term_variables(ir["messages"][0]["message_term"])}
        self.assertEqual(names, {"$I", "nonce_i", "payload", "ltk_i"})

    def test_scalar_nested_function_variables_are_found(self) -> None:
        names = {row.variable for row in extract_term_variables("senc(<x, h(y)>, k)")}
        self.assertEqual(names, {"x", "y", "k"})

    def test_valid_fr_is_fresh_origin(self) -> None:
        ir, plan, units = fixture()
        rule = deepcopy(units[1]); rule["premises"].append({"name": "Fr", "arguments": ["~nonce_r"], "persistent": False})
        row = report(rule, ir, plan)
        self.assertEqual(row["variables"]["~nonce_r"]["status"], "bound")
        self.assertEqual(row["variables"]["~nonce_r"]["observed_origins"][0]["origin"], "fresh")

    def test_network_variable_cannot_be_fr(self) -> None:
        ir, plan, units = fixture()
        rule = deepcopy(units[0]); rule["premises"].append({"name": "Fr", "arguments": ["~nonce_i"], "persistent": False}); rule["actions"][0]["arguments"][0] = "~nonce_i"
        row = report(rule, ir, plan)
        self.assertIn("source.fresh.not_declared", row["failure_codes"])

    def test_fresh_variable_cannot_be_in(self) -> None:
        ir, plan, units = fixture()
        rule = deepcopy(units[1]); rule["premises"].append({"name": "In", "arguments": ["~nonce_r"], "persistent": False})
        row = report(rule, ir, plan)
        self.assertIn("source.network.message_mismatch", row["failure_codes"])

    def test_long_term_key_cannot_be_in(self) -> None:
        ir, plan, units = fixture()
        rule = deepcopy(units[0]); rule["premises"] = [{"name": "In", "arguments": ["ltk_i"], "persistent": False}]
        row = report(rule, ir, plan)
        self.assertIn("source.network.message_mismatch", row["failure_codes"])

    def test_receive_repair_uses_complete_message_ast(self) -> None:
        ir, plan, units = fixture()
        row = report(units[0], ir, plan)
        candidates = [item for item in row["repair_candidates"] if item["template_id"] == "rule.bind_input_variable.v1"]
        self.assertTrue(candidates)
        self.assertEqual(candidates[0]["payload"]["term"], ir["messages"][0]["message_term"])
        self.assertIn("senc(payload, ltk_i)", render_term(candidates[0]["payload"]["term"]))

    def test_multiple_proven_network_messages_expose_enum_only_slots(self) -> None:
        ir, plan, units = fixture()
        alternate = {"kind": "tuple", "items": [
            {"kind": "variable", "name": "nonce_i", "sort": "message"},
            {"kind": "constant", "value": "alternate"},
        ]}
        ir["messages"].append({
            "message_id": "message_4", "step": 4, "sender": "Initiator",
            "receiver": "Responder", "message_term": alternate,
            "fresh": [], "reads": [], "input_state": [], "output_state": [],
        })
        plan["rules"][0]["covers_steps"].append(4)
        parent = {
            "source": "theory X\nbegin\nend\n", "open_obligations": ["lemma:safe"],
            "target_obligation": "lemma:safe", "failure_codes": ["source.network.missing"],
            "codegen_units": [units[0]],
        }
        prepared = ConstrainedRepairDecisionEngine().prepare(
            parent_node=parent, protocol_ir=ir, tamarin_plan=plan, property_ast=None,
            machine_diagnostics={}, target_obligation="lemma:safe", frozen_lemmas=[],
            strategy="binding_and_lifecycle_repair",
        )
        template = next(row for row in prepared["available_templates"] if row["template"]["template_id"] == "rule.bind_input_variable.v1")
        self.assertEqual(len(template["options"]), 2)
        self.assertIsNone(prepared["automatic_decision"])
        schema_text = str(prepared["decision_schema"])
        self.assertIn("'slot'", schema_text)
        self.assertNotIn("option_id", schema_text)
        self.assertNotIn("message_term", schema_text)

    def test_fresh_generated_by_predecessor_has_no_local_candidate(self) -> None:
        ir, plan, units = fixture()
        predecessor = deepcopy(units[1])
        predecessor["premises"].append({"name": "Fr", "arguments": ["~nonce_r"], "persistent": False})
        row = analyze_rule_variable_origins(
            units[1], protocol_ir=ir, tamarin_plan=plan,
            fact_signatures={}, predecessor_rules=[predecessor],
        )
        self.assertFalse(any(item["template_id"] == "rule.bind_fresh_variable.v1" for item in row["repair_candidates"]))

    def test_persistent_key_candidate_preserves_ownership_fact(self) -> None:
        ir, plan, units = fixture()
        rule = deepcopy(units[0]); rule["premises"] = []
        row = report(rule, ir, plan)
        candidates = [item for item in row["repair_candidates"] if item["template_id"] == "rule.bind_persistent_fact.v1"]
        self.assertEqual(candidates[0]["payload"]["fact"], "Ltk")
        self.assertTrue(candidates[0]["payload"]["persistent"])

    def test_persistent_fact_wrong_owner_is_rejected(self) -> None:
        ir, plan, units = fixture()
        broken = deepcopy(units[0]); broken["premises"][0]["arguments"][0] = "$Mallory"
        row = report(broken, ir, plan)
        self.assertIn("source.persistent_fact.ownership", row["failure_codes"])

    def test_constraint_use_is_part_of_def_use(self) -> None:
        ir, plan, units = fixture()
        broken = deepcopy(units[1]); broken["constraints"] = [{"kind": "function", "name": "Eq", "arguments": ["constraint_only", "ltk_i"]}]
        row = report(broken, ir, plan)
        self.assertIn("source.variable.unbound", row["failure_codes"])
        self.assertIn("constraints[0].arguments[0]", row["variables"]["constraint_only"]["used_at"])

    def test_state_graph_connects_producer_and_consumer(self) -> None:
        ir, plan, units = fixture()
        row = analyze_state_lifecycle(units, protocol_ir=ir, tamarin_plan=plan)
        graph = row["producer_consumer_graph"]["St_R_1"]
        self.assertEqual(graph["producers"][0]["rule"], "Responder_Start")
        self.assertEqual(graph["consumers"][0]["rule"], "Responder_Finish")

    def test_missing_state_producer_is_reported(self) -> None:
        ir, plan, units = fixture()
        row = analyze_state_lifecycle([units[0], units[2]], protocol_ir=ir, tamarin_plan=plan)
        self.assertIn("source.state.no_producer", row["failure_codes"])

    def test_state_argument_mapping_mismatch_is_reported(self) -> None:
        ir, plan, units = fixture()
        broken = deepcopy(units); broken[2]["premises"][0]["arguments"] = ["~nonce_r", "session", "ltk_i"]
        row = analyze_state_lifecycle(broken, protocol_ir=ir, tamarin_plan=plan)
        self.assertIn("source.fact.argument_mapping", row["failure_codes"])

    def test_state_arity_uses_frozen_signature(self) -> None:
        ir, plan, units = fixture()
        broken = deepcopy(units); broken[1]["conclusions"][0]["arguments"].pop()
        row = analyze_state_lifecycle(broken, protocol_ir=ir, tamarin_plan=plan)
        self.assertIn("source.fact.arity", row["failure_codes"])

    def test_unique_dropped_state_argument_compiles_schema_two_patch(self) -> None:
        ir, plan, units = fixture()
        broken = deepcopy(units); broken[1]["conclusions"][0]["arguments"].pop()
        row = analyze_state_lifecycle(broken, protocol_ir=ir, tamarin_plan=plan)
        candidate = next(item for item in row["repair_candidates"] if item["template_id"] == "rule.restore_state_argument.v1")
        patch = compile_origin_repair(candidate, parent_ast=broken, parent_source_sha256="b" * 64, target_obligation="lemma:safe")
        self.assertEqual(patch["schema_version"], "2.0")
        self.assertEqual(patch["changes"][0]["unit_ast"]["conclusions"][0]["arguments"], ["session", "~nonce_r", "ltk_i"])

    def test_linear_state_duplicate_is_reported(self) -> None:
        ir, plan, units = fixture()
        broken = deepcopy(units); broken[2]["premises"].insert(1, deepcopy(broken[2]["premises"][0]))
        row = analyze_state_lifecycle(broken, protocol_ir=ir, tamarin_plan=plan)
        self.assertIn("source.state.double_consumption", row["failure_codes"])

    def test_origin_compiler_produces_schema_two_without_content(self) -> None:
        ir, plan, units = fixture()
        row = report(units[0], ir, plan)
        candidate = next(item for item in row["repair_candidates"] if item["template_id"] == "rule.bind_input_variable.v1")
        patch = compile_origin_repair(candidate, parent_ast=units, parent_source_sha256="a" * 64, target_obligation="lemma:safe")
        self.assertEqual(patch["schema_version"], "2.0")
        self.assertEqual(patch["base_source_sha256"], "a" * 64)
        self.assertNotIn("content", patch["changes"][0])

    def test_origin_compiler_is_deterministic(self) -> None:
        ir, plan, units = fixture()
        candidate = next(item for item in report(units[0], ir, plan)["repair_candidates"] if item["template_id"] == "rule.bind_input_variable.v1")
        kwargs = {"parent_ast": units, "parent_source_sha256": "a" * 64, "target_obligation": "lemma:safe"}
        self.assertEqual(compile_origin_repair(candidate, **kwargs), compile_origin_repair(candidate, **kwargs))

    def test_origin_compiler_rejects_non_deterministic_candidate(self) -> None:
        ir, plan, units = fixture()
        candidate = next(iter(report(units[0], ir, plan)["repair_candidates"])); candidate = {**candidate, "repairability": "slot_filling"}
        with self.assertRaises(ValueError):
            compile_origin_repair(candidate, parent_ast=units, parent_source_sha256="a" * 64, target_obligation="lemma:safe")

    def test_theory_report_contains_rule_and_lifecycle_evidence(self) -> None:
        ir, plan, units = fixture()
        row = analyze_theory_variable_origins(units, protocol_ir=ir, tamarin_plan=plan)
        self.assertEqual(len(row["rules"]), 3)
        self.assertIn("producer_consumer_graph", row["state_lifecycle"])

    def test_diff_gate_rejects_network_input_added_by_fresh_template(self) -> None:
        ir, plan, units = fixture()
        parent = {"source": "theory X\nbegin\nrule Responder_Start:\n [ !Ltk($R,ltk_i) ]\n --[ Started(session,~nonce_r,ltk_i) ]->\n [ St_R_1(session,~nonce_r,ltk_i) ]\nend\n", "open_obligations": ["lemma:safe"], "target_obligation": "lemma:safe", "failure_codes": ["source.fresh.missing"], "codegen_units": units}
        engine = ConstrainedRepairDecisionEngine()
        prepared = engine.prepare(parent_node=parent, protocol_ir=ir, tamarin_plan=plan, property_ast=None, machine_diagnostics={}, target_obligation="lemma:safe", frozen_lemmas=[], strategy="minimal_diagnostic_repair")
        decision = prepared["automatic_decision"]
        self.assertEqual(decision["template_id"], "rule.bind_fresh_variable.v1")
        patch = engine.compile_repair_decision(decision, prepared, parent, ir, plan, None, {})
        patch["changes"][0]["unit_ast"]["premises"].append({"name": "In", "arguments": ["ltk_i"], "persistent": False})
        diff = engine.diff_invariant_report(decision=decision, patch=patch, parent_node=parent, protocol_ir=ir, tamarin_plan=plan, frozen_lemmas=[])
        self.assertIn("repair.diff.fresh_binding", {item["code"] for item in diff["violations"]})

    def test_upstream_failure_skips_verifier(self) -> None:
        calls = []
        ir, plan, units = fixture()
        search = VerifierGuidedTestTimeSearch(proposer=lambda _: {}, verifier=lambda _: calls.append(1) or {}, static_checker=lambda _: {"passed": True, "violations": []}, semantic_checker=lambda _: {"passed": True, "violations": []}, budget=SearchBudget(max_model_calls=1, max_tamarin_calls=1, max_depth=1, candidates_per_node=1, beam_width=1, max_wall_seconds=5, per_tamarin_timeout=1))
        result = search.run(workflow_id="upstream-skip", protocol_ir=ir, tamarin_plan=plan, initial_source="theory X\nbegin\nend\n", initial_codegen_units=units, required_obligations=["lemma:safe"], initial_machine_diagnostics={"violations": [{"code": "ir.message_order"}]})
        self.assertEqual(calls, [])
        self.assertFalse(result["verified_success"])

    def test_level_one_fresh_search_uses_no_model_call(self) -> None:
        ir, plan, units = fixture()
        calls = []
        verifier_calls = []
        search = VerifierGuidedTestTimeSearch(
            proposer=lambda _: calls.append(1) or {},
            verifier=lambda source: verifier_calls.append(source) or {"return_code": 0 if "Fr(~nonce_r)" in source else 1, "results": [{"stages": [{"name": "property_verification", "outcome": "passed" if "Fr(~nonce_r)" in source else "failed", "details": {"obligations": [{"lemma": "safe", "observed": "verified" if "Fr(~nonce_r)" in source else "falsified"}]}}]}]},
            static_checker=lambda _: {"passed": True, "violations": []},
            semantic_checker=lambda _: {"passed": True, "violations": [], "constraint_count": 1},
            budget=SearchBudget(max_model_calls=1, max_tamarin_calls=3, max_depth=1, candidates_per_node=1, beam_width=1, max_wall_seconds=5, per_tamarin_timeout=1),
        )
        start = units[1]
        source = "theory OriginDemo\nbegin\nrule Responder_Start:\n [ !Ltk($R,ltk_i) ]\n --[ Started(session,~nonce_r,ltk_i) ]->\n [ St_R_1(session,~nonce_r,ltk_i) ]\nlemma safe:\n \"T\"\nend\n"
        result = search.run(workflow_id="level-one", protocol_ir=ir, tamarin_plan={**plan, "rules": [plan["rules"][1]]}, initial_source=source, initial_codegen_units=[start], required_obligations=["lemma:safe"], frozen_lemmas=["safe"], initial_machine_diagnostics={"violations": [{"code": "source.fresh.missing"}]})
        self.assertEqual(calls, [])
        self.assertEqual(result["consumed_budget"]["model_calls"], 0)
        self.assertEqual(len(verifier_calls), 2)

    def test_repair_that_creates_new_origin_failure_is_rejected_before_verifier(self) -> None:
        ir, plan, units = fixture()
        engine = ConstrainedRepairDecisionEngine()
        parent = {"source": "theory X\nbegin\nrule Responder_Start:\n [ !Ltk($R,ltk_i) ]\n --[ Started(session,~nonce_r,ltk_i) ]->\n [ St_R_1(session,~nonce_r,ltk_i) ]\nend\n", "open_obligations": ["lemma:safe"], "target_obligation": "lemma:safe", "failure_codes": ["source.fresh.missing"], "codegen_units": units}
        prepared = engine.prepare(parent_node=parent, protocol_ir=ir, tamarin_plan=plan, property_ast=None, machine_diagnostics={}, target_obligation="lemma:safe", frozen_lemmas=[], strategy="minimal_diagnostic_repair")
        decision = prepared["automatic_decision"]
        patch = engine.compile_repair_decision(decision, prepared, parent, ir, plan, None, {})
        patch["changes"][0]["unit_ast"]["actions"][0]["arguments"].append("new_unbound")
        repaired_units = [patch["changes"][0]["unit_ast"] if row["name"] == "Responder_Start" else row for row in units]
        after = analyze_theory_variable_origins(repaired_units, protocol_ir=ir, tamarin_plan=plan)
        self.assertIn("source.variable.unbound", after["failure_codes"])


if __name__ == "__main__":
    unittest.main()
