from __future__ import annotations

import copy
import hashlib
import json
import unittest

from sylph_tr.adequacy import (
    AnnotationWorkflowError,
    SemanticMutationError,
    adjudicate_annotations,
    annotation_agreement,
    apply_semantic_mutation,
    audit_protocol_dsl_expressivity,
    assess_semantic_adequacy,
    analyze_semantic_feedback_results,
    build_semantic_feedback_experiment,
    build_semantic_feedback_result_set,
    correlated_same_type_binding_witness,
    e_equivalent,
    endogenous_observation,
    guarded_acceptance,
    make_blind_annotation_packet,
    generate_semantic_mutants,
    requirement_contract,
    semantic_drift_extended_cases,
    semantic_drift_pilot_cases,
    submit_blind_annotation,
    validate_annotation_submission,
    validate_blind_annotation_packet,
    validate_requirement_contract,
    validate_semantic_feedback_experiment,
    validate_semantic_feedback_results,
)
from sylph_tr.generation import compile_protocol_dsl, validate_protocol_dsl


class SemanticAdequacyTests(unittest.TestCase):
    def test_result_analysis_enforces_pairing_and_recovers_feedback_effect(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        contract = case["requirement_contract"]
        design = build_semantic_feedback_experiment(
            [{
                "case_id": "paired-result-case",
                "family": "symmetric_transport",
                "split": "development",
                "input_packet": {
                    "natural_language": contract["requirement_text"],
                    "threat_model": "Active Dolev-Yao attacker.",
                    "security_goals": ["Authentication"],
                    "modeling_notes": "Explicit actions.",
                },
                "contract": contract,
            }],
            models=["model-a", "model-b"],
            seeds=[11, 12, 13],
            design_seed=20260821,
            model_call_budget=12,
            tamarin_call_budget=12,
            max_rounds=4,
        )
        public = design["public_design"]
        runs = []
        for block in public["blocks"]:
            initial = hashlib.sha256(block["pair_id"].encode("utf-8")).hexdigest()
            for condition in public["conditions"]:
                feedback = condition == "adequacy_feedback"
                accepted = condition == "prover_only" or feedback
                runs.append({
                    "pair_id": block["pair_id"],
                    "case_id": block["case_id"],
                    "family": block["family"],
                    "split": block["split"],
                    "model": block["model"],
                    "seed": block["seed"],
                    "condition": condition,
                    "initial_candidate_sha256": initial,
                    "final_candidate_sha256": (
                        hashlib.sha256((initial + "repaired").encode("utf-8")).hexdigest()
                        if feedback else initial
                    ),
                    "terminal_status": "accepted" if accepted else "rejected",
                    "accepted_by_condition": accepted,
                    "posthoc_prover_passed": True,
                    "posthoc_adequacy_passed": feedback,
                    "model_calls": 2 if feedback else 0,
                    "tamarin_calls": 2 if feedback else 1,
                    "rounds": 2 if feedback else 1,
                })
        result_set = build_semantic_feedback_result_set(public, runs)
        self.assertTrue(validate_semantic_feedback_results(public, result_set)["passed"])
        analysis = analyze_semantic_feedback_results(
            public, result_set, bootstrap_samples=500
        )
        primary = analysis["primary_paired_comparison"]
        self.assertEqual((6, 0, 0), (primary["wins"], primary["losses"], primary["ties"]))
        self.assertEqual(1.0, primary["risk_difference"])
        self.assertEqual(0.03125, primary["exact_mcnemar_two_sided_p"])
        self.assertEqual(
            6, analysis["condition_summary"]["prover_only"]["false_accepts"]
        )

        tampered = copy.deepcopy(result_set)
        tampered["runs"][1]["initial_candidate_sha256"] = "f" * 64
        tampered["result_set_sha256"] = hashlib.sha256(
            json.dumps(
                {key: value for key, value in tampered.items() if key != "result_set_sha256"},
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        validation = validate_semantic_feedback_results(public, tampered)
        self.assertFalse(validation["passed"])
        self.assertIn("results.paired_initial_candidate", validation["violations"])

    def test_semantic_feedback_design_is_paired_balanced_and_oracle_partitioned(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        contract = case["requirement_contract"]
        requirement = {
            "case_id": "design-symmetric-001",
            "family": "symmetric_transport",
            "split": "development",
            "input_packet": {
                "natural_language": contract["requirement_text"],
                "threat_model": "Active Dolev-Yao attacker.",
                "security_goals": ["Authenticate delivery of the protected payload."],
                "modeling_notes": "Use explicit progress actions.",
            },
            "contract": contract,
        }
        design = build_semantic_feedback_experiment(
            [requirement],
            models=["model-a", "model-b"],
            seeds=[11, 12, 13],
            design_seed=20260821,
            model_call_budget=12,
            tamarin_call_budget=12,
            max_rounds=4,
        )
        validation = validate_semantic_feedback_experiment(design)
        self.assertTrue(validation["passed"])
        public = design["public_design"]
        private = design["private_oracle"]
        self.assertEqual(len(public["blocks"]), 6)
        self.assertNotIn("contracts", public)
        self.assertIn("design-symmetric-001", private["contracts"])
        serialized_public = str(public)
        self.assertNotIn("oracle_provenance", serialized_public)
        positions = {
            condition: [0, 0, 0]
            for condition in public["conditions"]
        }
        for block in public["blocks"]:
            self.assertEqual(
                {row["condition"] for row in block["condition_order"]},
                set(public["conditions"]),
            )
            for row in block["condition_order"]:
                positions[row["condition"]][row["position"] - 1] += 1
        self.assertTrue(all(counts == [2, 2, 2] for counts in positions.values()))

        tampered = copy.deepcopy(design)
        tampered["public_design"]["blocks"][0]["seed"] = 99
        self.assertFalse(validate_semantic_feedback_experiment(tampered)["passed"])

        # A malicious editor cannot substitute a different valid oracle and
        # hide the change by recomputing every outer integrity hash.
        substituted = copy.deepcopy(design)
        replacement = semantic_drift_pilot_cases()[1]["requirement_contract"]
        substituted["private_oracle"]["contracts"]["design-symmetric-001"] = replacement

        def canonical_hash(value: object) -> str:
            return hashlib.sha256(
                json.dumps(
                    value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
                ).encode("utf-8")
            ).hexdigest()

        private = substituted["private_oracle"]
        private["private_oracle_sha256"] = canonical_hash(
            {key: value for key, value in private.items() if key != "private_oracle_sha256"}
        )
        public = substituted["public_design"]
        public["private_oracle_sha256"] = private["private_oracle_sha256"]
        public["public_design_sha256"] = canonical_hash(
            {key: value for key, value in public.items() if key != "public_design_sha256"}
        )
        substituted["experiment_design_sha256"] = canonical_hash(
            {
                key: value
                for key, value in substituted.items()
                if key != "experiment_design_sha256"
            }
        )
        validation = validate_semantic_feedback_experiment(substituted)
        self.assertFalse(validation["passed"])
        self.assertIn("public.contract_commitment", validation["violations"])

    def test_confirmatory_design_fails_closed_on_development_scale(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        contract = case["requirement_contract"]
        requirement = {
            "case_id": "too-small",
            "family": "symmetric_transport",
            "split": "development",
            "input_packet": {
                "natural_language": contract["requirement_text"],
                "threat_model": "Dolev-Yao",
                "security_goals": ["Authentication"],
                "modeling_notes": "Explicit actions",
            },
            "contract": contract,
        }
        with self.assertRaisesRegex(ValueError, "at least 160"):
            build_semantic_feedback_experiment(
                [requirement],
                models=["a", "b", "c", "d"],
                seeds=[1, 2, 3],
                design_seed=7,
                model_call_budget=12,
                tamarin_call_budget=12,
                max_rounds=4,
                confirmatory=True,
            )

    def test_pilot_gold_models_satisfy_independent_contracts(self) -> None:
        for case in semantic_drift_pilot_cases():
            with self.subTest(case=case["case_id"]):
                report = assess_semantic_adequacy(
                    case["protocol_dsl"], case["requirement_contract"]
                )
                self.assertTrue(report["adequacy_passed"])
                self.assertFalse(report["publication_eligible"])
                self.assertEqual([], report["failed_obligation_ids"])

    def test_joint_payload_drift_survives_current_dsl_but_fails_certificate(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        spec = next(
            row
            for row in case["mutations"]
            if row["operator"] == "joint_drop_action_binding"
        )
        mutant = apply_semantic_mutation(case["protocol_dsl"], spec)

        self.assertTrue(validate_protocol_dsl(mutant["protocol_dsl"])["passed"])
        compile_protocol_dsl(mutant["protocol_dsl"])
        certificate = assess_semantic_adequacy(
            mutant["protocol_dsl"], case["requirement_contract"]
        )

        self.assertFalse(certificate["adequacy_passed"])
        self.assertIn("bind_payload_to_observations", certificate["failed_obligation_ids"])

    def test_correlated_drift_2x2_ablation_only_survives_when_both_sides_move(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        by_operator = {row["operator"]: row for row in case["mutations"]}
        model_only = apply_semantic_mutation(
            case["protocol_dsl"], by_operator["drop_model_action_binding"]
        )["protocol_dsl"]
        property_only = apply_semantic_mutation(
            case["protocol_dsl"], by_operator["drop_property_event_binding"]
        )["protocol_dsl"]
        joint = apply_semantic_mutation(
            case["protocol_dsl"], by_operator["joint_drop_action_binding"]
        )["protocol_dsl"]

        self.assertFalse(validate_protocol_dsl(model_only)["passed"])
        self.assertFalse(validate_protocol_dsl(property_only)["passed"])
        self.assertTrue(validate_protocol_dsl(joint)["passed"])

    def test_strength_mutation_changes_the_tamarin_formula_not_only_the_label(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        spec = next(
            row for row in case["mutations"] if row["operator"] == "weaken_property_kind"
        )
        mutant = apply_semantic_mutation(case["protocol_dsl"], spec)["protocol_dsl"]
        source = compile_protocol_dsl(mutant)["model_spthy"]
        authentication = next(
            line for line in source.splitlines() if "M_peer" in line
        )
        self.assertIn("M_peer", authentication)
        self.assertIn("agent_slot_1_peer", authentication)
        self.assertNotEqual(
            compile_protocol_dsl(case["protocol_dsl"])["model_sha256"],
            compile_protocol_dsl(mutant)["model_sha256"],
        )

    def test_name_independent_semantic_slot_binds_crypto_path_and_goal(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        dsl = copy.deepcopy(case["protocol_dsl"])
        goals = {
            "executable": "A complete honest trace exists.",
            "delivery_authentication": "Bob agrees with Alice on the protected session data.",
        }
        for prop in dsl["security_properties"]:
            prop["goal"] = goals[prop["id"]]
        contract = requirement_contract(
            contract_id="semantic-slot-test",
            protocol_id=dsl["protocol_id"],
            requirement_text="Alice freshly creates protected data; Bob agrees on it after symmetric decryption.",
            obligations=[
                {
                    "id": "agreement_goal",
                    "kind": "goal_property",
                    "goal": goals["delivery_authentication"],
                    "minimum_kind": "noninjective_agreement",
                },
                {
                    "id": "protected_session_data",
                    "kind": "semantic_slot",
                    "selector": {
                        "type": "message",
                        "owner": "Alice",
                        "fresh_at_role": "Alice",
                    },
                    "transition_bindings": [
                        {"role": "Alice", "field": "send", "operator": "symmetric_encrypt"},
                        {"role": "Bob", "field": "receive", "operator": "symmetric_encrypt"},
                    ],
                    "action_bindings": [
                        {"role": "Alice", "minimum": 1},
                        {"role": "Bob", "minimum": 1},
                    ],
                    "property_bindings": [
                        {"goal": goals["delivery_authentication"], "mode": "all_events"}
                    ],
                    "cardinality": 1,
                },
            ],
        )
        self.assertTrue(assess_semantic_adequacy(dsl, contract)["adequacy_passed"])

        alpha_map = {
            "M": "fresh_payload_alpha",
            "alice_send": "step_alpha",
            "bob_receive": "step_beta",
            "Sent": "ObservationAlpha",
            "Delivered": "ObservationBeta",
            "executable": "property_alpha",
            "delivery_authentication": "property_beta",
        }

        def alpha_rename(value):
            if isinstance(value, dict):
                return {key: alpha_rename(item) for key, item in value.items()}
            if isinstance(value, list):
                return [alpha_rename(item) for item in value]
            return alpha_map.get(value, value) if isinstance(value, str) else value

        renamed = alpha_rename(dsl)
        renamed_report = assess_semantic_adequacy(renamed, contract)
        self.assertTrue(renamed_report["dsl_validation_passed"])
        self.assertTrue(renamed_report["adequacy_passed"])

        drifted = copy.deepcopy(dsl)
        drifted["security_properties"][1]["events"][0]["arguments"][2] = {
            "kind": "variable",
            "name": "Other",
            "type": "message",
        }
        drifted["terms"].append({"id": "Other", "type": "message", "owner": None})
        report = assess_semantic_adequacy(drifted, contract)
        self.assertFalse(report["adequacy_passed"])
        self.assertIn("protected_session_data", report["failed_obligation_ids"])

    def test_guard_conjoins_tamarin_acceptance_with_independent_adequacy(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        gold = guarded_acceptance(
            original_accepted=True,
            candidate={"protocol_dsl": case["protocol_dsl"]},
            contract=case["requirement_contract"],
        )
        self.assertTrue(gold["accepted"])

        spec = next(
            row
            for row in case["mutations"]
            if row["operator"] == "joint_drop_action_binding"
        )
        mutant = apply_semantic_mutation(case["protocol_dsl"], spec)["protocol_dsl"]
        guarded = guarded_acceptance(
            original_accepted=True,
            candidate={"protocol_dsl": mutant},
            contract=case["requirement_contract"],
        )
        self.assertFalse(guarded["accepted"])
        self.assertIn(
            "adequacy.obligation.bind_payload_to_observations",
            guarded["rejection_reasons"],
        )

    def test_expressivity_audit_keeps_known_security_gaps_explicit(self) -> None:
        report = audit_protocol_dsl_expressivity()
        self.assertTrue(report["passed"])
        self.assertEqual([], report["critical_gaps"])
        self.assertEqual([], report["all_gaps"])

    def test_all_pilot_mutants_are_killed_and_operator_preconditions_are_valid(self) -> None:
        observed_operators: set[str] = set()
        for case in semantic_drift_pilot_cases():
            mutants = generate_semantic_mutants(
                case["protocol_dsl"], case["mutations"]
            )
            self.assertEqual(len(case["mutations"]), len(mutants))
            for mutant in mutants:
                with self.subTest(mutant=mutant["mutation_id"]):
                    observed_operators.add(mutant["operator"])
                    self.assertTrue(mutant["changed_paths"])
                    self.assertNotEqual(
                        mutant["source_dsl_sha256"], mutant["mutant_dsl_sha256"]
                    )
                    report = assess_semantic_adequacy(
                        mutant["protocol_dsl"], case["requirement_contract"]
                    )
                    self.assertFalse(report["adequacy_passed"])
                    self.assertTrue(report["failed_obligation_ids"])
        self.assertEqual(
            {
                "joint_drop_action_binding",
                "drop_model_action_binding",
                "drop_property_event_binding",
                "drop_security_property",
                "weaken_property_kind",
                "remove_transition_operator",
                "replace_symmetric_io_with_signature",
                "joint_swap_agent_roles",
                "joint_remove_check_and_goal",
            },
            observed_operators,
        )

    def test_extended_suite_gold_and_mutants_are_contract_separated(self) -> None:
        cases = semantic_drift_extended_cases()
        self.assertEqual(6, len(cases))
        self.assertEqual(
            {
                "symmetric",
                "signature",
                "public_key",
                "replay_resistant_challenge",
                "compromise_boundary",
                "signed_diffie_hellman",
            },
            {case["family"] for case in cases},
        )
        for case in cases:
            with self.subTest(case=case["case_id"]):
                self.assertTrue(validate_protocol_dsl(case["protocol_dsl"])["passed"])
                compile_protocol_dsl(case["protocol_dsl"])
                self.assertTrue(
                    assess_semantic_adequacy(
                        case["protocol_dsl"], case["requirement_contract"]
                    )["adequacy_passed"]
                )
                mutants = generate_semantic_mutants(
                    case["protocol_dsl"], case["mutations"]
                )
                self.assertEqual(len(case["mutations"]), len(mutants))
                for mutant in mutants:
                    self.assertTrue(mutant["changed_paths"])
                    self.assertFalse(
                        assess_semantic_adequacy(
                            mutant["protocol_dsl"], case["requirement_contract"]
                        )["adequacy_passed"]
                    )

    def test_fresh_dh_exponent_keeps_its_sort_across_linear_state(self) -> None:
        case = next(
            row
            for row in semantic_drift_extended_cases()
            if row["case_id"] == "extended-signed-dh"
        )
        source = compile_protocol_dsl(case["protocol_dsl"])["model_spthy"]
        self.assertIn("State_AliceDhWaiting('Alice', ~x)", source)
        self.assertIn("K = (Y) ^ ~x", source)

    def test_contract_hash_tampering_is_detected(self) -> None:
        contract = copy.deepcopy(
            semantic_drift_pilot_cases()[0]["requirement_contract"]
        )
        contract["requirement_text"] += " silently changed"
        report = validate_requirement_contract(contract)
        self.assertFalse(report["passed"])
        self.assertIn(
            "contract.requirement_hash", {row["code"] for row in report["violations"]}
        )

    def test_publication_eligibility_requires_candidate_blind_dual_annotation(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        contract = copy.deepcopy(case["requirement_contract"])
        contract["oracle_provenance"]["independence_level"] = (
            "dual_annotator_adjudicated"
        )
        report = assess_semantic_adequacy(case["protocol_dsl"], contract)
        self.assertTrue(report["adequacy_passed"])
        self.assertTrue(report["publication_eligible"])

        contract["oracle_provenance"]["candidate_model_access"] = True
        report = assess_semantic_adequacy(case["protocol_dsl"], contract)
        self.assertTrue(report["adequacy_passed"])
        self.assertFalse(report["publication_eligible"])

    def test_non_matching_mutation_is_rejected_instead_of_silently_counted(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        with self.assertRaises(SemanticMutationError):
            apply_semantic_mutation(
                case["protocol_dsl"],
                {
                    "operator": "drop_security_property",
                    "property_id": "not_present",
                },
            )

    def test_blind_dual_annotation_produces_auditable_eligible_contract(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        packet = make_blind_annotation_packet(
            packet_id="blind-001",
            protocol_id=case["protocol_dsl"]["protocol_id"],
            split="test",
            requirement_text=case["requirement_contract"]["requirement_text"],
        )
        self.assertTrue(validate_blind_annotation_packet(packet)["passed"])
        obligations = case["requirement_contract"]["obligations"]
        left = submit_blind_annotation(
            packet,
            annotator_code="ann-a",
            obligations=obligations,
            candidate_access_attestation=False,
        )
        right_obligations = copy.deepcopy(obligations)
        for row in right_obligations:
            row["id"] = "independent-" + row["id"]
            row["rationale"] = "independently recorded evidence"
        right = submit_blind_annotation(
            packet,
            annotator_code="ann-b",
            obligations=right_obligations,
            candidate_access_attestation=False,
        )
        self.assertTrue(validate_annotation_submission(packet, left)["passed"])
        self.assertEqual(1.0, annotation_agreement(left, right)["jaccard"])
        adjudicated = adjudicate_annotations(
            packet,
            left,
            right,
            adjudicator_code="ann-c",
            resolved_obligations=obligations,
            adjudication_rationale="Both drafts agree semantically; retain stable benchmark identifiers.",
        )
        report = assess_semantic_adequacy(
            case["protocol_dsl"], adjudicated["contract"]
        )
        self.assertTrue(report["adequacy_passed"])
        self.assertTrue(report["publication_eligible"])
        self.assertEqual(
            [left["submission_sha256"], right["submission_sha256"]],
            adjudicated["contract"]["oracle_provenance"]["annotator_submission_sha256"],
        )

    def test_annotation_workflow_fails_closed_on_unblinding(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        packet = make_blind_annotation_packet(
            packet_id="blind-002",
            protocol_id=case["protocol_dsl"]["protocol_id"],
            split="ood",
            requirement_text=case["requirement_contract"]["requirement_text"],
        )
        leaked = copy.deepcopy(packet)
        leaked["protocol_dsl"] = case["protocol_dsl"]
        validation = validate_blind_annotation_packet(leaked)
        self.assertFalse(validation["passed"])
        self.assertIn("packet.contains_candidate_artifact", validation["violations"])
        with self.assertRaises(AnnotationWorkflowError):
            submit_blind_annotation(
                packet,
                annotator_code="ann-a",
                obligations=case["requirement_contract"]["obligations"],
                candidate_access_attestation=True,
            )

    def test_blind_packet_rejects_unknown_nested_payload(self) -> None:
        packet = make_blind_annotation_packet(
            packet_id="strict-fields",
            protocol_id="strict-protocol",
            split="test",
            requirement_text="A candidate-free requirement.",
        )
        packet["extra_payload"] = {
            "protocol_dsl": {"secret": "candidate material"}
        }
        packet["packet_sha256"] = hashlib.sha256(
            json.dumps(
                {
                    key: value
                    for key, value in packet.items()
                    if key != "packet_sha256"
                },
                ensure_ascii=False,
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        validation = validate_blind_annotation_packet(packet)
        self.assertFalse(validation["passed"])
        self.assertIn("packet.fields", validation["violations"])

    def test_malformed_semantic_slot_fails_closed(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        contract = requirement_contract(
            contract_id="malformed-semantic-slot",
            protocol_id=case["protocol_dsl"]["protocol_id"],
            requirement_text="A required semantic binding.",
            obligations=[
                {
                    "id": "bad-slot",
                    "kind": "semantic_slot",
                    "selector": {},
                    "cardinality": "not-an-integer",
                }
            ],
        )
        validation = validate_requirement_contract(contract)
        self.assertFalse(validation["passed"])
        self.assertIn(
            "contract.semantic_slot_cardinality",
            {row["code"] for row in validation["violations"]},
        )
        report = assess_semantic_adequacy(case["protocol_dsl"], contract)
        self.assertFalse(report["adequacy_passed"])

    def test_confirmatory_gate_requires_publication_eligible_oracle(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        decision = guarded_acceptance(
            original_accepted=True,
            candidate={"protocol_dsl": case["protocol_dsl"]},
            contract=case["requirement_contract"],
            require_publication_eligible=True,
        )
        self.assertFalse(decision["accepted"])
        self.assertIn(
            "adequacy.oracle_not_publication_eligible",
            decision["rejection_reasons"],
        )

    def test_e_equivalent_pair_differs_in_contract_adequacy(self) -> None:
        witness = correlated_same_type_binding_witness()
        adequate = witness["adequate_artifact"]
        drifted = witness["drifted_artifact"]
        contract = witness["requirement_contract"]
        verifier_summary = {
            "tamarin_version": "1.12.0",
            "lemma_verdicts": {
                "delivery_authentication": "verified",
                "executable": "verified",
            },
        }
        self.assertTrue(validate_protocol_dsl(adequate)["passed"])
        self.assertTrue(validate_protocol_dsl(drifted)["passed"])
        self.assertNotEqual(
            compile_protocol_dsl(adequate)["model_sha256"],
            compile_protocol_dsl(drifted)["model_sha256"],
        )
        left = endogenous_observation(adequate, verifier_summary)
        right = endogenous_observation(drifted, verifier_summary)
        self.assertTrue(e_equivalent(left, right))
        self.assertTrue(assess_semantic_adequacy(adequate, contract)["adequacy_passed"])
        drift_report = assess_semantic_adequacy(drifted, contract)
        self.assertFalse(drift_report["adequacy_passed"])
        diagnostic = drift_report["obligations"][0]["diagnostic"]
        self.assertEqual(
            {"code", "path", "actual", "expected", "semantic_impact"},
            set(diagnostic),
        )


if __name__ == "__main__":
    unittest.main()
