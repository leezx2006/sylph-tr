from __future__ import annotations

import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from sylph_tr.generation import (
    SearchBudget,
    TAMARIN_FAILURE_TYPES,
    VERIFIER_FAILURE_TAXONOMY,
    RepairTemplateRegistry,
    VerifierGuidedTestTimeSearch,
    VostSearchStore,
    classify_verifier_failure,
    source_sha256,
    strict_acceptance_report,
    verifier_failure_model_context,
)


BASE = """theory PhaseFour
begin
rule Send: [ Fr(~n) ] --[ Sent(~n) ]-> [ Out(~n) ]
lemma trace: exists-trace "Ex n #i. Sent(n) @ #i"
lemma secret: "All n #i. Sent(n) @ #i ==> not (K(n) @ #i)"
end
"""

IR = {
    "theory_name": "PhaseFour",
    "action_facts": [{"name": "Sent", "arity": 1}],
    "state_facts": [],
    "messages": [{"step": 1, "action": "Sent"}],
    "goal_lemma_map": [{"goal": "secret", "lemma": "secret"}],
}
PLAN = {
    "theory_name": "PhaseFour",
    "rules": [{"name": "Send", "emits_actions": ["Sent"]}],
    "lemmas": [{"name": "secret", "kind": "secrecy"}],
}


def failed_report(message: str = "secrecy property falsified") -> dict:
    return {
        "return_code": 1,
        "message": message,
        "stderr": message,
        "checker": {"name": "tamarin-prover", "version": "1.12.0"},
        "results": [{"stages": [
            {"name": "syntax_wellformed", "outcome": "passed", "details": {"obligations": []}},
            {"name": "executability", "outcome": "passed", "details": {"obligations": [{"lemma": "trace", "category": "executability", "observed": "verified"}]}},
            {"name": "property_verification", "outcome": "failed", "details": {"obligations": [{"lemma": "secret", "category": "secrecy", "observed": "falsified"}]}},
        ]}],
    }


class PhaseFourVerifierSearchTests(unittest.TestCase):
    def test_taxonomy_is_finite_and_contains_all_required_classes(self) -> None:
        self.assertEqual(
            set(VERIFIER_FAILURE_TAXONOMY),
            {
                "parse_error", "well_formedness_error", "unbound_variable",
                "illegal_state_lifecycle", "missing_source", "missing_message_rule",
                "missing_honest_trace", "executability_failure",
                "authentication_failure", "secrecy_failure",
                "action_fact_mismatch", "lemma_mismatch", "hash_binding_failure",
                "timeout", "tool_error", "unsupported_equational_theory",
            },
        )

    def test_failure_classifier_returns_structured_codes_not_only_stderr(self) -> None:
        report = failed_report(
            "parse error; unbound variable; illegal state lifecycle; missing source; "
            "missing message rule; missing honest trace; executability failure; "
            "authentication and secrecy failure; action-fact mismatch; lemma mismatch; "
            "hash binding mismatch; timeout; tool error; unsupported equational theory; well-formedness"
        )
        classified = classify_verifier_failure(report)
        self.assertEqual(set(classified["failure_codes"]), set(VERIFIER_FAILURE_TAXONOMY))
        self.assertNotIn("stderr_tail", classified["diagnostics"])
        self.assertIn("stderr_tail", classified["raw_output_evidence"])
        self.assertIn("TAMARIN_PARSE_ERROR", classified["failure_types"])
        self.assertIn("EVIDENCE_HASH_MISMATCH", classified["failure_types"])
        self.assertEqual(len(classified["classification_sha256"]), 64)

    def test_stable_failure_types_define_complete_repair_and_termination_policy(self) -> None:
        required = {
            "TAMARIN_PARSE_ERROR", "UNBOUND_VARIABLE", "VARIABLE_ORIGIN_VIOLATION",
            "ACTION_ARITY_MISMATCH", "UNKNOWN_EVENT", "INVALID_STATE_TRANSITION",
            "KNOWLEDGE_FLOW_VIOLATION", "LEMMA_FALSIFIED", "LEMMA_TIMEOUT",
            "TOOL_FAILURE", "EVIDENCE_HASH_MISMATCH",
        }
        self.assertTrue(required <= set(TAMARIN_FAILURE_TYPES))
        registered = {
            row["template_id"] for row in RepairTemplateRegistry().all()
        }
        for failure_type, policy in TAMARIN_FAILURE_TYPES.items():
            with self.subTest(failure_type=failure_type):
                self.assertTrue(policy["trigger_conditions"])
                self.assertIsInstance(policy["auto_repair_allowed"], bool)
                self.assertIsInstance(policy["repair_templates"], list)
                self.assertTrue(set(policy["repair_templates"]) <= registered)
                self.assertTrue(policy["rerun_gates"])
                self.assertIn(
                    policy["terminal_policy"],
                    {
                        "registered_template_only", "registered_template_or_upstream_regeneration",
                        "registered_protocol_repair_or_falsified",
                        "upstream_regeneration_required", "terminate_candidate", "terminate_workflow",
                    },
                )
        self.assertTrue(all(
            not template_id.startswith("lemma.")
            for template_id in TAMARIN_FAILURE_TYPES["LEMMA_FALSIFIED"]["repair_templates"]
        ))

    def test_unknown_nonzero_result_is_tool_failure_and_terminates(self) -> None:
        classified = classify_verifier_failure(
            {"return_code": 2, "message": "provider-specific text", "stderr": "opaque"}
        )
        self.assertEqual(classified["failure_types"], ["TOOL_FAILURE"])
        self.assertEqual(classified["failure_codes"], ["tool_error"])
        self.assertTrue(classified["must_terminate"])
        self.assertEqual(classified["termination_policies"], ["terminate_workflow"])
        self.assertEqual(classified["repair_templates"], [])

    def test_no_space_is_tool_error_not_equational_theory(self) -> None:
        classified = classify_verifier_failure(
            {
                "return_code": 1,
                "message": "tamarin process failed",
                "stderr": "mkdir: cannot create directory: No space left on device",
            }
        )
        self.assertEqual(classified["failure_codes"], ["tool_error"])
        self.assertEqual(classified["failure_types"], ["TOOL_FAILURE"])
        self.assertNotIn("unsupported_equational_theory", classified["failure_codes"])

    def test_tamarin_unexpected_symbol_is_a_parse_error(self) -> None:
        classified = classify_verifier_failure(
            {
                "return_code": 2,
                "stderr": (
                    '\"candidate.spthy\" (line 21, column 21):\n'
                    'unexpected \"(\"\nexpecting letter or digit'
                ),
            }
        )

        self.assertEqual(classified["failure_codes"], ["parse_error"])
        self.assertEqual(classified["failure_types"], ["TAMARIN_PARSE_ERROR"])

    def test_static_location_is_preserved_without_exposing_raw_output(self) -> None:
        classified = classify_verifier_failure(
            {"return_code": 1, "stderr": "variable x has an opaque provider message"},
            static_report={
                "passed": False,
                "violations": [{
                    "code": "source.rule_variable_binding",
                    "path": "rules[0].actions[0]",
                    "message": "machine static failure",
                }],
            },
        )
        self.assertIn("UNBOUND_VARIABLE", classified["failure_types"])
        record = next(
            row for row in classified["failures"]
            if row["failure_type"] == "UNBOUND_VARIABLE"
        )
        self.assertEqual(record["locations"][0]["target"], "rules[0].actions[0]")
        self.assertNotIn("opaque provider message", json.dumps(classified["diagnostics"]))
        self.assertIn("opaque provider message", classified["raw_output_evidence"]["stderr_tail"])

    def test_model_context_excludes_raw_tamarin_evidence(self) -> None:
        classified = classify_verifier_failure(
            {"return_code": 2, "stderr": "private provider prose", "stdout": "raw theory"}
        )

        context = verifier_failure_model_context(classified)
        serialized = json.dumps(context, ensure_ascii=False)

        self.assertEqual(context["failure_types"], ["TOOL_FAILURE"])
        self.assertNotIn("raw_output_evidence", context)
        self.assertNotIn("private provider prose", serialized)
        self.assertNotIn("raw theory", serialized)
        self.assertEqual(
            context["diagnostics"]["verification_report_sha256"],
            classified["raw_output_evidence"]["verification_report_sha256"],
        )

    def test_classifier_does_not_treat_declarations_in_stdout_as_failures(self) -> None:
        report = {
            "return_code": 1,
            "message": "candidate failed",
            "stderr": "",
            "stdout": (
                "equational theory E; lemma secrecy; lemma authentication; "
                "exists-trace; --derivcheck-timeout=30; all wellformedness checks passed"
            ),
            "results": [{"stages": [
                {
                    "name": "syntax_wellformed",
                    "outcome": "passed",
                    "details": {"syntax_ok": True, "wellformed_ok": True},
                },
                {
                    "name": "executability",
                    "outcome": "failed",
                    "diagnostic": "executability: falsified",
                    "details": {"obligations": [{"observed": "falsified"}]},
                },
                {
                    "name": "property_verification",
                    "outcome": "skipped",
                    "details": {"blocked_by": "executability"},
                },
            ]}],
        }

        classified = classify_verifier_failure(report)

        self.assertEqual(classified["failure_codes"], ["executability_failure"])

    def test_successful_report_does_not_classify_theory_name_as_secrecy_failure(self) -> None:
        report = {
            "return_code": 0,
            "stderr": (
                "[Theory SylphTR_SharedKeySecretTransfer] Theory loaded\n"
                "[Theory SylphTR_SharedKeySecretTransfer] Theory closed"
            ),
            "results": [{"stages": [
                {
                    "name": "syntax_wellformed",
                    "outcome": "passed",
                    "details": {"syntax_ok": True, "wellformed_ok": True},
                },
                {
                    "name": "executability",
                    "outcome": "passed",
                    "details": {"obligations": [{"observed": "verified"}]},
                },
                {
                    "name": "property_verification",
                    "outcome": "passed",
                    "details": {"obligations": [
                        {
                            "lemma": "secrecy",
                            "category": "secrecy",
                            "observed": "verified",
                        },
                        {
                            "lemma": "agreement",
                            "category": "authentication",
                            "observed": "verified",
                        },
                    ]},
                },
            ]}],
        }

        classified = classify_verifier_failure(report)

        self.assertEqual(classified["failure_codes"], [])
        self.assertEqual(classified["failure_types"], [])

    def test_failed_auth_does_not_infer_secrecy_from_action_signature(self) -> None:
        report = {
            "return_code": 1,
            "message": "property verification failed",
            "results": [{"stages": [{
                "name": "property_verification",
                "outcome": "failed",
                "diagnostic": "auth: falsified",
                "details": {
                    "action_arities": {"Commit": [3], "Secret": [3]},
                    "obligations": [{
                        "id": "auth",
                        "lemma": "auth",
                        "category": "authentication",
                        "observed": "falsified",
                    }],
                },
            }]}],
        }

        classified = classify_verifier_failure(report)

        self.assertEqual(
            classified["failure_codes"],
            ["authentication_failure", "lemma_mismatch"],
        )

    def test_failed_auth_does_not_infer_secrecy_from_theory_name_in_stderr(self) -> None:
        report = {
            "return_code": 1,
            "stderr": "[Theory SharedKeySecretTransfer] Theory closed",
            "results": [{"stages": [{
                "name": "property_verification",
                "outcome": "failed",
                "details": {"obligations": [
                    {
                        "lemma": "agreement",
                        "category": "authentication",
                        "observed": "falsified",
                    },
                    {
                        "lemma": "secrecy",
                        "category": "secrecy",
                        "observed": "verified",
                    },
                ]},
            }]}],
        }

        classified = classify_verifier_failure(report)

        self.assertEqual(
            classified["failure_codes"],
            ["authentication_failure", "lemma_mismatch"],
        )

    def test_feedback_retrieval_is_embedded_in_patch_request(self) -> None:
        requests: list[dict] = []
        retrieval_calls: list[dict] = []

        def retrieve(payload):
            retrieval_calls.append(dict(payload))
            return {
                "hits": [{"chunk_id": "repair-1", "text": "verified secrecy repair"}],
                "graph": {"selected_paths": [{"path_id": "p1", "score": 1.0}]},
            }

        search = VerifierGuidedTestTimeSearch(
            proposer=lambda request: requests.append(dict(request)) or {},
            verifier=lambda _source: failed_report(),
            static_checker=lambda _source: {"passed": True, "violations": []},
            semantic_checker=lambda _source: {"passed": True, "violations": [], "constraint_count": 1},
            feedback_retriever=retrieve,
            legacy_typed_patch_proposer=True,
            budget=SearchBudget(
                beam_width=1, candidates_per_node=1, max_depth=1,
                max_model_calls=1, max_tamarin_calls=2,
                max_wall_seconds=10, per_tamarin_timeout=2,
            ),
        )
        result = search.run(
            workflow_id="f" * 24, protocol_ir=IR, tamarin_plan=PLAN,
            initial_source=BASE, required_obligations=["lemma:secret"],
            search_context={
                "input_packet": {"natural_language": "keep nonce secret", "security_goals": ["secret"]},
                "protocol_family": "nonce_challenge",
                "security_properties": ["secrecy"],
            },
        )
        self.assertEqual(len(retrieval_calls), 1)
        self.assertEqual(retrieval_calls[0]["source_sha256"], source_sha256(BASE))
        self.assertIn("secrecy_failure", retrieval_calls[0]["failure_codes"])
        self.assertEqual(requests[0]["retrieved_evidence"][0]["chunk_id"], "repair-1")
        self.assertEqual(requests[0]["graphrag_paths"][0]["path_id"], "p1")
        self.assertEqual(len(requests[0]["retrieval_context_sha256"]), 64)
        self.assertNotIn("verification_report", requests[0]["proof_state"])
        self.assertNotIn("stderr", json.dumps(requests[0]["machine_diagnostics"]))
        self.assertEqual(requests[0]["failure_types"], ["LEMMA_FALSIFIED"])
        self.assertFalse(result["verified_success"])

    def test_checkpoint_is_hash_bound_and_restart_marks_running_interrupted(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "search.sqlite3"
            store = VostSearchStore(path)
            store.register_workflow("w", protocol_ir_sha256="a" * 64, required_obligations=["O_proof"])
            checkpoint = store.record_checkpoint("w", {"workflow_id": "w", "candidate_id": "c"}, status="running")
            self.assertEqual(len(checkpoint["state_sha256"]), 64)
            restarted = VostSearchStore(path)
            loaded = restarted.checkpoint("w")
            self.assertEqual(loaded["status"], "interrupted")
            self.assertTrue(loaded["hash_valid"])
            connection = sqlite3.connect(path)
            try:
                connection.execute(
                    "UPDATE search_checkpoints SET state_json=? WHERE workflow_id='w'",
                    (json.dumps({"workflow_id": "tampered"}),),
                )
                connection.commit()
            finally:
                connection.close()
            self.assertFalse(restarted.checkpoint("w")["hash_valid"])

    def test_strict_acceptance_rejects_missing_trace_and_source_drift(self) -> None:
        report = failed_report("")
        report["return_code"] = 0
        report["results"][0]["stages"][2]["outcome"] = "passed"
        report["results"][0]["stages"][2]["details"]["obligations"][0]["observed"] = "verified"
        source_hash = source_sha256(BASE)
        status = {
            key: {"status": "closed"}
            for key in ("O_anchor", "O_sim", "O_cov", "O_live_theta", "O_pres_snd", "O_proof")
        }
        state = {
            "model_spthy": BASE,
            "model_calls": 0,
            "verification": report,
            "constraint_report": {"passed": True},
            "proof_state": {"obligation_status": status},
            "required_obligations": [{"id": key} for key in status],
            "attempt": {"artifacts": {"model_sha256": source_hash}},
            "artifact_bindings": {"model_sha256": source_hash},
            "certificate_evidence_chain_sha256": "b" * 64,
        }
        self.assertTrue(strict_acceptance_report(state)["passed"])
        no_trace = json.loads(json.dumps(state))
        no_trace["verification"]["results"][0]["stages"][1]["outcome"] = "failed"
        self.assertFalse(strict_acceptance_report(no_trace)["passed"])
        drift = dict(state)
        drift["model_spthy"] = BASE.replace("Out(~n)", "Out('changed')")
        self.assertFalse(strict_acceptance_report(drift)["passed"])


if __name__ == "__main__":
    unittest.main()
