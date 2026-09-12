from __future__ import annotations

import hashlib
import json
import unittest
from copy import deepcopy

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from sylph_tr.benchmark.paper_b_security_endpoint import make_semantic_fidelity_evidence

from sylph_tr.benchmark.workflow_projection import (
    project_generation_pipeline,
    workflow_acceptance,
    legacy_workflow_evidence_valid,
)
from sylph_tr.benchmark.call_evidence import (
    build_model_call_record,
    model_call_evidence_root,
)
from sylph_tr.obligations import GATE_ORDER, layered_constraint_summary


def canonical(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


class WorkflowProjectionTests(unittest.TestCase):
    def fixture(self):
        packet = {
            "natural_language": "Alice sends a nonce to Bob.",
            "security_goals": ["nonce remains secret"],
        }
        ir = {"messages": [{"sender": "Alice", "receiver": "Bob"}]}
        bound = {
            "source_packet": packet,
            "source_packet_sha256": canonical(packet),
            "interpretation": ir,
        }
        model = "theory Fixture\nbegin\nend\n"
        graph_hash = "d" * 64
        result = {
            "current_node": "audit",
            "route": "accept",
            "accepted": True,
            "confirmed_ir": ir,
            "bound_ir": bound,
            "model_spthy": model,
            "requirement_analysis": {"schema_version": "1.0"},
            "requirement_validation": {
                "passed": True,
                "requirement_analysis_sha256": "a" * 64,
            },
            "ir_validation": {"passed": True, "protocol_ir_sha256": canonical(ir)},
            "tamarin_plan": {"rules": []},
            "tamarin_plan_validation": {"passed": True, "tamarin_plan_sha256": "b" * 64},
            "retrieval": {
                "retriever": "fixture",
                "corpus_hash": "c" * 64,
                "graph_hash": "e" * 64,
                "hits": [],
            },
            "constraint_report": {"passed": True},
            "verification": {
                "return_code": 0,
                "results": [{"stages": [{"outcome": "passed", "details": {"obligations": [{"observed": "verified"}]}}]}],
            },
            "attempt_ids": ["1" * 24],
            "graph_hash": graph_hash,
            "attempt": {
                "attempt_id": "1" * 24,
                "graph_hash": graph_hash,
                "accepted": True,
                "missing_leaf_obligations": [],
                "certification": {"accepted": True},
                "artifacts": {
                    "source_sha256": hashlib.sha256(packet["natural_language"].encode()).hexdigest(),
                    "ir_sha256": canonical(bound),
                    "model_sha256": hashlib.sha256(model.encode()).hexdigest(),
                },
            },
        }
        candidate_hash = hashlib.sha256(model.encode()).hexdigest()
        result["constraint_gates"] = [
            {
                "schema_version": "sylph-tr.constraint-gate/1.0",
                "gate_id": gate_id,
                "passed": True,
                "constraints_checked": [gate_id],
                "violations": [],
                "evidence": [{"kind": "fixture"}],
                "candidate_hash": candidate_hash,
            }
            for gate_id in GATE_ORDER
        ]
        result["layered_constraint_report"] = layered_constraint_summary(
            result["constraint_gates"]
        )
        return packet, result

    def test_legacy_three_false_endpoints_cannot_be_strictly_accepted(self):
        packet, result = self.fixture()
        result.update(semantic_fidelity_passed=False, executability_proved=False,
                      security_goal_proved=False)
        result["verification"] = {"return_code": 1, "status": "tool_error"}
        self.assertFalse(workflow_acceptance(result, packet))

    def test_legacy_self_reported_true_endpoints_are_not_evidence(self):
        packet, result = self.fixture()
        result.update(semantic_fidelity_passed=True, executability_proved=True,
                      security_goal_proved=True)
        result["strict_acceptance"] = {"passed": True}
        self.assertFalse(workflow_acceptance(result, packet))

    def test_legacy_record_remains_readable_but_marked_unverified(self):
        packet, result = self.fixture()
        pipeline = project_generation_pipeline(workflow_id="f" * 24, state="succeeded",
                                               input_packet=packet, result=result)
        self.assertFalse(pipeline["accepted"])
        self.assertEqual(pipeline["acceptance_status"], "legacy_unverified")
        self.assertTrue(pipeline["needs_revalidation"])
        self.assertNotEqual(pipeline["verification_outcome"], "accepted")

    def test_projection_is_derived_and_certificate_bound(self):
        packet, result = self.fixture()
        self.assertFalse(workflow_acceptance(result, packet))
        pipeline = project_generation_pipeline(
            workflow_id="f" * 24,
            state="succeeded",
            input_packet=packet,
            result=result,
        )
        self.assertFalse(pipeline["accepted"])
        self.assertEqual(pipeline["state"], "rejected")
        self.assertEqual(pipeline["acceptance_status"], "legacy_unverified")
        self.assertEqual(len(pipeline["stages"]), 13)
        self.assertEqual(pipeline["truth_owners"]["acceptance"], "obligation-service")
        self.assertEqual(pipeline["artifacts"]["knowledge_graph_hash"], "e" * 64)
        self.assertFalse(pipeline["execution_events"])
        self.assertNotEqual(
            next(stage for stage in pipeline["stages"] if stage["id"] == "requirement_analysis")["status"],
            "completed",
        )

    def test_artifact_drift_rejects_stored_success(self):
        packet, result = self.fixture()
        result["model_spthy"] += "// drift"
        self.assertFalse(workflow_acceptance(result, packet))
        pipeline = project_generation_pipeline(
            workflow_id="f" * 24,
            state="succeeded",
            input_packet=packet,
            result=result,
        )
        self.assertFalse(pipeline["accepted"])
        self.assertEqual(pipeline["state"], "rejected")

    def test_extended_dsl_report_and_certificate_replay_drift_are_rejected(self):
        packet, result = self.fixture()
        result.update({
            "protocol_intent": {"schema_version": "1.0", "roles": ["Alice", "Bob"]},
            "protocol_dsl": {"schema_version": "1.0", "protocol_id": "Fixture"},
            "rule_ast": {"rules": []},
            "property_ast": {"lemmas": []},
            "rag_evidence": {"knowledge_graph_hash": "e" * 64, "protocol_semantic_graph_hash": "f" * 64},
        })
        result["compiler_report"] = {
            "dsl_sha256": canonical(result["protocol_dsl"]),
            "plan_sha256": canonical(result["tamarin_plan"]),
            "rule_ast_sha256": canonical(result["rule_ast"]),
            "property_ast_sha256": canonical(result["property_ast"]),
            "model_sha256": hashlib.sha256(result["model_spthy"].encode()).hexdigest(),
        }
        result["artifact_bindings"] = {
            "input_sha256": canonical(packet),
            "source_sha256": hashlib.sha256(packet["natural_language"].encode()).hexdigest(),
            "requirement_analysis_sha256": canonical(result["requirement_analysis"]),
            "protocol_intent_sha256": canonical(result["protocol_intent"]),
            "protocol_dsl_sha256": canonical(result["protocol_dsl"]),
            "tamarin_plan_sha256": canonical(result["tamarin_plan"]),
            "rule_ast_sha256": canonical(result["rule_ast"]),
            "property_ast_sha256": canonical(result["property_ast"]),
            "model_sha256": hashlib.sha256(result["model_spthy"].encode()).hexdigest(),
            "verification_report_sha256": canonical(result["verification"]),
            "rag_corpus_hash": "c" * 64,
            "knowledge_graph_hash": "e" * 64,
            "protocol_semantic_graph_hash": "f" * 64,
            "obligation_graph_hash": "d" * 64,
        }
        self.assertFalse(workflow_acceptance(result, packet))
        for field in ("protocol_dsl", "verification"):
            drifted = json.loads(json.dumps(result))
            drifted[field]["drift"] = True
            self.assertFalse(workflow_acceptance(drifted, packet), field)
        embedded = json.loads(json.dumps(result))
        embedded_hash = canonical(embedded["property_ast"])
        embedded["property_ast"]["property_ast_sha256"] = embedded_hash
        embedded["compiler_report"]["property_ast_sha256"] = embedded_hash
        embedded["artifact_bindings"]["property_ast_sha256"] = embedded_hash
        self.assertFalse(workflow_acceptance(embedded, packet))
        embedded["property_ast"]["lemmas"].append({"drift": True})
        self.assertFalse(workflow_acceptance(embedded, packet))
        replayed = json.loads(json.dumps(result))
        replayed["graph_hash"] = "0" * 64
        self.assertFalse(workflow_acceptance(replayed, packet))

        # Stage-one certificates additionally bind every provider-call artifact
        # through a call root and a certificate evidence chain.
        request = {
            "model": "deepseek-chat",
            "messages": [{"role": "user", "content": json.dumps({"input_packet": packet})}],
        }
        response = {"choices": [{"message": {"content": "{}"}}], "usage": {"total_tokens": 3}}
        call = build_model_call_record(
            model_call_id="2" * 24, workflow_id="f" * 24, round_index=1,
            langgraph_node="generate", purpose="fixture", model="deepseek-chat",
            provider_attempt=1, request_payload=request, context_payload=packet,
            retrieval_payload={}, response_payload=response,
            source_text=packet["natural_language"], provider_called=True,
            success=True, usage=response["usage"],
        )
        root = model_call_evidence_root([call])
        result.update({
            "workflow_id": "f" * 24,
            "round_index": 1,
            "model_call_evidence_schema_version": "2.0",
            "model_call_records": [call],
            "model_call_evidence_root_sha256": root,
        })
        result["artifact_bindings"]["model_call_evidence_root_sha256"] = root
        result["artifact_bindings_sha256"] = canonical(result["artifact_bindings"])
        result["certificate_evidence_chain"] = {
            "schema_version": "sylph-tr.certificate-evidence-chain/1.0",
            "workflow_id": "f" * 24,
            "round": 1,
            "attempt_id": "1" * 24,
            "graph_hash": "d" * 64,
            "artifact_bindings_sha256": result["artifact_bindings_sha256"],
            "model_call_evidence_root_sha256": root,
            "verification_report_sha256": canonical(result["verification"]),
        }
        result["certificate_evidence_chain_sha256"] = canonical(
            result["certificate_evidence_chain"]
        )
        self.assertFalse(workflow_acceptance(result, packet))
        for field in (
            "prompt_sha256", "context_sha256", "retrieval_sha256",
            "response_sha256", "source_sha256",
        ):
            drifted = json.loads(json.dumps(result))
            drifted["model_call_records"][0][field] = "0" * 64
            self.assertFalse(workflow_acceptance(drifted, packet), field)

    def test_tamarin_outcomes_remain_distinct(self):
        packet, result = self.fixture()
        cases = {
            "falsified": "falsified",
            "timeout": "timeout",
            "parse_error": "parse error",
            "unknown": "unknown",
        }
        for expected, observed in cases.items():
            with self.subTest(expected=expected):
                result["verification"] = {
                    "return_code": 2,
                    "results": [{"stages": [{"outcome": observed, "details": {"obligations": [{"observed": observed}]}}]}],
                }
                pipeline = project_generation_pipeline(
                    workflow_id="f" * 24,
                    state="rejected",
                    input_packet=packet,
                    result=result,
                )
                self.assertEqual(pipeline["verification_outcome"], expected)

        result["verification"] = {
            "return_code": 2,
            "results": [{"stages": [{
                "outcome": "unknown", "observed_status": "tool_error",
                "diagnostic": 'candidate.spthy (line 9, column 1): unexpected "e"',
                "details": {"obligations": []},
            }]}],
        }
        pipeline = project_generation_pipeline(
            workflow_id="f" * 24, state="rejected", input_packet=packet, result=result,
        )
        self.assertEqual(pipeline["verification_outcome"], "parse_error")


class CurrentWorkflowEvidenceTests(unittest.TestCase):
    """Real signature verification and parsing, using synthetic proof transcripts.

    No test in this class claims to execute Tamarin. A private test-only key
    models an independent reviewer; production receives only the public key.
    """

    def fixture(self):
        packet, result = WorkflowProjectionTests().fixture()
        result["property_ast"] = {"schema_version": "1.0", "properties": [
            {"lemma_name": "Executable", "kind": "reachability", "goal": None,
             "events": [{"action": "Target", "arguments": ["n"]}], "ordered": False},
            {"lemma_name": "Secrecy", "kind": "secrecy", "goal": "nonce remains secret",
             "secret_event": {"action": "Secret", "arguments": ["n"]}, "secret_variable": "n",
             "compromise_exceptions": []},
        ]}
        result["model_spthy"] = ('theory Fixture\nbegin\n'
            'rule Start: [ Fr(~n) ] --[ Target(~n), Secret(~n) ]-> []\n'
            'lemma Executable:\n  exists-trace\n  "Ex n #i1. Target(n) @ #i1"\n'
            'lemma Secrecy:\n  "All n #i. (Secret(n) @ #i) ==> (not (Ex #k. K(n) @ #k))"\nend\n')
        result["confirmed_ir"].update(
            action_facts=[{"name": name, "arity": 1, "parameters": ["n"]} for name in ("Target", "Secret")],
            goal_lemma_map=[{"goal": "nonce remains secret", "lemma": "Secrecy"}])
        result["protocol_intent"] = {"roles": ["Alice", "Bob"]}
        result["protocol_dsl"] = {"protocol_id": "Fixture"}
        result["rule_ast"] = {"rules": []}
        result["rag_evidence"] = {"knowledge_graph_hash": "e" * 64,
                                  "protocol_semantic_graph_hash": "f" * 64}
        result.update(acceptance_evidence_schema_version="sylph-tr.workflow-acceptance-evidence/1.0",
                      workflow_id="f" * 24, round_index=1, model_calls=0,
                      model_call_evidence_schema_version="2.0", model_call_records=[],
                      model_call_evidence_root_sha256=model_call_evidence_root([]),
                      semantic_fidelity_passed=True, executability_proved=True,
                      security_goal_proved=True)
        checks = {"real_tamarin_success": True, "certificate_source_bound": True}
        result["strict_acceptance"] = {
            "schema_version": "sylph-tr.strict-acceptance/1.0", "passed": True,
            "checks": checks, "report_sha256": canonical(checks),
        }
        model_hash = hashlib.sha256(result["model_spthy"].encode()).hexdigest()
        self.rebind_model_guards(result, model_hash)
        result["verification"] = {
            "schema_version": "sylph-tr.bound-proof-report/1.0",
            "model_sha256": model_hash, "return_code": 0,
            "proofs": [
                {"lemma": name, "trace_quantifier": quantifier, "status": "verified",
                 "return_code": 0, "stdout": f"{name} ({quantifier}): verified (3 steps)\n",
                 "stderr": "", "output_truncated": False, "model_sha256": model_hash}
                for name, quantifier in [("Executable", "exists-trace"), ("Secrecy", "all-traces")]
            ],
        }
        contract = {
            "schema_version": "sylph-tr.workflow-security-contract/1.0",
            "input_sha256": canonical(packet),
            "property_ast_sha256": canonical(result["property_ast"]),
            "required_lemmas": [
                {"lemma": "Executable", "trace_quantifier": "exists-trace", "kind": "executability"},
                {"lemma": "Secrecy", "trace_quantifier": "all-traces", "kind": "security_goal"},
            ],
            "required_fidelity_checks": ["role_binding", "threat_model_alignment"],
        }
        private = Ed25519PrivateKey.generate()
        key = private.private_bytes(serialization.Encoding.PEM,
                                    serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        trust = {"independent-test-reviewer": private.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)}
        self.rebind(result, packet, contract, key)
        return packet, result, contract, trust, key

    def rebind_model_guards(self, result, model_hash):
        result["attempt"]["artifacts"]["model_sha256"] = model_hash
        result["attempt"]["artifacts"]["ir_sha256"] = canonical(result["bound_ir"])
        for gate in result["constraint_gates"]:
            gate["candidate_hash"] = model_hash
        result["layered_constraint_report"] = layered_constraint_summary(result["constraint_gates"])

    def rebind(self, result, packet, contract, key):
        """Re-sign test review after mutation, to test checks beyond integrity."""
        property_ast = {k: v for k, v in result["property_ast"].items() if k != "property_ast_sha256"}
        model_hash = hashlib.sha256(result["model_spthy"].encode()).hexdigest()
        result["compiler_report"] = {
            "dsl_sha256": canonical(result["protocol_dsl"]), "plan_sha256": canonical(result["tamarin_plan"]),
            "rule_ast_sha256": canonical(result["rule_ast"]), "property_ast_sha256": canonical(property_ast),
            "model_sha256": model_hash,
        }
        result["artifact_bindings"] = {
            "input_sha256": canonical(packet), "source_sha256": hashlib.sha256(packet["natural_language"].encode()).hexdigest(),
            "requirement_analysis_sha256": canonical(result["requirement_analysis"]),
            "protocol_intent_sha256": canonical(result["protocol_intent"]),
            "protocol_dsl_sha256": canonical(result["protocol_dsl"]),
            "tamarin_plan_sha256": canonical(result["tamarin_plan"]), "rule_ast_sha256": canonical(result["rule_ast"]),
            "property_ast_sha256": canonical(property_ast), "model_sha256": model_hash,
            "verification_report_sha256": canonical(result["verification"]),
            "rag_corpus_hash": "c" * 64, "knowledge_graph_hash": "e" * 64,
            "protocol_semantic_graph_hash": "f" * 64, "obligation_graph_hash": "d" * 64,
            "model_call_evidence_root_sha256": result["model_call_evidence_root_sha256"],
        }
        result["artifact_bindings_sha256"] = canonical(result["artifact_bindings"])
        result["certificate_evidence_chain"] = {
            "schema_version": "sylph-tr.certificate-evidence-chain/1.0", "workflow_id": "f" * 24,
            "round": 1, "attempt_id": "1" * 24, "graph_hash": "d" * 64,
            "artifact_bindings_sha256": result["artifact_bindings_sha256"],
            "model_call_evidence_root_sha256": result["model_call_evidence_root_sha256"],
            "verification_report_sha256": canonical(result["verification"]),
        }
        result["certificate_evidence_chain_sha256"] = canonical(result["certificate_evidence_chain"])
        result["semantic_fidelity_report"] = {
            "schema_version": "sylph-tr.workflow-fidelity-review/1.0",
            "input_sha256": canonical(packet), "property_ast_sha256": canonical(property_ast),
            "model_sha256": model_hash, "verification_report_sha256": canonical(result["verification"]),
            "security_contract_sha256": canonical(contract),
            "review": "Synthetic independent reviewer fixture, not a real protocol certification.",
        }
        result["semantic_fidelity_evidence"] = make_semantic_fidelity_evidence(
            result["model_spthy"], {"security_contract_sha256": canonical(contract),
                                    "required_fidelity_checks": contract["required_fidelity_checks"]},
            checks={name: True for name in contract["required_fidelity_checks"]},
            evaluator="independent-test-reviewer", signing_private_key=key,
            evaluation_report_sha256=canonical(result["semantic_fidelity_report"]))

    def accepted(self, result, packet, contract, trust):
        # Retain adversarial coverage of the old authenticated evidence
        # profile as a diagnostic, not a second current acceptance authority.
        return legacy_workflow_evidence_valid(result, packet, frozen_security_contract=contract,
                                   trusted_fidelity_evaluators=trust)

    def test_valid_current_evidence_with_allowlisted_signature_is_accepted(self):
        packet, result, contract, trust, _ = self.fixture()
        self.assertTrue(self.accepted(result, packet, contract, trust))
        pipeline = project_generation_pipeline(workflow_id="f" * 24, state="succeeded",
            input_packet=packet, result=result, frozen_security_contract=contract,
            trusted_fidelity_evaluators=trust)
        self.assertFalse(pipeline["accepted"])
        self.assertEqual(pipeline["acceptance_status"], "needs_revalidation")

    def test_current_evidence_requires_out_of_band_trust_and_contract(self):
        packet, result, contract, trust, _ = self.fixture()
        result["trusted_fidelity_evaluators"] = trust
        result["frozen_security_contract"] = contract
        for frozen, allowlist in [(None, trust), (contract, None), (None, None)]:
            with self.subTest(contract=frozen is not None, trust=allowlist is not None):
                self.assertFalse(self.accepted(result, packet, frozen, allowlist))

    def test_missing_evidence_and_schema_downgrades_fail_closed(self):
        packet, result, contract, trust, _ = self.fixture()
        for field in ("strict_acceptance", "artifact_bindings", "acceptance_evidence_schema_version",
                      "model_call_evidence_schema_version", "semantic_fidelity_evidence", "semantic_fidelity_report"):
            with self.subTest(field=field):
                changed = deepcopy(result)
                changed.pop(field)
                self.assertFalse(self.accepted(changed, packet, contract, trust))
        for field in ("acceptance_evidence_schema_version", "model_call_evidence_schema_version"):
            changed = deepcopy(result)
            changed[field] = "999"
            self.assertFalse(self.accepted(changed, packet, contract, trust))
        for field in ("strict_acceptance", "verification", "semantic_fidelity_report"):
            changed = deepcopy(result)
            changed[field]["schema_version"] = "999"
            self.assertFalse(self.accepted(changed, packet, contract, trust))

    def test_all_required_proofs_must_be_present_exactly_once_even_if_review_resigned(self):
        packet, result, contract, trust, key = self.fixture()
        for rows in ([], result["verification"]["proofs"][:1],
                     result["verification"]["proofs"] + result["verification"]["proofs"][:1]):
            changed = deepcopy(result)
            changed["verification"]["proofs"] = rows
            self.rebind(changed, packet, contract, key)
            self.assertFalse(self.accepted(changed, packet, contract, trust))

    def test_verdicts_are_reparsed_not_inferred_from_success_flags(self):
        packet, result, contract, trust, key = self.fixture()
        mutations = [
            {"return_code": 1}, {"status": "tool_error"}, {"status": "timeout"},
            {"stdout": "Secrecy (all-traces): falsified (3 steps)"},
            {"stdout": "Secrecy (all-traces): verified_pending"},
            {"stdout": "Secrecy (all-traces): verified\nSecrecy (all-traces): verified"},
            {"stderr": "fatal error: broken"}, {"trace_quantifier": "exists-trace"},
            {"model_sha256": "0" * 64}, {"output_truncated": True}, {"lemma": "Other"},
        ]
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                changed = deepcopy(result)
                changed["verification"]["proofs"][1].update(mutation)
                self.rebind(changed, packet, contract, key)
                self.assertFalse(self.accepted(changed, packet, contract, trust))

    def test_report_failure_cannot_be_hidden_by_verified_proof_rows(self):
        packet, result, contract, trust, key = self.fixture()
        for fields in ({"return_code": 1}, {"status": "tool_error"}, {"status": "timeout"},
                       {"status": "unknown"}, {"status": "falsified"}):
            with self.subTest(fields=fields):
                changed = deepcopy(result)
                changed["verification"].update(fields)
                self.rebind(changed, packet, contract, key)
                self.assertFalse(self.accepted(changed, packet, contract, trust))

    def test_false_endpoint_cannot_be_rescued_by_valid_other_evidence(self):
        packet, result, contract, trust, _ = self.fixture()
        for field in ("semantic_fidelity_passed", "executability_proved", "security_goal_proved"):
            changed = deepcopy(result)
            changed[field] = False
            self.assertFalse(self.accepted(changed, packet, contract, trust))

    def test_malformed_contract_and_ast_fail_closed_without_crashing(self):
        packet, result, contract, trust, key = self.fixture()
        malformed = deepcopy(contract)
        malformed["required_lemmas"][0]["kind"] = []
        self.assertFalse(self.accepted(result, packet, malformed, trust))
        changed = deepcopy(result)
        changed["property_ast"]["properties"][0]["kind"] = []
        malformed = deepcopy(contract)
        malformed["property_ast_sha256"] = canonical(changed["property_ast"])
        self.rebind(changed, packet, malformed, key)
        self.assertFalse(self.accepted(changed, packet, malformed, trust))

    def test_valid_current_certificate_rejects_extended_artifact_drift(self):
        packet, result, contract, trust, _ = self.fixture()
        for field in ("protocol_dsl", "protocol_intent", "tamarin_plan", "rule_ast", "verification",
                      "compiler_report", "artifact_bindings", "certificate_evidence_chain"):
            with self.subTest(field=field):
                changed = deepcopy(result)
                if field == "compiler_report":
                    changed[field]["model_sha256"] = "0" * 64
                else:
                    changed[field]["drift"] = True
                self.assertFalse(self.accepted(changed, packet, contract, trust))
        changed = deepcopy(result)
        property_hash = canonical(changed["property_ast"])
        changed["property_ast"]["property_ast_sha256"] = property_hash
        self.assertTrue(self.accepted(changed, packet, contract, trust))
        changed["property_ast"]["property_ast_sha256"] = "0" * 64
        self.assertFalse(self.accepted(changed, packet, contract, trust))

    def test_current_model_call_chain_is_checked_when_calls_exist(self):
        packet, result, contract, trust, key = self.fixture()
        request = {"model": "gpt-5.6-sol", "messages": [{"role": "user", "content": "fixture request"}]}
        response = {"choices": [{"message": {"content": "{}"}}], "usage": {"total_tokens": 3}}
        call = build_model_call_record(
            model_call_id="2" * 24, workflow_id="f" * 24, round_index=1,
            langgraph_node="generate", purpose="synthetic test fixture", model="gpt-5.6-sol",
            provider_attempt=1, request_payload=request, context_payload=packet,
            retrieval_payload={}, response_payload=response,
            source_text=packet["natural_language"], provider_called=True,
            success=True, usage=response["usage"])
        result.update(model_calls=1, model_call_records=[call],
                      model_call_evidence_root_sha256=model_call_evidence_root([call]))
        self.rebind(result, packet, contract, key)
        self.assertTrue(self.accepted(result, packet, contract, trust))
        for field in ("prompt_sha256", "context_sha256", "retrieval_sha256", "response_sha256", "source_sha256"):
            with self.subTest(field=field):
                changed = deepcopy(result)
                changed["model_call_records"][0][field] = "0" * 64
                self.assertFalse(self.accepted(changed, packet, contract, trust))

    def test_candidate_task_and_fidelity_replays_fail_closed(self):
        packet, result, contract, trust, key = self.fixture()
        changed = deepcopy(result)
        changed["semantic_fidelity_evidence"]["signature"] = "AAAA"
        self.assertFalse(self.accepted(changed, packet, contract, trust))
        changed = deepcopy(result)
        changed["semantic_fidelity_report"]["review"] = "tampered"
        self.assertFalse(self.accepted(changed, packet, contract, trust))
        changed = deepcopy(result)
        changed["property_ast"]["properties"].pop()
        self.rebind(changed, packet, contract, key)
        self.assertFalse(self.accepted(changed, packet, contract, trust))
        changed_packet = {**packet, "security_goals": ["a different task"]}
        self.assertFalse(self.accepted(result, changed_packet, contract, trust))
        changed = deepcopy(result)
        changed["model_spthy"] += "// other candidate"
        self.rebind(changed, packet, contract, key)
        self.assertFalse(self.accepted(changed, packet, contract, trust))

    def test_self_hash_is_not_a_signature_or_frozen_target_authority(self):
        packet, result, contract, trust, _ = self.fixture()
        evidence = result["semantic_fidelity_evidence"]
        evidence["checks"]["threat_model_alignment"] = False
        evidence["evidence_sha256"] = canonical({k: v for k, v in evidence.items()
                                                if k not in {"signature", "evidence_sha256"}})
        self.assertFalse(self.accepted(result, packet, contract, trust))
        for targets in ([], contract["required_lemmas"][:1], contract["required_lemmas"][1:]):
            changed_contract = deepcopy(contract)
            changed_contract["required_lemmas"] = targets
            self.assertFalse(self.accepted(result, packet, changed_contract, trust))

    def test_proof_of_weakened_or_commented_formula_is_not_proof_of_frozen_ast(self):
        packet, result, contract, trust, key = self.fixture()
        statement = 'lemma Secrecy:\n  "All n #i. (Secret(n) @ #i) ==> (not (Ex #k. K(n) @ #k))"'
        for replacement in ('lemma Secrecy:\n  "All n #i. Secret(n) @ #i ==> #i = #i"',
                            '/* ' + statement + ' */', statement + '\n' + statement):
            with self.subTest(replacement=replacement):
                changed = deepcopy(result)
                changed["model_spthy"] = changed["model_spthy"].replace(statement, replacement)
                model_hash = hashlib.sha256(changed["model_spthy"].encode()).hexdigest()
                self.rebind_model_guards(changed, model_hash)
                changed["verification"]["model_sha256"] = model_hash
                for proof in changed["verification"]["proofs"]:
                    proof["model_sha256"] = model_hash
                self.rebind(changed, packet, contract, key)
                self.assertFalse(self.accepted(changed, packet, contract, trust))


if __name__ == "__main__":
    unittest.main()
