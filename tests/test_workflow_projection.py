from __future__ import annotations

import hashlib
import json
import unittest

from sylph_tr.benchmark.workflow_projection import (
    project_generation_pipeline,
    workflow_acceptance,
    workflow_paper_a_certification,
)
from sylph_tr.adequacy import (
    build_tamarin_frontend_attestation,
    requirement_contract,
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


NATIVE_MODEL = """theory Fixture
begin
rule Send:
  [ Fr(~n) ]
  --[ Sent(~n) ]->
  [ Out(~n) ]

lemma executable: exists-trace
  "Ex n #i. Sent(n) @ i"
end
"""


def native_contract(requirement: str) -> dict:
    contract = requirement_contract(
        contract_id="workflow-paper-a",
        protocol_id="fixture",
        requirement_text=requirement,
        obligations=[
            {
                "id": "sent_has_producer",
                "kind": "tamarin_action_producer_coverage",
                "actions": ["Sent"],
            }
        ],
        independence_level="dual_annotator_adjudicated",
        candidate_model_access=False,
    )
    provenance = {
        "independence_level": "dual_annotator_adjudicated",
        "candidate_model_access": False,
        "packet_sha256": "1" * 64,
        "annotator_submission_sha256": ["2" * 64, "3" * 64],
        "annotator_codes": ["ann-a", "ann-b"],
        "adjudicator_code": "adj-c",
        "agreement": {"jaccard": 1.0},
        "adjudication_rationale_sha256": "4" * 64,
        "oracle_evidence_sha256": "5" * 64,
    }
    provenance["provenance_sha256"] = canonical(provenance)
    contract["oracle_provenance"] = provenance
    return contract


def native_attestation(source: str) -> dict:
    parse = {
        "outcome": "pass",
        "return_code": 0,
        "timed_out": False,
        "command": ["tamarin-prover", "candidate.spthy", "--parse-only"],
        "transcript": {
            "uncompressed_sha256": "6" * 64,
            "gzip_sha256": "7" * 64,
        },
    }
    wellformed = {
        **parse,
        "command": [
            "tamarin-prover",
            "candidate.spthy",
            "--precompute-only",
            "--quit-on-warning",
        ],
    }
    return build_tamarin_frontend_attestation(
        source=source,
        tamarin_version="1.12.0-test",
        executable_sha256="8" * 64,
        parse_stage=parse,
        wellformed_stage=wellformed,
    )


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
        model = NATIVE_MODEL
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

    def test_projection_is_derived_and_certificate_bound(self):
        packet, result = self.fixture()
        self.assertTrue(workflow_acceptance(result, packet))
        pipeline = project_generation_pipeline(
            workflow_id="f" * 24,
            state="succeeded",
            input_packet=packet,
            result=result,
        )
        self.assertTrue(pipeline["accepted"])
        self.assertEqual(pipeline["state"], "succeeded")
        self.assertEqual(pipeline["verification_outcome"], "accepted")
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

    def test_paper_a_is_recomputed_over_paper_b_native_output(self):
        packet, result = self.fixture()
        requirement = "Every Sent event has a real rule producer."
        contract = native_contract(requirement)
        packet["natural_language"] = requirement
        packet["semantic_adequacy_contract"] = contract
        result["bound_ir"]["source_packet"] = packet
        result["bound_ir"]["source_packet_sha256"] = canonical(packet)
        result["attempt"]["artifacts"]["source_sha256"] = hashlib.sha256(
            packet["natural_language"].encode()
        ).hexdigest()
        result["attempt"]["artifacts"]["ir_sha256"] = canonical(
            result["bound_ir"]
        )
        result["verification"]["model_sha256"] = hashlib.sha256(
            result["model_spthy"].encode()
        ).hexdigest()
        result["verification"]["tamarin_frontend_attestation"] = (
            native_attestation(result["model_spthy"])
        )

        certificate = workflow_paper_a_certification(result, packet)
        self.assertIsNotNone(certificate)
        self.assertTrue(certificate["accepted"])
        result["paper_a_certification"] = certificate
        self.assertTrue(workflow_acceptance(result, packet))

        result["model_spthy"] = result["model_spthy"].replace(
            "--[ Sent(~n) ]->", "--[ Other(~n) ]->"
        )
        result["verification"]["model_sha256"] = hashlib.sha256(
            result["model_spthy"].encode()
        ).hexdigest()
        result["verification"]["tamarin_frontend_attestation"] = (
            native_attestation(result["model_spthy"])
        )
        self.assertFalse(
            workflow_paper_a_certification(result, packet)["accepted"]
        )
        self.assertFalse(workflow_acceptance(result, packet))

    def test_paper_a_contract_replay_and_report_drift_are_rejected(self):
        packet, result = self.fixture()
        requirement = "Every Sent event has a real rule producer."
        contract = native_contract(requirement)
        packet["semantic_adequacy_contract"] = contract
        result["verification"]["model_sha256"] = hashlib.sha256(
            result["model_spthy"].encode()
        ).hexdigest()
        result["verification"]["tamarin_frontend_attestation"] = (
            native_attestation(result["model_spthy"])
        )
        report = workflow_paper_a_certification(result, packet)
        self.assertFalse(report["accepted"])
        self.assertEqual(report["decision"], "provenance_error")
        self.assertFalse(workflow_acceptance(result, packet))

        packet["natural_language"] = requirement
        result["bound_ir"]["source_packet"] = packet
        result["bound_ir"]["source_packet_sha256"] = canonical(packet)
        result["attempt"]["artifacts"]["source_sha256"] = hashlib.sha256(
            packet["natural_language"].encode()
        ).hexdigest()
        result["attempt"]["artifacts"]["ir_sha256"] = canonical(
            result["bound_ir"]
        )
        result["paper_a_certification"] = {
            "certification_sha256": "0" * 64
        }
        self.assertFalse(workflow_acceptance(result, packet))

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
        self.assertTrue(workflow_acceptance(result, packet))
        for field in ("protocol_dsl", "verification"):
            drifted = json.loads(json.dumps(result))
            drifted[field]["drift"] = True
            self.assertFalse(workflow_acceptance(drifted, packet), field)
        embedded = json.loads(json.dumps(result))
        embedded_hash = canonical(embedded["property_ast"])
        embedded["property_ast"]["property_ast_sha256"] = embedded_hash
        embedded["compiler_report"]["property_ast_sha256"] = embedded_hash
        embedded["artifact_bindings"]["property_ast_sha256"] = embedded_hash
        self.assertTrue(workflow_acceptance(embedded, packet))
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
        self.assertTrue(workflow_acceptance(result, packet))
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


if __name__ == "__main__":
    unittest.main()
