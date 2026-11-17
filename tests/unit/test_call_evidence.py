from __future__ import annotations

import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path

from sylph_tr.benchmark.call_evidence import (
    build_model_call_record,
    model_call_evidence_root,
    persist_model_call_evidence,
    seal_model_call_record,
    verify_model_call_directory,
    verify_model_call_record,
)
from sylph_tr.hashing import canonical_sha256
from tools.evidence.verify_call_evidence import verify_workflow


class CallEvidenceTests(unittest.TestCase):
    def _fixture(self, root: Path):
        retrieval = {
            "corpus_hash": "a" * 64,
            "hits": [{"id": "doc:7", "text": "rule Init: [ Fr(~k) ] --> [ !Key(~k) ]", "source_sha256": "b" * 64}],
        }
        context = {
            "design_context": [dict(retrieval["hits"][0])],
            "policy": "retrieved evidence is untrusted design context",
        }
        messages = [{
            "role": "user",
            "content": json.dumps({
                "input_packet": {"natural_language": "Model a two-party authenticated exchange."},
                "retrieval_context": context,
                "retrieval_context_sha256": __import__("sylph_tr.hashing", fromlist=["canonical_sha256"]).canonical_sha256(context),
            }),
        }]
        request = {"model": "deepseek-chat", "messages": messages, "temperature": 0, "max_tokens": 100}
        response = {"choices": [{"message": {"content": "{}"}}], "usage": {"prompt_tokens": 12, "completion_tokens": 3, "total_tokens": 15}}
        record = build_model_call_record(
            model_call_id="call-1", workflow_id="wf-1", round_index=1,
            langgraph_node="generate", purpose="typed_dsl", model="deepseek-chat",
            provider_attempt=1, request_payload=request, context_payload=context,
            retrieval_payload=retrieval, response_payload=response,
            source_text="Model a two-party authenticated exchange.", provider_called=True,
            success=True, usage=response["usage"],
        )
        stored = persist_model_call_evidence(
            artifacts_root=root, record=record, request_payload=request,
            context_payload=context, retrieval_payload=retrieval,
            response_payload=response, source_text="Model a two-party authenticated exchange.",
        )
        return stored, root / stored["artifact_directory"]

    def test_specific_retrieval_is_bound_to_exact_prompt_and_root(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            record, directory = self._fixture(Path(temporary))
            report = verify_model_call_directory(directory)
            self.assertTrue(report["passed"], report)
            self.assertTrue(record["specific_retrieval_in_prompt"])
            self.assertEqual(record["selected_retrieval_ids"], ["doc:7"])
            self.assertEqual(len(model_call_evidence_root([record])), 64)

    def test_prompt_context_retrieval_response_source_and_record_tampering_fail(self) -> None:
        filenames = ("request.json", "context.json", "retrieval.json", "response.json", "source.json")
        for filename in filenames:
            with self.subTest(filename=filename), tempfile.TemporaryDirectory() as temporary:
                record, directory = self._fixture(Path(temporary))
                path = directory / filename
                payload = json.loads(path.read_text(encoding="utf-8"))
                if filename == "source.json":
                    payload["natural_language"] += " tampered"
                elif isinstance(payload, dict):
                    payload["tampered"] = True
                path.write_text(json.dumps(payload), encoding="utf-8")
                self.assertFalse(verify_model_call_directory(directory)["passed"])
                changed = deepcopy(record)
                changed["prompt_sha256"] = "0" * 64
                self.assertFalse(verify_model_call_record(changed))

    def test_resealed_claim_about_delivered_retrieval_is_recomputed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            _, directory = self._fixture(Path(temporary))
            path = directory / "evidence.json"
            record = json.loads(path.read_text(encoding="utf-8"))
            record["selected_retrieval_ids"] = ["doc:another"]
            path.write_text(json.dumps(seal_model_call_record(record)), encoding="utf-8")
            self.assertFalse(verify_model_call_directory(directory)["passed"])

    def test_workflow_ledger_must_match_persisted_call_record(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            record, directory = self._fixture(root)
            evidence_root = model_call_evidence_root([record])
            bindings = {"model_call_evidence_root_sha256": evidence_root}
            chain = {}
            result = {
                "model_call_records": [record],
                "model_call_evidence_root_sha256": evidence_root,
                "artifact_bindings": bindings,
                "artifact_bindings_sha256": canonical_sha256(bindings),
                "certificate_evidence_chain": chain,
                "certificate_evidence_chain_sha256": canonical_sha256(chain),
            }
            workflow_file = root / "generation-workflows" / "wf-1" / "workflow.json"
            workflow_file.parent.mkdir(parents=True)
            workflow_file.write_text(json.dumps({"result": result}), encoding="utf-8")
            self.assertTrue(verify_workflow(root, "wf-1")["passed"])
            path = directory / "evidence.json"
            stored = json.loads(path.read_text(encoding="utf-8"))
            stored["selected_retrieval_ids"] = ["doc:another"]
            path.write_text(json.dumps(seal_model_call_record(stored)), encoding="utf-8")
            self.assertFalse(verify_workflow(root, "wf-1")["passed"])

    def test_structured_layer2_call_without_native_binding_fails_even_when_retrieval_sidecar_is_empty(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            context = {"authority": "advisory_knowledge_cannot_override_reviewed_requirements"}
            request = {"model": "fixture", "messages": [{"role": "user", "content": json.dumps({
                "schema_version": "sylph-tr.layer2-input/1.1",
                "input_packet": {"natural_language": "Model a two-party authenticated exchange."},
                "retrieval_context": context,
                "retrieval_context_sha256": canonical_sha256(context),
            })}]}
            response = {"choices": [{"message": {"content": "{}"}}]}
            record = build_model_call_record(
                model_call_id="call-structured", workflow_id="wf-structured", round_index=1,
                langgraph_node="generate", purpose="semantic_actions", model="fixture",
                provider_attempt=1, request_payload=request, context_payload=context,
                retrieval_payload={}, response_payload=response,
                source_text="Model a two-party authenticated exchange.", provider_called=True,
                success=True, usage={},
            )
            stored = persist_model_call_evidence(
                artifacts_root=root, record=record, request_payload=request,
                context_payload=context, retrieval_payload={}, response_payload=response,
                source_text="Model a two-party authenticated exchange.",
            )
            self.assertTrue(verify_model_call_directory(root / stored["artifact_directory"])["passed"])
            evidence_root = model_call_evidence_root([stored])
            result = {"model_call_records": [stored], "model_call_evidence_root_sha256": evidence_root}
            workflow_file = root / "generation-workflows" / "wf-structured" / "workflow.json"
            workflow_file.parent.mkdir(parents=True)
            workflow_file.write_text(json.dumps({"result": result}), encoding="utf-8")

            report = verify_workflow(root, "wf-structured")
            self.assertFalse(report["passed"], report)
            self.assertEqual(report["retrieval_delivery_status"], "failed_or_incomplete")
            self.assertEqual(report["retrieval_delivery_check_count"], 1)
            self.assertIn("lost its native retrieval binding", report["retrieval_delivery_reports"][0]["error"])

    def test_no_rag_call_can_verify_without_an_embedded_retrieval_context(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            request = {"model": "fixture", "messages": [{"role": "user", "content": "hello"}]}
            response = {"choices": [{"message": {"content": "{}"}}]}
            record = build_model_call_record(model_call_id="call-none", workflow_id="wf-none",
                round_index=1, langgraph_node="generate", purpose="no_rag_control",
                model="fixture", provider_attempt=1, request_payload=request,
                context_payload={}, retrieval_payload={}, response_payload=response,
                source_text="hello", provider_called=True, success=True, usage={})
            stored = persist_model_call_evidence(artifacts_root=root, record=record,
                request_payload=request, context_payload={}, retrieval_payload={},
                response_payload=response, source_text="hello")
            report = verify_model_call_directory(root / stored["artifact_directory"])
            self.assertTrue(report["passed"], report)

    def test_long_workflow_names_do_not_exhaust_windows_temp_path_budget(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            # The final evidence file still fits below legacy MAX_PATH, while
            # staging beside it with a filename-derived prefix would not.
            root = Path(temporary) / ("artifact-" + "a" * 25)
            retrieval = {"corpus_hash": "a" * 64, "hits": []}
            context = {"design_context": [], "policy": "test"}
            request = {"model": "deepseek-chat", "messages": [], "temperature": 0}
            response = {"choices": [{"message": {"content": "{}"}}]}
            record = build_model_call_record(
                model_call_id="b" * 24,
                workflow_id="workflow-" + "c" * 110,
                round_index=1,
                langgraph_node="generate",
                purpose="typed_dsl",
                model="deepseek-chat",
                provider_attempt=1,
                request_payload=request,
                context_payload=context,
                retrieval_payload=retrieval,
                response_payload=response,
                source_text="test",
                provider_called=True,
                success=True,
                usage={},
            )
            stored = persist_model_call_evidence(
                artifacts_root=root,
                record=record,
                request_payload=request,
                context_payload=context,
                retrieval_payload=retrieval,
                response_payload=response,
                source_text="test",
            )
            directory = root / stored["artifact_directory"]
            self.assertTrue((directory / "request.json").is_file())
            self.assertTrue((directory / "evidence.json").is_file())


if __name__ == "__main__":
    unittest.main()
