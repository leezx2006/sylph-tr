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
    verify_model_call_directory,
    verify_model_call_record,
)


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
