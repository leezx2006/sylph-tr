from __future__ import annotations

import base64
from contextlib import contextmanager
import io
import json
import sys
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import Request, urlopen
from unittest.mock import patch

from sylph_tr.benchmark.server import (
    BenchmarkJob,
    BenchmarkApiRuntime,
    BenchmarkApiServer,
    DeepSeekIntegrationError,
    GenerationWorkflowJob,
    RagNotReadyError,
    _rag_blocker,
    generation_workflow_beam_width,
    generation_workflow_retrieval_mode,
    generation_semantic_adequacy_mode,
    _model_visible_input_packet,
    verifier_cache_fingerprint,
)
from sylph_tr.benchmark.task_runtime import (
    BoundedTaskExecutor,
    TaskQueueFullError,
)
from sylph_tr.benchmark.doctor import deployment_doctor
from sylph_tr.benchmark.security import validate_bind_security
from sylph_tr.benchmark.release import ReleaseIdentity
from sylph_tr.generation import (
    SearchBudget,
    VerifierGuidedTestTimeSearch,
    compile_protocol_dsl,
    dry_run_protocol_dsl_patch,
    source_sha256,
    verification_error_signature,
)
from sylph_tr.hashing import canonical_sha256
from sylph_tr.adequacy import (
    apply_semantic_mutation,
    semantic_drift_pilot_cases,
    validate_tamarin_frontend_attestation,
)
from sylph_tr.rag.graphrag import DeterministicGraphRag
from tests.test_test_time_search import BASE as SEARCH_BASE, IR as SEARCH_IR, PLAN as SEARCH_PLAN, passed as search_gate, report as search_report, rule_patch
from tests.test_protocol_dsl import challenge_response


ROOT = Path(__file__).resolve().parents[1]
FAKE_TAMARIN = ROOT / "tests" / "fake_tamarin.py"
SMOKE_CASE = ROOT / "benchmarks" / "sylph_tr_legacy" / "cases" / "smoke_executable"


class BenchmarkApiTests(unittest.TestCase):
    class DeterministicRag:
        corpus_hash = "f" * 64
        graph = DeterministicGraphRag

        def close(self):
            return None

        def stats(self):
            return {
                "schema_version": "3.0",
                "retriever": "hybrid-tamarin-rag-v1",
                "hybrid": True,
                "corpus_hash": self.corpus_hash,
                "property_template_count": 10,
                "model_count": 1665,
                "chunk_count": 25263,
                "source_count": 1665,
                "source_tiers": {"fixture": 1},
                "channels": {
                    "property_template_bm25": {},
                    "semantic_vector": {"documents": 1675},
                    "neural_vector": {"documents": 26938, "model": "fixture", "dimensions": 384},
                    "structural_chunk_bm25": {},
                    "model_catalog_bm25": {},
                    "obligation_bm25": {},
                },
            }

        def retrieve(self, **kwargs):
            return {
                "schema_version": "3.0",
                "retriever": "hybrid-tamarin-rag-v1",
                "corpus_hash": self.corpus_hash,
                "query_sha256": "e" * 64,
                "obligation_ids": list(kwargs.get("obligation_ids", ["O_proof"])),
                "category_filter": sorted(kwargs.get("categories", [])),
                "hits": [
                    {
                        "chunk_id": "fixture:property",
                        "context_type": "property_template",
                        "text": "verified property fixture",
                        "fusion": {"channels": {"fixture": {"rank": 1}}},
                    },
                    {
                        "chunk_id": "fixture:code",
                        "context_type": "code_example",
                        "text": "typed rule fixture",
                        "fusion": {"channels": {"fixture": {"rank": 1}}},
                    },
                ],
            }

    @classmethod
    def setUpClass(cls) -> None:
        cls.temp_dir = tempfile.TemporaryDirectory()
        temp_root = Path(cls.temp_dir.name)
        cls.artifacts_root = temp_root / "artifacts"
        if sys.platform == "win32":
            cls.tamarin = temp_root / "tamarin-prover.cmd"
            cls.tamarin.write_text(
                f'@echo off\r\n"{sys.executable}" "{FAKE_TAMARIN}" %*\r\n',
                encoding="utf-8",
            )
        else:
            cls.tamarin = temp_root / "tamarin-prover"
            cls.tamarin.write_text(
                f"#!/bin/sh\nexec {sys.executable!r} {str(FAKE_TAMARIN)!r} \"$@\"\n",
                encoding="utf-8",
            )
            cls.tamarin.chmod(0o755)

        runtime = BenchmarkApiRuntime(
            repository_root=ROOT,
            cases_path=SMOKE_CASE,
            artifacts_root=cls.artifacts_root,
            tamarin=str(cls.tamarin),
            obligation_checker_token="test-checker-token",
            deepseek_api_key="test-deepseek-key",
            deepseek_model="deepseek-test-model",
            allowed_origins=frozenset({"https://console.example"}),
        )
        runtime._rag = cls.DeterministicRag()
        cls.server = BenchmarkApiServer(("127.0.0.1", 0), runtime)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base_url = f"http://127.0.0.1:{cls.server.server_port}"

    @classmethod
    def tearDownClass(cls) -> None:
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)
        cls.temp_dir.cleanup()

    def request(
        self,
        path: str,
        *,
        method: str = "GET",
        payload: dict | None = None,
        origin: str = "https://console.example",
        client_header: bool = False,
        checker_token: str | None = None,
        console_token: str | None = None,
    ) -> tuple[int, dict, object]:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {"Origin": origin}
        if payload is not None:
            headers["Content-Type"] = "application/json"
        if client_header:
            headers["X-Sylph-TR-Client"] = "benchmark-console"
        if checker_token is not None:
            headers["X-Sylph-TR-Checker-Token"] = checker_token
        if console_token is not None:
            headers["Authorization"] = f"Bearer {console_token}"
        request = Request(
            f"{self.base_url}{path}",
            data=data,
            headers=headers,
            method=method,
        )
        try:
            response = urlopen(request, timeout=10)
        except HTTPError as exc:
            response = exc
        return response.status, json.loads(response.read()), response.headers

    @contextmanager
    def secured_server(self, **security_options):
        with tempfile.TemporaryDirectory() as temp:
            runtime = BenchmarkApiRuntime(
                repository_root=ROOT,
                cases_path=SMOKE_CASE,
                artifacts_root=Path(temp) / "artifacts",
                tamarin=str(self.tamarin),
                obligation_checker_token="secured-checker-token",
                deepseek_api_key="secured-deepseek-key",
                deepseek_model="deepseek-test-model",
                allowed_origins=frozenset({"https://console.example"}),
                **security_options,
            )
            runtime._rag = self.DeterministicRag()
            server = BenchmarkApiServer(("127.0.0.1", 0), runtime)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                yield f"http://127.0.0.1:{server.server_port}", runtime
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=5)

    @staticmethod
    def raw_request(
        base_url: str,
        path: str,
        *,
        method: str = "GET",
        payload: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict, object]:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        request_headers = {"Origin": "https://console.example", **(headers or {})}
        if payload is not None:
            request_headers["Content-Type"] = "application/json"
        request = Request(
            f"{base_url}{path}", data=data, headers=request_headers, method=method
        )
        try:
            response = urlopen(request, timeout=10)
        except HTTPError as exc:
            response = exc
        return response.status, json.loads(response.read()), response.headers

    def test_health_checks_full_backend_chain(self) -> None:
        status, payload, headers = self.request("/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(payload["status"], "ok")
        self.assertTrue(payload["checks"]["api"]["ok"])
        self.assertTrue(payload["checks"]["sylph_tr"]["ok"])
        self.assertTrue(payload["checks"]["tamarin"]["ok"])
        self.assertTrue(payload["checks"]["corpus"]["ok"])
        self.assertTrue(payload["checks"]["rag"]["ok"])
        self.assertEqual(payload["checks"]["rag"]["property_templates"], 10)
        self.assertEqual(payload["checks"]["rag"]["models"], 1665)
        self.assertEqual(payload["checks"]["rag"]["chunks"], 25263)
        self.assertEqual(payload["checks"]["rag"]["vectors"], 26938)
        self.assertTrue(payload["capabilities"]["generic_check"])
        self.assertEqual(payload["capabilities"]["derivcheck_timeout_seconds"], 30)
        self.assertTrue(payload["capabilities"]["obligation_hypergraph"])
        self.assertTrue(payload["capabilities"]["trusted_evidence_endpoint"])
        self.assertTrue(payload["capabilities"]["natural_language_generation"])
        self.assertTrue(payload["capabilities"]["deepseek_generation"])
        self.assertTrue(payload["capabilities"]["canonical_typed_dsl_generation"])
        self.assertEqual(
            payload["capabilities"]["generation_workflow_endpoint"],
            "/api/generation-workflows",
        )
        self.assertTrue(payload["capabilities"]["persistent_and_or_dag"])
        self.assertTrue(payload["capabilities"]["targeted_then_full_verification"])
        self.assertTrue(payload["capabilities"]["typed_ast_patches_v3"])
        self.assertTrue(payload["capabilities"]["repair_trajectory_retrieval_v4"])
        self.assertEqual(
            payload["capabilities"]["verifier_guided_beam_search"],
            payload["capabilities"]["status_matrix"]["verifier_guided_test_time_search"]["functionally_verified"],
        )
        self.assertEqual(payload["generation_provider"]["active"], "deepseek")
        self.assertTrue(payload["capabilities"]["typed_hash_bound_patches"])
        self.assertTrue(payload["capabilities"]["langgraph_runtime"])
        self.assertTrue(payload["capabilities"]["obligation_guided_generation"])
        self.assertTrue(payload["capabilities"]["generation_constraint_gate"])
        self.assertTrue(payload["capabilities"]["obligation_aware_rag"])
        self.assertTrue(payload["capabilities"]["hybrid_rag"])
        self.assertTrue(payload["capabilities"]["rag_neural_vector_store"])
        self.assertEqual(payload["capabilities"]["rag_neural_vector_documents"], 26938)
        self.assertEqual(payload["capabilities"]["rag_retriever"], "hybrid-tamarin-rag-v1")
        self.assertEqual(len(payload["capabilities"]["rag_corpus_hash"]), 64)
        self.assertEqual(payload["capabilities"]["generation_workflow_endpoint"], "/api/generation-workflows")
        self.assertEqual(payload["capabilities"]["rag_retrieve_endpoint"], "/api/rag/retrieve")
        self.assertEqual(payload["capabilities"]["deepseek_model"], "deepseek-test-model")
        self.assertEqual(headers["Access-Control-Allow-Origin"], "https://console.example")

    def test_bearer_auth_protects_reads_and_computation(self) -> None:
        token = "console-secret-for-test"
        with self.secured_server(console_token=token) as (base_url, _runtime):
            status, health, _ = self.raw_request(base_url, "/api/health")
            self.assertEqual(status, 200)
            self.assertEqual(health["security_mode"], "bearer_token")
            self.assertTrue(health["security"]["authentication_required"])

            status, blocked, headers = self.raw_request(base_url, "/api/history")
            self.assertEqual(status, 401)
            self.assertEqual(blocked["error"], "authentication_required")
            self.assertEqual(headers["WWW-Authenticate"], 'Bearer realm="sylph-tr"')

            status, blocked, _ = self.raw_request(
                base_url,
                "/api/rag/retrieve",
                method="POST",
                payload={"query": "exists trace", "obligation_ids": ["O_proof"]},
                headers={"X-Sylph-TR-Client": "benchmark-console"},
            )
            self.assertEqual(status, 401)
            self.assertEqual(blocked["error"], "authentication_required")

            status, blocked, _ = self.raw_request(
                base_url,
                "/api/history",
                headers={"Authorization": "Bearer wrong-token"},
            )
            self.assertEqual(status, 401)
            self.assertEqual(blocked["error"], "authentication_required")

            authorization = {"Authorization": f"Bearer {token}"}
            status, history, _ = self.raw_request(
                base_url, "/api/history", headers=authorization
            )
            self.assertEqual(status, 200)
            self.assertEqual(history["source"], "persisted_backend_runtime")

            status, retrieved, _ = self.raw_request(
                base_url,
                "/api/rag/retrieve",
                method="POST",
                payload={"query": "exists trace", "obligation_ids": ["O_proof"]},
                headers={
                    **authorization,
                    "X-Sylph-TR-Client": "benchmark-console",
                },
            )
            self.assertEqual(status, 200)
            self.assertTrue(retrieved["hits"])

    def test_rate_limit_returns_retry_after(self) -> None:
        token = "rate-limit-secret"
        with self.secured_server(
            console_token=token,
            rate_limit_per_minute=2,
            heavy_rate_limit_per_minute=2,
        ) as (base_url, _runtime):
            headers = {"Authorization": f"Bearer {token}"}
            for _ in range(2):
                status, _payload, _ = self.raw_request(
                    base_url, "/api/generation-contract", headers=headers
                )
                self.assertEqual(status, 200)
            status, payload, response_headers = self.raw_request(
                base_url, "/api/generation-contract", headers=headers
            )
            self.assertEqual(status, 429)
            self.assertEqual(payload["error"], "rate_limit_exceeded")
            self.assertGreaterEqual(int(response_headers["Retry-After"]), 1)

    def test_non_loopback_bind_requires_console_token(self) -> None:
        with self.assertRaisesRegex(ValueError, "SYLPH_TR_CONSOLE_TOKEN"):
            validate_bind_security("0.0.0.0", None)
        validate_bind_security("127.0.0.1", None)
        validate_bind_security("0.0.0.0", "configured-secret")

    def test_capability_smoke_api_is_explicitly_free_and_persistable(self) -> None:
        evidence = {
            "schema_version": "1.1",
            "smoke_id": "a" * 24,
            "state": "succeeded",
            "created_at": "2026-08-15T00:00:00Z",
            "updated_at": "2026-08-15T00:00:01Z",
            "scope": "production_engine_counterfactual_without_model_call",
            "model_calls": 0,
            "paid_provider_called": False,
        }
        with patch.object(self.server.runtime, "run_capability_smoke", return_value=evidence):
            status, payload, headers = self.request(
                "/api/capability-smokes", method="POST", payload={}, client_header=True
            )
        self.assertEqual(status, 200)
        self.assertEqual(payload["model_calls"], 0)
        self.assertFalse(payload["paid_provider_called"])
        self.assertEqual(headers["Location"], "/api/capability-smokes/" + "a" * 24)

    def test_canonical_workflow_generator_uses_typed_dsl_not_model_rule_ast(self) -> None:
        runtime = self.server.runtime
        captured: list[dict] = []
        intent = {
            "schema_version": "1.0",
            "protocol_family": "challenge_response",
            "roles": ["Alice", "Bob"],
            "message_topology": [],
            "primitives": [],
            "threat_model": ["dolev_yao"],
            "security_goals": [],
            "ambiguities": [],
        }

        def fake_call(**kwargs):
            captured.extend(kwargs["messages"])
            return {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "protocol_intent": intent,
                                    "protocol_dsl": challenge_response(),
                                }
                            )
                        },
                        "finish_reason": "stop",
                    }
                ],
                "usage": {"prompt_tokens": 100, "completion_tokens": 200},
            }

        with patch.object(runtime, "_call_deepseek_chat", side_effect=fake_call):
            result = runtime._workflow_generator(
                {
                    "input_packet": {"security_goals": []},
                    "requirement_analysis": {},
                    "retrieval_context": runtime._rag.retrieve(
                        query="challenge response",
                        obligation_ids=["O_sim"],
                    ),
                    "feedback": [],
                },
                model="deepseek-test-model",
                extra_instruction="",
            )
        self.assertEqual(result["generation_pipeline"]["mode"], "typed_protocol_dsl")
        self.assertFalse(result["compiler_report"]["llm_codegen"])
        self.assertIn("theory SylphTR_MutualChallenge", result["model_spthy"])
        self.assertEqual(result["model_spthy"], result["candidates"][0]["model_spthy"])
        self.assertTrue(result["rag_evidence"]["context_injected"])
        self.assertIn("Never emit Tamarin source", captured[0]["content"])
        generation_event = result["generation_attempt_events"][0]
        self.assertTrue(generation_event["parser_accepted"])
        self.assertTrue(generation_event["candidate_compiled"])
        self.assertEqual(
            generation_event["category"], "initial_candidate_generation"
        )

    def test_typed_dsl_generator_applies_unique_static_cegis_before_retry(self) -> None:
        runtime = self.server.runtime
        dsl = challenge_response()
        dsl["security_properties"][0]["events"] = dsl["security_properties"][0]["events"][:-1]
        intent = {
            "schema_version": "1.0", "protocol_family": "challenge_response",
            "roles": ["Alice", "Bob"], "message_topology": [], "primitives": [],
            "threat_model": ["dolev_yao"], "security_goals": [], "ambiguities": [],
        }

        def fake_call(**_kwargs):
            return {
                "choices": [{"message": {"content": json.dumps({
                    "protocol_intent": intent, "protocol_dsl": dsl,
                })}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30},
            }

        with patch.object(runtime, "_call_deepseek_chat", side_effect=fake_call):
            result = runtime._workflow_generator(
                {
                    "input_packet": {"security_goals": []},
                    "requirement_analysis": {},
                    "retrieval_context": runtime._rag.retrieve(
                        query="challenge response", obligation_ids=["O_live_theta"],
                    ),
                    "feedback": [],
                },
                model="deepseek-test-model",
                extra_instruction="",
            )

        self.assertTrue(result["dsl_validation"]["passed"])
        self.assertEqual(result["model_calls"], 2)
        self.assertGreaterEqual(result["model_calls"], len(result["candidates"]))
        self.assertEqual(len(result["cegis"]["history"]), 1)
        self.assertEqual(
            result["cegis"]["history"][0]["option_id"].split(":")[0],
            "honest_trace.coverage_v1",
        )
        self.assertFalse(result["cegis"]["history"][0]["model_called"])

    def test_verifier_guided_generation_reserves_budget_for_repair(self) -> None:
        runtime = self.server.runtime
        workflow_id = "c" * 24
        captured_messages: list[dict] = []
        intent = {
            "schema_version": "1.0", "protocol_family": "challenge_response",
            "roles": ["Alice", "Bob"], "message_topology": [], "primitives": [],
            "threat_model": ["dolev_yao"], "security_goals": [], "ambiguities": [],
        }

        def fake_call(**kwargs):
            captured_messages.extend(kwargs["messages"])
            return {
                "choices": [{"message": {"content": json.dumps({
                    "protocol_intent": intent,
                    "protocol_dsl": challenge_response(),
                })}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30},
            }

        runtime._model_call_context.workflow_id = workflow_id
        runtime._model_call_context.model_call_budget = 8
        runtime._model_call_ledgers[workflow_id] = [{"provider_called": True}]
        try:
            with patch.object(runtime, "_call_deepseek_chat", side_effect=fake_call):
                result = runtime._workflow_generator(
                    {
                        "input_packet": {"security_goals": []},
                        "requirement_analysis": {},
                        "retrieval_context": runtime._rag.retrieve(
                            query="challenge response", obligation_ids=["O_sim"],
                        ),
                        "feedback": [],
                        "diversification": {
                            "selected_strategy": "event_parameter_binding",
                            "forbidden_source_sha256": ["a" * 64],
                            "forbidden_patch_signatures": ["b" * 64],
                            "required_structural_delta": {
                                "protocol_dsl_ast_changed": True,
                                "property_ast_must_be_preserved": True,
                            },
                        },
                    },
                    model="deepseek-test-model",
                    extra_instruction="",
                )
        finally:
            runtime._model_call_context.workflow_id = "unbound"

        policy = result["generation_pipeline"]["model_call_budget_policy"]
        self.assertEqual(policy["reserved_repair_calls"], 4)
        self.assertEqual(policy["candidate_count"], 1)
        self.assertEqual(policy["attempts_per_candidate"], 3)
        self.assertEqual(len(result["candidates"]), 1)
        serialized_messages = json.dumps(captured_messages, ensure_ascii=False)
        self.assertIn("event_parameter_binding", serialized_messages)
        self.assertIn("a" * 64, serialized_messages)
        self.assertIn("property_ast_must_be_preserved", serialized_messages)

    def test_verifier_guided_repair_uses_patch_only_model_output(self) -> None:
        runtime = self.server.runtime
        workflow_id = "d" * 24
        base_dsl = challenge_response()
        replacement = json.loads(json.dumps(base_dsl["transitions"][0]))
        replacement["requires_knowledge"] = ["Alice"]
        intent = {
            "schema_version": "1.0",
            "protocol_family": "challenge_response",
            "roles": ["Alice", "Bob"],
            "message_topology": [],
            "primitives": [],
            "threat_model": ["dolev_yao"],
            "security_goals": [],
            "ambiguities": [],
        }
        patch_payload = {
            "schema_version": "1.1",
            "base_dsl_sha256": canonical_sha256(base_dsl),
            "repair_template": "role_knowledge_flow",
            "operations": [
                {
                    "op": "replace_transition",
                    "target_id": replacement["id"],
                    "value": replacement,
                    "preconditions": [
                        {
                            "kind": "rule_must_exist",
                            "rule_id": replacement["id"],
                        }
                    ],
                }
            ],
            "expected_failure_codes": ["authentication_failure"],
            "rationale": "Repair only the role knowledge binding.",
        }
        captured_schemas: list[dict] = []
        captured_messages: list[dict] = []

        def fake_call(**kwargs):
            captured_schemas.append(dict(kwargs["response_schema"]))
            captured_messages.extend(kwargs["messages"])
            return {
                "choices": [{
                    "message": {"content": json.dumps(patch_payload)},
                    "finish_reason": "stop",
                }],
                "usage": {"prompt_tokens": 10, "completion_tokens": 20, "total_tokens": 30},
            }

        runtime._model_call_context.workflow_id = workflow_id
        runtime._model_call_context.model_call_budget = 8
        runtime._model_call_ledgers[workflow_id] = [{"provider_called": True}]
        runtime._patch_attempt_ledgers[workflow_id] = []
        try:
            with patch.object(runtime, "_call_deepseek_chat", side_effect=fake_call):
                result = runtime._workflow_generator(
                    {
                        "input_packet": {"security_goals": []},
                        "requirement_analysis": {},
                        "retrieval_context": runtime._rag.retrieve(
                            query="challenge response authentication repair",
                            obligation_ids=["O_pres_snd"],
                        ),
                        "protocol_intent": intent,
                        "protocol_dsl": base_dsl,
                        "feedback": [{"code": "authentication_failure"}],
                        "diversification": {
                            "selected_strategy": "role_knowledge_flow",
                        },
                    },
                    model="deepseek-test-model",
                    extra_instruction="",
                )
        finally:
            runtime._model_call_context.workflow_id = "unbound"

        self.assertEqual(
            result["generation_pipeline"]["repair_generation_mode"],
            "structured_protocol_dsl_patch",
        )
        self.assertEqual(
            result["generation_pipeline"]["mode"],
            "typed_protocol_dsl_patch",
        )
        self.assertEqual(result["typed_patch"], patch_payload)
        self.assertTrue(result["property_ast_validation"]["frozen_from_base"])
        self.assertEqual(
            result["patch_attempt_events"][-1]["category"], "patch_applied"
        )
        self.assertNotEqual(
            result["generation_pipeline"]["base_dsl_sha256"],
            result["generation_pipeline"]["result_dsl_sha256"],
        )
        self.assertTrue(captured_schemas)
        self.assertNotIn("protocol_dsl", captured_schemas[0]["properties"])
        serialized_messages = json.dumps(captured_messages, ensure_ascii=False)
        self.assertIn("Never return protocol_dsl", serialized_messages)
        self.assertIn("error_localization", serialized_messages)
        self.assertIn("relevant_transitions", serialized_messages)
        self.assertNotIn('"base_protocol_dsl"', serialized_messages)
        self.assertFalse(result["patch_dry_run"]["tamarin_invoked"])
        self.assertEqual(
            result["patch_attempt_events"][-1]["classification_status"],
            "classified",
        )

    def test_patch_schema_failure_and_no_op_are_structured_events(self) -> None:
        runtime = self.server.runtime
        base_dsl = challenge_response()
        intent = {
            "schema_version": "1.0",
            "protocol_family": "challenge_response",
            "roles": ["Alice", "Bob"],
            "message_topology": [],
            "primitives": [],
            "threat_model": ["dolev_yao"],
            "security_goals": [],
            "ambiguities": [],
        }
        no_op_patch = {
            "schema_version": "1.1",
            "base_dsl_sha256": canonical_sha256(base_dsl),
            "repair_template": "message_flow_structure",
            "operations": [
                {
                    "op": "replace_transition",
                    "target_id": base_dsl["transitions"][0]["id"],
                    "value": base_dsl["transitions"][0],
                    "preconditions": [
                        {
                            "kind": "rule_must_exist",
                            "rule_id": base_dsl["transitions"][0]["id"],
                        }
                    ],
                }
            ],
            "expected_failure_codes": ["fixture"],
            "rationale": "Deliberately unchanged fixture.",
        }
        duplicate_insert_patch = {
            **no_op_patch,
            "operations": [
                {
                    "op": "insert_transition",
                    "value": base_dsl["transitions"][0],
                    "preconditions": [
                        {
                            "kind": "rule_must_not_exist",
                            "rule_id": base_dsl["transitions"][0]["id"],
                        }
                    ],
                }
            ],
            "rationale": "Deliberately duplicate a rule fixture.",
        }
        cases = (
            (
                {"schema_version": "1.0"},
                "patch_schema_validation_failure",
                "protocol_dsl_patch.schema_validation_failed",
            ),
            (
                no_op_patch,
                "patch_no_op",
                "protocol_dsl_patch.no_op",
            ),
            (
                duplicate_insert_patch,
                "patch_duplicate_insertion",
                "protocol_dsl_patch.duplicate_insertion",
            ),
        )
        for index, (provider_patch, category, failure_code) in enumerate(
            cases, start=1
        ):
            workflow_id = str(index + 4) * 24
            runtime._model_call_context.workflow_id = workflow_id
            runtime._model_call_context.model_call_budget = 4
            runtime._model_call_context.round_index = 2
            runtime._model_call_ledgers[workflow_id] = []
            runtime._patch_attempt_ledgers[workflow_id] = []

            def fake_call(**_kwargs):
                return {
                    "choices": [
                        {"message": {"content": json.dumps(provider_patch)}}
                    ],
                    "usage": {
                        "prompt_tokens": 1,
                        "completion_tokens": 1,
                        "total_tokens": 2,
                    },
                }

            with self.subTest(category=category), patch.object(
                runtime, "_call_deepseek_chat", side_effect=fake_call
            ):
                with self.assertRaises(DeepSeekIntegrationError) as raised:
                    runtime._typed_dsl_patch_deepseek_result(
                        input_packet={"security_goals": []},
                        requirement_analysis={},
                        retrieval_context=runtime._rag.retrieve(
                            query="fixture",
                            obligation_ids=["O_proof"],
                        ),
                        protocol_intent=intent,
                        previous_dsl=base_dsl,
                        feedback=[{"code": "fixture"}],
                        required_template="message_flow_structure",
                        model="deepseek-test",
                        timeout_seconds=5,
                        extra_instruction="",
                        max_attempts=1,
                    )
                event = raised.exception.debug["patch_attempt_events"][-1]
                self.assertEqual(event["category"], category)
                self.assertEqual(event["failure_code"], failure_code)
                self.assertEqual(event["classification_status"], "classified")
                self.assertTrue(event["blocked_before_tamarin"])
                self.assertFalse(event["tamarin_invoked"])
        snapshot = runtime._model_ledger_snapshot(workflow_id)
        self.assertTrue(snapshot["patch_response_classification"]["all_classified"])
        self.assertEqual(
            snapshot["patch_response_classification"]["unclassified_count"], 0
        )
        runtime._model_call_context.workflow_id = "unbound"

    def test_patch_prompt_is_failure_localized_and_drops_full_history(self) -> None:
        runtime = self.server.runtime
        base_dsl = challenge_response()
        irrelevant = "UNRELATED_SEARCH_HISTORY_SENTINEL_" + ("x" * 7_500)
        retrieval = {
            "corpus_hash": "a" * 64,
            "query_sha256": "b" * 64,
            "hits": [
                {
                    "chunk_id": "relevant",
                    "context_type": "repair_hint",
                    "text": "lifecycle.unconsumed_state AliceWaiting consumer transition",
                },
                *[
                    {
                        "chunk_id": f"irrelevant-{index}",
                        "context_type": "trajectory",
                        "text": irrelevant,
                    }
                    for index in range(12)
                ],
            ],
            "graph": {"selected_paths": []},
        }
        messages, evidence, localization, metrics = (
            runtime._typed_dsl_patch_prompt_messages(
                input_packet={
                    "natural_language": irrelevant,
                    "security_goals": [],
                },
                requirement_analysis={"history": [irrelevant] * 8},
                retrieval_context=retrieval,
                protocol_intent={
                    "schema_version": "1.0",
                    "protocol_family": "challenge_response",
                    "roles": ["Alice", "Bob"],
                },
                previous_dsl=base_dsl,
                feedback=[
                    {
                        "code": "lifecycle.unconsumed_state",
                        "path": "states.AliceWaiting",
                        "facts": {
                            "state": "AliceWaiting",
                            "producer": "alice_challenge",
                        },
                    }
                ],
                extra_instruction=json.dumps(
                    {
                        "diversification": {
                            "selected_strategy": "state_lifecycle_structure",
                            "forbidden_source_sha256": ["c" * 64] * 500,
                        }
                    }
                ),
                required_template="state_lifecycle_structure",
            )
        )
        serialized = json.dumps(messages, ensure_ascii=False)
        self.assertNotIn("UNRELATED_SEARCH_HISTORY_SENTINEL", serialized)
        self.assertNotIn('"requirement_analysis"', serialized)
        self.assertNotIn('"base_protocol_dsl"', serialized)
        self.assertIn("error_localization", serialized)
        self.assertIn("AliceWaiting", localization["target_fact_ids"])
        self.assertEqual(evidence["selected_hit_count"], 1)
        self.assertFalse(metrics["full_search_history_sent"])
        self.assertLess(metrics["compact_prompt_chars"], metrics["baseline_prompt_chars"])
        self.assertGreater(metrics["estimated_char_reduction_ratio"], 0.5)

    def test_unparseable_patch_response_has_a_terminal_classification(self) -> None:
        runtime = self.server.runtime
        workflow_id = "u" * 24
        base_dsl = challenge_response()
        intent = {
            "schema_version": "1.0",
            "protocol_family": "challenge_response",
            "roles": ["Alice", "Bob"],
            "message_topology": [],
            "primitives": [],
            "threat_model": ["dolev_yao"],
            "security_goals": [],
            "ambiguities": [],
        }
        runtime._model_call_context.workflow_id = workflow_id
        runtime._model_call_context.model_call_budget = 2
        runtime._model_call_ledgers[workflow_id] = []
        runtime._patch_attempt_ledgers[workflow_id] = []
        try:
            with patch.object(
                runtime,
                "_call_deepseek_chat",
                return_value={
                    "choices": [{"message": {"content": "not-json"}}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                },
            ):
                with self.assertRaises(DeepSeekIntegrationError) as raised:
                    runtime._typed_dsl_patch_deepseek_result(
                        input_packet={"security_goals": []},
                        requirement_analysis={},
                        retrieval_context={"hits": []},
                        protocol_intent=intent,
                        previous_dsl=base_dsl,
                        feedback=[{"code": "fixture"}],
                        required_template="message_flow_structure",
                        model="deepseek-test",
                        timeout_seconds=5,
                        extra_instruction="",
                        max_attempts=1,
                    )
        finally:
            runtime._model_call_context.workflow_id = "unbound"
        event = raised.exception.debug["patch_attempt_events"][-1]
        self.assertEqual(event["classification_status"], "classified")
        self.assertEqual(event["category"], "patch_response_decode_failure")
        self.assertEqual(
            event["termination_reason"],
            "protocol_dsl_patch.response_unparseable",
        )

    def test_two_same_patch_failures_switch_strategy_before_third_call(self) -> None:
        runtime = self.server.runtime
        workflow_id = "s" * 24
        base_dsl = challenge_response()
        intent = {
            "schema_version": "1.0",
            "protocol_family": "challenge_response",
            "roles": ["Alice", "Bob"],
            "message_topology": [],
            "primitives": [],
            "threat_model": ["dolev_yao"],
            "security_goals": [],
            "ambiguities": [],
        }
        observed_templates: list[str] = []

        def fake_call(**kwargs):
            prompt = json.loads(kwargs["messages"][1]["content"])
            template = prompt["required_repair_template"]
            observed_templates.append(template)
            replacement = json.loads(json.dumps(base_dsl["transitions"][0]))
            if len(observed_templates) >= 3:
                replacement["requires_knowledge"] = ["Alice"]
            provider_patch = {
                "schema_version": "1.1",
                "base_dsl_sha256": canonical_sha256(base_dsl),
                "repair_template": template,
                "operations": [
                    {
                        "op": "replace_transition",
                        "target_id": replacement["id"],
                        "value": replacement,
                        "preconditions": [
                            {
                                "kind": "rule_must_exist",
                                "rule_id": replacement["id"],
                            }
                        ],
                    }
                ],
                "expected_failure_codes": ["fixture"],
                "rationale": "Bounded fixture repair.",
            }
            return {
                "choices": [{"message": {"content": json.dumps(provider_patch)}}],
                "usage": {
                    "prompt_tokens": 10,
                    "completion_tokens": 10,
                    "total_tokens": 20,
                },
            }

        runtime._model_call_context.workflow_id = workflow_id
        runtime._model_call_context.model_call_budget = 8
        runtime._model_call_context.round_index = 2
        runtime._model_call_ledgers[workflow_id] = []
        runtime._patch_attempt_ledgers[workflow_id] = []
        try:
            with patch.object(runtime, "_call_deepseek_chat", side_effect=fake_call):
                result = runtime._typed_dsl_patch_deepseek_result(
                    input_packet={"security_goals": []},
                    requirement_analysis={},
                    retrieval_context={"hits": []},
                    protocol_intent=intent,
                    previous_dsl=base_dsl,
                    feedback=[{"code": "fixture"}],
                    required_template="message_flow_structure",
                    model="deepseek-test",
                    timeout_seconds=5,
                    extra_instruction="",
                    max_attempts=3,
                )
        finally:
            runtime._model_call_context.workflow_id = "unbound"
        self.assertEqual(len(observed_templates), 3)
        self.assertEqual(observed_templates[:2], ["message_flow_structure"] * 2)
        self.assertNotEqual(observed_templates[2], observed_templates[1])
        events = result["patch_attempt_events"]
        self.assertEqual(events[1]["retry_action"], "switch_repair_strategy")
        self.assertEqual(events[-1]["category"], "patch_applied")
        self.assertTrue(all(row["classification_status"] == "classified" for row in events))

    def test_patch_dedup_binds_operation_to_verification_error_signature(self) -> None:
        runtime = self.server.runtime
        workflow_id = "v" * 24
        base_dsl = challenge_response()
        feedback = [{"code": "fixture", "facts": {"transition": "alice_challenge"}}]
        replacement = json.loads(json.dumps(base_dsl["transitions"][0]))
        replacement["requires_knowledge"] = ["Alice"]
        provider_patch = {
            "schema_version": "1.1",
            "base_dsl_sha256": canonical_sha256(base_dsl),
            "repair_template": "message_flow_structure",
            "operations": [
                {
                    "op": "replace_transition",
                    "target_id": replacement["id"],
                    "value": replacement,
                    "preconditions": [
                        {
                            "kind": "rule_must_exist",
                            "rule_id": replacement["id"],
                        }
                    ],
                }
            ],
            "expected_failure_codes": ["fixture"],
            "rationale": "Exercise repair-state deduplication.",
        }
        dry_run = dry_run_protocol_dsl_patch(
            base_dsl,
            provider_patch,
            required_template="message_flow_structure",
        )
        self.assertTrue(dry_run["passed"])
        verifier_signature = verification_error_signature(feedback)
        repair_state_operation_signature = canonical_sha256(
            {
                "schema_version": "patch-repair-state-operation/1.0",
                "verification_error_signature": verifier_signature,
                "operation_signature": dry_run["operation_signature"],
            }
        )
        runtime._model_call_context.workflow_id = workflow_id
        runtime._model_call_context.model_call_budget = 4
        runtime._model_call_ledgers[workflow_id] = []
        runtime._patch_attempt_ledgers[workflow_id] = [
            {
                "outcome": "failed",
                "category": "patch_hard_constraint_failure",
                "operation_dedup_eligible": True,
                "operation_signature": dry_run["operation_signature"],
                "ast_diff_signature": dry_run["ast_diff_signature"],
                "repair_state_operation_signature": repair_state_operation_signature,
                "repair_state_ast_diff_signature": canonical_sha256(
                    {
                        "schema_version": "patch-repair-state-ast-diff/1.0",
                        "verification_error_signature": verifier_signature,
                        "ast_diff_signature": dry_run["ast_diff_signature"],
                    }
                ),
            }
        ]

        def fake_call(**_kwargs):
            return {
                "choices": [{"message": {"content": json.dumps(provider_patch)}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }

        intent = {
            "schema_version": "1.0",
            "protocol_family": "challenge_response",
            "roles": ["Alice", "Bob"],
            "message_topology": [],
            "primitives": [],
            "threat_model": ["dolev_yao"],
            "security_goals": [],
            "ambiguities": [],
        }
        try:
            with patch.object(runtime, "_call_deepseek_chat", side_effect=fake_call):
                with self.assertRaises(DeepSeekIntegrationError) as raised:
                    runtime._typed_dsl_patch_deepseek_result(
                        input_packet={"security_goals": []},
                        requirement_analysis={},
                        retrieval_context={"hits": []},
                        protocol_intent=intent,
                        previous_dsl=base_dsl,
                        feedback=feedback,
                        required_template="message_flow_structure",
                        model="deepseek-test",
                        timeout_seconds=5,
                        extra_instruction="",
                        max_attempts=1,
                    )
        finally:
            runtime._model_call_context.workflow_id = "unbound"
        event = raised.exception.debug["patch_attempt_events"][-1]
        self.assertEqual(event["category"], "patch_operation_duplicate")
        self.assertEqual(
            event["verification_error_signature"], verifier_signature
        )
        self.assertFalse(event["tamarin_invoked"])

    def test_patch_exhaustion_returns_recoverable_search_branch_result(self) -> None:
        runtime = self.server.runtime
        workflow_id = "r" * 24
        base_dsl = challenge_response()
        intent = {
            "schema_version": "1.0",
            "protocol_family": "challenge_response",
            "roles": ["Alice", "Bob"],
            "message_topology": [],
            "primitives": [],
            "threat_model": ["dolev_yao"],
            "security_goals": [],
            "ambiguities": [],
        }

        def fake_call(**kwargs):
            prompt = json.loads(kwargs["messages"][1]["content"])
            transition = base_dsl["transitions"][0]
            provider_patch = {
                "schema_version": "1.1",
                "base_dsl_sha256": canonical_sha256(base_dsl),
                "repair_template": prompt["required_repair_template"],
                "operations": [
                    {
                        "op": "replace_transition",
                        "target_id": transition["id"],
                        "value": transition,
                        "preconditions": [
                            {
                                "kind": "rule_must_exist",
                                "rule_id": transition["id"],
                            }
                        ],
                    }
                ],
                "expected_failure_codes": ["fixture"],
                "rationale": "Deliberate no-op for branch recovery.",
            }
            return {
                "choices": [{"message": {"content": json.dumps(provider_patch)}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
            }

        runtime._model_call_context.workflow_id = workflow_id
        runtime._model_call_context.model_call_budget = 2
        runtime._model_call_ledgers[workflow_id] = []
        runtime._patch_attempt_ledgers[workflow_id] = []
        try:
            with patch.object(runtime, "_call_deepseek_chat", side_effect=fake_call):
                result = runtime._workflow_generator(
                    {
                        "input_packet": {"security_goals": []},
                        "requirement_analysis": {},
                        "retrieval_context": {"hits": []},
                        "protocol_intent": intent,
                        "protocol_dsl": base_dsl,
                        "feedback": [{"code": "fixture"}],
                        "diversification": {
                            "selected_strategy": "message_flow_structure",
                        },
                    },
                    model="deepseek-test",
                    extra_instruction="",
                )
        finally:
            runtime._model_call_context.workflow_id = "unbound"
        self.assertEqual(result["candidates"], [])
        self.assertTrue(result["generation_failure"]["retryable"])
        self.assertEqual(
            result["generation_failure"]["code"],
            "protocol_dsl_patch.no_op",
        )
        self.assertEqual(
            result["patch_attempt_events"][-1]["retry_action"],
            "switch_search_branch",
        )

    def test_health_capabilities_are_derived_from_runtime_readiness(self) -> None:
        status, payload, _ = self.request("/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(payload["checks"]["tamarin"]["ready"])
        self.assertTrue(payload["checks"]["rag"]["probe"]["passed"])
        self.assertEqual(payload["capabilities"]["generic_check"], payload["capabilities"]["readiness"]["generic_check"]["ready"])
        contract = payload["generation_contract"]
        self.assertTrue(contract["prompt_version"])
        self.assertEqual(len(contract["runtime_code_sha256"]), 64)
        self.assertEqual(len(contract["rag_index_version"]), 64)
        self.assertIn("no_candidate_dedup", contract["search_ablations"])
        self.assertIn("no_transposition_table", contract["search_ablations"])
        self.assertEqual(
            contract["paired_experiment_seed_support"],
            "prompt_and_evidence",
        )
        self.assertEqual(
            contract["paired_initial_candidate_support"],
            "validated_requirement_analysis_and_typed_dsl_replay",
        )
        self.assertEqual(
            contract["semantic_adequacy_modes"],
            ["disabled", "detect_only", "feedback"],
        )
        self.assertEqual(
            contract["semantic_adequacy_feedback_policy"],
            "opaque_failed_obligation_codes_only",
        )
        self.assertEqual(contract["structured_patch_schema_version"], "1.1")
        self.assertEqual(
            contract["patch_prompt_context_version"],
            "failure-localized/1.0",
        )
        self.assertEqual(
            payload["capabilities"]["patch_same_failure_switch_threshold"], 2
        )
        self.assertTrue(payload["capabilities"]["patch_dry_run_before_tamarin"])

    def test_single_generation_forces_one_candidate(self) -> None:
        self.assertEqual(
            generation_workflow_beam_width(
                search_ablation="single_generation",
            ),
            1,
        )
        self.assertEqual(
            generation_workflow_beam_width(
                search_ablation="full_verifier_guided_search",
            ),
            3,
        )
        job = GenerationWorkflowJob(
            workflow_id="f" * 24,
            state="queued",
            created_at="2026-08-20T00:00:00+00:00",
            updated_at="2026-08-20T00:00:00+00:00",
            input_packet={},
            max_rounds=1,
            timeout_seconds=120,
            model="deepseek-chat",
            extra_instruction="",
            search_ablation="single_generation",
            experiment_seed=17,
        )
        self.assertEqual(job.public_dict()["options"]["beam_width"], 1)
        self.assertEqual(job.public_dict()["options"]["experiment_seed"], 17)

    def test_generation_input_retains_bound_semantic_contract(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        contract = case["requirement_contract"]
        parsed = self.server.runtime._parse_generation_input({
            "natural_language": contract["requirement_text"],
            "security_goals": ["authentication"],
            "semantic_adequacy_contract": contract,
        })
        self.assertEqual(parsed["semantic_adequacy_contract"], contract)

        with self.assertRaisesRegex(ValueError, "requires"):
            self.server.runtime._parse_generation_input({
                "natural_language": contract["requirement_text"],
                "security_goals": ["authentication"],
                "semantic_oracle_evidence": {"forged": True},
            })
        with self.assertRaisesRegex(ValueError, "evidence is invalid"):
            self.server.runtime._parse_generation_input({
                "natural_language": contract["requirement_text"],
                "security_goals": ["authentication"],
                "semantic_adequacy_contract": contract,
                "semantic_oracle_evidence": {"forged": True},
            })

        with self.assertRaisesRegex(ValueError, "exact natural_language"):
            self.server.runtime._parse_generation_input({
                "natural_language": "A different protocol requirement.",
                "security_goals": ["authentication"],
                "semantic_adequacy_contract": contract,
            })
        with self.assertRaisesRegex(ValueError, "is invalid"):
            self.server.runtime._parse_generation_input({
                "natural_language": contract["requirement_text"],
                "security_goals": ["authentication"],
                "semantic_adequacy_contract": {
                    **contract,
                    "requirement_sha256": "0" * 64,
                },
            })

    def test_semantic_adequacy_modes_are_explicit_experiment_conditions(self) -> None:
        self.assertEqual(
            generation_semantic_adequacy_mode(None, has_contract=False),
            "disabled",
        )
        self.assertEqual(
            generation_semantic_adequacy_mode(None, has_contract=True),
            "detect_only",
        )
        self.assertEqual(
            generation_semantic_adequacy_mode("feedback", has_contract=True),
            "feedback",
        )
        with self.assertRaisesRegex(ValueError, "requires"):
            generation_semantic_adequacy_mode("feedback", has_contract=False)
        with self.assertRaisesRegex(ValueError, "cannot be disabled"):
            generation_semantic_adequacy_mode("disabled", has_contract=True)

    def test_hidden_semantic_oracle_never_enters_model_prompts(self) -> None:
        sentinel = "HIDDEN_ORACLE_SENTINEL_7f2a"
        packet = {
            "natural_language": "Alice sends a fresh nonce to Bob.",
            "threat_model": "Dolev-Yao",
            "security_goals": ["A complete honest trace exists."],
            "modeling_notes": "Use explicit actions.",
            "semantic_adequacy_contract": {"secret": sentinel},
            "semantic_oracle_evidence": {"secret": sentinel},
        }
        visible = _model_visible_input_packet(packet)
        self.assertNotIn("semantic_adequacy_contract", visible)
        self.assertNotIn("semantic_oracle_evidence", visible)
        self.assertEqual(
            set(visible),
            {"natural_language", "threat_model", "security_goals", "modeling_notes"},
        )

        runtime = self.server.runtime
        dsl_messages, _rag_evidence = runtime._typed_dsl_prompt_messages(
            input_packet=packet,
            requirement_analysis={},
            retrieval_context={},
            previous_dsl=None,
            feedback=[],
            extra_instruction="",
        )
        prompt_sets = [
            runtime._requirement_analysis_prompt_messages(
                input_packet=packet,
                required_obligations=["O_sim"],
                extra_instruction="",
            ),
            dsl_messages,
        ]
        for messages in prompt_sets:
            serialized = json.dumps(messages, ensure_ascii=False)
            self.assertNotIn(sentinel, serialized)
            self.assertNotIn("semantic_adequacy_contract", serialized)

    def test_generation_job_fails_closed_without_native_paper_a_artifacts(self) -> None:
        case = semantic_drift_pilot_cases()[0]
        contract = case["requirement_contract"]
        job = GenerationWorkflowJob(
            workflow_id="e" * 24,
            state="queued",
            created_at="2026-08-20T00:00:00+00:00",
            updated_at="2026-08-20T00:00:00+00:00",
            input_packet={
                "natural_language": contract["requirement_text"],
                "semantic_adequacy_contract": contract,
            },
            max_rounds=1,
            timeout_seconds=120,
            model="deepseek-chat",
            extra_instruction="",
            result={"protocol_dsl": case["protocol_dsl"]},
        )
        public = job.public_dict()
        self.assertFalse(public["paper_a_certification"]["accepted"])
        self.assertFalse(public["accepted"])
        joint_spec = next(
            row
            for row in case["mutations"]
            if row["operator"] == "joint_drop_action_binding"
        )
        mutant = apply_semantic_mutation(case["protocol_dsl"], joint_spec)[
            "protocol_dsl"
        ]
        diagnostics = self.server.runtime._workflow_acceptance_diagnostics(
            {"protocol_dsl": mutant}, job.input_packet
        )
        self.assertTrue(diagnostics["paper_a_required"])
        self.assertFalse(diagnostics["paper_a_passed"])
        self.assertIn(
            "paper_a.workflow_artifact_missing",
            diagnostics["paper_a_diagnostic_codes"],
        )

    def test_paired_initial_candidate_is_revalidated_and_hash_bound(self) -> None:
        runtime = self.server.runtime
        input_packet = {
            "natural_language": "Alice challenges Bob and Bob responds.",
            "threat_model": "Dolev-Yao",
            "security_goals": [],
            "modeling_notes": "Use explicit action facts.",
        }
        analysis = {
            "schema_version": "1.0",
            "roles": ["Alice", "Bob"],
            "ordered_steps": [
                {
                    "step": 1,
                    "sender": "Alice",
                    "receiver": "Bob",
                    "summary": "Alice sends a challenge.",
                    "security_bindings": ["freshness"],
                }
            ],
            "fresh_values": [{"name": "challenge", "creator": "Alice"}],
            "security_goals": [],
            "threat_assumptions": ["Dolev-Yao"],
            "ambiguities": [],
            "modeling_decisions": ["Use explicit action facts"],
            "retrieval_plan": [
                {
                    "purpose": "protocol_structure",
                    "query": "Tamarin challenge response protocol structure",
                    "obligation_ids": ["O_anchor", "O_sim"],
                },
                {
                    "purpose": "security_property",
                    "query": "Tamarin challenge response property",
                    "obligation_ids": ["O_proof"],
                },
            ],
        }
        intent = {
            "schema_version": "1.0",
            "protocol_family": "challenge_response",
            "roles": ["Alice", "Bob"],
            "message_topology": [],
            "primitives": [],
            "threat_model": ["dolev_yao"],
            "security_goals": [],
            "ambiguities": [],
        }
        dsl = challenge_response()
        compiled = compile_protocol_dsl(dsl)
        candidate = {
            "schema_version": "paired-initial-candidate/1.0",
            "pair_id": "c" * 24,
            "experiment_seed": 42,
            "initialization_workflow_id": "d" * 24,
            "source_sha256": source_sha256(compiled["model_spthy"]),
            "requirement_analysis": analysis,
            "protocol_intent": intent,
            "protocol_dsl": dsl,
        }
        replay = runtime._frozen_initial_candidate_result(
            candidate,
            input_packet=input_packet,
            experiment_seed=42,
        )
        self.assertEqual(
            replay["generation_pipeline"]["mode"],
            "paired_frozen_initial_candidate_replay",
        )
        self.assertEqual(replay["model_calls"], 0)
        self.assertEqual(replay["model_spthy"], compiled["model_spthy"])
        with self.assertRaisesRegex(ValueError, "source hash"):
            runtime._frozen_initial_candidate_result(
                {**candidate, "source_sha256": "0" * 64},
                input_packet=input_packet,
                experiment_seed=42,
            )

        captured: dict[str, object] = {}

        class ReplayGraph:
            def __init__(self, **kwargs):
                self.generator = kwargs["generator"]
                self.requirement_analyzer = kwargs["requirement_analyzer"]

            def stream(self, **kwargs):
                captured["analysis"] = self.requirement_analyzer(
                    {"input_packet": input_packet, "round_index": 0}
                )
                captured["candidate"] = self.generator(
                    {"input_packet": input_packet, "round_index": 0}
                )
                yield {
                    "workflow_id": kwargs["workflow_id"],
                    "input_packet": dict(input_packet),
                    "current_node": "check",
                    "route": "reject",
                    "accepted": False,
                    "round_index": 1,
                    "remaining_budget": 0,
                    "terminal_reason": "fixture terminal",
                }

        workflow_id = "9" * 24
        job = GenerationWorkflowJob(
            workflow_id=workflow_id,
            state="queued",
            created_at="2026-08-20T00:00:00+00:00",
            updated_at="2026-08-20T00:00:00+00:00",
            input_packet=dict(input_packet),
            max_rounds=1,
            timeout_seconds=120,
            model="deepseek-test",
            extra_instruction="seed fixture",
            retrieval_mode="closed_book",
            search_ablation="single_generation",
            experiment_seed=42,
            frozen_initial_candidate=candidate,
        )
        with runtime._lock:
            runtime._workflow_jobs[workflow_id] = job
        with patch(
            "sylph_tr.benchmark.server.ObligationGuidedLangGraph",
            ReplayGraph,
        ), patch.object(runtime, "_call_deepseek_chat") as provider:
            runtime._execute_generation_workflow(
                workflow_id, threading.Event()
            )
        provider.assert_not_called()
        self.assertEqual(captured["analysis"]["model_calls"], 0)
        self.assertEqual(
            captured["candidate"]["generation_pipeline"]["mode"],
            "paired_frozen_initial_candidate_replay",
        )
        completed = runtime.get_generation_workflow(workflow_id)
        self.assertIsNotNone(completed)
        assert completed is not None
        self.assertEqual(completed.state, "rejected")
        self.assertEqual(
            completed.result["execution_events"][0]["event"],
            "paired_initial_candidate_replayed",
        )

    def test_no_graph_ablation_preserves_closed_book_boundary(self) -> None:
        self.assertEqual(
            generation_workflow_retrieval_mode(
                requested_mode="closed_book",
                search_ablation="full_search_no_graphrag",
            ),
            "closed_book",
        )
        self.assertEqual(
            generation_workflow_retrieval_mode(
                requested_mode="hybrid",
                search_ablation="full_search_no_graphrag",
            ),
            "hybrid_no_graph",
        )

    def test_no_trajectory_retrieval_reaches_retriever_boundary(self) -> None:
        runtime = self.server.runtime
        runtime._model_call_context.retrieval_mode = "hybrid"
        runtime._model_call_context.trajectory_retrieval_enabled = False
        try:
            with patch.object(
                runtime._vost_store, "search_trajectories"
            ) as search_trajectories:
                result = runtime._workflow_retriever(
                    {
                        "input_packet": {
                            "natural_language": "Alice sends a nonce to Bob",
                            "security_goals": ["authentication"],
                        },
                        "required_obligations": [
                            {"id": "O_pres_snd", "summary": "auth"}
                        ],
                        "feedback": [{"code": "authentication_failure"}],
                    }
                )
            search_trajectories.assert_not_called()
            self.assertFalse(result["trajectory_retrieval"]["enabled"])
            self.assertEqual(
                result["trajectory_retrieval"]["policy"],
                "disabled_by_ablation",
            )
        finally:
            runtime._model_call_context.trajectory_retrieval_enabled = True

    def test_health_tolerates_null_optional_artifacts_from_recovered_workflow(self) -> None:
        runtime = self.server.runtime
        now = "2026-08-16T00:00:00+00:00"
        job = GenerationWorkflowJob(
            workflow_id="e" * 24,
            state="failed",
            created_at=now,
            updated_at=now,
            input_packet={"natural_language": "recovered invalid DSL"},
            max_rounds=1,
            timeout_seconds=10,
            model="fixture",
            extra_instruction="",
            result={
                "cegis": None,
                "retrieval": None,
                "search_dag": None,
                "verification_cache": None,
                "terminal_reason": "typed DSL rejected",
            },
        )
        with runtime._lock:
            runtime._workflow_jobs[job.workflow_id] = job
            runtime._readiness_cache = None

        status, payload, _ = self.request("/api/health")

        self.assertEqual(status, 200)
        self.assertTrue(payload["checks"]["rag"]["ready"])
        status, history, _ = self.request(
            "/api/history?type=generation_workflow&limit=5"
        )
        self.assertEqual(status, 200)
        self.assertTrue(any(row["id"] == job.workflow_id for row in history["items"]))

    def test_rag_runtime_failure_returns_structured_503(self) -> None:
        runtime = self.server.runtime
        original = runtime.rag_payload
        runtime.rag_payload = lambda: (_ for _ in ()).throw(RagNotReadyError("not ready", blockers=[{"code": "rag.runtime.dependencies_missing", "remediation": "install vector dependencies"}]))
        try:
            status, payload, _ = self.request("/api/rag")
        finally:
            runtime.rag_payload = original
        self.assertEqual(status, 503)
        self.assertEqual(payload["error"], "rag_not_ready")
        self.assertEqual(payload["blockers"][0]["code"], "rag.runtime.dependencies_missing")

    def test_rag_query_encoder_failure_returns_structured_503(self) -> None:
        with patch.object(
            self.server.runtime._rag,
            "retrieve",
            side_effect=RuntimeError("cached embedding model hash mismatch"),
        ):
            status, payload, _ = self.request(
                "/api/rag/retrieve",
                method="POST",
                payload={"query": "bounded probe"},
                client_header=True,
            )
        self.assertEqual(status, 503)
        self.assertEqual(payload["error"], "rag_not_ready")
        self.assertEqual(payload["blockers"][0]["code"], "rag.runtime.model_cache_invalid")

    def test_rag_failure_classification_covers_runtime_artifacts(self) -> None:
        self.assertEqual(_rag_blocker(RuntimeError("No module named faiss"))["code"], "rag.runtime.dependencies_missing")
        self.assertEqual(_rag_blocker(RuntimeError("cached model hash mismatch"))["code"], "rag.runtime.model_cache_invalid")
        self.assertEqual(_rag_blocker(RuntimeError("FAISS index corrupt"))["code"], "rag.runtime.index_invalid")
        self.assertEqual(_rag_blocker(RuntimeError("SQLite database corrupt"))["code"], "rag.runtime.sqlite_invalid")

    def test_missing_tamarin_disables_verifier_capabilities(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            runtime = BenchmarkApiRuntime(
                repository_root=ROOT,
                cases_path=SMOKE_CASE,
                artifacts_root=Path(temp),
                tamarin=str(Path(temp) / "missing-tamarin"),
            )
            runtime._rag = self.DeterministicRag()
            try:
                status, payload = runtime.health()
                self.assertEqual(status, 503)
                self.assertFalse(payload["checks"]["tamarin"]["ready"])
                self.assertFalse(payload["capabilities"]["generic_check"])
                self.assertFalse(payload["capabilities"]["synchronous_tamarin_in_loop"])
            finally:
                runtime.close()

    def test_release_identity_verifies_manifest_and_detects_source_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "src" / "runtime.py"
            source.parent.mkdir()
            source.write_text("value = 1\n", encoding="utf-8")
            file_hash = __import__("hashlib").sha256(source.read_bytes()).hexdigest()
            files = [{"path": "src/runtime.py", "sha256": file_hash}]
            tree_hash = __import__("hashlib").sha256(
                json.dumps(files, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest()
            manifest = {
                "schema_version": "1.0",
                "build_id": f"sylph-{tree_hash[:16]}",
                "git_commit": "f" * 40,
                "source_tree_sha256": tree_hash,
                "files": files,
            }
            (root / "release-manifest.json").write_text(
                json.dumps(manifest), encoding="utf-8"
            )
            verified = ReleaseIdentity.load(root)
            self.assertTrue(verified.verified)
            self.assertEqual(verified.build_id, f"sylph-{tree_hash[:16]}")

            unlisted = root / "src" / "unlisted.py"
            unlisted.write_text("unexpected = True\n", encoding="utf-8")
            expanded = ReleaseIdentity.load(root)
            self.assertFalse(expanded.verified)
            self.assertIn(
                "release_manifest.file_unexpected:src/unlisted.py",
                expanded.blockers,
            )
            unlisted.unlink()

            source.write_text("value = 2\n", encoding="utf-8")
            drifted = ReleaseIdentity.load(root)
            self.assertFalse(drifted.verified)
            self.assertIn(
                "release_manifest.file_hash_mismatch:src/runtime.py",
                drifted.blockers,
            )

    def test_running_snapshots_restore_as_interrupted_without_execution(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); job_id = "a" * 16; directory = root / job_id; directory.mkdir()
            (directory / "job.json").write_text(json.dumps({"schema_version": "1.0", "job_id": job_id, "state": "running", "created_at": "2026-01-01T00:00:00+00:00", "updated_at": "2026-01-01T00:00:00+00:00", "mode": "generic", "case_id": None, "candidate_filename": "x.spthy", "options": {"include_variants": False, "timeout_seconds": 60, "jobs": 1}, "return_code": None, "error": None, "summary": None, "results": None}), encoding="utf-8")
            with patch.object(BenchmarkApiRuntime, "_execute_run") as execute:
                runtime = BenchmarkApiRuntime(repository_root=ROOT, cases_path=SMOKE_CASE, artifacts_root=root, tamarin=str(self.tamarin))
            try:
                self.assertEqual(runtime.get_job(job_id).state, "interrupted")
                execute.assert_not_called()
            finally:
                runtime.close()

    def test_completed_benchmark_job_restores_exact_state(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            job_id = "d" * 16
            directory = root / job_id
            directory.mkdir()
            snapshot = {
                "schema_version": "1.0",
                "job_id": job_id,
                "state": "succeeded",
                "created_at": "2026-01-01T00:00:00+00:00",
                "updated_at": "2026-01-01T00:01:00+00:00",
                "mode": "generic",
                "case_id": None,
                "candidate_filename": "x.spthy",
                "options": {"include_variants": False, "timeout_seconds": 60, "jobs": 1},
                "return_code": 0,
                "error": None,
                "summary": {"passed": 1},
                "results": [{"outcome": "passed"}],
            }
            (directory / "job.json").write_text(json.dumps(snapshot), encoding="utf-8")
            runtime = BenchmarkApiRuntime(repository_root=ROOT, cases_path=SMOKE_CASE, artifacts_root=root, tamarin=str(self.tamarin))
            try:
                restored = runtime.get_job(job_id)
                self.assertEqual(restored.state, "succeeded")
                self.assertEqual(restored.return_code, 0)
                self.assertEqual(restored.summary, {"passed": 1})
            finally:
                runtime.close()

    def test_illegal_recovery_id_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            directory = root / "generation-workflows" / "not-a-valid-id"
            directory.mkdir(parents=True)
            (directory / "workflow.json").write_text(json.dumps({"workflow_id": "../escape"}), encoding="utf-8")
            runtime = BenchmarkApiRuntime(repository_root=ROOT, cases_path=SMOKE_CASE, artifacts_root=root, tamarin=str(self.tamarin))
            try:
                self.assertIsNone(runtime.get_generation_workflow("../escape"))
                self.assertEqual(runtime._recovery_diagnostics[0]["code"], "runtime.recovery.invalid_snapshot")
            finally:
                runtime.close()

    def test_running_workflow_restores_as_interrupted_without_execution(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            workflow_id = "c" * 24
            directory = root / "generation-workflows" / workflow_id
            directory.mkdir(parents=True)
            snapshot = {
                "schema_version": "1.0",
                "workflow_id": workflow_id,
                "state": "running",
                "created_at": "2026-01-01T00:00:00+00:00",
                "updated_at": "2026-01-01T00:00:00+00:00",
                "options": {
                    "max_rounds": 3,
                    "timeout_seconds": 60,
                    "model": "fixture-model",
                    "extra_instruction": "preserve me",
                },
                "input": {"natural_language": "restart fixture"},
                "current_node": "verify",
                "history": [],
                "error": None,
            }
            (directory / "workflow.json").write_text(
                json.dumps(snapshot), encoding="utf-8"
            )
            with patch.object(BenchmarkApiRuntime, "_execute_generation_workflow") as execute:
                runtime = BenchmarkApiRuntime(
                    repository_root=ROOT,
                    cases_path=SMOKE_CASE,
                    artifacts_root=root,
                    tamarin=str(self.tamarin),
                )
            try:
                restored = runtime.get_generation_workflow(workflow_id)
                self.assertEqual(restored.state, "interrupted")
                self.assertIn("restarted", restored.error)
                execute.assert_not_called()
            finally:
                runtime.close()

    def test_bounded_executor_rejects_over_capacity_and_cancels_queued_work(self) -> None:
        executor = BoundedTaskExecutor(max_workers=1, max_queue=1)
        first_started = threading.Event()
        release_first = threading.Event()
        second_ran = threading.Event()

        def first(_cancel_event: threading.Event) -> None:
            first_started.set()
            release_first.wait(5)

        try:
            executor.submit("first", first)
            self.assertTrue(first_started.wait(2))
            executor.submit("second", lambda _event: second_ran.set())
            with self.assertRaises(TaskQueueFullError):
                executor.submit("third", lambda _event: None)
            self.assertEqual(executor.stats()["queued"], 1)
            self.assertEqual(executor.cancel("second"), "cancelled")
            release_first.set()
            deadline = time.time() + 2
            while executor.stats()["running"] and time.time() < deadline:
                time.sleep(0.01)
            self.assertFalse(second_ran.is_set())
            self.assertEqual(executor.stats()["tracked"], 0)
        finally:
            release_first.set()
            executor.close()

    def test_running_job_cancel_is_cooperative_and_persisted(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            runtime = BenchmarkApiRuntime(
                repository_root=ROOT,
                cases_path=SMOKE_CASE,
                artifacts_root=Path(temp),
                tamarin=str(self.tamarin),
                task_queue_capacity=1,
            )
            now = "2026-01-01T00:00:00+00:00"
            job = BenchmarkJob(
                job_id="9" * 16,
                state="queued",
                created_at=now,
                updated_at=now,
                include_variants=False,
                timeout_seconds=10,
                jobs=1,
            )
            started = threading.Event()

            def fake_execute(job_id: str, cancel_event: threading.Event) -> None:
                runtime._update_job(job_id, state="running")
                started.set()
                cancel_event.wait(5)
                runtime._update_job(job_id, state="cancelled", error=None)

            try:
                with patch.object(runtime, "_execute_run", side_effect=fake_execute):
                    runtime._queue_job(job)
                    self.assertTrue(started.wait(2))
                    cancelling, idempotent = runtime.cancel_job(job.job_id)
                    self.assertFalse(idempotent)
                    self.assertIn(cancelling.state, {"cancelling", "cancelled"})
                    deadline = time.time() + 2
                    while runtime.get_job(job.job_id).state != "cancelled" and time.time() < deadline:
                        time.sleep(0.01)
                self.assertEqual(runtime.get_job(job.job_id).state, "cancelled")
                snapshot = json.loads(
                    (Path(temp) / job.job_id / "job.json").read_text(encoding="utf-8")
                )
                self.assertEqual(snapshot["state"], "cancelled")
            finally:
                runtime.close()

    def test_retry_replays_persisted_workflow_input_with_parent_binding(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            runtime = BenchmarkApiRuntime(
                repository_root=ROOT,
                cases_path=SMOKE_CASE,
                artifacts_root=Path(temp),
                tamarin=str(self.tamarin),
                deepseek_api_key="fixture-key",
            )
            workflow_id = "8" * 24
            original = GenerationWorkflowJob(
                workflow_id=workflow_id,
                state="interrupted",
                created_at="2026-01-01T00:00:00+00:00",
                updated_at="2026-01-01T00:00:01+00:00",
                input_packet={"natural_language": "retry fixture", "security_goals": []},
                max_rounds=2,
                timeout_seconds=45,
                model="fixture-model",
                extra_instruction="bounded",
            )
            runtime._workflow_jobs[workflow_id] = original
            replacement = GenerationWorkflowJob(
                **{
                    **original.__dict__,
                    "workflow_id": "7" * 24,
                    "state": "queued",
                    "retry_of": workflow_id,
                }
            )
            try:
                with patch.object(
                    runtime, "start_generation_workflow", return_value=replacement
                ) as start:
                    retried = runtime.retry_generation_workflow(workflow_id)
                self.assertEqual(retried.retry_of, workflow_id)
                submitted, = start.call_args.args
                self.assertEqual(submitted["natural_language"], "retry fixture")
                self.assertEqual(submitted["max_rounds"], 2)
                self.assertEqual(start.call_args.kwargs["retry_of"], workflow_id)
            finally:
                runtime.close()

    def test_cancel_endpoint_is_real_and_idempotent_for_terminal_job(self) -> None:
        runtime = self.server.runtime
        job_id = "6" * 16
        now = "2026-01-01T00:00:00+00:00"
        job = BenchmarkJob(
            job_id=job_id,
            state="succeeded",
            created_at=now,
            updated_at=now,
            include_variants=False,
            timeout_seconds=10,
            jobs=1,
            return_code=0,
        )
        with runtime._lock:
            runtime._jobs[job_id] = job
        runtime._update_job(job_id)
        status, payload, _ = self.request(
            f"/api/runs/{job_id}/cancel",
            method="POST",
            payload={},
            client_header=True,
        )
        self.assertEqual(status, 202)
        self.assertEqual(payload["state"], "succeeded")
        self.assertTrue(payload["idempotent_replay"])

    def test_restored_accepted_workflow_rejects_artifact_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            runtime = BenchmarkApiRuntime(
                repository_root=ROOT,
                cases_path=SMOKE_CASE,
                artifacts_root=root,
                tamarin=str(self.tamarin),
                obligation_checker_token="restore-checker",
            )
            packet = {"natural_language": "restore binding", "security_goals": ["safe"]}
            ir = {"messages": []}
            canonical = lambda value: __import__("hashlib").sha256(
                json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest()
            bound = {
                "source_packet": packet,
                "source_packet_sha256": canonical(packet),
                "interpretation": ir,
            }
            model = "theory Restore\nbegin\nend\n"
            artifacts = {
                "source_sha256": source_sha256(packet["natural_language"]),
                "ir_sha256": canonical(bound),
                "model_sha256": source_sha256(model),
            }
            attempt = runtime.obligations.create_attempt({"artifacts": artifacts})
            for obligation_id in runtime.obligations.graph.leaves_for(["C_sys"]):
                attempt, _ = runtime.obligations.record_evidence(
                    attempt["attempt_id"],
                    {
                        "request_id": f"restore-{obligation_id}",
                        "obligation_id": obligation_id,
                        "verdict": "discharged",
                        "graph_hash": attempt["graph_hash"],
                        "artifacts": artifacts,
                        "checker": "fixture",
                        "checker_version": "1",
                        "command": "fixture",
                        "evidence_sha256": ["a" * 64],
                        "assumptions": [],
                    },
                    checker_token="restore-checker",
                )
            workflow_id = "e" * 24
            job = GenerationWorkflowJob(
                workflow_id=workflow_id,
                state="succeeded",
                created_at="2026-01-01T00:00:00+00:00",
                updated_at="2026-01-01T00:00:00+00:00",
                input_packet=packet,
                max_rounds=1,
                timeout_seconds=30,
                model="fixture",
                extra_instruction="",
                result={
                    "accepted": True,
                    "route": "accept",
                    "model_spthy": model,
                    "confirmed_ir": ir,
                    "bound_ir": bound,
                    "graph_hash": attempt["graph_hash"],
                    "attempt": attempt,
                    "attempt_ids": [attempt["attempt_id"]],
                },
            )
            runtime._workflow_jobs[workflow_id] = job
            runtime._update_workflow_job(workflow_id)
            snapshot_path = root / "generation-workflows" / workflow_id / "workflow.json"
            snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
            snapshot["model_spthy"] += "// drift"
            snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")
            runtime.close()

            restored_runtime = BenchmarkApiRuntime(
                repository_root=ROOT,
                cases_path=SMOKE_CASE,
                artifacts_root=root,
                tamarin=str(self.tamarin),
                obligation_checker_token="restore-checker",
            )
            try:
                restored = restored_runtime.get_generation_workflow(workflow_id)
                self.assertIsNotNone(restored)
                self.assertEqual(restored.state, "rejected")
                self.assertFalse(restored.public_dict()["accepted"])
                self.assertIn("hash mismatch", restored.error)
            finally:
                restored_runtime.close()

    def test_corrupt_recovery_snapshot_does_not_block_startup(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); directory = root / "generation-workflows" / ("b" * 24); directory.mkdir(parents=True)
            (directory / "workflow.json").write_text("{broken", encoding="utf-8")
            runtime = BenchmarkApiRuntime(repository_root=ROOT, cases_path=SMOKE_CASE, artifacts_root=root, tamarin=str(self.tamarin))
            try:
                self.assertTrue(runtime._recovery_diagnostics)
            finally:
                runtime.close()

    def test_doctor_missing_tamarin_is_nonzero_and_secret_safe(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            report = deployment_doctor(repository_root=ROOT, cases_path=SMOKE_CASE, artifacts_root=Path(temp), tamarin=str(Path(temp) / "missing"), host="127.0.0.1", port=8788, allowed_origins=["http://localhost:3000"])
        self.assertEqual(report["exit_code"], 1)
        self.assertFalse(report["checks"]["tamarin"]["ready"])
        self.assertNotIn("DEEPSEEK_API_KEY", json.dumps(report))

    def test_doctor_complete_environment_returns_zero(self) -> None:
        healthy = {
            "checks": {
                "tamarin": {"ready": True, "message": "fixture"},
                "rag": {"ready": True, "message": "fixture"},
                "corpus": {"ready": True, "message": "fixture"},
                "release": {"ready": True, "message": "fixture"},
            },
            "recovery": {"diagnostic_count": 0, "diagnostics": []},
        }
        cache_row = {
            "ready": True,
            "message": "fixture",
            "configured": True,
            "path": "fixture",
        }
        with tempfile.TemporaryDirectory() as temp, patch(
            "sylph_tr.benchmark.doctor.importlib.util.find_spec",
            return_value=object(),
        ), patch(
            "sylph_tr.benchmark.doctor._model_cache_probe",
            return_value=cache_row,
        ), patch(
            "sylph_tr.benchmark.doctor.shutil.which",
            return_value="/usr/bin/fixture",
        ), patch.object(
            BenchmarkApiRuntime,
            "health",
            return_value=(200, healthy),
        ):
            report = deployment_doctor(
                repository_root=ROOT,
                cases_path=SMOKE_CASE,
                artifacts_root=Path(temp),
                tamarin="fixture",
                host="127.0.0.1",
                port=8788,
                allowed_origins=["http://localhost:3000"],
            )
        self.assertTrue(report["ready"])
        self.assertEqual(report["exit_code"], 0)

    def test_rag_metadata_and_retrieval(self) -> None:
        status, rag, _ = self.request("/api/rag")
        self.assertEqual(status, 200)
        self.assertEqual(rag["retriever"], "hybrid-tamarin-rag-v1")
        self.assertTrue(rag["hybrid"])
        self.assertEqual(len(rag["channels"]), 6)
        self.assertGreaterEqual(rag["chunk_count"], 70)
        self.assertIn("source_tiers", rag)
        self.assertTrue(rag["probe"]["passed"])

        status, blocked, _ = self.request(
            "/api/rag/retrieve",
            method="POST",
            payload={"query": "exists honest trace", "obligation_ids": ["O_live_theta"]},
        )
        self.assertEqual(status, 403)
        self.assertEqual(blocked["error"], "client_header_required")

        status, retrieved, _ = self.request(
            "/api/rag/retrieve",
            method="POST",
            payload={
                "query": "Alice sends a fresh nonce and an honest trace must exist",
                "obligation_ids": ["O_live_theta", "Tamarin_check"],
                "categories": ["trace_witness_templates"],
                "top_k_per_obligation": 2,
            },
            client_header=True,
        )
        self.assertEqual(status, 200)
        self.assertEqual(retrieved["retriever"], "hybrid-tamarin-rag-v1")
        self.assertEqual(
            retrieved["obligation_ids"],
            ["O_live_theta", "Tamarin_check"],
        )
        self.assertTrue(retrieved["hits"])
        self.assertEqual(retrieved["category_filter"], ["trace_witness_templates"])
        self.assertIn("fusion", retrieved["hits"][0])
        self.assertTrue(any(hit["context_type"] == "property_template" for hit in retrieved["hits"]))
        self.assertTrue(any(hit["context_type"] == "code_example" for hit in retrieved["hits"]))

    def test_workflow_targeted_verifier_proves_only_requested_lemma(self) -> None:
        model = '''theory TargetedWorkflow
begin

rule Send:
  [ Fr(~n) ]
  --[ Sent(~n) ]->
  [ Out(~n) ]

lemma executable:
  exists-trace
  "Ex n #i. Sent(n) @ i"

lemma authentication:
  "All n #i. Sent(n) @ i ==> Ex #j. Sent(n) @ j"

end
'''
        report = self.server.runtime._workflow_verifier(
            model,
            workflow_id="a" * 24,
            timeout_seconds=10,
            lemma_names=["authentication"],
        )
        self.assertEqual(report["return_code"], 0)
        metadata = report["summary"]["metadata"]
        self.assertEqual(metadata["targeted_lemmas"], ["authentication"])
        stages = report["results"][0]["stages"]
        self.assertEqual(stages[1]["details"]["obligations"], [])
        self.assertEqual(
            [item["lemma"] for item in stages[2]["details"]["obligations"]],
            ["authentication"],
        )
        attestation = report["tamarin_frontend_attestation"]
        self.assertTrue(
            validate_tamarin_frontend_attestation(model, attestation)["passed"]
        )
        for stage_name in ("parse_stage", "wellformed_stage"):
            transcript = (
                self.server.runtime._workflow_job_dir("a" * 24)
                / "tamarin-attestations"
                / report["tamarin_job_id"]
                / attestation[stage_name]["transcript"]["path"]
            )
            self.assertTrue(transcript.is_file())

    def test_generation_workflow_runs_real_langgraph_closure_loop(self) -> None:
        goal = "Bob only accepts messages sent by Alice"
        model = f'''theory ApiWorkflowExample
begin

rule Honest:
  [ Fr(~x) ]
  --[ Sent(~x), Done(~x) ]->
  [ Out(~x) ]

lemma executable:
  exists-trace
  "Ex x #i. Sent(x) @ i & Done(x) @ i"

lemma authentication:
  "All x #i. Done(x) @ i ==> Ex #j. Sent(x) @ j & j < i"

end
'''
        confirmed_ir = {
            "messages": [
                {"sender": "Alice", "receiver": "Bob", "action": "Sent"}
            ],
            "parameter_classes": ["default"],
            "witness_lemma_map": {"default": "executable"},
            "honest_trace_actions": ["Sent", "Done"],
            "goal_lemma_map": [{"goal": goal, "lemma": "authentication"}],
        }
        runtime = self.server.runtime
        original_analyzer = runtime._workflow_requirement_analyzer
        original_generator = runtime._workflow_generator
        original_verifier = runtime._workflow_verifier
        original_rag = runtime._rag
        generator_calls: list[dict] = []
        verifier_calls = 0

        class DeterministicWorkflowRag:
            corpus_hash = "f" * 64

            def stats(self):
                return {
                    "retriever": "hybrid-tamarin-rag-v1",
                    "corpus_hash": self.corpus_hash,
                    "property_template_count": 1,
                    "model_count": 1,
                    "chunk_count": 1,
                    "channels": {"neural_vector": {"documents": 1}},
                }

            def retrieve(self, **_kwargs):
                return {
                    "schema_version": "4.0",
                    "retriever": "hybrid-tamarin-rag-v1",
                    "corpus_hash": self.corpus_hash,
                    "graph_hash": "d" * 64,
                    "query_sha256": "e" * 64,
                    "obligation_ids": ["O_proof"],
                    "hits": [
                        {
                            "chunk_id": "fixture:workflow",
                            "text": "typed rule fixture",
                            "graph_paths": [
                                {
                                    "nodes": ["rule:Honest", "action:Sent"],
                                    "relations": ["EMITS"],
                                    "distance": 1,
                                }
                            ],
                        }
                    ],
                }

        def fake_analyzer(_payload, **_kwargs):
            return {
                "requirement_analysis": {
                    "schema_version": "1.0",
                    "retrieval_plan": [],
                },
                "requirement_validation": {"passed": True, "violations": []},
                "retrieval_plan": [],
            }

        def fake_generator(payload, **_kwargs):
            generator_calls.append(dict(payload))
            candidate = (
                model.replace("\nend\n", "\n// verifier-guided repaired candidate\nend\n")
                if payload.get("feedback")
                else model
            )
            return {"model_spthy": candidate, "confirmed_ir": confirmed_ir}

        def fake_verifier(_model, **_kwargs):
            nonlocal verifier_calls
            verifier_calls += 1
            property_status = "falsified" if verifier_calls == 1 else "verified"
            return {
                "return_code": 0 if property_status == "verified" else 1,
                "checker": {
                    "name": "fake-tamarin",
                    "version": "1.0",
                    "command": "tamarin-prover candidate.spthy",
                },
                "summary": {"property_total": 1},
                "results": [
                    {
                        "overall_outcome": (
                            "passed" if property_status == "verified" else "failed"
                        ),
                        "stages": [
                            {
                                "name": "syntax_wellformed",
                                "outcome": "passed",
                                "details": {
                                    "syntax_ok": True,
                                    "wellformed_ok": True,
                                    "action_arities": {"Sent": [1], "Done": [1]},
                                    "obligations": [],
                                },
                            },
                            {
                                "name": "executability",
                                "outcome": "passed",
                                "details": {
                                    "obligations": [
                                        {
                                            "lemma": "executable",
                                            "category": "executability",
                                            "observed": "verified",
                                        }
                                    ]
                                },
                            },
                            {
                                "name": "property_verification",
                                "outcome": (
                                    "passed"
                                    if property_status == "verified"
                                    else "failed"
                                ),
                                "details": {
                                    "obligations": [
                                        {
                                            "lemma": "authentication",
                                            "category": "declared_property",
                                            "observed": property_status,
                                        }
                                    ]
                                },
                            },
                        ],
                    }
                ],
            }

        runtime._workflow_requirement_analyzer = fake_analyzer
        runtime._workflow_generator = fake_generator
        runtime._workflow_verifier = fake_verifier
        runtime._rag = DeterministicWorkflowRag()
        try:
            status, created, headers = self.request(
                "/api/generation-workflows",
                method="POST",
                payload={
                    "natural_language": "Alice sends a fresh message to Bob.",
                    "threat_model": "Dolev-Yao",
                    "security_goals": [goal],
                    "modeling_notes": "Use action facts.",
                    "max_rounds": 3,
                    "model_call_budget": 8,
                    "tamarin_call_budget": 7,
                },
                client_header=True,
            )
            self.assertEqual(status, 202)
            workflow_id = created["workflow_id"]
            self.assertEqual(
                headers["Location"],
                f"/api/generation-workflows/{workflow_id}",
            )
            deadline = time.monotonic() + 10
            while created["state"] not in {"succeeded", "rejected", "failed"}:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.05)
                status, created, _ = self.request(
                    f"/api/generation-workflows/{workflow_id}"
                )
                self.assertEqual(status, 200)
        finally:
            runtime._workflow_requirement_analyzer = original_analyzer
            runtime._workflow_generator = original_generator
            runtime._workflow_verifier = original_verifier
            runtime._rag = original_rag

        self.assertEqual(created["state"], "succeeded")
        self.assertEqual(created["options"]["model_call_budget"], 8)
        self.assertEqual(created["options"]["tamarin_call_budget"], 7)
        self.assertTrue(created["accepted"])
        self.assertEqual(created["route"], "accept")
        self.assertEqual(created["round_index"], 2)
        self.assertEqual(len(created["history"]), 2)
        self.assertTrue(generator_calls[1]["feedback"])
        self.assertIsNone(generator_calls[0]["confirmed_ir"])
        self.assertEqual(generator_calls[1]["confirmed_ir"], confirmed_ir)
        self.assertIn(
            "theory ApiWorkflowExample",
            generator_calls[1]["previous_model_spthy"],
        )
        self.assertEqual(created["retrieval"]["retriever"], "structured-cot-planned-hybrid-v1")
        self.assertTrue(created["retrieval"]["hits"])
        self.assertEqual(len(created["retrieval_history"]), 2)
        self.assertTrue(generator_calls[0]["retrieval_context"]["hits"])
        self.assertEqual(
            generator_calls[0]["retrieval_context"]["hits"][0]["graph_paths"][0]["relations"],
            ["EMITS"],
        )
        self.assertEqual(
            [stage["id"] for stage in created["pipeline"]["stages"]],
            [
                "intake",
                "requirement_analysis",
                "design_retrieve",
                "protocol_intent",
                "protocol_dsl",
                "dsl_constraint_gate",
                "deterministic_compile",
                "source_constraint_gate",
                "tamarin_check",
                "audit",
                "cegis_repair",
                "obligation_closure",
                "terminal",
            ],
        )
        self.assertEqual(created["pipeline"]["artifacts"]["knowledge_graph_hash"], "d" * 64)
        self.assertTrue(created["attempt"]["certification"]["accepted"])

    def test_rejects_untrusted_browser_origin(self) -> None:
        status, payload, _ = self.request(
            "/api/health",
            origin="https://untrusted.example",
        )
        self.assertEqual(status, 403)
        self.assertEqual(payload["error"], "origin_not_allowed")

    def test_closed_book_ablation_disables_retrieval_without_changing_default(self) -> None:
        self.assertEqual(
            "hybrid",
            generation_workflow_retrieval_mode(
                requested_mode="hybrid",
                search_ablation="full_verifier_guided_search",
            ),
        )
        self.assertEqual(
            "closed_book",
            generation_workflow_retrieval_mode(
                requested_mode="closed_book",
                search_ablation="full_search_no_graphrag",
            ),
        )
        self.assertEqual(
            "hybrid_no_graph",
            generation_workflow_retrieval_mode(
                requested_mode="hybrid",
                search_ablation="full_search_no_graphrag",
            ),
        )

    def test_planned_retrieval_preserves_routed_rows_and_channel_map(self) -> None:
        base_context = {
            "retriever": "hybrid-tamarin-rag-v1",
            "corpus_hash": "f" * 64,
            "obligation_ids": ["O_pres_snd"],
            "routed": [
                {
                    "obligation_id": "O_pres_snd",
                    "query": "authentication correspondence",
                    "categories": ["property"],
                    "property_families": ["authentication"],
                }
            ],
            "channels": {
                "property_template_bm25": 4,
                "semantic_vector": 8,
            },
            "hits": [],
        }
        planned = self.server.runtime._planned_retrieval_context(
            requirement_analysis={"retrieval_plan": []},
            base_context=base_context,
        )
        self.assertEqual(planned["routed"], base_context["routed"])
        self.assertEqual(planned["channels"], base_context["channels"])

    def test_verifier_cache_fingerprint_binds_version_timeout_and_binary(self) -> None:
        fake_binary = Path(self.tamarin)
        with patch("sylph_tr.benchmark.server.resolve_tamarin_binary", return_value=fake_binary), patch(
            "sylph_tr.benchmark.server.get_tamarin_version", return_value="Tamarin 1.12.0"
        ):
            first = verifier_cache_fingerprint(
                str(fake_binary), timeout_seconds=5, extra_args=("--flag",), scope="test"
            )
            timeout_changed = verifier_cache_fingerprint(
                str(fake_binary), timeout_seconds=6, extra_args=("--flag",), scope="test"
            )
        with patch("sylph_tr.benchmark.server.resolve_tamarin_binary", return_value=fake_binary), patch(
            "sylph_tr.benchmark.server.get_tamarin_version", return_value="Tamarin 1.13.0"
        ):
            version_changed = verifier_cache_fingerprint(
                str(fake_binary), timeout_seconds=5, extra_args=("--flag",), scope="test"
            )
        self.assertNotEqual(first, timeout_changed)
        self.assertNotEqual(first, version_changed)

    def test_deepseek_empty_content_reports_actionable_diagnostics(self) -> None:
        runtime = self.server.runtime
        with self.assertRaisesRegex(
            DeepSeekIntegrationError,
            r"finish_reason=length.*reasoning_chars=120.*deepseek-chat",
        ):
            runtime._extract_deepseek_result(
                {
                    "choices": [
                        {
                            "finish_reason": "length",
                            "message": {
                                "content": "",
                                "reasoning_content": "r" * 120,
                            },
                        }
                    ]
                }
            )

    def test_unparseable_initial_generation_is_a_structured_event(self) -> None:
        runtime = self.server.runtime
        workflow_id = "e" * 24
        runtime._model_call_context.workflow_id = workflow_id
        runtime._model_call_context.model_call_budget = 1
        runtime._model_call_context.round_index = 1
        runtime._model_call_ledgers[workflow_id] = []
        runtime._generation_attempt_ledgers[workflow_id] = []
        try:
            with patch.object(
                runtime,
                "_call_deepseek_chat",
                return_value={
                    "choices": [
                        {
                            "finish_reason": "length",
                            "message": {"content": ""},
                        }
                    ],
                    "usage": {
                        "prompt_tokens": 1,
                        "completion_tokens": 1,
                        "total_tokens": 2,
                    },
                },
            ):
                with self.assertRaises(DeepSeekIntegrationError) as raised:
                    runtime._typed_dsl_deepseek_result(
                        input_packet={"security_goals": []},
                        requirement_analysis={},
                        retrieval_context=runtime._rag.retrieve(
                            query="fixture", obligation_ids=["O_proof"]
                        ),
                        model="deepseek-test",
                        timeout_seconds=5,
                        extra_instruction="",
                        max_attempts=1,
                    )
            event = raised.exception.debug[
                "generation_attempt_events"
            ][0]
            self.assertFalse(event["parser_accepted"])
            self.assertEqual(
                event["failure_code"],
                "protocol_generation.response_not_parseable",
            )
        finally:
            runtime._model_call_context.workflow_id = "unbound"

    def test_deepseek_json_code_fence_is_accepted(self) -> None:
        runtime = self.server.runtime
        payload = runtime._extract_deepseek_result(
            {
                "choices": [
                    {
                        "message": {
                            "content": "```json\n{\"model_spthy\": \"theory T begin end\"}\n```"
                        }
                    }
                ]
            }
        )
        self.assertEqual(payload["model_spthy"], "theory T begin end")

    def test_obligation_hypergraph_api_is_fail_closed_and_certifiable(self) -> None:
        status, graph, _ = self.request("/api/obligation-graph")
        self.assertEqual(status, 200)
        self.assertEqual(graph["root_obligation"], "C_sys")
        self.assertEqual(len(graph["root_leaf_obligations"]), 8)
        self.assertNotIn("O_pres_cmp", graph["root_closure"]["required"])

        artifacts = {
            "source_sha256": "a" * 64,
            "ir_sha256": "b" * 64,
            "model_sha256": "c" * 64,
        }
        status, attempt, headers = self.request(
            "/api/obligation-attempts",
            method="POST",
            payload={"goal": "API certificate test", "artifacts": artifacts},
            client_header=True,
        )
        self.assertEqual(status, 201)
        attempt_id = attempt["attempt_id"]
        self.assertEqual(
            headers["Location"], f"/api/obligation-attempts/{attempt_id}"
        )
        self.assertFalse(attempt["accepted"])

        status, candidate, _ = self.request(
            f"/api/obligation-attempts/{attempt_id}/candidates",
            method="POST",
            payload={
                "obligation_id": "O_sim",
                "content": "untrusted LLM assertion",
                "summary": "candidate only",
            },
            client_header=True,
        )
        self.assertEqual(status, 200)
        sim = next(x for x in candidate["obligations"] if x["id"] == "O_sim")
        self.assertEqual(sim["status"], "candidate")

        evidence_base = {
            "graph_hash": graph["graph_hash"],
            "artifacts": artifacts,
            "checker": "api-test-checker",
            "checker_version": "1.0",
            "evidence_sha256": ["d" * 64],
            "assumptions": [],
            "verdict": "discharged",
        }
        status, rejected, _ = self.request(
            f"/api/obligation-attempts/{attempt_id}/evidence",
            method="POST",
            payload={
                **evidence_base,
                "request_id": "unauthorized",
                "obligation_id": "O_sim",
                "command": "check O_sim",
            },
            client_header=True,
        )
        self.assertEqual(status, 403)
        self.assertEqual(rejected["error"], "checker_not_authorized")

        final = None
        for obligation_id in graph["root_leaf_obligations"]:
            status, final, _ = self.request(
                f"/api/obligation-attempts/{attempt_id}/evidence",
                method="POST",
                payload={
                    **evidence_base,
                    "request_id": f"api-{obligation_id}",
                    "obligation_id": obligation_id,
                    "command": f"check {obligation_id}",
                },
                client_header=True,
                checker_token="test-checker-token",
            )
            self.assertEqual(status, 200)
        self.assertIsNotNone(final)
        self.assertTrue(final["accepted"])
        self.assertEqual(final["missing_leaf_obligations"], [])

    def test_starts_and_returns_benchmark_result(self) -> None:
        status, started, _ = self.request(
            "/api/runs",
            method="POST",
            payload={"include_variants": False, "timeout_seconds": 10, "jobs": 1},
            client_header=True,
        )
        self.assertEqual(status, 202)
        job_id = started["job_id"]

        completed = None
        for _ in range(100):
            status, current, _ = self.request(f"/api/runs/{job_id}")
            self.assertEqual(status, 200)
            if current["state"] in {"succeeded", "failed"}:
                completed = current
                break
            time.sleep(0.05)

        self.assertIsNotNone(completed)
        self.assertEqual(completed["state"], "succeeded")
        self.assertEqual(completed["summary"]["summary"]["total_cases"], 1)
        self.assertEqual(len(completed["results"]), 1)

    def wait_for_job(self, job_id: str) -> dict:
        completed = None
        for _ in range(100):
            status, current, _ = self.request(f"/api/runs/{job_id}")
            self.assertEqual(status, 200)
            if current["state"] in {"succeeded", "failed"}:
                completed = current
                break
            time.sleep(0.05)
        self.assertIsNotNone(completed)
        return completed

    def test_evaluates_uploaded_single_file_candidate(self) -> None:
        candidate = (SMOKE_CASE / "reference.spthy").read_bytes()
        status, started, _ = self.request(
            "/api/candidate-runs",
            method="POST",
            payload={
                "case_id": "smoke_executable",
                "candidate": {
                    "name": "generated.spthy",
                    "content_base64": base64.b64encode(candidate).decode("ascii"),
                },
                "timeout_seconds": 10,
                "jobs": 1,
            },
            client_header=True,
        )
        self.assertEqual(status, 202)
        completed = self.wait_for_job(started["job_id"])
        self.assertEqual(completed["state"], "succeeded")
        self.assertEqual(completed["mode"], "candidate")
        self.assertEqual(completed["case_id"], "smoke_executable")
        self.assertEqual(completed["summary"]["summary"]["total_cases"], 1)
        self.assertEqual(len(completed["results"]), 1)
        self.assertFalse(
            (self.artifacts_root / started["job_id"] / "candidates").exists()
        )

    def test_evaluates_uploaded_modular_zip_candidate(self) -> None:
        archive_buffer = io.BytesIO()
        with zipfile.ZipFile(archive_buffer, "w") as archive:
            archive.writestr(
                "generated/main.spthy",
                (SMOKE_CASE / "reference.spthy").read_bytes(),
            )
        status, started, _ = self.request(
            "/api/candidate-runs",
            method="POST",
            payload={
                "case_id": "smoke_executable",
                "candidate": {
                    "name": "generated.zip",
                    "content_base64": base64.b64encode(
                        archive_buffer.getvalue()
                    ).decode("ascii"),
                },
                "timeout_seconds": 10,
                "jobs": 1,
            },
            client_header=True,
        )
        self.assertEqual(status, 202)
        completed = self.wait_for_job(started["job_id"])
        self.assertEqual(completed["state"], "succeeded")
        self.assertEqual(completed["summary"]["summary"]["passed_cases"], 1)

    def test_checks_generic_candidate_without_benchmark_case(self) -> None:
        candidate = b"""theory GenericCandidate
begin

rule Create:
  [ Fr(~value) ]
  --[ Created(~value) ]->
  [ Out(~value) ]

lemma HasTrace:
  exists-trace
  "Ex value #i. Created(value) @ i"

lemma CreatedValuesMayBeKnown:
  "All value #i. Created(value) @ i ==> not (K(value) @ i)"

end
"""
        status, started, _ = self.request(
            "/api/checks",
            method="POST",
            payload={
                "candidate": {
                    "name": "unrelated_protocol.spthy",
                    "content_base64": base64.b64encode(candidate).decode("ascii"),
                },
                "timeout_seconds": 10,
            },
            client_header=True,
        )
        self.assertEqual(status, 202)
        completed = self.wait_for_job(started["job_id"])
        self.assertEqual(completed["state"], "succeeded")
        self.assertEqual(completed["mode"], "generic")
        self.assertIsNone(completed["case_id"])
        self.assertEqual(
            len(completed["summary"]["metadata"]["declared_lemmas"]),
            2,
        )
        stages = completed["results"][0]["stages"]
        self.assertEqual(
            [stage["observed_status"] for stage in stages],
            ["passed", "verified", "verified"],
        )
        self.assertFalse(
            (self.artifacts_root / started["job_id"] / "candidates").exists()
        )

    def test_rejects_zip_path_traversal(self) -> None:
        archive_buffer = io.BytesIO()
        with zipfile.ZipFile(archive_buffer, "w") as archive:
            archive.writestr("../main.spthy", "theory Unsafe begin end")
        status, payload, _ = self.request(
            "/api/candidate-runs",
            method="POST",
            payload={
                "case_id": "smoke_executable",
                "candidate": {
                    "name": "unsafe.zip",
                    "content_base64": base64.b64encode(
                        archive_buffer.getvalue()
                    ).decode("ascii"),
                },
            },
            client_header=True,
        )
        self.assertEqual(status, 400)
        self.assertEqual(payload["error"], "invalid_request")
        self.assertIn("不安全路径", payload["message"])

    def test_deepseek_wrapper_records_every_call_and_exact_usage(self) -> None:
        runtime = self.server.runtime
        runtime._model_call_context.workflow_id = "a" * 24
        runtime._model_call_context.node = "generate"
        runtime._model_call_context.purpose = "typed_dsl"
        runtime._model_call_context.experiment_seed = 4242
        runtime._model_call_ledgers["a" * 24] = []
        runtime._generation_attempt_ledgers["a" * 24] = [
            {
                "schema_version": "generation-attempt-event/1.0",
                "category": "initial_candidate_generation",
                "parser_accepted": True,
            }
        ]

        class Response:
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def read(self):
                return json.dumps({
                    "choices": [{"message": {"content": "{}"}}],
                    "usage": {"prompt_tokens": 11, "completion_tokens": 7, "total_tokens": 18, "prompt_cache_hit_tokens": 3},
                }).encode()

        with patch("sylph_tr.benchmark.server.urlopen", return_value=Response()):
            runtime._call_deepseek_chat(
                messages=[{"role": "user", "content": "test"}], model="deepseek-test",
                temperature=0, max_tokens=32, timeout_seconds=5,
            )
        snapshot = runtime._model_ledger_snapshot("a" * 24)
        self.assertEqual(snapshot["model_calls"], len(snapshot["model_call_records"]))
        self.assertEqual(snapshot["model_usage_summary"], {
            "call_count": 1, "usage_record_count": 1, "prompt_tokens": 11,
            "completion_tokens": 7, "total_tokens": 18, "cached_tokens": 3,
        })
        self.assertEqual(
            snapshot["model_call_records"][0]["experiment_seed"], 4242
        )
        self.assertTrue(
            snapshot["generation_attempt_events"][0]["parser_accepted"]
        )
        runtime._model_call_context.experiment_seed = 0

    def test_deepseek_strict_schema_downgrades_explicitly_when_rejected(self) -> None:
        runtime = self.server.runtime
        previous = runtime.strict_json_schema_decoding
        runtime.strict_json_schema_decoding = True
        formats = []

        class Response:
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def read(self):
                return json.dumps({
                    "choices": [{"message": {"content": "{}"}}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                }).encode()

        def provider(request, **_kwargs):
            payload = json.loads(request.data.decode())
            formats.append(payload["response_format"]["type"])
            if len(formats) == 1:
                raise HTTPError(request.full_url, 400, "unsupported", {}, io.BytesIO(b"unsupported response_format"))
            return Response()

        try:
            with patch("sylph_tr.benchmark.server.urlopen", side_effect=provider):
                result = runtime._call_deepseek_chat(
                    messages=[{"role": "user", "content": "test"}],
                    model="deepseek-test", temperature=0, max_tokens=32,
                    timeout_seconds=5,
                    response_schema={
                        "type": "object", "additionalProperties": False,
                        "properties": {},
                    },
                    schema_name="test_schema",
                )
        finally:
            runtime.strict_json_schema_decoding = previous
        self.assertEqual(formats, ["json_schema", "json_object"])
        self.assertEqual(result["_sylph_structured_output"]["used"], "json_object")
        self.assertEqual(
            result["_sylph_structured_output"]["downgrade_reason"],
            "provider_rejected_json_schema",
        )

    def test_deepseek_workflow_call_budget_fails_before_provider_call(self) -> None:
        runtime = self.server.runtime
        workflow_id = "b" * 24
        previous_limit = runtime.security.max_model_calls_per_workflow
        runtime.security.max_model_calls_per_workflow = 1
        runtime._model_call_context.workflow_id = workflow_id
        runtime._model_call_context.node = "generate"
        runtime._model_call_context.purpose = "budget_test"
        runtime._model_call_ledgers[workflow_id] = []

        class Response:
            def __enter__(self): return self
            def __exit__(self, *_args): return False
            def read(self):
                return json.dumps({
                    "choices": [{"message": {"content": "{}"}}],
                    "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2},
                }).encode()

        try:
            with patch("sylph_tr.benchmark.server.urlopen", return_value=Response()) as provider:
                runtime._call_deepseek_chat(
                    messages=[{"role": "user", "content": "first"}],
                    model="deepseek-test", temperature=0, max_tokens=32,
                    timeout_seconds=5,
                )
                with self.assertRaisesRegex(DeepSeekIntegrationError, "budget exhausted"):
                    runtime._call_deepseek_chat(
                        messages=[{"role": "user", "content": "second"}],
                        model="deepseek-test", temperature=0, max_tokens=32,
                        timeout_seconds=5,
                    )
                self.assertEqual(provider.call_count, 1)
        finally:
            runtime.security.max_model_calls_per_workflow = previous_limit
            runtime._model_call_context.workflow_id = "unbound"

        ledger = runtime._model_call_ledgers[workflow_id]
        self.assertEqual(len(ledger), 2)
        self.assertEqual(ledger[-1]["error_type"], "model_call_budget_exhausted")
        self.assertFalse(ledger[-1]["provider_called"])
        snapshot = runtime._model_ledger_snapshot(workflow_id)
        self.assertEqual(snapshot["model_calls"], 1)
        self.assertEqual(snapshot["model_budget_denials"], 1)

    def test_patch_request_count_uses_real_provider_ledger_records(self) -> None:
        runtime = self.server.runtime
        workflow_id = "7" * 24
        runtime._model_call_ledgers[workflow_id] = [
            {
                "provider_called": True,
                "purpose": "propose_protocol_dsl_patch",
            },
            {
                "provider_called": False,
                "purpose": "propose_protocol_dsl_patch",
            },
            {
                "provider_called": True,
                "purpose": "propose_protocol_intent_and_typed_dsl",
            },
        ]
        runtime._patch_attempt_ledgers[workflow_id] = []
        snapshot = runtime._model_ledger_snapshot(workflow_id)
        self.assertEqual(snapshot["model_calls"], 2)
        self.assertEqual(snapshot["patch_request_count"], 1)

    def test_generation_contract_exposes_only_canonical_workflow(self) -> None:
        status, contract, _ = self.request("/api/generation-contract")
        self.assertEqual(status, 200)
        self.assertEqual(contract["mode"], "canonical_typed_dsl_workflow")
        self.assertEqual(
            contract["generation_workflow"]["strategy"],
            "verifier_guided_search",
        )
        self.assertEqual(
            contract["generation_workflow"]["path"],
            "/api/generation-workflows",
        )
        serialized = json.dumps(contract)
        self.assertNotIn("generation-requests", serialized)
        self.assertNotIn("agent_result_callback", serialized)
        self.assertNotIn("adapter", serialized.lower())

    def test_removed_generation_request_and_agent_routes_return_not_found(self) -> None:
        for path, method in (
            ("/api/generation-agent", "GET"),
            ("/api/generation-requests", "POST"),
            ("/api/generation-requests/" + "a" * 24, "GET"),
            ("/api/generation-requests/" + "a" * 24 + "/agent-result", "POST"),
            ("/api/generation-requests/" + "a" * 24 + "/deepseek-run", "POST"),
        ):
            status, response, _ = self.request(
                path,
                method=method,
                payload={} if method == "POST" else None,
                client_header=method == "POST",
            )
            self.assertEqual(status, 404, path)
            self.assertEqual(response["error"], "not_found")

    def test_removed_reasoning_mode_is_rejected_instead_of_aliased(self) -> None:
        status, response, _ = self.request(
            "/api/generation-workflows",
            method="POST",
            payload={
                "natural_language": "Alice sends a nonce to Bob.",
                "security_goals": ["An honest execution exists."],
                "reasoning_mode": "vost_cot",
            },
            client_header=True,
        )
        self.assertEqual(status, 400)
        self.assertIn("reasoning_mode has been removed", response["message"])

    def test_history_and_health_expose_no_legacy_generation_or_adapter(self) -> None:
        status, history, _ = self.request("/api/history?limit=10")
        self.assertEqual(status, 200)
        self.assertNotIn(
            "generation_request",
            {row["type"] for row in history["items"]},
        )
        status, health, _ = self.request("/api/health")
        self.assertEqual(status, 200)
        serialized = json.dumps(health)
        self.assertNotIn("local_adapter", serialized)
        self.assertNotIn("adapter_loaded", serialized)
        self.assertNotIn("generation_agent_callback", serialized)


if __name__ == "__main__":
    unittest.main()
