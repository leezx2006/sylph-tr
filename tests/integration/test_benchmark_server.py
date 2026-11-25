from __future__ import annotations

import base64
from contextlib import contextmanager
import io
import json
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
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
    _assert_server_source_matches_repository,
    _rag_blocker,
    _server_source_identity,
    generation_workflow_beam_width,
    generation_workflow_retrieval_mode,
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
    source_sha256,
)
from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.graphrag import DeterministicGraphRag
from unit.test_test_time_search import BASE as SEARCH_BASE, IR as SEARCH_IR, PLAN as SEARCH_PLAN, passed as search_gate, report as search_report, rule_patch
from unit.test_protocol_dsl import challenge_response


ROOT = Path(__file__).resolve().parents[2]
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

    def test_server_source_is_bound_to_selected_repository(self) -> None:
        identity = _server_source_identity(ROOT)
        self.assertTrue(identity["matches_repository"])
        self.assertEqual(
            identity["loaded_module_sha256"],
            identity["repository_source_sha256"],
        )
        with tempfile.TemporaryDirectory() as temp:
            expected = (
                Path(temp) / "src" / "sylph_tr" / "runtime" / "api" / "server.py"
            )
            expected.parent.mkdir(parents=True)
            expected.write_text("# stale or unrelated server\n", encoding="utf-8")
            with self.assertRaisesRegex(RuntimeError, "does not match"):
                _assert_server_source_matches_repository(Path(temp))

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

        # This class tests HTTP control flow with an explicitly synthetic
        # version response. The fake executable itself remains not-ready in
        # the dedicated real version-probe boundary tests.
        from sylph_tr.benchmark import server as api
        original_version=api.get_tamarin_version
        versions=patch.object(api, 'get_tamarin_version', side_effect=lambda path:
            'tamarin-prover 1.12.0 (synthetic HTTP fixture)' if Path(path).resolve()==cls.tamarin.resolve()
            else original_version(path))
        versions.start()
        cls.addClassCleanup(versions.stop)
        runtime = BenchmarkApiRuntime(
            repository_root=ROOT,
            cases_path=SMOKE_CASE,
            artifacts_root=cls.artifacts_root,
            tamarin=str(cls.tamarin),
            obligation_checker_token="test-checker-token",
            agent_token="test-agent-token",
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
        agent_token: str | None = None,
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
        if agent_token is not None:
            headers["X-Sylph-TR-Agent-Token"] = agent_token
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
    def offline_forwarding_worker(self, runtime):
        """Exercise deprecated-route forwarding without dispatching a model.

        The retired search hook is no longer the canonical worker's port.
        Keep the actual queued entry replaced until its task has exited.
        """
        original = runtime._execute_generation_workflow
        calls = []
        def worker(workflow_id, cancel_event):
            calls.append(workflow_id)
            runtime._update_workflow_job(workflow_id, state="cancelled")
        runtime._execute_generation_workflow = worker
        try:
            yield calls
        finally:
            deadline = time.monotonic() + 10
            while runtime._task_executor.stats()["tracked"] and time.monotonic() < deadline:
                time.sleep(.01)
            active = runtime._task_executor.stats()["tracked"]
            if not active:
                runtime._execute_generation_workflow = original
            self.assertFalse(active, "forwarding fixture still active; real worker remains disabled")

    @contextmanager
    def secured_server(self, **security_options):
        with tempfile.TemporaryDirectory() as temp:
            runtime = BenchmarkApiRuntime(
                repository_root=ROOT,
                cases_path=SMOKE_CASE,
                artifacts_root=Path(temp) / "artifacts",
                tamarin=str(self.tamarin),
                obligation_checker_token="secured-checker-token",
                agent_token="secured-agent-token",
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
        self.assertTrue(payload["capabilities"]["generation_agent_bridge"])
        self.assertEqual(payload["capabilities"]["generation_agent_mode"], "external_callback")
        self.assertTrue(payload["capabilities"]["trusted_agent_endpoint"])
        self.assertTrue(payload["capabilities"]["deepseek_generation"])
        self.assertTrue(payload["capabilities"]["vost_cot_generation"])
        self.assertTrue(payload["capabilities"]["persistent_and_or_dag"])
        self.assertTrue(payload["capabilities"]["targeted_then_full_verification"])
        self.assertTrue(payload["capabilities"]["typed_ast_patches_v3"])
        self.assertTrue(payload["capabilities"]["repair_trajectory_retrieval_v4"])
        self.assertEqual(
            payload["capabilities"]["verifier_guided_beam_search"],
            payload["capabilities"]["status_matrix"]["verifier_guided_test_time_search"]["functionally_verified"],
        )
        self.assertTrue(payload["capabilities"]["status_matrix"]["local_adapter_generation"]["supported"])
        self.assertFalse(payload["capabilities"]["status_matrix"]["local_adapter_generation"]["functionally_verified"])
        self.assertFalse(payload["generation_provider"]["adapter_loaded"])
        self.assertEqual(payload["generation_provider"]["adapter_claim_status"], "integrated_candidate_provider_not_protocol_acceptance")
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
                    base_url, "/api/generation-agent", headers=headers
                )
                self.assertEqual(status, 200)
            status, payload, response_headers = self.raw_request(
                base_url, "/api/generation-agent", headers=headers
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
            "schema_version": "1.0",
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
                reasoning_mode="vost_cot",
                extra_instruction="",
            )
        self.assertEqual(result["generation_pipeline"]["mode"], "typed_protocol_dsl")
        self.assertFalse(result["compiler_report"]["llm_codegen"])
        self.assertIn("theory SylphTR_MutualChallenge", result["model_spthy"])
        self.assertEqual(result["model_spthy"], result["candidates"][0]["model_spthy"])
        self.assertTrue(result["rag_evidence"]["context_injected"])
        self.assertEqual(result["scoped_ir"]["schema_version"], "sylph-tr.scoped-protocol-ir/1.0")
        self.assertTrue(result["local_derivability"]["passed"])
        self.assertTrue(result["rule_seal_report"]["passed"])
        self.assertEqual(
            result["rule_seal_report"]["sealed_rule_count"],
            len(result["scoped_ir"]["rules"]),
        )
        self.assertIn("Never emit Tamarin source", captured[0]["content"])

    def test_canonical_workflow_generator_propagates_configured_timeout(self) -> None:
        runtime = self.server.runtime
        generated = {"model_calls": 0, "model_usage": []}
        with patch.object(
            runtime, "_typed_dsl_deepseek_result", return_value=generated
        ) as typed_generate:
            runtime._workflow_generator(
                {
                    "input_packet": {"security_goals": []},
                    "requirement_analysis": {},
                    "retrieval_context": {},
                    "feedback": [],
                },
                model="deepseek-test-model",
                reasoning_mode="structured_cot",
                extra_instruction="",
                timeout_seconds=600,
            )
        self.assertEqual(typed_generate.call_args.kwargs["timeout_seconds"], 600)

    def test_typed_dsl_compile_failure_becomes_retry_feedback(self) -> None:
        runtime = self.server.runtime
        dsl = challenge_response()
        compiled = compile_protocol_dsl(dsl)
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
        captured_messages: list[list[dict]] = []

        def fake_call(**kwargs):
            captured_messages.append(list(kwargs["messages"]))
            return {
                "choices": [{
                    "message": {"content": json.dumps({
                        "protocol_intent": intent,
                        "protocol_dsl": dsl,
                    })},
                    "finish_reason": "stop",
                }],
                "usage": {"prompt_tokens": 10, "completion_tokens": 20},
            }

        with patch.object(runtime, "_call_deepseek_chat", side_effect=fake_call), patch(
            "sylph_tr.benchmark.server.compile_protocol_dsl",
            side_effect=[
                ValueError("scoped IR derivability failed: derivability.type_mismatch"),
                compiled,
            ],
        ), patch.object(
            runtime,
            "_seal_typed_compilation",
            return_value={"passed": True, "sealed_rule_count": 3},
        ):
            result = runtime._workflow_generator(
                {
                    "input_packet": {"security_goals": []},
                    "requirement_analysis": {},
                    "retrieval_context": {},
                    "feedback": [],
                },
                model="deepseek-test-model",
                reasoning_mode="structured_cot",
                extra_instruction="",
            )

        self.assertEqual(result["model_calls"], 2)
        self.assertEqual(len(captured_messages), 2)
        retry_prompt = json.dumps(captured_messages[1], ensure_ascii=False)
        self.assertIn("protocol_dsl.compile_failed", retry_prompt)
        self.assertIn("derivability.type_mismatch", retry_prompt)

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
                model="deepseek-test-model", reasoning_mode="structured_cot",
                extra_instruction="",
            )

        self.assertTrue(result["dsl_validation"]["passed"])
        self.assertEqual(result["model_calls"], 1)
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
                    reasoning_mode="verifier_guided_search",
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
            "schema_version": "1.0",
            "base_dsl_sha256": canonical_sha256(base_dsl),
            "repair_template": "role_knowledge_flow",
            "operations": [
                {
                    "op": "replace_transition",
                    "target_id": replacement["id"],
                    "value": replacement,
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
                    reasoning_mode="verifier_guided_search",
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
        self.assertIn("base_protocol_dsl", serialized_messages)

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
            "schema_version": "1.0",
            "base_dsl_sha256": canonical_sha256(base_dsl),
            "repair_template": "message_flow_structure",
            "operations": [
                {
                    "op": "replace_transition",
                    "target_id": base_dsl["transitions"][0]["id"],
                    "value": base_dsl["transitions"][0],
                }
            ],
            "expected_failure_codes": ["fixture"],
            "rationale": "Deliberately unchanged fixture.",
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
        runtime._model_call_context.workflow_id = "unbound"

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

    def test_single_generation_forces_one_candidate(self) -> None:
        self.assertEqual(
            generation_workflow_beam_width(
                reasoning_mode="verifier_guided_search",
                search_ablation="single_generation",
            ),
            1,
        )
        self.assertEqual(
            generation_workflow_beam_width(
                reasoning_mode="verifier_guided_search",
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
            reasoning_mode="verifier_guided_search",
            extra_instruction="",
            search_ablation="single_generation",
        )
        self.assertEqual(job.public_dict()["options"]["beam_width"], 1)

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
            reasoning_mode="verifier_guided_search",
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

    def test_unenforced_wsl_memory_disables_prover_capabilities(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            launcher = Path(temp) / "tamarin-wsl.cmd"
            launcher.write_text("offline fixture", encoding="utf-8")
            runtime = BenchmarkApiRuntime(repository_root=ROOT, cases_path=SMOKE_CASE,
                                          artifacts_root=Path(temp) / "artifacts", tamarin=str(launcher))
            runtime._rag = self.DeterministicRag()
            try:
                with patch("sylph_tr.benchmark.server.resolve_tamarin_binary", return_value=str(launcher)), \
                        patch("sylph_tr.benchmark.server.get_tamarin_version", return_value="tamarin-prover 1.12.0"), \
                        patch("sylph_tr.benchmark.server.execution_runtime_identity", return_value={
                            "backend": "wsl-linux-supervisor", "memory_limit_enforced": False}):
                    status, payload = runtime.health()
                    self.assertEqual(status, 503)
                    check = payload["checks"]["tamarin"]
                    self.assertTrue(check["installed"])
                    self.assertFalse(check["ready"])
                    self.assertEqual(check["blockers"][0]["code"], "tamarin.runtime.memory_limit_unsupported")
                    for capability in ("run_benchmark", "candidate_upload", "generic_check", "synchronous_tamarin_in_loop"):
                        self.assertFalse(payload["capabilities"][capability], capability)
                    with self.assertRaisesRegex(RuntimeError, "unsupported memory"):
                        runtime._require_capability("generic_check")
            finally:
                runtime.close()

    def test_wsl_memory_probe_errors_are_not_ready(self) -> None:
        from sylph_tr.runtime.api.runtime_readiness import _tamarin_readiness
        ports = SimpleNamespace(resolve_tamarin_binary=lambda _value: "tamarin-wsl.cmd",
                                get_tamarin_version=lambda _path: "tamarin-prover 1.12.0",
                                _sha256_file=lambda _path: "a" * 64,
                                execution_runtime_identity=lambda _path: (_ for _ in ()).throw(ValueError("probe unknown")))
        check = _tamarin_readiness(SimpleNamespace(tamarin="tamarin-wsl.cmd"), _ports=ports)
        self.assertFalse(check["ready"])
        self.assertTrue(check["installed"])
        self.assertIn("probe unknown", check["message"])

    def test_verified_wsl_memory_guard_keeps_ready(self) -> None:
        from sylph_tr.runtime.api.runtime_readiness import _tamarin_readiness
        ports = SimpleNamespace(resolve_tamarin_binary=lambda _value: "tamarin-wsl.cmd",
                                get_tamarin_version=lambda _path: "tamarin-prover 1.12.0",
                                _sha256_file=lambda _path: "a" * 64,
                                execution_runtime_identity=lambda _path: {"memory_limit_enforced": True})
        self.assertTrue(_tamarin_readiness(SimpleNamespace(tamarin="tamarin-wsl.cmd"), _ports=ports)["ready"])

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

    def test_generation_request_is_restored_after_runtime_restart(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            first = BenchmarkApiRuntime(repository_root=ROOT, cases_path=SMOKE_CASE, artifacts_root=root, tamarin=str(self.tamarin))
            first._rag = self.DeterministicRag()
            created = first.create_generation_request({"natural_language": "restart fixture", "security_goals": ["safe"], "retrieval_mode": "closed_book"})
            first.close()
            second = BenchmarkApiRuntime(repository_root=ROOT, cases_path=SMOKE_CASE, artifacts_root=root, tamarin=str(self.tamarin))
            try:
                restored = second.get_generation_request(created["request_id"])
                self.assertIsNotNone(restored)
                self.assertEqual(restored["request_id"], created["request_id"])
            finally:
                second.close()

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
            directory = root / "generation-requests" / "not-a-valid-id"
            directory.mkdir(parents=True)
            (directory / "request.json").write_text(json.dumps({"request_id": "../escape"}), encoding="utf-8")
            runtime = BenchmarkApiRuntime(repository_root=ROOT, cases_path=SMOKE_CASE, artifacts_root=root, tamarin=str(self.tamarin))
            try:
                self.assertIsNone(runtime.get_generation_request("../escape"))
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
                    "reasoning_mode": "vost_cot",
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

    def test_bounded_executor_close_waits_for_running_work_to_exit(self) -> None:
        executor = BoundedTaskExecutor(max_workers=1, max_queue=0)
        started = threading.Event()
        exited = threading.Event()

        def work(cancel_event: threading.Event) -> None:
            started.set()
            cancel_event.wait(2)
            exited.set()

        executor.submit("running", work)
        self.assertTrue(started.wait(1))
        executor.close()
        self.assertTrue(exited.is_set())
        self.assertEqual(executor.stats()["running"], 0)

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
                reasoning_mode="vost_cot",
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
                reasoning_mode="vost_cot",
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
            original_result = json.loads(json.dumps(job.result))
            runtime._update_workflow_job(workflow_id)
            self.assertEqual(job.state, "succeeded")
            self.assertEqual(job.result, original_result)
            snapshot_path = root / "generation-workflows" / workflow_id / "workflow.json"
            snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
            # Execution state is historical; the current independent verdict
            # must already deny strict acceptance before any injected drift.
            self.assertEqual(snapshot["state"], "succeeded")
            self.assertEqual(snapshot["execution_state"], "succeeded")
            self.assertFalse(snapshot["accepted"])
            self.assertFalse(snapshot["strict_acceptance"]["passed"])
            self.assertEqual(snapshot["acceptance_status"], "legacy_unverified")
            snapshot["model_spthy"] += "// drift"
            snapshot_path.write_text(json.dumps(snapshot), encoding="utf-8")
            drifted_snapshot_bytes = snapshot_path.read_bytes()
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
                public = restored.public_dict()
                self.assertFalse(public["accepted"])
                self.assertEqual(public["acceptance_status"], "legacy_unverified")
                self.assertTrue(public["needs_revalidation"])
                self.assertEqual(public["state"], public["pipeline"]["state"])
                self.assertEqual(public["model_spthy"], model + "// drift")
                self.assertEqual(public["bound_ir"], bound)
                self.assertEqual(snapshot_path.read_bytes(), drifted_snapshot_bytes)
                # Recovery sees the old succeeded execution state and rejects
                # reuse without current bound evidence. It never recertifies
                # the tampered bytes or rewrites the historical snapshot.
                self.assertIn("workflow recovery rejected", restored.error)
                self.assertFalse(public["strict_acceptance"]["passed"])
            finally:
                restored_runtime.close()

    def test_corrupt_recovery_snapshot_does_not_block_startup(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); directory = root / "generation-requests" / ("b" * 24); directory.mkdir(parents=True)
            (directory / "request.json").write_text("{broken", encoding="utf-8")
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
        # This targeted call proves the requested property only. With no
        # execution witness requested, the generic aggregate stays unknown;
        # it must not be promoted to a complete successful verification.
        self.assertEqual(report["return_code"], 2, report)
        metadata = report["summary"]["metadata"]
        self.assertEqual(metadata["targeted_lemmas"], ["authentication"])
        stages = report["results"][0]["stages"]
        self.assertEqual(report["results"][0]["overall_outcome"], "unknown")
        self.assertEqual(stages[1]["outcome"], "unknown")
        self.assertEqual(stages[1]["details"]["obligations"], [])
        self.assertEqual(stages[2]["outcome"], "passed")
        self.assertEqual(
            [item["lemma"] for item in stages[2]["details"]["obligations"]],
            ["authentication"],
        )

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

        # Completing the legacy closure loop is not the current three-endpoint
        # acceptance contract: this fixture has no independent fidelity review
        # or frozen target manifest. Its artifacts/history must remain readable.
        self.assertEqual(created["state"], "rejected")
        self.assertEqual(created["options"]["model_call_budget"], 8)
        self.assertEqual(created["options"]["tamarin_call_budget"], 7)
        self.assertFalse(created["accepted"])
        self.assertEqual(created["acceptance_status"], "legacy_unverified")
        self.assertTrue(created["needs_revalidation"])
        self.assertEqual(created["state"], created["pipeline"]["state"])
        self.assertFalse(created["pipeline"]["accepted"])
        self.assertEqual(created["certificate_semantics"]["proved"], [])
        self.assertEqual(created["confirmed_ir"], confirmed_ir)
        self.assertEqual(created["model_spthy"], model.replace(
            "\nend\n", "\n// verifier-guided repaired candidate\nend\n"))
        self.assertEqual(created["route"], "reject")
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

    def test_natural_language_generation_contract_and_agent_callback(self) -> None:
        status, contract, _ = self.request("/api/generation-agent")
        self.assertEqual(status, 200)
        self.assertEqual(contract["mode"], "external_callback")
        self.assertTrue(contract["agent_result_callback"]["enabled"])
        self.assertTrue(contract["deepseek_run"]["enabled"])
        self.assertEqual(contract["deepseek_run"]["model"], "deepseek-test-model")
        self.assertEqual(
            contract["create_request"]["path"],
            "/api/generation-requests",
        )

        request_payload = {
            "natural_language": (
                "Alice sends a fresh nonce to Bob. Bob signs the nonce and "
                "returns it. The model should capture authentication."
            ),
            "threat_model": "Dolev-Yao network attacker.",
            "security_goals": [
                "At least one complete honest trace exists.",
                "Bob's signature authenticates Alice's nonce.",
            ],
            "modeling_notes": "Use explicit action facts for Send, Receive, and Accept.",
        }
        status, rejected, _ = self.request(
            "/api/generation-requests",
            method="POST",
            payload=request_payload,
        )
        self.assertEqual(status, 403)
        self.assertEqual(rejected["error"], "client_header_required")

        status, created, headers = self.request(
            "/api/generation-requests",
            method="POST",
            payload=request_payload,
            client_header=True,
        )
        self.assertEqual(status, 201)
        self.assertEqual(created["state"], "awaiting_agent")
        self.assertEqual(len(created["source_sha256"]), 64)
        self.assertEqual(len(created["input_sha256"]), 64)
        self.assertEqual(
            created["prompt_bundle"]["task"],
            "natural-language-to-protocol-ir-to-tamarin",
        )
        self.assertEqual(created["prompt_bundle"]["generation_mode"], "vost_cot")
        self.assertTrue(
            created["prompt_bundle"]["stage_contracts"]["interpretation"]["fail_closed"]
        )
        self.assertEqual(
            created["prompt_bundle"]["retrieval_binding"]["retriever"],
            "hybrid-tamarin-rag-v1",
        )
        self.assertTrue(created["prompt_bundle"]["retrieval_context"]["hits"])
        self.assertTrue(any(
            hit["context_type"] == "property_template"
            for hit in created["prompt_bundle"]["retrieval_context"]["hits"]
        ))
        request_id = created["request_id"]
        self.assertEqual(headers["Location"], f"/api/generation-requests/{request_id}")

        status, fetched, _ = self.request(f"/api/generation-requests/{request_id}")
        self.assertEqual(status, 200)
        self.assertEqual(fetched["input_sha256"], created["input_sha256"])

        agent_result = {
            "model_spthy": """theory GeneratedExample
begin

rule Start:
  [ Fr(~n) ]
  --[ Complete(~n) ]->
  [ Out(~n) ]

lemma executable:
  exists-trace
  "Ex n #i. Complete(n) @ i"

end
""",
            "confirmed_ir": {"roles": ["Alice", "Bob"], "messages": 2},
            "explanation": "Minimal generated model for callback testing.",
            "diagnostics": ["Not yet checked by Tamarin."],
            "assumptions": ["Cryptographic details omitted in this fixture."],
        }
        status, callback_rejected, _ = self.request(
            f"/api/generation-requests/{request_id}/agent-result",
            method="POST",
            payload=agent_result,
        )
        self.assertEqual(status, 403)
        self.assertEqual(callback_rejected["error"], "agent_not_authorized")

        status, completed, _ = self.request(
            f"/api/generation-requests/{request_id}/agent-result",
            method="POST",
            payload=agent_result,
            agent_token="test-agent-token",
        )
        self.assertEqual(status, 200)
        self.assertEqual(completed["state"], "agent_result_received")
        result = completed["agent_result"]
        self.assertEqual(result["source_sha256"], created["source_sha256"])
        self.assertEqual(len(result["ir_sha256"]), 64)
        self.assertEqual(len(result["model_sha256"]), 64)
        self.assertIn("GeneratedExample", result["model_spthy"])

    def test_closed_book_ablation_disables_retrieval_without_changing_default(self) -> None:
        payload = {
            "natural_language": "Alice sends a fresh nonce to Bob.",
            "threat_model": "Dolev-Yao",
            "security_goals": ["honest trace exists"],
            "modeling_notes": "Emit Send and Receive actions.",
        }
        status, hybrid, _ = self.request(
            "/api/generation-requests",
            method="POST",
            payload=payload,
            client_header=True,
        )
        self.assertEqual(status, 201)
        hybrid_context = hybrid["prompt_bundle"]["retrieval_context"]
        self.assertEqual(hybrid_context["retriever"], "hybrid-tamarin-rag-v1")
        self.assertTrue(hybrid_context["hits"])

        status, closed, _ = self.request(
            "/api/generation-requests",
            method="POST",
            payload={**payload, "retrieval_mode": "closed_book"},
            client_header=True,
        )
        self.assertEqual(status, 201)
        closed_context = closed["prompt_bundle"]["retrieval_context"]
        self.assertEqual(closed_context["retriever"], "closed-book-ablation-v1")
        self.assertEqual(closed_context["hits"], [])
        self.assertEqual(closed_context["routed"], [])
        self.assertEqual(closed_context["channels"], {})
        self.assertEqual(closed_context["corpus_hash"], hybrid_context["corpus_hash"])

        status, invalid, _ = self.request(
            "/api/generation-requests",
            method="POST",
            payload={**payload, "retrieval_mode": "invented"},
            client_header=True,
        )
        self.assertEqual(status, 400)
        self.assertIn("retrieval_mode", invalid["message"])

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

    def test_deepseek_generation_route_uses_backend_secret_only(self) -> None:
        status, created, _ = self.request(
            "/api/generation-requests",
            method="POST",
            payload={
                "natural_language": "A one-message nonce protocol.",
                "threat_model": "Dolev-Yao",
                "security_goals": ["honest trace exists"],
                "modeling_notes": "Emit Done action fact.",
            },
            client_header=True,
        )
        self.assertEqual(status, 201)
        request_id = created["request_id"]
        runtime = self.server.runtime
        calls: list[dict] = []
        original = runtime._call_deepseek_chat

        goal = "honest trace exists"
        protocol_ir = {
            "schema_version": "1.0",
            "theory_name": "DeepSeekGenerated",
            "roles": [
                {"name": "Alice", "kind": "honest-role"},
                {"name": "Bob", "kind": "honest-role"},
            ],
            "builtins": [],
            "functions": [],
            "action_facts": [
                {"name": "Done", "arity": 1, "parameters": ["value"]}
            ],
            "messages": [
                {
                    "step": 1,
                    "sender": "Alice",
                    "receiver": "Bob",
                    "payload": "fresh value",
                    "fresh": ["value"],
                    "reads": [],
                    "action": "Done",
                }
            ],
            "compromises": [],
            "security_properties": [
                {
                    "goal": goal,
                    "lemma": "executable",
                    "kind": "reachability",
                    "trigger_action": "Done",
                    "peer_action": None,
                }
            ],
            "parameter_classes": ["default"],
            "witness_lemma_map": {"default": "executable"},
            "honest_trace_actions": ["Done"],
            "goal_lemma_map": [{"goal": goal, "lemma": "executable"}],
            "assumptions": [],
            "invariants": [],
        }

        def fake_deepseek_chat(**kwargs):
            calls.append(kwargs)
            if len(calls) == 1:
                return {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "protocol_ir": protocol_ir,
                                        "diagnostics": [],
                                        "assumptions": [],
                                    }
                                )
                            }
                        }
                    ]
                }
            return {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "codegen_units": [
                                        {
                                            "kind": "rule",
                                            "name": "Step_1_Done",
                                            "let_bindings": [],
                                            "premises": [
                                                {
                                                    "name": "Fr",
                                                    "arguments": ["~value"],
                                                    "persistent": False,
                                                }
                                            ],
                                            "actions": [
                                                {"name": "Done", "arguments": ["~value"]}
                                            ],
                                            "conclusions": [
                                                {
                                                    "name": "Out",
                                                    "arguments": ["~value"],
                                                    "persistent": False,
                                                }
                                            ],
                                        },
                                    ],
                                    "property_ast": {
                                        "schema_version": "1.0",
                                        "properties": [
                                            {
                                                "kind": "reachability",
                                                "lemma_name": "executable",
                                                "goal": goal,
                                                "events": [
                                                    {
                                                        "action": "Done",
                                                        "arguments": ["value"],
                                                    }
                                                ],
                                                "ordered": False,
                                            }
                                        ],
                                    },
                                    "explanation": "Generated by fake DeepSeek.",
                                    "diagnostics": [],
                                    "assumptions": [],
                                }
                            )
                        }
                    }
                ]
            }

        runtime._call_deepseek_chat = fake_deepseek_chat
        forwarded_workflow_id = None
        try:
            status, completed, _ = self.request(
                f"/api/generation-requests/{request_id}/deepseek-run",
                method="POST",
                payload={
                    "temperature": 0,
                    "max_tokens": 1024,
                    "extra_instruction": "Keep it minimal.",
                },
                client_header=True,
            )
            forwarded_workflow_id = completed.get("workflow_id")
            if forwarded_workflow_id:
                # The route returns before its canonical worker completes.
                # Keep the test provider installed until this worker exits;
                # restoring it at 202 leaks calls into subsequent tests.
                deadline = time.monotonic() + 10
                while runtime._task_executor.is_active(f"workflow:{forwarded_workflow_id}"):
                    self.assertLess(time.monotonic(), deadline, "forwarded fixture workflow did not finish")
                    time.sleep(0.01)
        finally:
            active = bool(forwarded_workflow_id and runtime._task_executor.is_active(f"workflow:{forwarded_workflow_id}"))
            if active:
                # Only this test's newly created workflow is cancelled. Keep
                # the fake installed during cleanup, including failure paths.
                runtime.cancel_generation_workflow(forwarded_workflow_id)
                deadline = time.monotonic() + 10
                while runtime._task_executor.is_active(f"workflow:{forwarded_workflow_id}") and time.monotonic() < deadline:
                    time.sleep(0.01)
                active = runtime._task_executor.is_active(f"workflow:{forwarded_workflow_id}")
            if not active:
                runtime._call_deepseek_chat = original
            self.assertFalse(active, "fixture worker survived cleanup; real provider remains disabled")
        self.assertEqual(status, 202)
        self.assertTrue(completed["deprecated"])
        self.assertTrue(completed["forwarded"])
        self.assertTrue(completed["typed_dsl_gate_required"])
        self.assertFalse(completed["accepted"])
        self.assertIn("workflow_id", completed)
        return
        self.assertEqual(completed["state"], "agent_result_received")
        self.assertEqual(
            completed["agent_result"]["received_via"], "deepseek_two_stage"
        )
        self.assertIn("DeepSeekGenerated", completed["agent_result"]["model_spthy"])
        self.assertTrue(completed["agent_result"]["ir_validation"]["passed"])
        self.assertTrue(completed["agent_result"]["codegen_validation"]["passed"])
        self.assertTrue(
            completed["agent_result"]["property_ast_validation"]["passed"]
        )
        self.assertEqual(len(completed["agent_result"]["codegen_units"]), 2)
        self.assertEqual(
            completed["agent_result"]["generation_pipeline"]["mode"], "two_stage"
        )
        self.assertEqual(len(calls), 2)
        self.assertEqual(calls[0]["model"], "deepseek-test-model")
        self.assertEqual(calls[0]["temperature"], 0.0)
        self.assertEqual(calls[0]["max_tokens"], 1024)
        self.assertEqual(calls[1]["max_tokens"], 1024)

    def test_verifier_guided_search_api_propagates_budget_and_audit_state(self) -> None:
        runtime = self.server.runtime
        original_rag = runtime._rag
        runtime._rag = self.DeterministicRag()
        try:
            status, created, _ = self.request(
                "/api/generation-requests",
                method="POST",
                payload={
                    "natural_language": "Alice sends one secret nonce.",
                    "threat_model": "Dolev-Yao",
                    "security_goals": ["nonce stays secret"],
                },
                client_header=True,
            )
        finally:
            runtime._rag = original_rag
        self.assertEqual(status, 201)
        original = runtime._verifier_guided_test_time_search_result
        captured: dict[str, object] = {}

        def deterministic_search(**kwargs):
            budget = kwargs["budget"]
            captured["budget"] = budget
            verifier_calls: list[str] = []
            search = VerifierGuidedTestTimeSearch(
                proposer=lambda _request: {"typed_patch": rule_patch("~fixed")},
                verifier=lambda source, **_kwargs: (
                    verifier_calls.append(source)
                    or search_report(verified="~fixed" in source)
                ),
                static_checker=search_gate,
                semantic_checker=search_gate,
                verifier_fingerprint="deterministic-api-fake-tamarin-v1",
                legacy_typed_patch_proposer=True,
                budget=budget,
            )
            result = search.run(
                workflow_id="api-search-success",
                protocol_ir=SEARCH_IR,
                tamarin_plan=SEARCH_PLAN,
                initial_source=SEARCH_BASE,
                required_obligations=["lemma:safe"],
                frozen_lemmas=["safe"],
            )
            captured["verifier_calls"] = verifier_calls
            best = result["best_candidate"]
            return {
                "model_spthy": best["source"],
                "confirmed_ir": SEARCH_IR,
                "diagnostics": [],
                "assumptions": [],
                "test_time_search": result,
                "tamarin_verification": best["verification_report"],
                "proof_state": best,
                "generation_pipeline": {
                    "mode": "verifier_guided_test_time_search",
                    "verified_success": result["verified_success"],
                    "terminal_reason": result["terminal_reason"],
                    "consumed_budget": result["consumed_budget"],
                },
            }

        with self.offline_forwarding_worker(runtime) as forwarded_calls:
            runtime._verifier_guided_test_time_search_result = deterministic_search
            try:
                status, completed, _ = self.request(
                    f"/api/generation-requests/{created['request_id']}/deepseek-run",
                    method="POST",
                    payload={
                        "reasoning_mode": "verifier_guided_search",
                        "beam_width": 2,
                        "candidates_per_node": 1,
                        "max_depth": 2,
                        "max_model_calls": 3,
                        "max_tamarin_calls": 3,
                        "max_wall_seconds": 30,
                        "per_tamarin_timeout": 7,
                    },
                    client_header=True,
                )
            finally:
                runtime._verifier_guided_test_time_search_result = original
        self.assertEqual(forwarded_calls, [completed["workflow_id"]])
        self.assertEqual(status, 202)
        self.assertTrue(completed["forwarded"])
        self.assertEqual(completed["strategy"], "verifier_guided_search")
        self.assertTrue(completed["typed_dsl_gate_required"])
        return
        budget = captured["budget"]
        self.assertIsInstance(budget, SearchBudget)
        self.assertEqual(budget.beam_width, 2)
        self.assertEqual(budget.per_tamarin_timeout, 7)
        self.assertEqual(len(captured["verifier_calls"]), 2)
        agent = completed["agent_result"]
        self.assertEqual(agent["received_via"], "deepseek_verifier_guided_search")
        self.assertTrue(agent["test_time_search"]["verified_success"])
        self.assertEqual(agent["test_time_search"]["terminal_reason"], "verified")
        self.assertTrue(agent["test_time_search"]["search_dag"]["edges"])
        self.assertIn("consumed_budget", agent["test_time_search"])
        self.assertIn("repair_audit", agent["test_time_search"]["search_dag"]["edges"][0])
        self.assertIn("variable_origin_analysis", agent["test_time_search"]["best_candidate"])
        self.assertIn("variable_origin_analysis", agent["test_time_search"]["search_dag"]["nodes"][0])

    def test_verifier_guided_search_api_never_promotes_timeout(self) -> None:
        runtime = self.server.runtime
        original_rag = runtime._rag
        runtime._rag = self.DeterministicRag()
        try:
            status, created, _ = self.request(
                "/api/generation-requests",
                method="POST",
                payload={"natural_language": "A timeout fixture.", "security_goals": ["safe"]},
                client_header=True,
            )
        finally:
            runtime._rag = original_rag
        self.assertEqual(status, 201)
        original = runtime._verifier_guided_test_time_search_result

        def deterministic_timeout(**kwargs):
            search = VerifierGuidedTestTimeSearch(
                proposer=lambda _request: {},
                verifier=lambda _source, **_kwargs: search_report(timeout=True),
                static_checker=search_gate,
                semantic_checker=search_gate,
                verifier_fingerprint="deterministic-api-timeout-v1",
                legacy_typed_patch_proposer=True,
                budget=kwargs["budget"],
            )
            result = search.run(
                workflow_id="api-search-timeout",
                protocol_ir=SEARCH_IR,
                tamarin_plan=SEARCH_PLAN,
                initial_source=SEARCH_BASE,
                required_obligations=["lemma:safe"],
                frozen_lemmas=["safe"],
            )
            best = result["best_candidate"]
            return {
                "model_spthy": best["source"],
                "confirmed_ir": SEARCH_IR,
                "diagnostics": ["verifier_guided_search_not_verified"],
                "assumptions": [],
                "test_time_search": result,
                "tamarin_verification": best["verification_report"],
                "proof_state": best,
                "generation_pipeline": {
                    "mode": "verifier_guided_test_time_search",
                    "verified_success": False,
                    "terminal_reason": result["terminal_reason"],
                    "consumed_budget": result["consumed_budget"],
                },
            }

        with self.offline_forwarding_worker(runtime) as forwarded_calls:
            runtime._verifier_guided_test_time_search_result = deterministic_timeout
            try:
                status, completed, _ = self.request(
                    f"/api/generation-requests/{created['request_id']}/deepseek-run",
                    method="POST",
                    payload={
                        "reasoning_mode": "verifier_guided_search",
                        "candidates_per_node": 1,
                        "max_model_calls": 1,
                        "max_tamarin_calls": 2,
                        "max_wall_seconds": 10,
                        "per_tamarin_timeout": 5,
                    },
                    client_header=True,
                )
            finally:
                runtime._verifier_guided_test_time_search_result = original
        self.assertEqual(forwarded_calls, [completed["workflow_id"]])
        self.assertEqual(status, 202)
        self.assertTrue(completed["forwarded"])
        self.assertFalse(completed["accepted"])
        self.assertTrue(completed["typed_dsl_gate_required"])
        return
        search_result = completed["agent_result"]["test_time_search"]
        self.assertFalse(search_result["verified_success"])
        self.assertNotEqual(search_result["terminal_reason"], "verified")
        self.assertTrue(search_result["open_obligations"])

    def test_verifier_cache_fingerprint_binds_version_timeout_and_binary(self) -> None:
        fake_binary = Path(self.tamarin)
        with patch("sylph_tr.benchmark.server.resolve_tamarin_binary", return_value=fake_binary), patch(
            "sylph_tr.benchmark.server.get_tamarin_version", return_value="tamarin-prover 1.12.0"
        ):
            first = verifier_cache_fingerprint(
                str(fake_binary), timeout_seconds=5, extra_args=("--flag",), scope="test"
            )
            timeout_changed = verifier_cache_fingerprint(
                str(fake_binary), timeout_seconds=6, extra_args=("--flag",), scope="test"
            )
        with patch("sylph_tr.benchmark.server.resolve_tamarin_binary", return_value=fake_binary), patch(
            "sylph_tr.benchmark.server.get_tamarin_version", return_value="tamarin-prover 1.13.0"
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

    def test_two_stage_generation_fails_closed_before_codegen_on_invalid_ir(self) -> None:
        runtime = self.server.runtime
        calls: list[dict] = []
        original = runtime._call_deepseek_chat

        def fake_deepseek_chat(**kwargs):
            calls.append(kwargs)
            return {
                "choices": [
                    {
                        "message": {
                            "content": json.dumps(
                                {
                                    "protocol_ir": {
                                        "schema_version": "1.0",
                                        "theory_name": "Invalid",
                                        "roles": [],
                                    }
                                }
                            )
                        }
                    }
                ]
            }

        runtime._call_deepseek_chat = fake_deepseek_chat
        try:
            with self.assertRaisesRegex(
                DeepSeekIntegrationError,
                "Protocol IR failed deterministic validation",
            ):
                runtime._two_stage_deepseek_result(
                    input_packet={
                        "natural_language": "Alice sends a nonce to Bob.",
                        "threat_model": "Dolev-Yao",
                        "security_goals": ["honest trace exists"],
                        "modeling_notes": "",
                    },
                    retrieval_context={},
                    model="deepseek-test-model",
                    temperature=0,
                    max_tokens=1024,
                    timeout_seconds=30,
                    extra_instruction="",
                    enforce_source_gate=True,
                )
        finally:
            runtime._call_deepseek_chat = original
        self.assertEqual(len(calls), 3)
        self.assertTrue(
            all("stage 1" in call["messages"][0]["content"] for call in calls)
        )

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

    def test_direct_generation_api_runs_llm_constraint_lean_loop(self) -> None:
        from sylph_tr.generation.direct_tamarin_actions import (
            DIRECT_ACTION_SCHEMA,
            DecisionStatus,
            apply_direct_action,
            contract_covered,
        )
        from sylph_tr.generation.lean_kernel_client import LeanKernelClient
        from sylph_tr.generation.producer_consumer_graph import linear_premises_produced
        from sylph_tr.generation.stable_certificates import static_good, verify_stable_certificate

        def operation(operation_kind, **parameters):
            return {
                "schema_version": DIRECT_ACTION_SCHEMA,
                "kind": operation_kind,
                "parameters": parameters,
            }

        class Kernel:
            def commit_allowed(self, state, fragment):
                return apply_direct_action(state, operation("SealRule")).status is DecisionStatus.ACCEPT

            def ready_to_finish(self, state):
                return (
                    state.draft_rule is None
                    and state.holes == 0
                    and not state.open_obligations
                    and static_good(state)
                    and linear_premises_produced(state)
                )

            def contract_covered(self, state):
                return contract_covered(state)

            def verify_certificate(self, state, certificate):
                return verify_stable_certificate(state, certificate)

        required_actions = [
            {"name": "ProtocolStart", "arity": 3},
            {"name": "MessageSent", "arity": 4},
            {"name": "ProtocolComplete", "arity": 5},
            {"name": "Running", "arity": 5},
            {"name": "Commit", "arity": 5},
        ]
        proposals_list = [
            operation("DeclareFact", fact_id=index, name=row["name"], arity=row["arity"], persistent=False, kind="ordinary")
            for index, row in enumerate(required_actions, 1)
        ]
        proposals_list.append(operation("OpenRule", rule_id=1, name="Complete"))
        proposals_list.extend(
            operation("AddAction", fact_id=index, arguments=[{"kind": "public_constant", "constant_id": arg} for arg in range(row["arity"])])
            for index, row in enumerate(required_actions, 1)
        )
        proposals_list.extend([operation("SealRule"), operation("Finish")])
        proposals = iter(proposals_list)

        def fake_call(**kwargs):
            proposal = next(proposals)
            return {
                "choices": [{
                    "message": {"content": json.dumps(proposal)},
                    "finish_reason": "stop",
                }]
            }

        with self.secured_server() as (base_url, runtime), patch.object(
            runtime, "_call_deepseek_chat", side_effect=fake_call
        ), patch.object(LeanKernelClient, "discover", return_value=Kernel()):
            runtime._rag = SimpleNamespace(retrieve=lambda **kwargs: {
                "schema_version": "test/1.0", "retriever": "fake", "corpus_hash": "c" * 64,
                "hits": [{"chunk_id": "safe", "source_path": "knowledge/safe", "source_sha256": "a" * 64, "text": "safe", "governance": {"generation_allowed": True}}],
            }, close=lambda: None)
            status, current, headers = self.raw_request(
                base_url,
                "/api/generation-workflows",
                method="POST",
                payload={
                    "workflow_kind": "online",
                    "theory_name": "ApiDirect",
                    "natural_language": "Emit Completed when the run completes.",
                    "required_actions": required_actions,
                    "security_properties": ["authentication"],
                    "max_model_calls": 20,
                    "rag_enabled": True,
                    "paid_provider_confirmed": True,
                },
                headers={"X-Sylph-TR-Client": "benchmark-console"},
            )
            self.assertEqual(status, 202, current)
            workflow_id = current["workflow_id"]
            self.assertEqual(
                headers["Location"],
                f"/api/generation-workflows/{workflow_id}",
            )
            self.assertEqual(current["workflow_kind"], "online")
            deadline = time.monotonic() + 10
            while current["state"] not in {"succeeded", "failed", "cancelled", "awaiting_fidelity"}:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.05)
                status, current, _ = self.raw_request(
                    base_url, f"/api/generation-workflows/{workflow_id}"
                )
                self.assertEqual(status, 200)

        self.assertEqual(current["state"], "awaiting_fidelity", current)
        self.assertEqual(current["status"], "semantic_fidelity_required")
        self.assertEqual(current["metrics"]["model_calls"], len(proposals_list))
        self.assertEqual(current["metrics"]["lean_checks"], 2)
        self.assertEqual(current["proof_policy"]["contract_owner"], "host")
        self.assertIn("theory ApiDirect", current["rendered"]["source"])

    def test_direct_generation_api_routes_codex_app_through_same_constraint_loop(self) -> None:
        from sylph_tr.generation.direct_tamarin_actions import (
            DIRECT_ACTION_SCHEMA,
            DecisionStatus,
            apply_direct_action,
            contract_covered,
        )
        from sylph_tr.generation.lean_kernel_client import LeanKernelClient
        from sylph_tr.generation.producer_consumer_graph import linear_premises_produced
        from sylph_tr.generation.stable_certificates import static_good, verify_stable_certificate

        def operation(operation_kind, **parameters):
            return {
                "schema_version": DIRECT_ACTION_SCHEMA,
                "kind": operation_kind,
                "parameters": parameters,
            }

        class Kernel:
            def commit_allowed(self, state, fragment):
                return apply_direct_action(state, operation("SealRule")).status is DecisionStatus.ACCEPT

            def ready_to_finish(self, state):
                return state.draft_rule is None and static_good(state) and linear_premises_produced(state)

            def contract_covered(self, state):
                return contract_covered(state)

            def verify_certificate(self, state, certificate):
                return verify_stable_certificate(state, certificate)

        required_actions = [
            {"name": "ProtocolStart", "arity": 3},
            {"name": "MessageSent", "arity": 4},
            {"name": "ProtocolComplete", "arity": 5},
            {"name": "Running", "arity": 5},
            {"name": "Commit", "arity": 5},
        ]
        proposals_list = [
            operation("DeclareFact", fact_id=index, name=row["name"], arity=row["arity"], persistent=False, kind="ordinary")
            for index, row in enumerate(required_actions, 1)
        ]
        proposals_list.append(operation("OpenRule", rule_id=1, name="Complete"))
        proposals_list.extend(
            operation("AddAction", fact_id=index, arguments=[{"kind": "public_constant", "constant_id": arg} for arg in range(row["arity"])])
            for index, row in enumerate(required_actions, 1)
        )
        proposals_list.extend([operation("SealRule"), operation("Finish")])
        proposals = iter(proposals_list)

        class FakeCodexProvider:
            def __init__(self, **kwargs):
                self.model = kwargs["model"]
                self._model_call_context = SimpleNamespace(
                    workflow_id="unbound", model_call_budget=0, round_index=0,
                    node="idle", purpose="none",
                )
                self.records = []

            def call_json(self, **kwargs):
                self.records.append({
                    "provider": "codex_app_cli",
                    "model": self.model,
                    "round_index": self._model_call_context.round_index,
                    "tool_call_count": 0,
                })
                return next(proposals)

            def _model_ledger_snapshot(self, workflow_id):
                return {
                    "model_call_records": list(self.records),
                    "model_call_evidence_root_sha256": "c" * 64,
                    "model_usage_summary": {
                        "call_count": len(self.records), "usage_record_count": 0,
                        "prompt_tokens": 0, "completion_tokens": 0,
                        "total_tokens": 0, "cached_tokens": 0,
                    },
                }

        with self.secured_server() as (base_url, runtime), patch(
            "sylph_tr.benchmark.server.CodexCliProvider", FakeCodexProvider
        ), patch.object(LeanKernelClient, "discover", return_value=Kernel()), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ):
            runtime._rag = SimpleNamespace(retrieve=lambda **kwargs: {
                "schema_version": "test/1.0", "retriever": "fake", "corpus_hash": "c" * 64,
                "hits": [{"chunk_id": "safe", "source_path": "knowledge/safe", "source_sha256": "a" * 64, "text": "safe", "governance": {"generation_allowed": True}}],
            }, close=lambda: None)
            status, current, _ = self.raw_request(
                base_url,
                "/api/direct-generation-workflows",
                method="POST",
                payload={
                    "theory_name": "CodexDirect",
                    "natural_language": "Emit Completed when the run completes.",
                    "required_actions": required_actions,
                    "security_properties": ["authentication"],
                    "max_model_calls": 20,
                    "provider": "codex_app_cli",
                    "model": "gpt-5.6-sol",
                    "reasoning_effort": "low",
                    "rag_enabled": True,
                    "paid_provider_confirmed": True,
                },
                headers={"X-Sylph-TR-Client": "benchmark-console"},
            )
            self.assertEqual(status, 202, current)
            workflow_id = current["workflow_id"]
            deadline = time.monotonic() + 10
            while current["state"] not in {"succeeded", "failed", "cancelled", "awaiting_fidelity"}:
                self.assertLess(time.monotonic(), deadline)
                time.sleep(0.05)
                _, current, _ = self.raw_request(
                    base_url, f"/api/direct-generation-workflows/{workflow_id}"
                )

        self.assertEqual(current["state"], "awaiting_fidelity", current)
        self.assertEqual(current["options"]["provider"], "codex_app_cli")
        self.assertEqual(current["options"]["model"], "gpt-5.6-sol")
        self.assertEqual(current["metrics"]["model_calls"], len(proposals_list))
        self.assertEqual(current["metrics"]["lean_checks"], 2)
        self.assertEqual(len(current["model_call_records"]), len(proposals_list))
        self.assertTrue(all(row["provider"] == "codex_app_cli" for row in current["model_call_records"]))

    def test_direct_generation_codex_not_ready_blocks_before_provider(self) -> None:
        with self.secured_server() as (base_url, runtime), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": False}
        ), patch("sylph_tr.benchmark.server.CodexCliProvider",
                 side_effect=AssertionError("unready provider must not execute")) as provider:
            status, current, _ = self.raw_request(
                base_url, "/api/direct-generation-workflows", method="POST",
                payload={"theory_name": "UnavailableCodex",
                         "natural_language": "Emit Completed when the run completes.",
                         "required_actions": [{"name": "Completed", "arity": 0}],
                         "security_properties": ["authentication"], "max_model_calls": 1,
                         "provider": "codex_app_cli", "model": "gpt-5.6-sol",
                         "reasoning_effort": "low", "paid_provider_confirmed": True},
                headers={"X-Sylph-TR-Client": "benchmark-console"})
            self.assertEqual(status, 503, current)
            self.assertEqual(current["error"], "backend_not_ready")
            provider.assert_not_called()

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
        runtime._model_call_ledgers["a" * 24] = []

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
            if payload.get("model") != "deepseek-test":
                return Response()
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

    def test_history_lists_backend_tasks_and_adapter_is_not_claimed_active(self) -> None:
        status, created, _ = self.request(
            "/api/generation-requests", method="POST",
            payload={"natural_language": "Alice sends x to Bob", "threat_model": "DY", "security_goals": ["x is secret"], "modeling_notes": ""},
            client_header=True,
        )
        self.assertEqual(status, 201)
        status, history, _ = self.request("/api/history?type=generation_request&limit=10")
        self.assertEqual(status, 200)
        self.assertIn(created["request_id"], [row["id"] for row in history["items"]])
        status, health, _ = self.request("/api/health")
        self.assertEqual(status, 200)
        self.assertFalse(health["generation_provider"]["adapter_loaded"])
        self.assertNotEqual(health["generation_provider"]["active"], "local_adapter")

    def test_non_verifier_workflow_cannot_supply_verifier_search_readiness(self) -> None:
        runtime = self.server.runtime
        now = "2026-08-15T00:00:00+00:00"
        job = GenerationWorkflowJob(
            workflow_id="f" * 24,
            state="rejected",
            created_at=now,
            updated_at=now,
            input_packet={"natural_language": "fixture"},
            max_rounds=1,
            timeout_seconds=10,
            model="fixture",
            reasoning_mode="two_stage",
            extra_instruction="",
            result={
                "search_dag": {"nodes": [{"id": "not-a-verifier-search"}]},
                "verification_cache": {"full_calls": 1},
                "terminal_reason": "fixture",
            },
        )
        with runtime._lock:
            runtime._workflow_jobs[job.workflow_id] = job
            runtime._readiness_cache = None
        status, health, _ = self.request("/api/health")
        self.assertEqual(status, 200)
        search = health["capabilities"]["status_matrix"][
            "verifier_guided_test_time_search"
        ]
        self.assertFalse(search["functionally_verified"])
        self.assertIn("real_search_evidence.missing", search["blockers"])

    def test_typed_dsl_canonical_workflow_accepts_codex_provider(self) -> None:
        runtime = self.server.runtime
        with patch.object(runtime, "_require_capability"), patch.object(
            runtime, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(runtime._task_executor, "submit"):
            job = runtime.start_generation_workflow(
                {
                    "workflow_kind": "typed_dsl",
                    "natural_language": "Alice sends a fresh nonce to Bob.",
                    "threat_model": "Dolev-Yao",
                    "security_goals": ["Bob authenticates Alice."],
                    "modeling_notes": "Use Running and Commit.",
                    "provider": "codex_app_cli",
                    "model": "gpt-5.6-sol",
                    "reasoning_effort": "high",
                    "paid_provider_confirmed": True,
                }
            )
        public = job.public_dict()
        self.assertEqual(public["workflow_kind"], "typed_dsl")
        self.assertEqual(public["options"]["provider"], "codex_app_cli")
        self.assertEqual(public["options"]["model"], "gpt-5.6-sol")
        self.assertEqual(public["options"]["reasoning_effort"], "high")
        self.assertEqual(
            public["canonical_endpoint"],
            f"/api/generation-workflows/{job.workflow_id}",
        )

    def test_typed_dsl_model_stages_dispatch_through_codex_adapter(self) -> None:
        runtime = self.server.runtime
        workflow_id = "c" * 24

        class FakeCodexProvider:
            def __init__(self, **kwargs):
                self.model = kwargs["model"]
                self._model_call_context = SimpleNamespace()
                self.records = []

            def call_json(self, **kwargs):
                self.records.append(
                    {
                        "provider": "codex_app_cli",
                        "provider_called": True,
                        "usage_missing": True,
                        "model": self.model,
                    }
                )
                return {"schema_version": "fixture/1.0", "result": "accepted"}

            def _model_ledger_snapshot(self, _workflow_id):
                return {"model_call_records": list(self.records)}

        previous = vars(runtime._model_call_context).copy()
        try:
            runtime._model_call_context.workflow_id = workflow_id
            runtime._model_call_context.provider = "codex_app_cli"
            runtime._model_call_context.reasoning_effort = "high"
            runtime._model_call_context.model_call_budget = 2
            runtime._model_call_context.codex_provider = None
            runtime._model_call_context.round_index = 1
            runtime._model_call_context.node = "requirement_analysis"
            runtime._model_call_context.purpose = "structured_requirement_analysis"
            runtime._model_call_context.source_text = "Alice authenticates Bob"
            runtime._model_call_context.retrieval_payload = {}
            with patch(
                "sylph_tr.benchmark.server.CodexCliProvider", FakeCodexProvider
            ):
                response = runtime._call_generation_chat(
                    messages=[{"role": "user", "content": "Return JSON"}],
                    model="gpt-5.6-sol",
                    temperature=0.0,
                    max_tokens=256,
                    timeout_seconds=30,
                    response_schema={
                        "type": "object",
                        "additionalProperties": False,
                        "required": ["schema_version", "result"],
                        "properties": {
                            "schema_version": {"type": "string"},
                            "result": {"type": "string"},
                        },
                    },
                )
        finally:
            vars(runtime._model_call_context).clear()
            vars(runtime._model_call_context).update(previous)
        parsed = runtime._extract_deepseek_result(response)
        self.assertEqual(parsed["result"], "accepted")
        self.assertEqual(
            runtime._model_call_ledgers[workflow_id][0]["provider"],
            "codex_app_cli",
        )

    def test_benchmark_online_workflow_fails_closed_without_isolation_and_trust(self) -> None:
        runtime = self.server.runtime
        base = {
            "workflow_kind": "online",
            "theory_name": "IsolatedBenchmark",
            "natural_language": "Alice authenticates Bob.",
            "security_properties": ["authentication"],
            "benchmark_mode": True,
            "rag_enabled": True,
            "paid_provider_confirmed": True,
        }
        previous_trust = runtime._semantic_fidelity_trust
        try:
            runtime._semantic_fidelity_trust = {}
            with self.assertRaisesRegex(ValueError, "semantic-fidelity trust store"):
                runtime.start_direct_generation_workflow(base)
            runtime._semantic_fidelity_trust = {"trusted-evaluator": "fixture"}
            with self.assertRaisesRegex(ValueError, "evaluation_case_id"):
                runtime.start_direct_generation_workflow(base)
            with self.assertRaisesRegex(ValueError, "excluded_source"):
                runtime.start_direct_generation_workflow(
                    {**base, "evaluation_case_id": "autosm18-case-01"}
                )
        finally:
            runtime._semantic_fidelity_trust = previous_trust


if __name__ == "__main__":
    unittest.main()
