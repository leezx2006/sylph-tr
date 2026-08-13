from __future__ import annotations

import base64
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
    BenchmarkApiRuntime,
    BenchmarkApiServer,
    DeepSeekIntegrationError,
    RagNotReadyError,
    _rag_blocker,
    verifier_cache_fingerprint,
)
from sylph_tr.benchmark.doctor import deployment_doctor
from sylph_tr.generation import SearchBudget, VerifierGuidedTestTimeSearch, source_sha256
from tests.test_test_time_search import BASE as SEARCH_BASE, IR as SEARCH_IR, PLAN as SEARCH_PLAN, passed as search_gate, report as search_report, rule_patch


ROOT = Path(__file__).resolve().parents[1]
FAKE_TAMARIN = ROOT / "tests" / "fake_tamarin.py"
SMOKE_CASE = ROOT / "benchmarks" / "sylph_tr_legacy" / "cases" / "smoke_executable"


class BenchmarkApiTests(unittest.TestCase):
    class DeterministicRag:
        corpus_hash = "f" * 64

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
        self.assertEqual(
            payload["capabilities"]["derivcheck_timeout_seconds"],
            30,
        )
        self.assertTrue(payload["capabilities"]["obligation_hypergraph"])
        self.assertTrue(payload["capabilities"]["trusted_evidence_endpoint"])
        self.assertTrue(payload["capabilities"]["natural_language_generation"])
        self.assertTrue(payload["capabilities"]["generation_agent_bridge"])
        self.assertEqual(
            payload["capabilities"]["generation_agent_mode"],
            "external_callback",
        )
        self.assertTrue(payload["capabilities"]["trusted_agent_endpoint"])
        self.assertTrue(payload["capabilities"]["deepseek_generation"])
        self.assertTrue(payload["capabilities"]["vost_cot_generation"])
        self.assertTrue(payload["capabilities"]["persistent_and_or_dag"])
        self.assertTrue(payload["capabilities"]["targeted_then_full_verification"])
        self.assertTrue(payload["capabilities"]["typed_ast_patches_v3"])
        self.assertTrue(payload["capabilities"]["repair_trajectory_retrieval_v4"])

        self.assertTrue(payload["capabilities"]["verifier_guided_beam_search"])
        self.assertTrue(payload["capabilities"]["typed_hash_bound_patches"])
        self.assertTrue(payload["capabilities"]["langgraph_runtime"])
        self.assertTrue(payload["capabilities"]["obligation_guided_generation"])
        self.assertTrue(payload["capabilities"]["generation_constraint_gate"])
        self.assertTrue(payload["capabilities"]["obligation_aware_rag"])
        self.assertTrue(payload["capabilities"]["hybrid_rag"])
        self.assertTrue(payload["capabilities"]["rag_neural_vector_store"])
        self.assertEqual(payload["capabilities"]["rag_neural_vector_documents"], 26938)
        self.assertEqual(
            payload["capabilities"]["rag_retriever"],
            "hybrid-tamarin-rag-v1",
        )
        self.assertEqual(len(payload["capabilities"]["rag_corpus_hash"]), 64)
        self.assertEqual(
            payload["capabilities"]["generation_workflow_endpoint"],
            "/api/generation-workflows",
        )
        self.assertEqual(
            payload["capabilities"]["rag_retrieve_endpoint"],
            "/api/rag/retrieve",
        )
        self.assertEqual(payload["capabilities"]["deepseek_model"], "deepseek-test-model")
        self.assertEqual(
            headers["Access-Control-Allow-Origin"],
            "https://console.example",
        )

    def test_health_capabilities_are_derived_from_runtime_readiness(self) -> None:
        status, payload, _ = self.request("/api/health")
        self.assertEqual(status, 200)
        self.assertTrue(payload["checks"]["tamarin"]["ready"])
        self.assertTrue(payload["checks"]["rag"]["probe"]["passed"])
        self.assertEqual(payload["capabilities"]["generic_check"], payload["capabilities"]["readiness"]["generic_check"]["ready"])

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
        original_generator = runtime._workflow_generator
        original_verifier = runtime._workflow_verifier
        original_rag = runtime._rag
        generator_calls: list[dict] = []
        verifier_calls = 0

        class DeterministicWorkflowRag:
            corpus_hash = "f" * 64

            def retrieve(self, **_kwargs):
                return {
                    "schema_version": "3.0",
                    "retriever": "hybrid-tamarin-rag-v1",
                    "corpus_hash": self.corpus_hash,
                    "query_sha256": "e" * 64,
                    "obligation_ids": ["O_proof"],
                    "hits": [{"chunk_id": "fixture:workflow", "text": "typed rule fixture"}],
                }

        def fake_generator(payload, **_kwargs):
            generator_calls.append(dict(payload))
            return {"model_spthy": model, "confirmed_ir": confirmed_ir}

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
            runtime._workflow_generator = original_generator
            runtime._workflow_verifier = original_verifier
            runtime._rag = original_rag

        self.assertEqual(created["state"], "succeeded")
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
        self.assertEqual(created["retrieval"]["retriever"], "hybrid-tamarin-rag-v1")
        self.assertTrue(created["retrieval"]["hits"])
        self.assertEqual(len(created["retrieval_history"]), 2)
        self.assertTrue(generator_calls[0]["retrieval_context"]["hits"])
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
        finally:
            runtime._call_deepseek_chat = original
        self.assertEqual(status, 200)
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
        self.assertEqual(status, 200)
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
        self.assertEqual(status, 200)
        search_result = completed["agent_result"]["test_time_search"]
        self.assertFalse(search_result["verified_success"])
        self.assertNotEqual(search_result["terminal_reason"], "verified")
        self.assertTrue(search_result["open_obligations"])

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


if __name__ == "__main__":
    unittest.main()
