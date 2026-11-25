"""Service capabilities, readiness and isolated capability checks.

Functions operate on the single host runtime supplied by the facade; this
module owns no executor, locks, task dictionaries, or trust roots. Dependencies
are explicit immutable host ports. No runtime import of the HTTP facade.
"""
from __future__ import annotations

from dataclasses import dataclass
import json
import os
import re
import shutil
import subprocess
import time
import uuid
from copy import deepcopy
from dataclasses import field
from http import HTTPStatus
from pathlib import Path
from typing import Any, Mapping
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob


@dataclass(frozen=True)
class Dependencies:
    """Host callbacks, type identities and policy values used by this service."""
    CanonicalWorkflowJob: Any
    CaseValidationError: Any
    DERIVATION_CHECK_TIMEOUT_SECONDS: Any
    DeterministicGraphRag: Any
    FAILURE_TAXONOMY: Any
    GENERATION_METRICS_SCHEMA_VERSION: Any
    GENERATION_PROMPT_VERSION: Any
    LegacyV3RetiredError: Any
    MAX_CANDIDATE_BYTES: Any
    ObligationGuidedLangGraph: Any
    RAG_RUNTIME_ERRORS: Any
    REPAIR_REGISTRY: Any
    SEARCH_ABLATIONS: Any
    SEARCH_ABLATION_SCHEMA_VERSION: Any
    __version__: Any
    _assert_server_source_matches_repository: Any
    _atomic_write_json: Any
    _canonical_hash: Any
    _generation_runtime_code_sha256: Any
    _persisted_rag_stats: Any
    _rag_blocker: Any
    _sha256_file: Any
    _utc_now: Any
    broken_state_payload_dsl: Any
    capability_smoke_analysis: Any
    capability_smoke_dsl: Any
    capability_smoke_input: Any
    capability_smoke_intent: Any
    compile_protocol_dsl: Any
    expand_case_variants: Any
    execution_runtime_identity: Any
    falsified_property_dsl: Any
    get_tamarin_version: Any
    load_cases: Any
    protocol_ir_projection: Any
    rerank_with_protocol_semantic_graph: Any
    resolve_tamarin_binary: Any
    text_sha256: Any
    validate_protocol_dsl: Any
    validate_protocol_intent: Any
    validate_requirement_analysis: Any
    workflow_acceptance: Any


def _tamarin_readiness(self, *, _ports: Dependencies) -> dict[str, Any]:
    configured_value = self.tamarin or os.environ.get("TAMARIN_PROVER")
    try:
        binary = Path(_ports.resolve_tamarin_binary(self.tamarin)).resolve()
    except (FileNotFoundError, OSError) as exc:
        return {"ok": False, "installed": False, "configured": bool(configured_value), "ready": False, "disabled": False, "version": None, "binary_sha256": None, "message": f"Tamarin unavailable: {type(exc).__name__}"}
    try:
        version = _ports.get_tamarin_version(str(binary))
        from sylph_tr.verification.environment import parse_tamarin_version
        try:
            parsed_version = parse_tamarin_version(version)
        except ValueError:
            return {"ok": False, "installed": True, "configured": True, "ready": False, "disabled": False,
                    "version": None, "binary_sha256": _ports._sha256_file(binary),
                    "version_probe": {"identity_matched": False, "status": "invalid_version_or_failed_probe"},
                    "blockers": [{"code": "tamarin.runtime.identity_unverified"}],
                    "message": "Tamarin version probe did not establish a recognized successful response"}
        if binary.name.lower() == "tamarin-wsl.cmd":
            try:
                runtime = _ports.execution_runtime_identity(str(binary))
                bounded_ready = runtime.get("memory_limit_enforced") is True
                guard_message = "hard memory guard was not verified"
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
                runtime, bounded_ready = None, False
                guard_message = str(exc)
            if not bounded_ready:
                return {"ok": False, "installed": True, "configured": True, "ready": False, "disabled": False,
                        "version": version, "binary_sha256": _ports._sha256_file(binary),
                        "memory_limit_enforced": False, "execution_runtime": runtime,
                        "blockers": [{"code": "tamarin.runtime.memory_limit_unsupported", "message": guard_message}],
                        "message": "Tamarin is installed; bounded proof execution is unsupported: " + guard_message}
        return {"ok": True, "installed": True, "configured": True, "ready": True, "disabled": False, "version": version,
                "version_probe": {"identity_matched": True, "version": parsed_version, "status": "passed",
                                  "scope": "version probe; final proof toolchain identity is checked independently"},
                "binary_sha256": _ports._sha256_file(binary), "message": version}
    except (OSError, subprocess.SubprocessError) as exc:
        return {"ok": False, "installed": True, "configured": True, "ready": False, "disabled": False, "version": None, "binary_sha256": None, "message": f"Tamarin version probe failed: {type(exc).__name__}"}


def _rag_readiness(self, *, _ports: Dependencies) -> dict[str, Any]:
    try:
        stats = self.rag.stats()
        try:
            persisted = _ports._persisted_rag_stats(self.repository_root)
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            persisted = {}
        from sylph_tr.rag.readiness import cached_retrieval_probe
        probe = cached_retrieval_probe(self)
        hit_count = len(probe.get("hits", [])) if isinstance(probe.get("hits"), list) else 0
        if hit_count < 1:
            raise RuntimeError("RAG probe returned no results")
        return {"ok": True, "installed": True, "configured": True, "ready": True, "disabled": False, "retriever": stats.get("retriever"), "property_templates": stats.get("property_template_count", 0), "models": stats.get("model_count", 0), "chunks": stats.get("chunk_count", 0), "vectors": stats.get("channels", {}).get("neural_vector", {}).get("vectors", stats.get("channels", {}).get("neural_vector", {}).get("documents", 0)), "corpus_hash": stats.get("corpus_hash"), "index_version": persisted.get("corpus_hash") or stats.get("corpus_hash"), "governance_corpus_hash": persisted.get("governance_corpus_hash") or (stats.get("governance", {}).get("corpus_hash") if isinstance(stats.get("governance"), Mapping) else None), "model_level_index_sha256": persisted.get("model_level_index_sha256"), "graphrag": dict(stats.get("graphrag", {})) if isinstance(stats.get("graphrag"), Mapping) else {}, "probe": {"passed": True, "hit_count": hit_count}, "message": "RAG runtime probe passed"}
    except _ports.RAG_RUNTIME_ERRORS as exc:
        persisted: dict[str, Any] = {}
        try:
            persisted = _ports._persisted_rag_stats(self.repository_root)
        except (OSError, ValueError, KeyError, json.JSONDecodeError):
            pass
        blocker = _ports._rag_blocker(exc)
        return {"ok": False, "installed": bool(persisted), "configured": bool(os.environ.get("SYLPH_TR_VECTOR_MODEL_CACHE") or (self.repository_root / "knowledge_base" / "vector_store" / "model_cache").is_dir()), "ready": False, "disabled": False, "retriever": persisted.get("retriever", "unavailable"), "property_templates": persisted.get("property_template_count", 0), "models": persisted.get("model_count", 0), "chunks": persisted.get("chunk_count", 0), "vectors": persisted.get("neural_vectors", persisted.get("neural_documents", 0)), "corpus_hash": persisted.get("corpus_hash"), "index_version": persisted.get("corpus_hash"), "governance_corpus_hash": persisted.get("governance_corpus_hash"), "model_level_index_sha256": persisted.get("model_level_index_sha256"), "probe": {"passed": False, "hit_count": 0}, "blockers": [blocker], "message": blocker["code"]}


def _codex_app_readiness(self, *, _ports: Dependencies) -> dict[str, Any]:
    configured = bool(self.codex_cli_path)
    try:
        binary = Path(str(self.codex_cli_path)).expanduser().resolve()
        ready = binary.is_file()
    except (OSError, ValueError):
        binary = Path(str(self.codex_cli_path or "codex-app-cli"))
        ready = False
    return {
        "ok": ready,
        "installed": ready,
        "configured": configured,
        "ready": ready,
        "disabled": not configured,
        "provider": "codex_app_cli",
        "model": self.codex_model,
        "reasoning_effort": self.codex_reasoning_effort,
        "binary": str(binary) if ready else None,
        "binary_sha256": _ports._sha256_file(binary) if ready else None,
        "message": (
            "Codex App CLI adapter is available"
            if ready
            else "Codex App CLI adapter is unavailable"
        ),
    }


def _legacy_health(self, *, _ports: Dependencies) -> tuple[HTTPStatus, dict[str, Any]]:
    checks: dict[str, dict[str, Any]] = {
        "api": {"ok": True, "message": "Benchmark API 正常响应"},
        "sylph_tr": {
            "ok": True,
            "version": _ports.__version__,
            "message": f"Sylph-TR {_ports.__version__}",
        },
    }

    try:
        tamarin_binary = _ports.resolve_tamarin_binary(self.tamarin)
        tamarin_version = _ports.get_tamarin_version(tamarin_binary)
        checks["tamarin"] = {
            "ok": True,
            "version": tamarin_version,
            "message": tamarin_version,
        }
    except (FileNotFoundError, OSError, subprocess.SubprocessError) as exc:
        checks["tamarin"] = {
            "ok": False,
            "message": f"Tamarin 不可用：{exc}",
        }

    try:
        definitions = _ports.load_cases([self.cases_path])
        expanded = _ports.expand_case_variants(definitions)
        checks["corpus"] = {
            "ok": True,
            "reference_cases": len(definitions),
            "total_with_variants": len(expanded),
            "message": f"{len(definitions)} 个参考案例，含变体共 {len(expanded)} 个",
        }
    except (_ports.CaseValidationError, OSError, ValueError) as exc:
        checks["corpus"] = {
            "ok": False,
            "message": f"Benchmark 语料不可用：{exc}",
        }

    try:
        rag_stats = _ports._persisted_rag_stats(self.repository_root)
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        rag_stats = {
            "error": str(exc),
            "retriever": "unavailable",
            "property_template_count": 0,
            "model_count": 0,
            "chunk_count": 0,
        }
    checks["rag"] = {
        "ok": bool(
            rag_stats.get("property_template_count")
            and rag_stats.get("model_count")
            and rag_stats.get("chunk_count")
            and rag_stats.get("neural_documents")
        ),
        "retriever": rag_stats.get("retriever"),
        "property_templates": rag_stats.get("property_template_count", 0),
        "models": rag_stats.get("model_count", 0),
        "chunks": rag_stats.get("chunk_count", 0),
        "vectors": rag_stats.get("neural_vectors", rag_stats.get("neural_documents", 0)),
        "vector_model": rag_stats.get("neural_model"),
        "corpus_hash": rag_stats.get("corpus_hash"),
        "message": (
            f"{rag_stats['retriever']}：{rag_stats['property_template_count']} templates, "
            f"{rag_stats['model_count']} models, {rag_stats['chunk_count']} chunks"
        ),
    }

    ok = all(check["ok"] for check in checks.values())
    payload = {
        "schema_version": "1.0",
        "status": "ok" if ok else "degraded",
        "checked_at": _ports._utc_now(),
        "checks": checks,
        "capabilities": {
            "run_benchmark": ok,
            "candidate_upload": ok,
            "generic_check": ok,
            "semantic_contract": ok,
            "benchmark_layers": 4,
            "include_variants": True,
            "live_progress": True,
            "candidate_extensions": [".spthy", ".zip"],
            "max_candidate_bytes": _ports.MAX_CANDIDATE_BYTES,
            "derivcheck_timeout_seconds": _ports.DERIVATION_CHECK_TIMEOUT_SECONDS,
            "obligation_hypergraph": True,
            "obligation_graph_hash": self.obligations.graph.graph_hash,
            "trusted_evidence_endpoint": bool(
                self._external_checker_configured
            ),
            "natural_language_generation": True,
            "generation_agent_bridge": True,
            "generation_agent_mode": (
                "external_callback"
                if self.agent_token
                else "contract_only"
            ),
            "trusted_agent_endpoint": bool(self.agent_token),
            "deepseek_generation": bool(self.deepseek_api_key),
            "deepseek_model": self.deepseek_model,
            "two_stage_generation": True,
            "protocol_ir_validation": True,
            "protocol_ir_max_attempts": 3,
            "structured_cot_generation": True,
            "vost_cot_generation": True,
            "verifier_guided_beam_search": True,
            "verifier_guided_test_time_search": True,
            "machine_only_search_scoring": True,
            "search_trajectory_training_export": True,
            "synchronous_tamarin_in_loop": True,
            "property_ast_frozen_during_repair": True,
            "typed_hash_bound_patches": True,
            "persistent_and_or_dag": True,
            "proof_state_transposition_table": True,
            "successful_verification_cache": True,
            "targeted_then_full_verification": True,
            "typed_ast_patches_v3": True,
            "repair_trajectory_retrieval_v4": True,
            "requirement_analysis_validation": True,
            "planned_multi_query_retrieval": True,
            "tamarin_plan_validation": True,
            "repair_diagnosis_constraints": True,
            "langgraph_runtime": True,
            "obligation_guided_generation": bool(self.deepseek_api_key) and ok,
            "generation_constraint_gate": True,
            "obligation_aware_rag": checks["rag"]["ok"],
            "hybrid_rag": True,
            "rag_retriever": rag_stats.get("retriever"),
            "rag_vector_encoder": rag_stats.get("semantic_encoder"),
            "rag_neural_vector_store": True,
            "rag_neural_vector_model": rag_stats.get("neural_model"),
            "rag_neural_vector_documents": rag_stats.get("neural_documents", 0),
            "rag_corpus_hash": rag_stats.get("corpus_hash"),
            "rag_endpoint": "/api/rag",
            "rag_retrieve_endpoint": "/api/rag/retrieve",
            "generation_workflow_endpoint": "/api/generation-workflows",
            "typed_protocol_dsl": True,
            "typed_protocol_dsl_schema_version": "1.0",
            "deterministic_dsl_compiler": True,
            "llm_rule_ast_generation": False,
            "deterministic_property_ast": True,
            "knowledge_flow_gate": True,
            "state_lifecycle_gate": True,
            "finite_dsl_cegis": True,
            "protocol_semantic_graphrag": True,
        },
    }
    return (HTTPStatus.OK if ok else HTTPStatus.SERVICE_UNAVAILABLE), payload


def health(self, *, _ports: Dependencies) -> tuple[HTTPStatus, dict[str, Any]]:
    """Return runtime readiness, not merely persisted artifact presence."""

    # The outer health TTL must not bypass the retrieval probe's version check.
    # This only stats bound files/listings; it never initializes the encoder.
    from sylph_tr.rag.deployment import assert_release_unchanged
    try:
        assert_release_unchanged(getattr(self, "repository_root", None), getattr(self, "_rag_release", None))
    except (OSError, ValueError) as exc:
        self._readiness_cache = None
        return HTTPStatus.SERVICE_UNAVAILABLE, {
            "schema_version": "2.5", "status": "degraded", "error": "rag_release_changed",
            "checks": {"rag": {"ok": False, "ready": False, "message": str(exc),
                "canonical_public": {"ready": False, "blockers": ["loaded_release_requires_revalidation"]}}},
            "capabilities": {}, "accepted": False}
    now = time.monotonic()
    if self._readiness_cache and now - self._readiness_cache[0] < 15:
        payload = deepcopy(self._readiness_cache[1])
        payload["task_runtime"] = {
            **self._task_executor.stats(),
            "execution_policy": "serialized_tamarin_and_generation",
            "restart_policy": "persist_as_interrupted_then_explicit_retry",
        }
        return (HTTPStatus.OK if payload["status"] == "ok" else HTTPStatus.SERVICE_UNAVAILABLE), payload
    tamarin = self._tamarin_readiness()
    rag = self._rag_readiness()
    from sylph_tr.rag.readiness import public_snapshot_readiness
    rag["canonical_public"] = public_snapshot_readiness(self.trusted_public_rag_catalog, self.public_rag_manifest)
    rag["delivery_scope"] = "probe confirms retrieval only; actual delivery is recorded per provider call"
    codex_app = self._codex_app_readiness()
    try:
        definitions = _ports.load_cases([self.cases_path])
        expanded = _ports.expand_case_variants(definitions)
        corpus = {"ok": True, "installed": True, "configured": True, "ready": True, "disabled": False, "reference_cases": len(definitions), "total_with_variants": len(expanded), "message": "benchmark corpus validated"}
    except (_ports.CaseValidationError, OSError, ValueError) as exc:
        corpus = {"ok": False, "installed": False, "configured": True, "ready": False, "disabled": False, "message": f"benchmark corpus unavailable: {type(exc).__name__}"}
    deepseek = {"ok": bool(self.deepseek_api_key), "installed": True, "configured": bool(self.deepseek_api_key), "ready": bool(self.deepseek_api_key), "disabled": not bool(self.deepseek_api_key), "probe_performed": False, "message": "configured; paid probe not performed" if self.deepseek_api_key else "disabled"}
    agent = {"ok": bool(self.agent_token), "installed": True, "configured": bool(self.agent_token), "ready": bool(self.agent_token), "disabled": not bool(self.agent_token), "mode": "external_callback" if self.agent_token else "contract_only", "message": "ready" if self.agent_token else "callback token is not configured"}
    configured_lake = os.environ.get("SYLPH_TR_LAKE_PATH")
    elan_home = os.environ.get("ELAN_HOME")
    lean_candidates = [
        Path(configured_lake) if configured_lake else None,
        Path(elan_home) / "bin" / ("lake.exe" if os.name == "nt" else "lake") if elan_home else None,
        Path(r"D:\Lean4\elan\bin\lake.exe") if os.name == "nt" else None,
        Path(found_lake) if (found_lake := shutil.which("lake")) else None,
    ]
    lean_lake = next((path for path in lean_candidates if path is not None and path.is_file()), None)
    lean_ready = lean_lake is not None and (self.repository_root / "formal" / "lakefile.toml").is_file()
    lean_kernel = {"ok": lean_ready, "installed": lean_lake is not None, "configured": True, "ready": lean_ready, "disabled": False, "message": "Lean 4 proof boundary is available" if lean_ready else "Lean 4 lake or formal project is unavailable"}
    source_identity = _ports._assert_server_source_matches_repository(
        self.repository_root
    )
    checks = {
        "api": {"ok": True, "installed": True, "configured": True, "ready": True, "disabled": False, "message": "Benchmark API is responding"},
        "sylph_tr": {"ok": True, "installed": True, "configured": True, "ready": True, "disabled": False, "version": _ports.__version__, "source_identity": source_identity, "message": f"Sylph-TR {_ports.__version__}"},
        "tamarin": tamarin, "corpus": corpus, "rag": rag,
        "deepseek": deepseek, "codex_app": codex_app, "agent_callback": agent,
        "lean_kernel": lean_kernel,
    }
    release_required = bool(os.environ.get("SYLPH_TR_RELEASE_MANIFEST", "").strip())
    release_ready = self._release.verified or not release_required
    checks["release"] = {
        "ok": release_ready,
        "installed": bool(
            self._release.manifest_path
            and Path(self._release.manifest_path).is_file()
        ),
        "configured": release_required,
        "ready": release_ready,
        "disabled": not release_required,
        "verified": self._release.verified,
        "message": (
            "release manifest verified"
            if self._release.verified
            else "release manifest is optional in local development"
            if not release_required
            else "configured release manifest failed verification"
        ),
        "blockers": list(self._release.blockers),
    }
    tamarin_ready, rag_ready, corpus_ready = bool(tamarin["ready"]), bool(rag["ready"]), bool(corpus["ready"])
    deepseek_ready = bool(deepseek["ready"])
    codex_ready = bool(codex_app["ready"])
    direct_provider_ready = deepseek_ready or codex_ready
    # The old catalog validator hashes a hidden oracle. Do not execute it
    # from health/UI; an explicitly reviewed public snapshot is separate.
    semantic_v3_family_count = 0
    canonical_workflows = [
        self._canonicalize_workflow_job(job)
        for job in self._workflow_jobs.values()
    ]
    for job in canonical_workflows:
        job.payload._host_verdict_provider = self._workflow_verdict
    completed_workflows = sorted(
        [
            job
            for job in canonical_workflows
            if job.workflow_kind == "typed_dsl"
            and job.state in {"succeeded", "rejected", "failed"}
        ],
        key=lambda job: job.updated_at,
        reverse=True,
    )
    completed_semantic_action = sorted(
        [
            job for job in canonical_workflows
            if job.workflow_kind == "semantic_action"
            and job.state in {"succeeded", "awaiting_fidelity", "rejected", "failed", "timeout"}
        ],
        key=lambda job: job.updated_at,
        reverse=True,
    )
    semantic_action_evidence = next(
        (job for job in completed_semantic_action if job.public_dict().get("accepted") is True),
        None,
    )
    def evidence_for(predicate: Any) -> CanonicalWorkflowJob | None:
        return next((job for job in completed_workflows if predicate(job)), None)

    def workflow_result_mapping(
        job: CanonicalWorkflowJob, field: str
    ) -> Mapping[str, Any]:
        result = job.result if isinstance(job.result, Mapping) else {}
        value = result.get(field)
        return value if isinstance(value, Mapping) else {}

    deepseek_evidence = evidence_for(
        lambda job: any(
            call.get("success") is True
            for call in (job.result or {}).get("model_call_records", [])
            if isinstance(call, Mapping)
        )
    )
    workflow_evidence = evidence_for(
        lambda job: job.public_dict()["accepted"]
    )
    cegis_evidence = evidence_for(
        lambda job: bool(workflow_result_mapping(job, "cegis").get("history"))
        and job.public_dict()["accepted"]
    )
    graph_evidence = evidence_for(
        lambda job: bool(
            workflow_result_mapping(job, "retrieval")
            .get("protocol_semantic_rerank", {})
            .get("contributions")
        )
    )
    search_evidence = evidence_for(
        lambda job: job.reasoning_mode == "verifier_guided_search"
        and bool(workflow_result_mapping(job, "search_dag").get("nodes"))
        and bool(workflow_result_mapping(job, "verification_cache").get("full_calls"))
        and bool((job.result or {}).get("terminal_reason"))
    )
    completed_direct = sorted(
        [
            job
            for job in canonical_workflows
            if job.workflow_kind == "online"
            if job.state in {"succeeded", "failed", "cancelled", "interrupted"}
        ],
        key=lambda job: job.updated_at,
        reverse=True,
    )
    codex_direct_evidence = next(
        (
            job
            for job in completed_direct
            if job.provider == "codex_app_cli" and job.public_dict()["accepted"]
        ),
        None,
    )
    smoke_rows = [
        dict(payload)
        for _path, payload in self._snapshot_payloads(
            self.artifacts_root / "capability-smokes", "smoke.json"
        )
        if payload.get("state") == "succeeded"
    ]
    smoke_rows.sort(key=lambda row: str(row.get("updated_at", "")), reverse=True)
    latest_smoke = smoke_rows[0] if smoke_rows else None
    if latest_smoke:
        if not search_evidence and latest_smoke.get("typed_verifier_search", {}).get("functionally_verified") is True:
            search_evidence = latest_smoke
        if not cegis_evidence and latest_smoke.get("finite_dsl_cegis", {}).get("functionally_verified") is True:
            cegis_evidence = latest_smoke
        if not graph_evidence and latest_smoke.get("protocol_semantic_graphrag", {}).get("functionally_verified") is True:
            graph_evidence = latest_smoke

    def dimension(*, supported: bool, configured: bool, dependency_ready: bool, evidence: Any, blockers: list[str], details: Mapping[str, Any] | None = None) -> dict[str, Any]:
        evidence_is_smoke = isinstance(evidence, Mapping)
        return {
            "supported": supported,
            "configured": configured,
            "dependency_ready": dependency_ready,
            "functionally_verified": evidence is not None,
            "last_verified_at": evidence.get("updated_at") if evidence_is_smoke else evidence.updated_at if evidence else None,
            "last_evidence_id": evidence.get("smoke_id") if evidence_is_smoke else evidence.workflow_id if evidence else None,
            "evidence_scope": evidence.get("scope") if evidence_is_smoke else "production_natural_language_workflow" if evidence else None,
            "blockers": blockers if evidence is None else [],
            **dict(details or {}),
        }
    capability_status = {
        "canonical_semantic_action_workflow": dimension(
            supported=True,
            configured=direct_provider_ready,
            dependency_ready=direct_provider_ready and tamarin_ready,
            evidence=semantic_action_evidence,
            blockers=[
                code for code, passed in (
                    ("generation_provider.not_ready", direct_provider_ready),
                    ("tamarin.not_ready", tamarin_ready),
                    ("trusted_semantic_fidelity_evidence.missing", semantic_action_evidence is not None),
                ) if not passed
            ],
            details={
                "workflow_kind": "semantic_action",
                "model_output_authority": "semantic_actions_only",
                "strict_endpoint": "semantic_fidelity_passed AND executability_proved AND security_goal_proved",
                "compatibility_workflows_authoritative": False,
            },
        ),
        "canonical_semantic_v3_workflow": dimension(
            supported=False,
            configured=False,
            dependency_ready=False,
            evidence=None,
            blockers=[_ports.LegacyV3RetiredError.code],
            details={
                "family_count": semantic_v3_family_count,
                "workflow_kind": "semantic_v3",
                "strict_endpoint": "semantic_fidelity_passed AND executability_proved AND security_goal_proved",
                "legacy_workflows_authoritative": False,
                "compatibility_only": True,
                "execution_status": "retired",
                "history_readable": True,
            },
        ),
        "canonical_typed_dsl_workflow": dimension(supported=True, configured=direct_provider_ready, dependency_ready=direct_provider_ready and tamarin_ready and rag_ready, evidence=workflow_evidence, blockers=[code for code, passed in (("generation_provider.not_ready", direct_provider_ready), ("tamarin.not_ready", tamarin_ready), ("rag.not_ready", rag_ready)) if not passed]),
        "deepseek_provider": dimension(supported=True, configured=deepseek_ready, dependency_ready=deepseek_ready, evidence=deepseek_evidence, blockers=[] if deepseek_ready else ["deepseek.not_configured"], details={"probe_performed": deepseek_evidence is not None}),
        "codex_app_provider": dimension(supported=True, configured=codex_ready, dependency_ready=codex_ready, evidence=codex_direct_evidence, blockers=[] if codex_ready else ["codex_app_cli.not_ready"], details={"model": self.codex_model, "reasoning_effort": self.codex_reasoning_effort}),
        "verifier_guided_test_time_search": dimension(supported=True, configured=direct_provider_ready, dependency_ready=direct_provider_ready and tamarin_ready and rag_ready, evidence=search_evidence, blockers=[] if search_evidence else ["real_search_evidence.missing"]),
        "finite_dsl_cegis": dimension(supported=True, configured=True, dependency_ready=tamarin_ready, evidence=cegis_evidence, blockers=[] if cegis_evidence else ["real_cegis_closure_evidence.missing"], details={"supported_failure_classes": sorted({row["failure_code"] for row in _ports.REPAIR_REGISTRY.values()}), "unsupported_failure_classes": sorted(set(_ports.FAILURE_TAXONOMY) - {row["failure_code"] for row in _ports.REPAIR_REGISTRY.values()}), "safe_repair_template_count": len(_ports.REPAIR_REGISTRY)}),
        "protocol_semantic_graphrag": dimension(supported=True, configured=rag_ready, dependency_ready=rag_ready, evidence=graph_evidence, blockers=[] if graph_evidence else ["repair_rerank_evidence.missing"]),
        "local_adapter_generation": dimension(supported=False, configured=False, dependency_ready=False, evidence=None, blockers=["production_adapter_runtime.not_implemented"], details={"claim_status": "not_a_production_capability", "effect_experiment": "not_run_for_current_code", "historical_release": "v7-qlora-experiment-20261012", "historical_results_endpoint": "/api/lora/v7", "candidate_prepare_endpoint": "/api/lora/v7/prepare", "reason": "the production workflow has no enabled local adapter provider; the separately archived V7 experiment does not establish current runtime readiness"}),
        "generation_agent_callback": dimension(supported=True, configured=bool(self.agent_token), dependency_ready=bool(self.agent_token), evidence=None, blockers=[] if self.agent_token else ["callback_token.not_configured"], details={"contract_available": True, "callback_enabled": bool(self.agent_token)}),
    }
    detail = {
        "run_benchmark": {"supported": True, "ready": tamarin_ready and corpus_ready, "blockers": [] if tamarin_ready and corpus_ready else [code for code, passed in (("tamarin.not_ready", tamarin_ready), ("corpus.not_ready", corpus_ready)) if not passed]},
        "candidate_upload": {"supported": True, "ready": tamarin_ready and corpus_ready, "blockers": [] if tamarin_ready and corpus_ready else ["tamarin_or_corpus.not_ready"]},
        "generic_check": {"supported": True, "ready": tamarin_ready, "blockers": [] if tamarin_ready else ["tamarin.not_ready"]},
        "rag": {"supported": True, "ready": rag_ready, "blockers": [] if rag_ready else [row["code"] for row in rag.get("blockers", [])]},
        "verifier_guided_test_time_search": {"supported": True, "ready": tamarin_ready and rag_ready and direct_provider_ready, "blockers": [code for code, passed in (("tamarin.not_ready", tamarin_ready), ("rag.not_ready", rag_ready), ("generation_provider.not_ready", direct_provider_ready)) if not passed]},
        "direct_tamarin_generation": {"supported": True, "ready": lean_ready and direct_provider_ready, "blockers": [code for code, passed in (("lean.not_ready", lean_ready), ("generation_provider.not_ready", direct_provider_ready)) if not passed], "providers": {"codex_app_cli": codex_ready, "deepseek": deepseek_ready}},
    }
    capabilities = {
        "run_benchmark": detail["run_benchmark"]["ready"], "candidate_upload": detail["candidate_upload"]["ready"], "generic_check": detail["generic_check"]["ready"], "readiness": detail,
        "semantic_contract": corpus_ready, "benchmark_layers": 4, "include_variants": True, "live_progress": True, "candidate_extensions": [".spthy", ".zip"], "max_candidate_bytes": _ports.MAX_CANDIDATE_BYTES, "derivcheck_timeout_seconds": _ports.DERIVATION_CHECK_TIMEOUT_SECONDS,
        "obligation_hypergraph": True, "obligation_graph_hash": self.obligations.graph.graph_hash, "trusted_evidence_endpoint": bool(self._external_checker_configured), "semantic_fidelity_trust_configured": bool(self._semantic_fidelity_trust),
        "natural_language_generation": True, "generation_agent_bridge": True, "generation_agent_mode": agent["mode"], "trusted_agent_endpoint": bool(self.agent_token),
        "deepseek_generation": deepseek_ready, "deepseek_model": self.deepseek_model, "codex_app_generation": codex_ready, "codex_app_model": self.codex_model, "codex_app_reasoning_effort": self.codex_reasoning_effort, "direct_generation_providers": [provider for provider, ready in (("codex_app_cli", codex_ready), ("deepseek", deepseek_ready)) if ready], "generation_workflow_providers": [provider for provider, ready in (("codex_app_cli", codex_ready), ("deepseek", deepseek_ready)) if ready], "two_stage_generation": direct_provider_ready and rag_ready, "protocol_ir_validation": True, "protocol_ir_max_attempts": 3,
        "structured_cot_generation": direct_provider_ready and rag_ready, "vost_cot_generation": direct_provider_ready and rag_ready and tamarin_ready, "verifier_guided_beam_search": capability_status["verifier_guided_test_time_search"]["functionally_verified"], "verifier_guided_test_time_search": capability_status["verifier_guided_test_time_search"]["functionally_verified"],
        "machine_only_search_scoring": True, "search_trajectory_training_export": True, "synchronous_tamarin_in_loop": tamarin_ready, "property_ast_frozen_during_repair": True, "typed_hash_bound_patches": True,
        "persistent_and_or_dag": True, "proof_state_transposition_table": True, "successful_verification_cache": True, "targeted_then_full_verification": tamarin_ready, "typed_ast_patches_v3": True, "repair_trajectory_retrieval_v4": True,
        "requirement_analysis_validation": True, "planned_multi_query_retrieval": rag_ready, "tamarin_plan_validation": True, "repair_diagnosis_constraints": True, "langgraph_runtime": True,
        "obligation_guided_generation": direct_provider_ready and tamarin_ready and rag_ready, "generation_constraint_gate": True, "obligation_aware_rag": rag_ready, "hybrid_rag": rag_ready,
        "deterministic_graphrag": rag_ready and bool(rag.get("graphrag", {}).get("enabled")) if isinstance(rag.get("graphrag"), Mapping) else False,
        "knowledge_graph_hash": rag.get("graphrag", {}).get("graph_hash") if isinstance(rag.get("graphrag"), Mapping) else None,
        "rag_retriever": rag.get("retriever"), "rag_vector_encoder": None, "rag_neural_vector_store": rag_ready, "rag_neural_vector_model": None, "rag_neural_vector_documents": rag.get("vectors", 0), "rag_corpus_hash": rag.get("corpus_hash"),
        "rag_endpoint": "/api/rag", "rag_retrieve_endpoint": "/api/rag/retrieve", "generation_workflow_endpoint": "/api/generation-workflows", "direct_generation_workflow_endpoint": "/api/direct-generation-workflows",
        "typed_protocol_dsl": True, "typed_protocol_dsl_schema_version": "1.0", "deterministic_dsl_compiler": True, "llm_rule_ast_generation": lean_ready and direct_provider_ready,
        "direct_tamarin_generation": lean_ready and direct_provider_ready, "direct_dynamic_json_schema": True, "direct_host_owned_contract": True, "direct_lean_kernel_boundary": lean_ready,
        "deterministic_property_ast": True, "knowledge_flow_gate": True, "state_lifecycle_gate": True, "finite_dsl_cegis": True, "protocol_semantic_graphrag": True,
    }
    ok = tamarin_ready and rag_ready and corpus_ready and release_ready
    capabilities["status_matrix"] = capability_status
    capabilities["finite_dsl_cegis"] = capability_status["finite_dsl_cegis"]["functionally_verified"]
    capabilities["protocol_semantic_graphrag"] = capability_status["protocol_semantic_graphrag"]["functionally_verified"]
    capabilities["verifier_guided_test_time_search"] = capability_status["verifier_guided_test_time_search"]["functionally_verified"]
    security = self.security.public_dict()
    generation_contract = {
        "schema_version": _ports.GENERATION_METRICS_SCHEMA_VERSION,
        "prompt_version": _ports.GENERATION_PROMPT_VERSION,
        "model": self.deepseek_model,
        "runtime_code_sha256": _ports._generation_runtime_code_sha256(),
        "search_ablation_schema_version": _ports.SEARCH_ABLATION_SCHEMA_VERSION,
        "search_ablations": sorted(_ports.SEARCH_ABLATIONS),
        "rag_index_version": rag.get("index_version") or rag.get("corpus_hash"),
        "rag_corpus_hash": rag.get("corpus_hash"),
        "rag_governance_corpus_hash": rag.get("governance_corpus_hash"),
        "rag_model_level_index_sha256": rag.get("model_level_index_sha256"),
        "rag_graph_hash": (
            rag.get("graphrag", {}).get("graph_hash")
            if isinstance(rag.get("graphrag"), Mapping)
            else None
        ),
    }
    payload = {"schema_version": "2.5", "status": "ok" if ok else "degraded", "checked_at": _ports._utc_now(), "checks": checks, "capabilities": capabilities, "security_mode": security["mode"], "security": security, "release": self._release.public_dict(), "generation_contract": generation_contract, "task_runtime": {**self._task_executor.stats(), "execution_policy": "serialized_tamarin_and_generation", "restart_policy": "persist_as_interrupted_then_explicit_retry"}, "generation_provider": {"active": "codex_app_cli" if codex_ready else "deepseek" if deepseek_ready else "disabled", "available": [provider for provider, ready in (("codex_app_cli", codex_ready), ("deepseek", deepseek_ready)) if ready], "codex_app_cli_configured": codex_ready, "codex_app_model": self.codex_model, "codex_app_reasoning_effort": self.codex_reasoning_effort, "deepseek_configured": deepseek_ready, "local_adapter": "unsupported", "adapter_loaded": False, "base_local_model": "disabled", "checkpoint_verified": False, "base_revision_verified": False, "tokenizer_verified": False, "inference_runtime_verified": False, "adapter_claim_status": "not_a_production_capability"}, "recovery": {"diagnostic_count": len(self._recovery_diagnostics), "diagnostics": list(self._recovery_diagnostics)}}
    from sylph_tr.runtime.providers.local_lora_provider import runtime_status
    local_lora = runtime_status(self.repository_root)
    capabilities["status_matrix"]["local_adapter_generation"] = dimension(
        supported=True, configured=local_lora["configured"], dependency_ready=local_lora["available_for_attempt"],
        evidence=None, blockers=local_lora["blockers"], details={"claim_status": "integrated_candidate_provider_not_protocol_acceptance",
            "reason": "V7 proposes actual model code after frozen plans; all independent acceptance gates remain required",
            "runtime": local_lora, "historical_results_endpoint": "/api/lora/v7"})
    payload["generation_provider"].update(local_adapter="v7_lora_candidate",
        local_adapter_available=local_lora["available_for_attempt"],
        adapter_claim_status="integrated_candidate_provider_not_protocol_acceptance")
    self._readiness_cache = (now, deepcopy(payload))
    return (HTTPStatus.OK if ok else HTTPStatus.SERVICE_UNAVAILABLE), payload


def _require_healthy(self, *, _ports: Dependencies) -> None:
    health_status, health = self.health()
    if health_status == HTTPStatus.OK:
        return
    failed = [
        item["message"]
        for item in health["checks"].values()
        if not item["ok"]
    ]
    raise RuntimeError("；".join(failed))


def _require_capability(self, name: str, *, _ports: Dependencies) -> None:
    if name == "generic_check":
        # Admission must remain cheap.  A full ``health()`` call executes
        # version and corpus/RAG probes and can take longer than the HTTP
        # request timeout on a cold WSL installation.  Resolve the binary
        # here; WSL also needs its independent hard-memory capability probe.
        # The queued pipeline still performs real fail-closed
        # wellformedness and proof checks and will report any runtime/tool
        # failure as a terminal verifier error.
        try:
            binary = _ports.resolve_tamarin_binary(self.tamarin)
            if Path(str(binary)).name.lower() == "tamarin-wsl.cmd":
                runtime = _ports.execution_runtime_identity(str(binary))
                if runtime.get("memory_limit_enforced") is not True:
                    raise ValueError("unsupported memory enforcement")
        except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as exc:
            raise RuntimeError(f"generic_check is not ready: {exc}") from exc
        return
    _status, payload = self.health()
    row = payload.get("capabilities", {}).get("readiness", {}).get(name, {})
    if isinstance(row, Mapping) and row.get("ready") is True:
        return
    blockers = row.get("blockers", []) if isinstance(row, Mapping) else []
    raise RuntimeError(f"{name} is not ready: {', '.join(str(item) for item in blockers) or 'runtime dependency unavailable'}")


def _capability_smoke_candidate(
    dsl: Mapping[str, Any],
    *,
    input_packet: Mapping[str, Any],
    protocol_intent: Mapping[str, Any],
    rag_evidence: Mapping[str, Any],
    _ports: Dependencies,
) -> dict[str, Any]:
    """Compile a deterministic typed-DSL candidate through production code."""

    compiled = _ports.compile_protocol_dsl(dsl)
    intent_report = _ports.validate_protocol_intent(protocol_intent, input_packet)
    if intent_report.get("passed") is not True:
        raise RuntimeError("capability smoke protocol intent is invalid")
    projection = _ports.protocol_ir_projection(compiled["protocol_dsl"], compiled)
    passed = {
        "schema_version": "dsl-1.0",
        "passed": True,
        "violations": [],
        "source": "deterministic_protocol_dsl_compiler",
    }
    candidate = {
        **compiled,
        "protocol_intent": dict(protocol_intent),
        "protocol_intent_validation": intent_report,
        "confirmed_ir": projection,
        "ir_validation": {
            **passed,
            "protocol_ir_sha256": _ports._canonical_hash(projection),
            "projection_only": True,
        },
        "tamarin_plan_validation": passed,
        "codegen_validation": passed,
        "property_ast_validation": passed,
        "rag_evidence": dict(rag_evidence),
        "model_calls": 0,
        "model_usage": [],
        "generation_pipeline": {
            "schema_version": "5.0",
            "mode": "deterministic_capability_acceptance",
            "llm_called": False,
            "compiler_report": compiled["compiler_report"],
        },
        "explanation": "Deterministic counterfactual used only for online capability acceptance.",
        "diagnostics": [],
        "assumptions": [],
    }
    return candidate


def _workflow_acceptance_diagnostics(
    result: Mapping[str, Any],
    input_packet: Mapping[str, Any],
    *,
    _ports: Dependencies,
) -> dict[str, Any]:
    """Expose hash-only reasons for a fail-closed acceptance decision."""

    attempt = result.get("attempt") if isinstance(result.get("attempt"), Mapping) else {}
    bindings = result.get("artifact_bindings") if isinstance(result.get("artifact_bindings"), Mapping) else {}
    compiler = result.get("compiler_report") if isinstance(result.get("compiler_report"), Mapping) else {}
    retrieval = result.get("retrieval") if isinstance(result.get("retrieval"), Mapping) else {}
    rag = result.get("rag_evidence") if isinstance(result.get("rag_evidence"), Mapping) else {}
    verification = result.get("verification") if isinstance(result.get("verification"), Mapping) else {}
    bound_ir = result.get("bound_ir")
    property_ast = result.get("property_ast") if isinstance(result.get("property_ast"), Mapping) else {}
    property_ast_hash = property_ast.get("property_ast_sha256") or (
        _ports._canonical_hash(property_ast) if property_ast else None
    )
    expected_core = {
        "source_sha256": _ports.text_sha256(str(input_packet.get("natural_language", ""))),
        "ir_sha256": _ports._canonical_hash(bound_ir) if isinstance(bound_ir, Mapping) else None,
        "model_sha256": _ports.text_sha256(str(result.get("model_spthy", ""))),
    }
    expected_bindings = {
        "input_sha256": _ports._canonical_hash(input_packet),
        "source_sha256": expected_core["source_sha256"],
        "requirement_analysis_sha256": _ports._canonical_hash(result.get("requirement_analysis")) if isinstance(result.get("requirement_analysis"), Mapping) else None,
        "protocol_intent_sha256": _ports._canonical_hash(result.get("protocol_intent")) if isinstance(result.get("protocol_intent"), Mapping) else None,
        "protocol_dsl_sha256": _ports._canonical_hash(result.get("protocol_dsl")) if isinstance(result.get("protocol_dsl"), Mapping) else None,
        "tamarin_plan_sha256": _ports._canonical_hash(result.get("tamarin_plan")) if isinstance(result.get("tamarin_plan"), Mapping) else None,
        "rule_ast_sha256": _ports._canonical_hash(result.get("rule_ast")) if isinstance(result.get("rule_ast"), Mapping) else None,
        "property_ast_sha256": property_ast_hash,
        "model_sha256": expected_core["model_sha256"],
        "verification_report_sha256": _ports._canonical_hash(verification),
        "rag_corpus_hash": retrieval.get("corpus_hash"),
        "knowledge_graph_hash": rag.get("knowledge_graph_hash") or retrieval.get("graph_hash") or (retrieval.get("graph", {}).get("graph_hash") if isinstance(retrieval.get("graph"), Mapping) else None),
        "protocol_semantic_graph_hash": rag.get("protocol_semantic_graph_hash"),
        "obligation_graph_hash": attempt.get("graph_hash"),
    }
    artifacts = attempt.get("artifacts") if isinstance(attempt.get("artifacts"), Mapping) else {}
    return {
        "accepted": _ports.workflow_acceptance(result, input_packet),
        "attempt_accepted": attempt.get("accepted") is True,
        "core_mismatches": [key for key, value in expected_core.items() if artifacts.get(key) != value],
        "binding_mismatches": [key for key, value in expected_bindings.items() if bindings.get(key) != value],
        "compiler_mismatches": [
            key for key, compiler_key in {
                "tamarin_plan_sha256": "plan_sha256",
                "rule_ast_sha256": "rule_ast_sha256",
                "property_ast_sha256": "property_ast_sha256",
                "model_sha256": "model_sha256",
                "protocol_dsl_sha256": "dsl_sha256",
            }.items()
            if compiler.get(compiler_key) is not None and expected_bindings.get(key) != compiler.get(compiler_key)
        ],
        "verification_model_mismatch": verification.get("model_sha256") != expected_core["model_sha256"],
    }


def _capability_smoke_dir(self, smoke_id: str, *, _ports: Dependencies) -> Path:
    if not re.fullmatch(r"[0-9a-f]{24}", smoke_id):
        raise ValueError("invalid capability smoke id")
    parent = (self.artifacts_root / "capability-smokes").resolve()
    path = (parent / smoke_id).resolve()
    if path.parent != parent:
        raise ValueError("invalid capability smoke path")
    return path


def get_capability_smoke(self, smoke_id: str, *, _ports: Dependencies) -> dict[str, Any] | None:
    path = self._capability_smoke_dir(smoke_id) / "smoke.json"
    if not path.is_file() or path.is_symlink():
        return None
    payload = json.loads(path.read_text(encoding="utf-8"))
    return dict(payload) if isinstance(payload, Mapping) else None


def run_capability_smoke(self, *, _ports: Dependencies) -> dict[str, Any]:
    """Run free, real Tamarin acceptance for search, CEGIS and GraphRAG.

        This deliberately uses backend-owned counterfactual candidates.  It is
        runtime capability evidence, not natural-language model-quality evidence.
        """

    with self._run_lock:
        smoke_id = uuid.uuid4().hex[:24]
        started_at = _ports._utc_now()
        input_packet = _ports.capability_smoke_input()
        analysis = _ports.capability_smoke_analysis()
        requirement_report = _ports.validate_requirement_analysis(analysis, input_packet)
        if requirement_report.get("passed") is not True:
            raise RuntimeError("capability smoke requirement fixture is invalid")
        protocol_intent = _ports.capability_smoke_intent()
        rag_stats = self.rag.stats()
        graph_runtime = getattr(self.rag, "graph", None)
        if graph_runtime is None or not hasattr(graph_runtime, "protocol_semantic_graph"):
            graph_runtime = _ports.DeterministicGraphRag

        def analyze(_payload: Mapping[str, Any]) -> Mapping[str, Any]:
            return {
                "requirement_analysis": analysis,
                "requirement_validation": requirement_report,
                "retrieval_plan": list(analysis["retrieval_plan"]),
                "model_calls": 0,
            }

        base_rag = {
            "context_sha256": _ports._canonical_hash({"smoke_id": smoke_id, "kind": "fixed_pool"}),
            "knowledge_graph_hash": (
                rag_stats.get("graphrag", {}).get("graph_hash")
                if isinstance(rag_stats.get("graphrag"), Mapping)
                else None
            ),
            "corpus_hash": rag_stats.get("corpus_hash"),
            "authority": "retrieval_only",
        }
        good = self._capability_smoke_candidate(
            _ports.capability_smoke_dsl(), input_packet=input_packet,
            protocol_intent=protocol_intent, rag_evidence=base_rag,
        )
        falsified = self._capability_smoke_candidate(
            _ports.falsified_property_dsl(), input_packet=input_packet,
            protocol_intent=protocol_intent, rag_evidence=base_rag,
        )

        search_workflow_id = uuid.uuid4().hex[:24]
        search_events: list[dict[str, Any]] = []
        search_result = _ports.ObligationGuidedLangGraph(
            service=self.obligations,
            checker_token=self._workflow_checker_token,
            generator=lambda _payload: {
                **falsified,
                "candidates": [dict(falsified), dict(good)],
            },
            verifier=lambda source: self._workflow_verifier(
                source, workflow_id=search_workflow_id, timeout_seconds=120
            ),
            retriever=self._workflow_retriever,
            requirement_analyzer=analyze,
            beam_width=2,
            search_store=self._vost_store,
            verifier_key=f"capability-smoke-search-{smoke_id}",
            event_sink=lambda event: search_events.append(dict(event)),
            require_typed_dsl=True,
        ).invoke(
            workflow_id=search_workflow_id,
            input_packet=input_packet,
            max_rounds=1,
        )
        search_accepted = _ports.workflow_acceptance(search_result, input_packet)
        search_acceptance = self._workflow_acceptance_diagnostics(search_result, input_packet)
        search_dag = dict(search_result.get("search_dag", {}))
        cache = dict(search_result.get("verification_cache", {}))
        search_verified = bool(
            search_accepted
            and len(search_dag.get("nodes", [])) >= 2
            and int(cache.get("full_calls", 0)) >= 2
            and search_result.get("model_spthy") == good.get("model_spthy")
        )

        broken_dsl = _ports.broken_state_payload_dsl()
        broken_report = _ports.validate_protocol_dsl(broken_dsl)
        semantic_graph = graph_runtime.protocol_semantic_graph(broken_dsl)
        broken = {
            **good,
            "protocol_dsl": broken_report["protocol_dsl"],
            "dsl_validation": broken_report,
            "knowledge_flow": broken_report.get("knowledge_flow", {}),
            "state_lifecycle": broken_report.get("state_lifecycle", {}),
            "rag_evidence": {
                **base_rag,
                "protocol_semantic_graph": semantic_graph,
                "protocol_semantic_graph_hash": semantic_graph["graph_hash"],
            },
        }
        cegis_workflow_id = uuid.uuid4().hex[:24]
        cegis_events: list[dict[str, Any]] = []
        cegis_result = _ports.ObligationGuidedLangGraph(
            service=self.obligations,
            checker_token=self._workflow_checker_token,
            generator=lambda _payload: {**broken, "candidates": [dict(broken)]},
            verifier=lambda source: self._workflow_verifier(
                source, workflow_id=cegis_workflow_id, timeout_seconds=120
            ),
            retriever=self._workflow_retriever,
            requirement_analyzer=analyze,
            beam_width=1,
            search_store=self._vost_store,
            verifier_key=f"capability-smoke-cegis-{smoke_id}",
            event_sink=lambda event: cegis_events.append(dict(event)),
            require_typed_dsl=True,
        ).invoke(
            workflow_id=cegis_workflow_id,
            input_packet=input_packet,
            max_rounds=2,
        )
        cegis_state = dict(cegis_result.get("cegis", {}))
        cegis_history = [
            dict(row) for row in cegis_state.get("history", [])
            if isinstance(row, Mapping)
        ]
        repair_rows = [
            dict(row.get("machine_repair", {}))
            for row in cegis_result.get("repair_history", [])
            if isinstance(row, Mapping) and isinstance(row.get("machine_repair"), Mapping)
        ]
        rerank_report = (
            cegis_result.get("retrieval", {}).get("protocol_semantic_rerank", {})
            if isinstance(cegis_result.get("retrieval"), Mapping)
            else {}
        )
        cegis_accepted = _ports.workflow_acceptance(cegis_result, input_packet)
        cegis_acceptance = self._workflow_acceptance_diagnostics(cegis_result, input_packet)
        cegis_verified = bool(
            cegis_accepted
            and cegis_history
            and any(row.get("model_called") is False and row.get("selected_option_id") for row in cegis_history)
            and any(row.get("strictly_shrunk") is True for row in repair_rows)
        )

        graph_terms = [
            str(row.get("id")) for row in semantic_graph.get("nodes", [])
            if isinstance(row, Mapping) and row.get("id")
        ][:8]
        fixed_pool = [
            {"chunk_id": "generic-first", "text": "generic Tamarin syntax reference"},
            {"chunk_id": "semantic-second", "text": " ".join([*graph_terms, "dropped_future_variable", "state payload"])},
        ]
        graph_off = _ports.rerank_with_protocol_semantic_graph(
            fixed_pool, semantic_graph,
            failure_signals=["dropped_future_variable"], enabled=False,
        )
        graph_on = _ports.rerank_with_protocol_semantic_graph(
            fixed_pool, semantic_graph,
            failure_signals=["dropped_future_variable"], enabled=True,
        )
        graph_verified = bool(
            graph_on.get("changed_order") is True
            and graph_off.get("changed_order") is False
            and graph_on.get("hits", [{}])[0].get("chunk_id") == "semantic-second"
            and rerank_report.get("contributions")
        )
        online_rerank_evidence = {
            "enabled": rerank_report.get("enabled"),
            "authority": rerank_report.get("authority"),
            "protocol_semantic_graph_hash": rerank_report.get("protocol_semantic_graph_hash"),
            "changed_order": rerank_report.get("changed_order"),
            "ranked_hit_ids": [
                row.get("chunk_id") or row.get("id")
                for row in rerank_report.get("hits", [])
                if isinstance(row, Mapping)
            ],
            "contributions": [
                dict(row) for row in rerank_report.get("contributions", [])
                if isinstance(row, Mapping)
            ],
        }

        tamarin_checker = dict(search_result.get("verification", {}).get("checker", {}))
        evidence = {
            "schema_version": "1.0",
            "smoke_id": smoke_id,
            "state": "succeeded" if search_verified and cegis_verified and graph_verified else "failed",
            "created_at": started_at,
            "updated_at": _ports._utc_now(),
            "scope": "production_engine_counterfactual_without_model_call",
            "model_calls": 0,
            "paid_provider_called": False,
            "input_sha256": _ports._canonical_hash(input_packet),
            "tamarin": tamarin_checker,
            "typed_verifier_search": {
                "functionally_verified": search_verified,
                "workflow_id": search_workflow_id,
                "candidate_count": 2,
                "counterfactual_order": ["falsified", "verified"],
                "selected_source_sha256": _ports.text_sha256(str(search_result.get("model_spthy", ""))),
                "expected_source_sha256": _ports.text_sha256(str(good.get("model_spthy", ""))),
                "verification_cache": cache,
                "dag_node_count": len(search_dag.get("nodes", [])),
                "dag_edge_count": len(search_dag.get("edges", [])),
                "terminal_reason": search_result.get("terminal_reason"),
                "certificate_id": search_result.get("attempt", {}).get("attempt_id"),
                "acceptance_diagnostics": search_acceptance,
                "execution_events": search_events,
            },
            "finite_dsl_cegis": {
                "functionally_verified": cegis_verified,
                "workflow_id": cegis_workflow_id,
                "initial_failure_codes": [
                    str(row.get("code")) for row in broken_report.get("violations", [])
                    if isinstance(row, Mapping)
                ],
                "history": cegis_history,
                "machine_repairs": repair_rows,
                "terminal_reason": cegis_result.get("terminal_reason"),
                "certificate_id": cegis_result.get("attempt", {}).get("attempt_id"),
                "acceptance_diagnostics": cegis_acceptance,
                "execution_events": cegis_events,
            },
            "protocol_semantic_graphrag": {
                "functionally_verified": graph_verified,
                "protocol_semantic_graph_hash": semantic_graph.get("graph_hash"),
                "fixed_pool_ids": [row["chunk_id"] for row in fixed_pool],
                "disabled_order": [row.get("chunk_id") for row in graph_off.get("hits", [])],
                "enabled_order": [row.get("chunk_id") for row in graph_on.get("hits", [])],
                "counterfactual_changed_order": graph_on.get("changed_order"),
                "contributions": graph_on.get("contributions", []),
                "online_repair_rerank": online_rerank_evidence,
            },
            "local_adapter_generation": {
                "supported": True,
                "functionally_verified": False,
                "claim_status": "integrated_candidate_provider_not_exercised_by_this_smoke",
                "reason": "this finite offline smoke does not load the 7B base or establish an adapter effect experiment",
            },
        }
        directory = self._capability_smoke_dir(smoke_id)
        directory.mkdir(parents=True, exist_ok=False)
        _ports._atomic_write_json(directory / "smoke.json", evidence)
        self._readiness_cache = None
        return evidence
