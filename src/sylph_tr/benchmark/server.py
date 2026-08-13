"""HTTP bridge between the Benchmark Console and the local Tamarin runner.

The API deliberately exposes a very small surface:

* ``GET /api/health`` checks Sylph-TR, Tamarin, and the benchmark corpus.
* ``POST /api/runs`` starts a self-test against the server-configured corpus.
* ``POST /api/candidate-runs`` evaluates an uploaded candidate model.
* ``POST /api/checks`` checks an uploaded model without a benchmark oracle.
* ``GET /api/runs/<id>`` returns progress and, when complete, report data.

Callers cannot provide filesystem paths, commands, or arbitrary Tamarin
arguments.  This keeps the browser bridge useful without turning it into a
general-purpose remote execution service.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import sqlite3
import stat
import subprocess
import sys
import threading
import tempfile
import time
import uuid
import zipfile
from copy import deepcopy
from dataclasses import dataclass, field
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Sequence, cast
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from sylph_tr import __version__
from sylph_tr.benchmark.generic import run_generic_check
from sylph_tr.benchmark.preparation import CandidateSource
from sylph_tr.benchmark.schema import CaseValidationError, expand_case_variants, load_cases
from sylph_tr.obligations import (
    AttemptNotFoundError,
    CheckerAuthorizationError,
    EvidenceBindingError,
    EvidenceConflictError,
    ObligationService,
    ObligationGuidedLangGraph,
    generation_constraint_report,
)
from sylph_tr.generation import (
    DEFAULT_OBLIGATIONS,
    SearchBudget,
    VerifierGuidedTestTimeSearch,
    VostSearchStore,
    apply_typed_patch,
    build_repair_diagnosis,
    candidate_score,
    compile_property_ast,
    derive_tamarin_plan,
    deterministic_codegen_contract,
    obligation_status_from_report,
    normalize_property_ast_event_aliases,
    patch_signature,
    proof_state as build_vost_proof_state,
    protocol_ir_contract,
    requirement_analysis_contract,
    render_deterministic_theory,
    repair_decision_system_prompt,
    source_sha256,
    tamarin_plan_contract,
    tamarin_plan_source_report,
    typed_ast_patch_contract,
    validate_protocol_ir,
    validate_requirement_analysis,
    validate_codegen_units,
    validate_tamarin_plan,
    validate_typed_patch,
)
from sylph_tr.rag import HybridTamarinRetriever, retrieval_query_from_workflow
from sylph_tr.verification.checker import get_tamarin_version, resolve_tamarin_binary


DEFAULT_ALLOWED_ORIGINS = (
    "https://sylph-tr-benchmark.leezx9006.chatgpt.site",
    "http://127.0.0.1:3000",
    "http://localhost:3000",
    "http://127.0.0.1:5173",
    "http://localhost:5173",
)
MAX_CANDIDATE_BYTES = 5 * 1024 * 1024
MAX_CANDIDATE_REQUEST_BYTES = 8 * 1024 * 1024
MAX_GENERATION_REQUEST_BYTES = 512 * 1024
MAX_NATURAL_LANGUAGE_CHARS = 40_000
MAX_AGENT_RESULT_BYTES = 8 * 1024 * 1024
DEFAULT_DEEPSEEK_BASE_URL = "https://api.deepseek.com"
DEFAULT_DEEPSEEK_MODEL = "deepseek-chat"
MAX_DEEPSEEK_REQUEST_BYTES = 64 * 1024
MAX_RAG_REQUEST_BYTES = 128 * 1024
MAX_DEEPSEEK_TOKENS = 32_000
MAX_ARCHIVE_FILES = 64
DERIVATION_CHECK_TIMEOUT_SECONDS = 30
WEB_TAMARIN_EXTRA_ARGS = (
    f"--derivcheck-timeout={DERIVATION_CHECK_TIMEOUT_SECONDS}",
)
VERIFIER_CACHE_SCHEMA_VERSION = "3"
TYPED_PATCH_SCHEMA_VERSION = "2.0"
_VERIFICATION_SEMANTICS_FILES = (
    Path(run_generic_check.__code__.co_filename).resolve(),
    Path(resolve_tamarin_binary.__code__.co_filename).resolve(),
    Path(__file__).resolve(),
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _verification_semantics_sha256() -> str:
    digest = hashlib.sha256()
    for path in sorted(set(_VERIFICATION_SEMANTICS_FILES), key=str):
        digest.update(str(path.name).encode("utf-8"))
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def verifier_cache_fingerprint(
    tamarin: str | None,
    *,
    timeout_seconds: int,
    extra_args: Sequence[str],
    scope: str,
) -> str:
    """Fingerprint every input that can change a cached verifier outcome."""

    binary = Path(resolve_tamarin_binary(tamarin)).resolve()
    payload = {
        "schema_version": VERIFIER_CACHE_SCHEMA_VERSION,
        "scope": scope,
        "sylph_tr_version": __version__,
        "typed_patch_schema_version": TYPED_PATCH_SCHEMA_VERSION,
        "verification_semantics_sha256": _verification_semantics_sha256(),
        "tamarin": {
            "path": str(binary),
            "binary_sha256": _sha256_file(binary),
            "version": get_tamarin_version(str(binary)),
        },
        "parameters": {
            "extra_args": list(extra_args),
            "timeout_seconds": int(timeout_seconds),
            "timeout_policy": "subprocess-hard-deadline-v1",
        },
    }
    return f"tamarin-cache-v{VERIFIER_CACHE_SCHEMA_VERSION}:{_canonical_hash(payload)}"


def _persisted_rag_stats(repository_root: Path) -> dict[str, Any]:
    """Inspect committed indexes without importing or starting ONNX Runtime."""

    active = repository_root / "knowledge_base" / "active"
    vector = repository_root / "knowledge_base" / "vector_store"
    semantic = repository_root / "knowledge_base" / "hybrid_retrieval"
    active_manifest = json.loads((active / "manifest.json").read_text(encoding="utf-8"))
    vector_manifest = json.loads((vector / "manifest.json").read_text(encoding="utf-8"))
    semantic_manifest = json.loads((semantic / "manifest.json").read_text(encoding="utf-8"))
    template_count = int(vector_manifest["document_types"]["property_template"])
    fingerprint = _canonical_hash(
        {
            "active": active_manifest,
            "vector": vector_manifest,
            "semantic": semantic_manifest,
        }
    )
    counts = active_manifest["counts"]
    return {
        "retriever": "hybrid-tamarin-rag-v1",
        "property_template_count": template_count,
        "model_count": int(counts["source_files"]),
        "chunk_count": int(counts["chunks"]),
        "corpus_hash": fingerprint,
        "semantic_encoder": semantic_manifest["encoder"],
        "neural_model": vector_manifest["embedding_model"],
        "neural_documents": int(vector_manifest["document_count"]),
    }


def _normalize_tamarin_source(value: Any) -> Any:
    """Remove transport-only fencing/prose while preserving one complete theory."""

    if not isinstance(value, str):
        return value
    text = value.strip()
    fenced = re.search(r"```(?:spthy|tamarin)?\s*(.*?)```", text, re.I | re.S)
    if fenced:
        text = fenced.group(1).strip()
    start = re.search(r"(?im)^\s*theory\s+", text)
    endings = list(re.finditer(r"(?im)^\s*end\s*$", text))
    if start and endings and endings[-1].end() > start.start():
        text = text[start.start() : endings[-1].end()].strip()
    text = re.sub(
        r"(?im)^\s*(theory\s+[A-Za-z][A-Za-z0-9_]*)\s+begin\s*$",
        r"\1\nbegin",
        text,
        count=1,
    )
    return text + "\n" if text else text


def _canonical_hash(value: Any) -> str:
    encoded = json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _tamarin_feedback_from_report(
    report: Mapping[str, Any],
) -> list[dict[str, Any]]:
    """Convert checker output into bounded, machine-actionable VOST feedback."""

    feedback: list[dict[str, Any]] = []
    results = report.get("results")
    if isinstance(results, list):
        for result in results:
            if not isinstance(result, Mapping):
                continue
            stages = result.get("stages")
            if not isinstance(stages, list):
                continue
            for stage in stages:
                if not isinstance(stage, Mapping):
                    continue
                stage_name = str(stage.get("name", "unknown"))
                outcome = str(stage.get("outcome", "unknown")).lower()
                if outcome == "passed":
                    continue
                details = stage.get("details")
                obligations = (
                    details.get("obligations")
                    if isinstance(details, Mapping)
                    else None
                )
                emitted = False
                if isinstance(obligations, list):
                    for obligation in obligations:
                        if not isinstance(obligation, Mapping):
                            continue
                        observed = str(
                            obligation.get("observed", "unknown")
                        ).lower()
                        if observed in {"verified", "passed", "true"}:
                            continue
                        lemma = str(
                            obligation.get("lemma")
                            or obligation.get("id")
                            or "unknown"
                        )
                        feedback.append(
                            {
                                "obligation_id": f"lemma:{lemma}",
                                "verdict": "failed",
                                "code": f"vost.tamarin.{stage_name}.{observed}",
                                "facts": {
                                    "stage": stage_name,
                                    "outcome": outcome,
                                    "observed": observed,
                                    "lemma": lemma,
                                    "category": obligation.get("category"),
                                    "diagnostic": obligation.get("diagnostic"),
                                    "steps": obligation.get("steps"),
                                    "return_code": obligation.get("return_code"),
                                },
                            }
                        )
                        emitted = True
                if not emitted:
                    feedback.append(
                        {
                            "obligation_id": "Tamarin_check",
                            "verdict": "failed",
                            "code": f"vost.tamarin.{stage_name}.{outcome}",
                            "facts": {
                                "stage": stage_name,
                                "outcome": outcome,
                                "observed": stage.get("observed_status"),
                                "diagnostic": stage.get("diagnostic"),
                                "return_code": stage.get("return_code"),
                                "stdout_tail": str(stage.get("stdout", ""))[-4_000:],
                                "stderr_tail": str(stage.get("stderr", ""))[-4_000:],
                            },
                        }
                    )
    if report.get("return_code") not in {0, None} and not feedback:
        feedback.append(
            {
                "obligation_id": "Tamarin_check",
                "verdict": "failed",
                "code": "vost.tamarin.nonzero",
                "facts": {
                    "return_code": report.get("return_code"),
                    "message": report.get("message"),
                    "stdout_tail": str(report.get("stdout", ""))[-4_000:],
                    "stderr_tail": str(report.get("stderr", ""))[-4_000:],
                },
            }
        )
    return feedback


def _static_feedback(
    report: Mapping[str, Any],
) -> list[dict[str, Any]]:
    return [
        {
            **dict(item),
            "obligation_id": str(item.get("obligation_id") or "Static_gate"),
            "verdict": "failed",
        }
        for item in report.get("violations", [])
        if isinstance(item, Mapping)
    ]


def _load_env_file(path: Path) -> None:
    """Load simple KEY=value settings without overriding existing environment."""

    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except FileNotFoundError:
        return
    except OSError:
        return
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip().lstrip("\ufeff")
        if not key or key in os.environ:
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        os.environ[key] = value


def _bounded_int(value: Any, *, default: int, minimum: int, maximum: int) -> int:
    if value is None:
        return default
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("参数必须是整数")
    if not minimum <= value <= maximum:
        raise ValueError(f"参数必须在 {minimum} 到 {maximum} 之间")
    return value


@dataclass
class BenchmarkJob:
    job_id: str
    state: str
    created_at: str
    updated_at: str
    include_variants: bool
    timeout_seconds: int
    jobs: int
    mode: str = "self_test"
    case_id: str | None = None
    candidate_filename: str | None = None
    return_code: int | None = None
    error: str | None = None
    summary: dict[str, Any] | None = None
    results: list[dict[str, Any]] | None = None

    def public_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "job_id": self.job_id,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "mode": self.mode,
            "case_id": self.case_id,
            "candidate_filename": self.candidate_filename,
            "options": {
                "include_variants": self.include_variants,
                "timeout_seconds": self.timeout_seconds,
                "jobs": self.jobs,
            },
            "return_code": self.return_code,
            "error": self.error,
            "summary": self.summary,
            "results": self.results,
        }


@dataclass
class GenerationWorkflowJob:
    workflow_id: str
    state: str
    created_at: str
    updated_at: str
    input_packet: dict[str, Any]
    max_rounds: int
    timeout_seconds: int
    model: str
    reasoning_mode: str
    extra_instruction: str
    result: dict[str, Any] | None = None
    error: str | None = None

    def public_dict(self) -> dict[str, Any]:
        result = self.result or {}
        return {
            "schema_version": "1.0",
            "workflow_id": self.workflow_id,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "options": {
                "max_rounds": self.max_rounds,
                "timeout_seconds": self.timeout_seconds,
                "model": self.model,
                "reasoning_mode": self.reasoning_mode,
                "extra_instruction": self.extra_instruction,
            },
            "input": self.input_packet,
            "current_node": result.get("current_node", "initialize"),
            "route": result.get("route", "generate"),
            "accepted": bool(result.get("accepted", False)),
            "remaining_budget": result.get("remaining_budget", self.max_rounds),
            "round_index": result.get("round_index", 0),
            "terminal_reason": result.get("terminal_reason", ""),
            "graph_hash": result.get("graph_hash"),
            "required_obligations": result.get("required_obligations", []),
            "constraint_report": result.get("constraint_report"),
            "constraint_history": result.get("constraint_history", []),
            "retrieval": result.get("retrieval"),
            "retrieval_history": result.get("retrieval_history", []),
            "attempt": result.get("attempt"),
            "attempt_ids": result.get("attempt_ids", []),
            "history": result.get("history", []),
            "feedback": result.get("feedback", []),
            "model_spthy": result.get("model_spthy"),
            "confirmed_ir": result.get("confirmed_ir"),
            "bound_ir": result.get("bound_ir"),
            "ir_validation": result.get("ir_validation"),
            "requirement_analysis": result.get("requirement_analysis"),
            "requirement_validation": result.get("requirement_validation"),
            "retrieval_plan": result.get("retrieval_plan", []),
            "tamarin_plan": result.get("tamarin_plan"),
            "tamarin_plan_validation": result.get("tamarin_plan_validation"),
            "repair_diagnosis": result.get("repair_diagnosis"),
            "repair_history": result.get("repair_history", []),
            "generation_pipeline": result.get("generation_pipeline"),
            "proof_state": result.get("proof_state"),
            "search_config": result.get("search_config"),
            "search_tree": result.get("search_tree", []),
            "search_dag": result.get("search_dag"),
            "verification_cache": result.get("verification_cache", {}),
            "search_frontier": [
                {
                    "source_sha256": item.get("source_sha256"),
                    "score": item.get("score"),
                    "proof_state": item.get("proof_state"),
                    "patch_signature": item.get("patch_signature"),
                }
                for item in result.get("search_frontier", [])
                if isinstance(item, Mapping)
            ],
            "failed_patch_signatures": result.get("failed_patch_signatures", []),
            "verification": result.get("verification"),
            "targeted_verification": result.get("targeted_verification"),
            "error": self.error,
        }


@dataclass
class GenerationRequest:
    request_id: str
    state: str
    created_at: str
    updated_at: str
    natural_language: str
    threat_model: str
    security_goals: list[str]
    modeling_notes: str
    source_sha256: str
    input_sha256: str
    prompt_bundle: dict[str, Any]
    agent_result: dict[str, Any] | None = None
    error: str | None = None

    def public_dict(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "request_id": self.request_id,
            "state": self.state,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "input": {
                "natural_language": self.natural_language,
                "threat_model": self.threat_model,
                "security_goals": self.security_goals,
                "modeling_notes": self.modeling_notes,
            },
            "source_sha256": self.source_sha256,
            "input_sha256": self.input_sha256,
            "prompt_bundle": self.prompt_bundle,
            "agent_result": self.agent_result,
            "error": self.error,
        }


class AgentAuthorizationError(Exception):
    """Raised when a future generation agent callback is not authorized."""


class GenerationRequestNotFoundError(Exception):
    """Raised when a natural-language generation request id is unknown."""


class DeepSeekIntegrationError(RuntimeError):
    """Raised when the configured DeepSeek agent call fails."""

    def __init__(self, message: str, *, debug: Mapping[str, Any] | None = None) -> None:
        super().__init__(message)
        self.debug = dict(debug or {})


class RagNotReadyError(RuntimeError):
    """Raised when persisted RAG data exists but its runtime cannot serve."""

    def __init__(self, message: str, *, blockers: Sequence[Mapping[str, str]]) -> None:
        super().__init__(message)
        self.blockers = [dict(row) for row in blockers]


def _rag_blocker(exc: BaseException) -> dict[str, str]:
    text = str(exc).lower()
    if "dependencies are missing" in text or "no module named" in text:
        code, remediation = "rag.runtime.dependencies_missing", "install sylph-tr[vector] in the API virtual environment"
    elif "cache" in text or "model" in text and ("missing" in text or "hash" in text):
        code, remediation = "rag.runtime.model_cache_invalid", "configure SYLPH_TR_VECTOR_MODEL_CACHE with the pinned encoder files"
    elif "faiss" in text or "index" in text:
        code, remediation = "rag.runtime.index_invalid", "validate or rebuild the committed vector index"
    elif "sqlite" in text or "database" in text:
        code, remediation = "rag.runtime.sqlite_invalid", "validate or rebuild the RAG SQLite indexes"
    else:
        code, remediation = "rag.runtime.initialization_failed", "run `python -m sylph_tr benchmark doctor --json` on the API host"
    return {"code": code, "remediation": remediation}


RAG_RUNTIME_ERRORS = (OSError, RuntimeError, ValueError, KeyError, sqlite3.Error)


@dataclass
class BenchmarkApiRuntime:
    repository_root: Path
    cases_path: Path
    artifacts_root: Path
    tamarin: str | None = None
    obligation_checker_token: str | None = None
    agent_token: str | None = None
    deepseek_api_key: str | None = None
    deepseek_base_url: str | None = None
    deepseek_model: str | None = None
    allowed_origins: frozenset[str] = field(
        default_factory=lambda: frozenset(DEFAULT_ALLOWED_ORIGINS)
    )
    _jobs: dict[str, BenchmarkJob] = field(default_factory=dict, init=False)
    _generation_requests: dict[str, GenerationRequest] = field(
        default_factory=dict,
        init=False,
    )
    _workflow_jobs: dict[str, GenerationWorkflowJob] = field(
        default_factory=dict,
        init=False,
    )
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    _run_lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    _obligations: ObligationService = field(init=False)
    _workflow_checker_token: str = field(init=False, repr=False)
    _external_checker_configured: bool = field(init=False)
    _rag: HybridTamarinRetriever | None = field(default=None, init=False)
    _rag_lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    _vost_store: VostSearchStore = field(init=False, repr=False)
    _recovery_diagnostics: list[dict[str, str]] = field(default_factory=list, init=False)
    _readiness_cache: tuple[float, dict[str, Any]] | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        self.repository_root = self.repository_root.resolve()
        self.cases_path = self.cases_path.resolve()
        self.artifacts_root = self.artifacts_root.resolve()
        self._vost_store = VostSearchStore(
            self.artifacts_root / "vost" / "vost_search.sqlite3"
        )
        _load_env_file(self.repository_root / ".env")
        _load_env_file(self.repository_root / ".env.local")
        checker_token = self.obligation_checker_token or os.environ.get(
            "SYLPH_TR_CHECKER_TOKEN"
        )
        self._external_checker_configured = bool(checker_token)
        self._workflow_checker_token = checker_token or secrets.token_urlsafe(32)
        self.agent_token = self.agent_token or os.environ.get(
            "SYLPH_TR_AGENT_TOKEN"
        )
        self.deepseek_api_key = self.deepseek_api_key or os.environ.get(
            "DEEPSEEK_API_KEY"
        )
        self.deepseek_base_url = (
            self.deepseek_base_url
            or os.environ.get("DEEPSEEK_BASE_URL")
            or DEFAULT_DEEPSEEK_BASE_URL
        ).rstrip("/")
        self.deepseek_model = (
            self.deepseek_model
            or os.environ.get("DEEPSEEK_MODEL")
            or DEFAULT_DEEPSEEK_MODEL
        )
        self._obligations = ObligationService(
            self.artifacts_root / "obligation-certificates",
            checker_token=self._workflow_checker_token,
        )
        self._restore_runtime_state()

    @property
    def rag(self) -> HybridTamarinRetriever:
        """Load native vector resources only when an endpoint needs retrieval."""

        if self._rag is None:
            with self._rag_lock:
                if self._rag is None:
                    self._rag = HybridTamarinRetriever.from_repository(
                        self.repository_root
                    )
        return cast(HybridTamarinRetriever, self._rag)

    def close(self) -> None:
        with self._rag_lock:
            if self._rag is not None:
                self._rag.close()
                self._rag = None

    @property
    def obligations(self) -> ObligationService:
        return self._obligations

    @staticmethod
    def _restored_state(value: Any) -> str:
        state = str(value or "")
        return "interrupted" if state in {"queued", "running"} else state

    def _record_recovery_error(self, path: Path, exc: BaseException) -> None:
        try:
            relative = str(path.resolve().relative_to(self.artifacts_root))
        except (OSError, ValueError):
            relative = path.name
        self._recovery_diagnostics.append({
            "code": "runtime.recovery.invalid_snapshot",
            "artifact": relative,
            "error_type": type(exc).__name__,
        })

    def _snapshot_payloads(self, parent: Path, filename: str) -> list[tuple[Path, Mapping[str, Any]]]:
        rows: list[tuple[Path, Mapping[str, Any]]] = []
        root = parent.resolve()
        if not root.is_dir() or root.is_symlink():
            return rows
        for child in sorted(root.iterdir(), key=lambda path: path.name):
            snapshot = child / filename
            try:
                if child.is_symlink() or not child.is_dir() or snapshot.is_symlink() or not snapshot.is_file():
                    continue
                if child.resolve().parent != root or snapshot.resolve().parent != child.resolve():
                    continue
                payload = json.loads(snapshot.read_text(encoding="utf-8"))
                if not isinstance(payload, Mapping):
                    raise ValueError("snapshot must be a JSON object")
                rows.append((snapshot, payload))
            except (OSError, ValueError, json.JSONDecodeError) as exc:
                self._record_recovery_error(snapshot, exc)
        return rows

    def _restore_runtime_state(self) -> None:
        """Restore metadata only; never restart model or Tamarin work."""

        self.artifacts_root.mkdir(parents=True, exist_ok=True)
        for path, payload in self._snapshot_payloads(self.artifacts_root / "generation-requests", "request.json"):
            try:
                request_id = str(payload["request_id"])
                if path.parent.name != request_id or not re.fullmatch(r"[0-9a-f]{24}", request_id):
                    raise ValueError("invalid generation request id")
                raw_input = payload.get("input")
                if not isinstance(raw_input, Mapping):
                    raise ValueError("generation request input is missing")
                goals = raw_input.get("security_goals")
                if not isinstance(goals, list) or not all(isinstance(row, str) for row in goals):
                    raise ValueError("security_goals must be a string list")
                request = GenerationRequest(
                    request_id=request_id, state=self._restored_state(payload.get("state")),
                    created_at=str(payload["created_at"]), updated_at=str(payload["updated_at"]),
                    natural_language=str(raw_input["natural_language"]), threat_model=str(raw_input.get("threat_model", "")),
                    security_goals=list(goals), modeling_notes=str(raw_input.get("modeling_notes", "")),
                    source_sha256=str(payload["source_sha256"]), input_sha256=str(payload["input_sha256"]),
                    prompt_bundle=dict(payload.get("prompt_bundle", {})),
                    agent_result=dict(payload["agent_result"]) if isinstance(payload.get("agent_result"), Mapping) else None,
                    error=("service restarted before work completed" if payload.get("state") in {"queued", "running"} else payload.get("error")),
                )
                self._generation_requests[request_id] = request
            except (KeyError, TypeError, ValueError) as exc:
                self._record_recovery_error(path, exc)
        for path, payload in self._snapshot_payloads(self.artifacts_root / "generation-workflows", "workflow.json"):
            try:
                workflow_id = str(payload["workflow_id"])
                if path.parent.name != workflow_id or not re.fullmatch(r"[0-9a-f]{24}", workflow_id):
                    raise ValueError("invalid workflow id")
                options = payload.get("options")
                raw_input = payload.get("input")
                if not isinstance(options, Mapping) or not isinstance(raw_input, Mapping):
                    raise ValueError("workflow input/options are missing")
                result = {key: value for key, value in payload.items() if key not in {"schema_version", "workflow_id", "state", "created_at", "updated_at", "options", "input", "error"}}
                job = GenerationWorkflowJob(
                    workflow_id=workflow_id, state=self._restored_state(payload.get("state")),
                    created_at=str(payload["created_at"]), updated_at=str(payload["updated_at"]),
                    input_packet=dict(raw_input), max_rounds=int(options["max_rounds"]),
                    timeout_seconds=int(options["timeout_seconds"]), model=str(options["model"]),
                    reasoning_mode=str(options["reasoning_mode"]),
                    extra_instruction=str(options.get("extra_instruction", "")),
                    result=result, error=("service restarted before work completed" if payload.get("state") in {"queued", "running"} else payload.get("error")),
                )
                self._workflow_jobs[workflow_id] = job
            except (KeyError, TypeError, ValueError) as exc:
                self._record_recovery_error(path, exc)
        for path, payload in self._snapshot_payloads(self.artifacts_root, "job.json"):
            try:
                job_id = str(payload["job_id"])
                if path.parent.name != job_id or not re.fullmatch(r"[0-9a-f]{16}", job_id):
                    raise ValueError("invalid benchmark job id")
                options = payload.get("options")
                if not isinstance(options, Mapping):
                    raise ValueError("benchmark job options are missing")
                job = BenchmarkJob(
                    job_id=job_id, state=self._restored_state(payload.get("state")),
                    created_at=str(payload["created_at"]), updated_at=str(payload["updated_at"]),
                    include_variants=bool(options["include_variants"]), timeout_seconds=int(options["timeout_seconds"]),
                    jobs=int(options["jobs"]), mode=str(payload.get("mode", "self_test")),
                    case_id=str(payload["case_id"]) if payload.get("case_id") is not None else None,
                    candidate_filename=str(payload["candidate_filename"]) if payload.get("candidate_filename") is not None else None,
                    return_code=payload.get("return_code"),
                    error=("service restarted before work completed" if payload.get("state") in {"queued", "running"} else payload.get("error")),
                    summary=dict(payload["summary"]) if isinstance(payload.get("summary"), Mapping) else None,
                    results=[dict(row) for row in payload["results"] if isinstance(row, Mapping)] if isinstance(payload.get("results"), list) else None,
                )
                self._jobs[job_id] = job
            except (KeyError, TypeError, ValueError) as exc:
                self._record_recovery_error(path, exc)

    def _tamarin_readiness(self) -> dict[str, Any]:
        configured_value = self.tamarin or os.environ.get("TAMARIN_PROVER")
        try:
            binary = Path(resolve_tamarin_binary(self.tamarin)).resolve()
        except (FileNotFoundError, OSError) as exc:
            return {"ok": False, "installed": False, "configured": bool(configured_value), "ready": False, "disabled": False, "version": None, "binary_sha256": None, "message": f"Tamarin unavailable: {type(exc).__name__}"}
        try:
            version = get_tamarin_version(str(binary))
            return {"ok": True, "installed": True, "configured": True, "ready": True, "disabled": False, "version": version, "binary_sha256": _sha256_file(binary), "message": version}
        except (OSError, subprocess.SubprocessError) as exc:
            return {"ok": False, "installed": True, "configured": True, "ready": False, "disabled": False, "version": None, "binary_sha256": None, "message": f"Tamarin version probe failed: {type(exc).__name__}"}

    def _rag_readiness(self) -> dict[str, Any]:
        try:
            stats = self.rag.stats()
            probe = self.rag.retrieve(query="Tamarin executable trace", obligation_ids=["O_proof"], top_k_per_obligation=1, max_total_hits=2)
            hit_count = len(probe.get("hits", [])) if isinstance(probe.get("hits"), list) else 0
            if hit_count < 1:
                raise RuntimeError("RAG probe returned no results")
            return {"ok": True, "installed": True, "configured": True, "ready": True, "disabled": False, "retriever": stats.get("retriever"), "property_templates": stats.get("property_template_count", 0), "models": stats.get("model_count", 0), "chunks": stats.get("chunk_count", 0), "vectors": stats.get("channels", {}).get("neural_vector", {}).get("documents", 0), "corpus_hash": stats.get("corpus_hash"), "probe": {"passed": True, "hit_count": hit_count}, "message": "RAG runtime probe passed"}
        except RAG_RUNTIME_ERRORS as exc:
            persisted: dict[str, Any] = {}
            try:
                persisted = _persisted_rag_stats(self.repository_root)
            except (OSError, ValueError, KeyError, json.JSONDecodeError):
                pass
            blocker = _rag_blocker(exc)
            return {"ok": False, "installed": bool(persisted), "configured": bool(os.environ.get("SYLPH_TR_VECTOR_MODEL_CACHE") or (self.repository_root / "knowledge_base" / "vector_store" / "model_cache").is_dir()), "ready": False, "disabled": False, "retriever": persisted.get("retriever", "unavailable"), "property_templates": persisted.get("property_template_count", 0), "models": persisted.get("model_count", 0), "chunks": persisted.get("chunk_count", 0), "vectors": persisted.get("neural_documents", 0), "corpus_hash": persisted.get("corpus_hash"), "probe": {"passed": False, "hit_count": 0}, "blockers": [blocker], "message": blocker["code"]}

    def _legacy_health(self) -> tuple[HTTPStatus, dict[str, Any]]:
        checks: dict[str, dict[str, Any]] = {
            "api": {"ok": True, "message": "Benchmark API 正常响应"},
            "sylph_tr": {
                "ok": True,
                "version": __version__,
                "message": f"Sylph-TR {__version__}",
            },
        }

        try:
            tamarin_binary = resolve_tamarin_binary(self.tamarin)
            tamarin_version = get_tamarin_version(tamarin_binary)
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
            definitions = load_cases([self.cases_path])
            expanded = expand_case_variants(definitions)
            checks["corpus"] = {
                "ok": True,
                "reference_cases": len(definitions),
                "total_with_variants": len(expanded),
                "message": f"{len(definitions)} 个参考案例，含变体共 {len(expanded)} 个",
            }
        except (CaseValidationError, OSError, ValueError) as exc:
            checks["corpus"] = {
                "ok": False,
                "message": f"Benchmark 语料不可用：{exc}",
            }

        try:
            rag_stats = _persisted_rag_stats(self.repository_root)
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
            "vectors": rag_stats.get("neural_documents", 0),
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
            "checked_at": _utc_now(),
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
                "max_candidate_bytes": MAX_CANDIDATE_BYTES,
                "derivcheck_timeout_seconds": DERIVATION_CHECK_TIMEOUT_SECONDS,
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
                "rag_retriever": "hybrid-tamarin-rag-v1",
                "rag_vector_encoder": rag_stats.get("semantic_encoder"),
                "rag_neural_vector_store": True,
                "rag_neural_vector_model": rag_stats.get("neural_model"),
                "rag_neural_vector_documents": rag_stats.get("neural_documents", 0),
                "rag_corpus_hash": rag_stats.get("corpus_hash"),
                "rag_endpoint": "/api/rag",
                "rag_retrieve_endpoint": "/api/rag/retrieve",
                "generation_workflow_endpoint": "/api/generation-workflows",
            },
        }
        return (HTTPStatus.OK if ok else HTTPStatus.SERVICE_UNAVAILABLE), payload

    def health(self) -> tuple[HTTPStatus, dict[str, Any]]:
        """Return runtime readiness, not merely persisted artifact presence."""

        now = time.monotonic()
        if self._readiness_cache and now - self._readiness_cache[0] < 15:
            payload = deepcopy(self._readiness_cache[1])
            return (HTTPStatus.OK if payload["status"] == "ok" else HTTPStatus.SERVICE_UNAVAILABLE), payload
        tamarin = self._tamarin_readiness()
        rag = self._rag_readiness()
        try:
            definitions = load_cases([self.cases_path])
            expanded = expand_case_variants(definitions)
            corpus = {"ok": True, "installed": True, "configured": True, "ready": True, "disabled": False, "reference_cases": len(definitions), "total_with_variants": len(expanded), "message": "benchmark corpus validated"}
        except (CaseValidationError, OSError, ValueError) as exc:
            corpus = {"ok": False, "installed": False, "configured": True, "ready": False, "disabled": False, "message": f"benchmark corpus unavailable: {type(exc).__name__}"}
        deepseek = {"ok": bool(self.deepseek_api_key), "installed": True, "configured": bool(self.deepseek_api_key), "ready": bool(self.deepseek_api_key), "disabled": not bool(self.deepseek_api_key), "probe_performed": False, "message": "configured; paid probe not performed" if self.deepseek_api_key else "disabled"}
        agent = {"ok": bool(self.agent_token), "installed": True, "configured": bool(self.agent_token), "ready": bool(self.agent_token), "disabled": not bool(self.agent_token), "mode": "external_callback" if self.agent_token else "contract_only", "message": "ready" if self.agent_token else "callback token is not configured"}
        checks = {
            "api": {"ok": True, "installed": True, "configured": True, "ready": True, "disabled": False, "message": "Benchmark API is responding"},
            "sylph_tr": {"ok": True, "installed": True, "configured": True, "ready": True, "disabled": False, "version": __version__, "message": f"Sylph-TR {__version__}"},
            "tamarin": tamarin, "corpus": corpus, "rag": rag,
            "deepseek": deepseek, "agent_callback": agent,
        }
        tamarin_ready, rag_ready, corpus_ready = bool(tamarin["ready"]), bool(rag["ready"]), bool(corpus["ready"])
        deepseek_ready = bool(deepseek["ready"])
        detail = {
            "run_benchmark": {"supported": True, "ready": tamarin_ready and corpus_ready, "blockers": [] if tamarin_ready and corpus_ready else [code for code, passed in (("tamarin.not_ready", tamarin_ready), ("corpus.not_ready", corpus_ready)) if not passed]},
            "candidate_upload": {"supported": True, "ready": tamarin_ready and corpus_ready, "blockers": [] if tamarin_ready and corpus_ready else ["tamarin_or_corpus.not_ready"]},
            "generic_check": {"supported": True, "ready": tamarin_ready, "blockers": [] if tamarin_ready else ["tamarin.not_ready"]},
            "rag": {"supported": True, "ready": rag_ready, "blockers": [] if rag_ready else [row["code"] for row in rag.get("blockers", [])]},
            "verifier_guided_test_time_search": {"supported": True, "ready": tamarin_ready and rag_ready and deepseek_ready, "blockers": [code for code, passed in (("tamarin.not_ready", tamarin_ready), ("rag.not_ready", rag_ready), ("deepseek.disabled", deepseek_ready)) if not passed]},
        }
        capabilities = {
            "run_benchmark": detail["run_benchmark"]["ready"], "candidate_upload": detail["candidate_upload"]["ready"], "generic_check": detail["generic_check"]["ready"], "readiness": detail,
            "semantic_contract": corpus_ready, "benchmark_layers": 4, "include_variants": True, "live_progress": True, "candidate_extensions": [".spthy", ".zip"], "max_candidate_bytes": MAX_CANDIDATE_BYTES, "derivcheck_timeout_seconds": DERIVATION_CHECK_TIMEOUT_SECONDS,
            "obligation_hypergraph": True, "obligation_graph_hash": self.obligations.graph.graph_hash, "trusted_evidence_endpoint": bool(self._external_checker_configured),
            "natural_language_generation": True, "generation_agent_bridge": True, "generation_agent_mode": agent["mode"], "trusted_agent_endpoint": bool(self.agent_token),
            "deepseek_generation": deepseek_ready, "deepseek_model": self.deepseek_model, "two_stage_generation": deepseek_ready and rag_ready, "protocol_ir_validation": True, "protocol_ir_max_attempts": 3,
            "structured_cot_generation": deepseek_ready and rag_ready, "vost_cot_generation": deepseek_ready and rag_ready and tamarin_ready, "verifier_guided_beam_search": detail["verifier_guided_test_time_search"]["ready"], "verifier_guided_test_time_search": detail["verifier_guided_test_time_search"]["ready"],
            "machine_only_search_scoring": True, "search_trajectory_training_export": True, "synchronous_tamarin_in_loop": tamarin_ready, "property_ast_frozen_during_repair": True, "typed_hash_bound_patches": True,
            "persistent_and_or_dag": True, "proof_state_transposition_table": True, "successful_verification_cache": True, "targeted_then_full_verification": tamarin_ready, "typed_ast_patches_v3": True, "repair_trajectory_retrieval_v4": True,
            "requirement_analysis_validation": True, "planned_multi_query_retrieval": rag_ready, "tamarin_plan_validation": True, "repair_diagnosis_constraints": True, "langgraph_runtime": True,
            "obligation_guided_generation": deepseek_ready and tamarin_ready and rag_ready, "generation_constraint_gate": True, "obligation_aware_rag": rag_ready, "hybrid_rag": rag_ready,
            "rag_retriever": rag.get("retriever"), "rag_vector_encoder": None, "rag_neural_vector_store": rag_ready, "rag_neural_vector_model": None, "rag_neural_vector_documents": rag.get("vectors", 0), "rag_corpus_hash": rag.get("corpus_hash"),
            "rag_endpoint": "/api/rag", "rag_retrieve_endpoint": "/api/rag/retrieve", "generation_workflow_endpoint": "/api/generation-workflows",
        }
        ok = tamarin_ready and rag_ready and corpus_ready
        payload = {"schema_version": "2.0", "status": "ok" if ok else "degraded", "checked_at": _utc_now(), "checks": checks, "capabilities": capabilities, "recovery": {"diagnostic_count": len(self._recovery_diagnostics), "diagnostics": list(self._recovery_diagnostics)}}
        self._readiness_cache = (now, deepcopy(payload))
        return (HTTPStatus.OK if ok else HTTPStatus.SERVICE_UNAVAILABLE), payload

    def _require_healthy(self) -> None:
        health_status, health = self.health()
        if health_status == HTTPStatus.OK:
            return
        failed = [
            item["message"]
            for item in health["checks"].values()
            if not item["ok"]
        ]
        raise RuntimeError("；".join(failed))

    def _require_capability(self, name: str) -> None:
        _status, payload = self.health()
        row = payload.get("capabilities", {}).get("readiness", {}).get(name, {})
        if isinstance(row, Mapping) and row.get("ready") is True:
            return
        blockers = row.get("blockers", []) if isinstance(row, Mapping) else []
        raise RuntimeError(f"{name} is not ready: {', '.join(str(item) for item in blockers) or 'runtime dependency unavailable'}")

    def generation_agent_payload(self) -> dict[str, Any]:
        return {
            "schema_version": "1.0",
            "status": "ready",
            "mode": "external_callback" if self.agent_token else "contract_only",
            "trusted_agent_endpoint": bool(self.agent_token),
            "create_request": {
                "method": "POST",
                "path": "/api/generation-requests",
                "required_header": "X-Sylph-TR-Client: benchmark-console",
                "max_natural_language_chars": MAX_NATURAL_LANGUAGE_CHARS,
            },
            "agent_result_callback": {
                "method": "POST",
                "path_template": "/api/generation-requests/{request_id}/agent-result",
                "token_header": "X-Sylph-TR-Agent-Token",
                "enabled": bool(self.agent_token),
            },
            "deepseek_run": {
                "method": "POST",
                "path_template": "/api/generation-requests/{request_id}/deepseek-run",
                "enabled": bool(self.deepseek_api_key),
                "model": self.deepseek_model,
                "api_key_source": "DEEPSEEK_API_KEY",
                "generation_mode": "vost_cot",
                "supported_modes": [
                    "verifier_guided_search",
                    "vost_cot",
                    "structured_cot",
                    "two_stage",
                ],
                "stages": [
                    "requirement_analysis",
                    "planned_retrieval",
                    "protocol_interpretation",
                    "tamarin_planning",
                    "tamarin_codegen",
                    "tamarin_candidate_verification",
                    "typed_rule_repair",
                ],
                "vost_tamarin_in_loop_options": {
                    "candidate_count": "integer 1..4; default 3",
                    "repair_rounds": "integer 0..3; default 1",
                    "verification_timeout_seconds": "integer 10..180; default min(model timeout, 60)",
                    "selection": "lexicographic real-Tamarin score",
                    "fail_closed": True,
                },
                "verifier_guided_search_options": {
                    "beam_width": "integer 1..8; default 4",
                    "candidates_per_node": "integer 1..5; default 4",
                    "max_depth": "integer 1..12; default 6",
                    "max_model_calls": "integer 1..100; default 40",
                    "max_tamarin_calls": "integer 1..100; default 30",
                    "max_wall_seconds": "integer 10..1800; default 600",
                    "per_tamarin_timeout": "integer 5..180; default 60",
                    "selection": "machine-only lexicographic verifier score",
                    "fail_closed": True,
                },
                "codegen_contract": {
                    "model_output": "typed rule codegen_units plus PropertyAST",
                    "backend_owned": [
                        "theory envelope",
                        "builtins and functions",
                        "rule and lemma names",
                        "lemma FormulaAST compilation",
                        "quantifiers, attacker knowledge, and property logic",
                        "unit ordering",
                        "Tamarin punctuation and source rendering",
                    ],
                    "renderer": "typed-ast-deterministic-v1",
                },
            },
            "output_contract": {
                "required": ["model_spthy"],
                "optional": [
                    "confirmed_ir",
                    "ir_validation",
                    "requirement_analysis",
                    "requirement_validation",
                    "retrieval_plan",
                    "tamarin_plan",
                    "tamarin_plan_validation",
                    "codegen_units",
                    "codegen_validation",
                    "property_ast",
                    "property_ast_validation",
                    "tamarin_verification",
                    "tamarin_feedback",
                    "verification_rounds",
                    "proof_state",
                    "test_time_search",
                    "repair_diagnosis",
                    "generation_pipeline",
                    "explanation",
                    "diagnostics",
                    "assumptions",
                ],
                "hashes_computed_by_backend": [
                    "source_sha256",
                    "ir_sha256",
                    "model_sha256",
                ],
            },
            "downstream": {
                "generic_check": "/api/checks",
                "benchmark_oracle": "/api/candidate-runs",
                "obligation_certificate": "/api/obligation-attempts",
            },
        }

    def _generation_request_dir(self, request_id: str) -> Path:
        if (
            not isinstance(request_id, str)
            or len(request_id) != 24
            or any(ch not in "0123456789abcdef" for ch in request_id)
        ):
            raise GenerationRequestNotFoundError(request_id)
        path = (self.artifacts_root / "generation-requests" / request_id).resolve()
        expected = (self.artifacts_root / "generation-requests").resolve()
        if path.parent != expected:
            raise GenerationRequestNotFoundError(request_id)
        return path

    def _write_generation_request(self, request: GenerationRequest) -> None:
        directory = self._generation_request_dir(request.request_id)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "request.json").write_text(
            json.dumps(request.public_dict(), ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _parse_generation_input(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        natural_language = payload.get("natural_language")
        if not isinstance(natural_language, str) or not natural_language.strip():
            raise ValueError("natural_language must be a non-empty string")
        natural_language = natural_language.strip()
        if len(natural_language) > MAX_NATURAL_LANGUAGE_CHARS:
            raise ValueError("natural_language is too long")
        threat_model = payload.get("threat_model", "")
        if not isinstance(threat_model, str) or len(threat_model) > 10_000:
            raise ValueError("threat_model must be a bounded string")
        modeling_notes = payload.get("modeling_notes", "")
        if not isinstance(modeling_notes, str) or len(modeling_notes) > 10_000:
            raise ValueError("modeling_notes must be a bounded string")
        goals_raw = payload.get("security_goals", [])
        if isinstance(goals_raw, str):
            security_goals = [
                item.strip() for item in goals_raw.splitlines() if item.strip()
            ]
        elif isinstance(goals_raw, list) and all(
            isinstance(item, str) for item in goals_raw
        ):
            security_goals = [item.strip() for item in goals_raw if item.strip()]
        else:
            raise ValueError("security_goals must be a string list")
        if len(security_goals) > 32 or any(len(item) > 1_000 for item in security_goals):
            raise ValueError("security_goals contains too many or too long items")
        if not security_goals:
            security_goals = [
                "Tamarin model should include at least one executable trace lemma."
            ]
        return {
            "natural_language": natural_language,
            "threat_model": threat_model.strip(),
            "security_goals": security_goals,
            "modeling_notes": modeling_notes.strip(),
        }

    def _build_prompt_bundle(
        self,
        *,
        request_id: str,
        parsed: Mapping[str, Any],
        input_sha256: str,
        source_sha256: str,
        retrieval_mode: str = "hybrid",
    ) -> dict[str, Any]:
        retrieval_query = "\n".join(
            [
                str(parsed["natural_language"]),
                str(parsed["threat_model"]),
                *[str(item) for item in parsed["security_goals"]],
                str(parsed["modeling_notes"]),
            ]
        )
        if retrieval_mode == "hybrid":
            retrieval_context = self.rag.retrieve(
                query=retrieval_query,
                obligation_ids=["O_sim", "O_live_theta", "O_pres_snd", "O_proof"],
                top_k_per_obligation=2,
                max_total_hits=8,
            )
        elif retrieval_mode == "closed_book":
            retrieval_context = {
                "schema_version": "3.0",
                "retriever": "closed-book-ablation-v1",
                "corpus_hash": self.rag.corpus_hash,
                "query_sha256": _sha256_text(retrieval_query),
                "obligation_ids": ["O_sim", "O_live_theta", "O_pres_snd", "O_proof"],
                "category_filter": [],
                "property_family_filter": [],
                "query_expansion": "",
                "fusion": {"method": "disabled_for_ablation"},
                "channels": {},
                "routed": [],
                "hits": [],
            }
        else:  # pragma: no cover - caller validates this closed enum
            raise ValueError("retrieval_mode must be hybrid or closed_book")
        return {
            "schema_version": "1.0",
            "request_id": request_id,
            "task": "natural-language-to-protocol-ir-to-tamarin",
            "generation_mode": "vost_cot",
            "supported_modes": ["vost_cot", "structured_cot", "two_stage"],
            "input_sha256": input_sha256,
            "source_sha256": source_sha256,
            "instructions": [
                "Analyze requirements and ambiguities as a validated structured artifact; do not expose private free-form chain-of-thought.",
                "Plan focused obligation-aware retrieval queries and retain provenance.",
                "Interpret the protocol as Protocol IR without emitting Tamarin code.",
                "Validate the IR deterministically; invalid IR must not reach code generation.",
                "Create and validate a rule-level TamarinPlan covering every transition, lemma, and leaf obligation.",
                "Generate typed rule AST units and PropertyAST only from the validated IR and TamarinPlan; the backend compiles every lemma and renders the complete .spthy model deterministically.",
                "Emit explicit action facts for executability, security lemmas, and semantic auditing.",
                "Action facts emitted by the same rule occur at one timepoint; never require a strict order between them.",
                "When a witness requires strict event order, use separate rules connected by a linear state fact.",
                "Before returning, check that every exists-trace witness is reachable under the generated rules.",
                "Do not claim a proof; the backend checker will verify any generated model.",
                "Return JSON following output_contract exactly.",
            ],
            "input_packet": {
                "protocol_description": parsed["natural_language"],
                "threat_model": parsed["threat_model"],
                "security_goals": parsed["security_goals"],
                "modeling_notes": parsed["modeling_notes"],
            },
            "retrieval_context": retrieval_context,
            "retrieval_binding": {
                "retriever": retrieval_context["retriever"],
                "corpus_hash": retrieval_context["corpus_hash"],
                "query_sha256": retrieval_context["query_sha256"],
                "hit_count": len(retrieval_context["hits"]),
            },
            "stage_contracts": {
                "interpretation": {
                    "output": {"protocol_ir": protocol_ir_contract(parsed)},
                    "fail_closed": True,
                    "max_validation_attempts": 3,
                },
                "code_generation": {
                    "input": "validated protocol_ir and TamarinPlan plus source-attributed retrieval context",
                    "output": {
                        "codegen_units": "typed rule AST list; exact planned-rule bijection",
                        "property_ast": "typed security-property document; exact planned-lemma bijection",
                        "explanation": "string; short modeling rationale",
                        "diagnostics": "string[]",
                        "assumptions": "string[]",
                    },
                    "backend_renderer": "typed-ast-deterministic-v1",
                    "raw_source_from_model_forbidden": True,
                },
            },
            "output_contract": {
                "model_spthy": "string; complete Tamarin theory rendered by the backend",
                "confirmed_ir": "object; backend-validated Protocol IR from stage 1",
                "ir_validation": "object; deterministic stage-1 validation report",
                "codegen_units": "list; validated rules plus backend-compiled lemma AST units",
                "codegen_validation": "object; deterministic typed-unit validation report",
                "property_ast": "object; validated model-supplied property semantics",
                "property_ast_validation": "object; deterministic property validation report",
                "generation_pipeline": "object; stage hashes and call counts",
                "explanation": "string; short modeling rationale",
                "diagnostics": "string[]; known limitations or unresolved ambiguities",
                "assumptions": "string[]; explicit assumptions used by the model",
            },
            "callback": {
                "method": "POST",
                "path": f"/api/generation-requests/{request_id}/agent-result",
                "token_header": "X-Sylph-TR-Agent-Token",
                "enabled": bool(self.agent_token),
            },
        }

    def create_generation_request(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        parsed = self._parse_generation_input(payload)
        retrieval_mode = payload.get("retrieval_mode", "hybrid")
        if retrieval_mode not in {"hybrid", "closed_book"}:
            raise ValueError("retrieval_mode must be hybrid or closed_book")
        request_id = uuid.uuid4().hex[:24]
        source_sha256 = _sha256_text(parsed["natural_language"])
        input_sha256 = _canonical_hash(parsed)
        prompt_bundle = self._build_prompt_bundle(
            request_id=request_id,
            parsed=parsed,
            input_sha256=input_sha256,
            source_sha256=source_sha256,
            retrieval_mode=str(retrieval_mode),
        )
        now = _utc_now()
        request = GenerationRequest(
            request_id=request_id,
            state="awaiting_agent",
            created_at=now,
            updated_at=now,
            natural_language=parsed["natural_language"],
            threat_model=parsed["threat_model"],
            security_goals=list(parsed["security_goals"]),
            modeling_notes=parsed["modeling_notes"],
            source_sha256=source_sha256,
            input_sha256=input_sha256,
            prompt_bundle=prompt_bundle,
        )
        with self._lock:
            self._generation_requests[request.request_id] = request
            self._write_generation_request(request)
            return request.public_dict()

    def get_generation_request(self, request_id: str) -> dict[str, Any] | None:
        with self._lock:
            request = self._generation_requests.get(request_id)
            return None if request is None else request.public_dict()

    def _authorize_agent(self, supplied_token: str | None) -> None:
        if not self.agent_token:
            raise AgentAuthorizationError(
                "trusted generation agent endpoint is disabled; configure "
                "SYLPH_TR_AGENT_TOKEN"
            )
        if not isinstance(supplied_token, str) or not hmac.compare_digest(
            supplied_token,
            self.agent_token,
        ):
            raise AgentAuthorizationError("invalid generation agent token")

    def _parse_generation_agent_result(
        self,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        model_spthy = payload.get("model_spthy")
        if not isinstance(model_spthy, str) or not model_spthy.strip():
            raise ValueError("model_spthy must be a non-empty string")
        if len(model_spthy.encode("utf-8")) > MAX_CANDIDATE_BYTES:
            raise ValueError("model_spthy exceeds 5 MiB")
        confirmed_ir = payload.get("confirmed_ir", {})
        if not isinstance(confirmed_ir, (dict, list, str)):
            raise ValueError("confirmed_ir must be an object, list, or string")
        explanation = payload.get("explanation", "")
        if not isinstance(explanation, str) or len(explanation) > 10_000:
            raise ValueError("explanation must be a bounded string")
        diagnostics = payload.get("diagnostics", [])
        if not isinstance(diagnostics, list) or any(
            not isinstance(item, str) or len(item) > 1_000 for item in diagnostics
        ):
            raise ValueError("diagnostics must be a bounded string list")
        assumptions = payload.get("assumptions", [])
        if not isinstance(assumptions, list) or any(
            not isinstance(item, str) or len(item) > 1_000 for item in assumptions
        ):
            raise ValueError("assumptions must be a bounded string list")
        ir_validation = payload.get("ir_validation")
        if ir_validation is not None and not isinstance(ir_validation, Mapping):
            raise ValueError("ir_validation must be an object")
        generation_pipeline = payload.get("generation_pipeline")
        if generation_pipeline is not None and not isinstance(
            generation_pipeline, Mapping
        ):
            raise ValueError("generation_pipeline must be an object")
        structured_fields: dict[str, Any] = {}
        for field_name in (
            "requirement_analysis",
            "requirement_validation",
            "tamarin_plan",
            "tamarin_plan_validation",
            "property_ast",
            "property_ast_validation",
            "tamarin_verification",
            "proof_state",
            "repair_diagnosis",
            "test_time_search",
        ):
            value = payload.get(field_name)
            if value is not None and not isinstance(value, Mapping):
                raise ValueError(f"{field_name} must be an object")
            if isinstance(value, Mapping):
                structured_fields[field_name] = dict(value)
        retrieval_plan = payload.get("retrieval_plan")
        if retrieval_plan is not None and not isinstance(retrieval_plan, list):
            raise ValueError("retrieval_plan must be a list")
        if isinstance(retrieval_plan, list):
            structured_fields["retrieval_plan"] = list(retrieval_plan)
        for field_name in ("tamarin_feedback", "verification_rounds"):
            value = payload.get(field_name)
            if value is not None and (
                not isinstance(value, list)
                or any(not isinstance(item, Mapping) for item in value)
            ):
                raise ValueError(f"{field_name} must be an object list")
            if isinstance(value, list):
                structured_fields[field_name] = [dict(item) for item in value]
        codegen_units = payload.get("codegen_units")
        if codegen_units is not None and not isinstance(codegen_units, list):
            raise ValueError("codegen_units must be a list")
        codegen_validation = payload.get("codegen_validation")
        if codegen_validation is not None and not isinstance(
            codegen_validation, Mapping
        ):
            raise ValueError("codegen_validation must be an object")
        return {
            "model_spthy": model_spthy,
            "confirmed_ir": confirmed_ir,
            "explanation": explanation,
            "diagnostics": diagnostics,
            "assumptions": assumptions,
            **(
                {"ir_validation": dict(ir_validation)}
                if isinstance(ir_validation, Mapping)
                else {}
            ),
            **(
                {"generation_pipeline": dict(generation_pipeline)}
                if isinstance(generation_pipeline, Mapping)
                else {}
            ),
            **structured_fields,
            **(
                {"codegen_units": list(codegen_units)}
                if isinstance(codegen_units, list)
                else {}
            ),
            **(
                {"codegen_validation": dict(codegen_validation)}
                if isinstance(codegen_validation, Mapping)
                else {}
            ),
        }

    def _apply_generation_agent_result(
        self,
        request_id: str,
        payload: Mapping[str, Any],
        *,
        received_via: str = "agent_callback",
    ) -> dict[str, Any]:
        parsed = self._parse_generation_agent_result(payload)
        with self._lock:
            request = self._generation_requests.get(request_id)
            if request is None:
                raise GenerationRequestNotFoundError(request_id)
            request.agent_result = {
                "schema_version": "1.0",
                "received_at": _utc_now(),
                "received_via": received_via,
                **parsed,
                "source_sha256": request.source_sha256,
                "ir_sha256": _canonical_hash(parsed["confirmed_ir"]),
                "model_sha256": _sha256_text(parsed["model_spthy"]),
            }
            request.state = "agent_result_received"
            request.updated_at = _utc_now()
            request.error = None
            self._write_generation_request(request)
            return request.public_dict()

    def record_generation_agent_result(
        self,
        request_id: str,
        payload: Mapping[str, Any],
        *,
        agent_token: str | None,
    ) -> dict[str, Any]:
        self._authorize_agent(agent_token)
        return self._apply_generation_agent_result(request_id, payload)

    def _deepseek_prompt_messages(
        self,
        request: GenerationRequest,
        *,
        extra_instruction: str,
    ) -> list[dict[str, str]]:
        return [
            {
                "role": "system",
                "content": (
                    "You are Sylph-TR's formal-methods code-generation agent. "
                    "Translate natural-language security-protocol requirements "
                    "into Tamarin Prover .spthy code. Return only a JSON object "
                    "with keys model_spthy, confirmed_ir, explanation, "
                    "diagnostics, and assumptions. Do not wrap the JSON in "
                    "Markdown. Do not claim that Tamarin has proved anything; "
                    "verification is performed by the backend after generation."
                ),
            },
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "prompt_bundle": request.prompt_bundle,
                        "extra_instruction": extra_instruction,
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
            },
        ]

    def _protocol_ir_prompt_messages(
        self,
        *,
        input_packet: Mapping[str, Any],
        retrieval_context: Mapping[str, Any],
        extra_instruction: str,
        previous_ir: Mapping[str, Any] | None = None,
        validation_feedback: Sequence[Mapping[str, Any]] = (),
    ) -> list[dict[str, str]]:
        return [
            {
                "role": "system",
                "content": (
                    "You are stage 1 of a two-stage Tamarin generator. Interpret the "
                    "natural-language protocol as Protocol IR. Do not emit Tamarin code. "
                    "Copy every security goal exactly, preserve message order and identity/key "
                    "bindings, declare fixed action-fact arities, and include only cryptographic "
                    "builtins actually required. Return one JSON object with keys protocol_ir, "
                    "diagnostics, and assumptions. The backend validates this IR and refuses to "
                    "run stage 2 when any constraint fails. When validation_feedback is non-empty, "
                    "you are repairing the previous IR: change it and resolve every reported code "
                    "instead of repeating the same object."
                ),
            },
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "stage": "protocol_interpretation",
                        "input_packet": dict(input_packet),
                        "protocol_ir_contract": protocol_ir_contract(input_packet),
                        "retrieval_context": dict(retrieval_context),
                        "previous_protocol_ir": dict(previous_ir) if previous_ir else None,
                        "validation_feedback": [dict(item) for item in validation_feedback],
                        "repair_directive": (
                            "For ir.state_fact_unproducible, either remove the state from input_state "
                            "when the role can receive directly, add it to an earlier output_state, "
                            "or set initially_available=true so stage 2 must generate a setup rule. "
                            "For ir.message_action_coverage, add an ordered local/network message transition "
                            "for every security-relevant honest action, or remove an action that is not part "
                            "of the required honest witness; never repeat an uncovered action. "
                            "If a later plan would need an undeclared long-term/shared/private/public key store, "
                            "declare it now as persistent=true and initially_available=true; list those exact "
                            "facts in message input_state when read."
                            if validation_feedback
                            else "No repair: construct a fresh IR."
                        ),
                        "extra_instruction": extra_instruction,
                        "rules": [
                            "Return no model_spthy and no Markdown.",
                            "Use ordered contiguous message steps starting at one.",
                            "messages represents every ordered protocol transition, including local accept/commit steps; for a local step set sender and receiver to the same role.",
                            "Every message and property action must reference action_facts.",
                            "Every input_state, output_state, and action entry is a bare declared symbol such as AliceState or Accept, never AliceState(x) or Accept(x).",
                            "Declare every protocol state fact in state_facts and bind input_state/output_state to message steps.",
                            "state_facts includes every setup and long-term storage fact used by generated rules (for example Ltk, Pk, or SharedKey), not only linear session facts.",
                            "For key-based crypto, persistent key facts are initially_available=true so stage 2 creates their setup rules; protocol messages that read them list them in input_state.",
                            "A consumed non-initial state fact must be produced by an earlier message step.",
                            "Never invent a role-presence input state merely to let a role receive In(...); use no input_state unless an earlier transition produced it.",
                            "Example lifecycle: step 1 output_state=[AliceWaiting], step 2 input_state=[] for Bob reception, step 3 input_state=[AliceWaiting] for Alice acceptance.",
                            "Copy input security goals byte-for-byte into both security_properties and goal_lemma_map.",
                            "witness_lemma_map must exactly cover parameter_classes.",
                        ],
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
            },
        ]

    def _requirement_analysis_prompt_messages(
        self,
        *,
        input_packet: Mapping[str, Any],
        required_obligations: Sequence[str],
        extra_instruction: str,
        previous_analysis: Mapping[str, Any] | None = None,
        validation_feedback: Sequence[Mapping[str, Any]] = (),
    ) -> list[dict[str, str]]:
        return [
            {
                "role": "system",
                "content": (
                    "You are the inspectable planning stage of a Tamarin generator. "
                    "Return a concise requirement_analysis JSON artifact and focused retrieval "
                    "plan, not private chain-of-thought, prose reasoning, or Tamarin code. "
                    "Copy security goals exactly, preserve message order and security bindings, "
                    "make assumptions explicit, and resolve every blocking ambiguity. The backend "
                    "deterministically validates the artifact. Return one JSON object with keys "
                    "requirement_analysis, diagnostics, and assumptions. The nested requirement_analysis "
                    "must itself contain schema_version and retrieval_plan exactly as shown by contract."
                ),
            },
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "stage": "requirement_analysis",
                        "input_packet": dict(input_packet),
                        "required_obligations": list(required_obligations),
                        "contract": requirement_analysis_contract(input_packet),
                        "previous_requirement_analysis": (
                            dict(previous_analysis) if previous_analysis else None
                        ),
                        "validation_feedback": [dict(item) for item in validation_feedback],
                        "extra_instruction": extra_instruction,
                        "rules": [
                            "Return JSON only and do not emit model_spthy.",
                            "ordered_steps includes network sends and security-relevant local accept/commit events.",
                            "Every security goal is copied byte-for-byte from input_packet.",
                            "Use 2..8 focused retrieval queries and only listed obligation IDs.",
                            "Do not expose hidden chain-of-thought; record only concise decisions and ambiguities.",
                        ],
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
            },
        ]

    def _validated_requirement_analysis(
        self,
        *,
        input_packet: Mapping[str, Any],
        required_obligations: Sequence[str],
        model: str,
        temperature: float,
        max_tokens: int,
        timeout_seconds: int,
        extra_instruction: str,
        existing_analysis: Any = None,
    ) -> tuple[dict[str, Any], dict[str, Any], int]:
        if isinstance(existing_analysis, Mapping):
            report = validate_requirement_analysis(
                existing_analysis,
                input_packet,
                allowed_obligations=required_obligations,
            )
            if report["passed"]:
                return dict(report["requirement_analysis"]), report, 0
        previous: Mapping[str, Any] | None = None
        feedback: Sequence[Mapping[str, Any]] = ()
        last_report: dict[str, Any] | None = None
        for attempt in range(1, 4):
            response = self._call_deepseek_chat(
                messages=self._requirement_analysis_prompt_messages(
                    input_packet=input_packet,
                    required_obligations=required_obligations,
                    extra_instruction=extra_instruction,
                    previous_analysis=previous,
                    validation_feedback=feedback,
                ),
                model=model,
                temperature=temperature,
                max_tokens=min(max_tokens, 6_000),
                timeout_seconds=timeout_seconds,
            )
            parsed = self._extract_deepseek_result(response)
            candidate = parsed.get("requirement_analysis")
            if isinstance(candidate, Mapping):
                candidate = dict(candidate)
                if "schema_version" not in candidate and isinstance(
                    parsed.get("schema_version"), str
                ):
                    candidate["schema_version"] = parsed["schema_version"]
                if "retrieval_plan" not in candidate and isinstance(
                    parsed.get("retrieval_plan"), list
                ):
                    candidate["retrieval_plan"] = parsed["retrieval_plan"]
            report = validate_requirement_analysis(
                candidate,
                input_packet,
                allowed_obligations=required_obligations,
            )
            last_report = report
            if report["passed"]:
                return dict(report["requirement_analysis"]), report, attempt
            previous = candidate if isinstance(candidate, Mapping) else None
            feedback = report["violations"]
        raise DeepSeekIntegrationError(
            "Requirement analysis failed deterministic validation after three attempts: "
            + json.dumps(
                (last_report or {}).get("violations", [])[:8],
                ensure_ascii=False,
                separators=(",", ":"),
            )
        )

    def _planned_retrieval_context(
        self,
        *,
        requirement_analysis: Mapping[str, Any],
        base_context: Mapping[str, Any],
    ) -> dict[str, Any]:
        hits: list[dict[str, Any]] = []
        seen: set[str] = set()

        def add_hit(hit: Mapping[str, Any], *, purpose: str, query_index: int) -> None:
            identity = str(
                hit.get("doc_id")
                or hit.get("chunk_id")
                or hit.get("model_id")
                or hit.get("template_id")
                or f"{hit.get('source_path')}::{hit.get('title')}"
            )
            if identity in seen or len(hits) >= 8:
                return
            seen.add(identity)
            row = dict(hit)
            if isinstance(row.get("text"), str):
                row["text"] = row["text"][:1_800]
            row["planned_retrieval"] = {
                "purpose": purpose,
                "query_index": query_index,
            }
            hits.append(row)

        base_hits = base_context.get("hits", [])
        if isinstance(base_hits, list):
            for hit in base_hits:
                if isinstance(hit, Mapping):
                    add_hit(hit, purpose="base_obligation_retrieval", query_index=0)

        executions: list[dict[str, Any]] = []
        plan = requirement_analysis.get("retrieval_plan", [])
        if isinstance(plan, list):
            for index, item in enumerate(plan, start=1):
                if not isinstance(item, Mapping):
                    continue
                query = str(item.get("query", ""))
                obligation_ids = [
                    value for value in item.get("obligation_ids", [])
                    if isinstance(value, str)
                ]
                result = self.rag.retrieve(
                    query=query,
                    obligation_ids=obligation_ids or ["O_proof"],
                    top_k_per_obligation=1,
                    max_total_hits=4,
                )
                executions.append(
                    {
                        "query_index": index,
                        "purpose": item.get("purpose"),
                        "query_sha256": result.get("query_sha256"),
                        "obligation_ids": obligation_ids,
                        "hit_count": len(result.get("hits", [])),
                    }
                )
                for hit in result.get("hits", []):
                    if isinstance(hit, Mapping):
                        add_hit(
                            hit,
                            purpose=str(item.get("purpose", "unknown")),
                            query_index=index,
                        )
        return {
            "schema_version": "1.0",
            "retriever": "structured-cot-planned-hybrid-v1",
            "corpus_hash": self.rag.corpus_hash,
            "planned_queries": executions,
            "hits": hits,
        }

    def _tamarin_plan_prompt_messages(
        self,
        *,
        input_packet: Mapping[str, Any],
        requirement_analysis: Mapping[str, Any],
        protocol_ir: Mapping[str, Any],
        retrieval_context: Mapping[str, Any],
        required_obligations: Sequence[str],
        extra_instruction: str,
        previous_plan: Mapping[str, Any] | None = None,
        validation_feedback: Sequence[Mapping[str, Any]] = (),
    ) -> list[dict[str, str]]:
        return [
            {
                "role": "system",
                "content": (
                    "You are the rule-planning stage of a structured Tamarin generator. "
                    "Convert the validated Protocol IR into a complete rule/lemma TamarinPlan. "
                    "Do not emit Tamarin source or private chain-of-thought. Every IR transition "
                    "must be covered exactly once, symbol tables must be copied exactly, witness "
                    "and goal lemmas must be total, and every required leaf obligation must name "
                    "its future trusted evidence source. Return one JSON object with key tamarin_plan."
                ),
            },
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "stage": "tamarin_planning",
                        "input_packet": dict(input_packet),
                        "requirement_analysis": dict(requirement_analysis),
                        "protocol_ir": dict(protocol_ir),
                        "retrieval_context": dict(retrieval_context),
                        "required_obligations": list(required_obligations),
                        "contract": tamarin_plan_contract(protocol_ir, required_obligations),
                        "previous_tamarin_plan": dict(previous_plan) if previous_plan else None,
                        "validation_feedback": [dict(item) for item in validation_feedback],
                        "extra_instruction": extra_instruction,
                        "rules": [
                            "Return JSON only and do not emit model_spthy.",
                            "Plan rule names that stage codegen must use verbatim.",
                            "Each covers_steps value appears exactly once across rules.",
                            "Setup, key-registration, reveal, and helper rules use covers_steps=[]; only a rule implementing an exact Protocol IR transition may claim its step number.",
                            "consumes_state, produces_state, emits_actions, and lemma uses_actions contain bare declared names only, such as AliceState or Accept, never Fr(...), In(...), Out(...), !Fact(...), or Accept(...).",
                            "Put fresh variables in fresh_values and network traffic in network_inputs/network_outputs, not in state fields.",
                            "For every covered step, copy that message's input_state, output_state, and action into the corresponding plan fields.",
                            "Plan exactly all witness and goal lemma names from Protocol IR.",
                            "A witness lemma uses every honest_trace_action.",
                            "LLM candidates never count as trusted evidence in obligation_map.",
                        ],
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
            },
        ]

    def _validated_tamarin_plan(
        self,
        *,
        input_packet: Mapping[str, Any],
        requirement_analysis: Mapping[str, Any],
        protocol_ir: Mapping[str, Any],
        retrieval_context: Mapping[str, Any],
        required_obligations: Sequence[str],
        model: str,
        temperature: float,
        max_tokens: int,
        timeout_seconds: int,
        extra_instruction: str,
        existing_plan: Any = None,
    ) -> tuple[dict[str, Any], dict[str, Any], int]:
        if isinstance(existing_plan, Mapping):
            report = validate_tamarin_plan(
                existing_plan,
                protocol_ir,
                required_obligations=required_obligations,
            )
            if report["passed"]:
                return dict(report["tamarin_plan"]), report, 0
        previous: Mapping[str, Any] | None = None
        feedback: Sequence[Mapping[str, Any]] = ()
        last_report: dict[str, Any] | None = None
        for attempt in range(1, 4):
            response = self._call_deepseek_chat(
                messages=self._tamarin_plan_prompt_messages(
                    input_packet=input_packet,
                    requirement_analysis=requirement_analysis,
                    protocol_ir=protocol_ir,
                    retrieval_context=retrieval_context,
                    required_obligations=required_obligations,
                    extra_instruction=extra_instruction,
                    previous_plan=previous,
                    validation_feedback=feedback,
                ),
                model=model,
                temperature=temperature,
                max_tokens=min(max_tokens, 8_000),
                timeout_seconds=timeout_seconds,
            )
            parsed = self._extract_deepseek_result(response)
            candidate = parsed.get("tamarin_plan")
            report = validate_tamarin_plan(
                candidate,
                protocol_ir,
                required_obligations=required_obligations,
            )
            last_report = report
            if report["passed"]:
                return dict(report["tamarin_plan"]), report, attempt
            previous = candidate if isinstance(candidate, Mapping) else None
            feedback = report["violations"]
        raise DeepSeekIntegrationError(
            "TamarinPlan failed deterministic validation after three attempts: "
            + json.dumps(
                (last_report or {}).get("violations", [])[:8],
                ensure_ascii=False,
                separators=(",", ":"),
            )
        )

    def _validated_protocol_ir(
        self,
        *,
        input_packet: Mapping[str, Any],
        retrieval_context: Mapping[str, Any],
        model: str,
        temperature: float,
        max_tokens: int,
        timeout_seconds: int,
        extra_instruction: str,
        existing_ir: Any = None,
    ) -> tuple[dict[str, Any], dict[str, Any], int]:
        if isinstance(existing_ir, Mapping):
            existing_report = validate_protocol_ir(existing_ir, input_packet)
            if existing_report["passed"]:
                return dict(existing_report["protocol_ir"]), existing_report, 0

        previous_ir: Mapping[str, Any] | None = None
        feedback: Sequence[Mapping[str, Any]] = ()
        last_report: dict[str, Any] | None = None
        for attempt in range(1, 4):
            response = self._call_deepseek_chat(
                messages=self._protocol_ir_prompt_messages(
                    input_packet=input_packet,
                    retrieval_context=retrieval_context,
                    extra_instruction=extra_instruction,
                    previous_ir=previous_ir,
                    validation_feedback=feedback,
                ),
                model=model,
                temperature=temperature,
                max_tokens=min(max_tokens, 8_000),
                timeout_seconds=timeout_seconds,
            )
            parsed = self._extract_deepseek_result(response)
            candidate = parsed.get("protocol_ir")
            report = validate_protocol_ir(candidate, input_packet)
            last_report = report
            if report["passed"]:
                return dict(report["protocol_ir"]), report, attempt
            previous_ir = candidate if isinstance(candidate, Mapping) else None
            feedback = report["violations"]
        codes = ", ".join(
            str(item.get("code")) for item in (last_report or {}).get("violations", [])[:8]
        )
        raise DeepSeekIntegrationError(
            "Protocol IR failed deterministic validation after three attempts"
            + (
                ": "
                + json.dumps(
                    (last_report or {}).get("violations", [])[:8],
                    ensure_ascii=False,
                    separators=(",", ":"),
                )
                if codes
                else ""
            )
        )

    def _tamarin_prompt_messages(
        self,
        *,
        input_packet: Mapping[str, Any],
        protocol_ir: Mapping[str, Any],
        ir_validation: Mapping[str, Any],
        retrieval_context: Mapping[str, Any],
        extra_instruction: str,
        requirement_analysis: Mapping[str, Any] | None = None,
        tamarin_plan: Mapping[str, Any] | None = None,
        tamarin_plan_validation: Mapping[str, Any] | None = None,
        repair_diagnosis: Mapping[str, Any] | None = None,
        previous_model: str | None = None,
        previous_codegen_units: Sequence[Mapping[str, Any]] = (),
        previous_property_ast: Mapping[str, Any] | None = None,
        constraint_feedback: Sequence[Mapping[str, Any]] = (),
    ) -> list[dict[str, str]]:
        if not isinstance(tamarin_plan, Mapping):
            raise ValueError("deterministic codegen requires a validated TamarinPlan")
        return [
            {
                "role": "system",
                "content": (
                    "You fill bounded typed rule AST units and a PropertyAST document for a validated Tamarin generator. "
                    "The backend owns and deterministically renders the theory name, begin/end, "
                    "builtins, functions, rule/lemma names, all lemma formulas, quantifiers, attacker-knowledge facts, "
                    "unit ordering, punctuation, and layout. Return one JSON object with codegen_units, property_ast, "
                    "explanation, diagnostics, and assumptions; model_spthy, lemma FormulaAST, or any complete Tamarin "
                    "theory is forbidden. Supply exactly one typed rule AST for every frozen rule and one PropertyAST "
                    "entry for every frozen lemma. Do not reinterpret, omit, reorder, or invent roles, messages, "
                    "goals, facts, compromises, builtins, rules, or lemmas. When feedback is present, repair "
                    "the previous rule units or PropertyAST without changing the frozen skeleton."
                ),
            },
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "stage": "tamarin_codegen",
                        "input_packet_sha256": ir_validation.get("input_packet_sha256"),
                        "protocol_ir_sha256": ir_validation.get("protocol_ir_sha256"),
                        "protocol_ir": dict(protocol_ir),
                        "requirement_analysis": (
                            dict(requirement_analysis) if requirement_analysis else None
                        ),
                        "tamarin_plan": dict(tamarin_plan) if tamarin_plan else None,
                        "tamarin_plan_sha256": (
                            tamarin_plan_validation.get("tamarin_plan_sha256")
                            if tamarin_plan_validation
                            else None
                        ),
                        "repair_diagnosis": (
                            dict(repair_diagnosis) if repair_diagnosis else None
                        ),
                        "retrieval_context": dict(retrieval_context),
                        "previous_source_sha256": (
                            _sha256_text(previous_model) if previous_model else None
                        ),
                        "previous_codegen_units": [
                            dict(item)
                            for item in previous_codegen_units
                            if item.get("kind") == "rule"
                        ],
                        "previous_property_ast": (
                            dict(previous_property_ast)
                            if isinstance(previous_property_ast, Mapping)
                            else None
                        ),
                        "constraint_feedback": [dict(item) for item in constraint_feedback],
                        "deterministic_codegen_contract": deterministic_codegen_contract(
                            protocol_ir, tamarin_plan
                        ),
                        "required_witness_actions": list(
                            protocol_ir.get("honest_trace_actions", [])
                        ),
                        "repair_directive": (
                            "Repair previous_codegen_units and/or previous_property_ast to resolve every "
                            "constraint_feedback item. Change only rule fact arguments, let-binding terms, "
                            "and PropertyAST fields. Keep every rule and lemma name fixed and return both artifacts."
                            if constraint_feedback
                            else "Fill every typed rule and every PropertyAST entry in the frozen deterministic skeleton."
                        ),
                        "extra_instruction": extra_instruction,
                        "output_contract": {
                            "codegen_units": "exact typed rule AST list; no lemma units and no source text",
                            "property_ast": {
                                "schema_version": "1.0",
                                "properties": (
                                    "list containing exactly one concrete property instance for each "
                                    "name in deterministic_codegen_contract.property_ast.expected_lemmas"
                                ),
                            },
                            "explanation": "short rationale",
                            "diagnostics": ["known limitation"],
                            "assumptions": ["explicit assumption"],
                        },
                        "rules": [
                            "Never return model_spthy, Markdown, a theory declaration, begin, or end.",
                            "codegen_units contains rule units only; never return a kind=lemma unit.",
                            "property_ast is the output document itself and has exactly two top-level fields: schema_version and properties. Do not copy the property contract wrapper fields expected_lemmas, declared_actions, document, event_shape, property_shapes, or backend_owned into property_ast.",
                            "Fill exactly the planned rule names and exactly one PropertyAST entry per planned lemma.",
                            "Use the declared action_facts with their exact arities.",
                            "Use exactly the declared state_facts with their exact arity and persistence; never invent state facts.",
                            "Tamarin has no action/state/persistent declaration syntax: do not emit declaration lines; encode persistence only with !Fact(args) in rule premises and conclusions.",
                            "Every fresh ~x used by a rule must occur in Fr(~x) in that same rule, and every other rule variable must be bound by a premise or let expression.",
                            "Fill setup rules already fixed by the plan and never consume an unproduced linear fact.",
                            "For each PropertyAST event, use declared action names, exact arities, and unprefixed semantic variable identifiers.",
                            "For secrecy, identify the secret_event and secret_variable; never write K, quantifiers, timepoints, or a logical formula yourself.",
                            "For correspondence/agreement, shared variable names encode the intended data binding between trigger and witness.",
                            "For reachability, event list order is chronological when ordered=true; the backend creates timepoints and < constraints.",
                            "Repair constraint_feedback minimally when previous_codegen_units are supplied.",
                            "Use every planned rule name and lemma name verbatim.",
                            "Respect repair_diagnosis.allowed_changes and preserve every must_preserve binding.",
                        ],
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
            },
        ]

    def _deterministic_codegen_candidate(
        self,
        parsed: Mapping[str, Any],
        *,
        protocol_ir: Mapping[str, Any],
        tamarin_plan: Mapping[str, Any],
    ) -> tuple[str | None, list[dict[str, Any]], dict[str, Any]]:
        raw_units = parsed.get("codegen_units")
        expected_lemmas = [
            str(row.get("name"))
            for row in tamarin_plan.get("lemmas", [])
            if isinstance(row, Mapping) and isinstance(row.get("name"), str)
        ]
        normalized_property_ast, property_normalizations = (
            normalize_property_ast_event_aliases(
                parsed.get("property_ast"), protocol_ir
            )
        )
        property_report = compile_property_ast(
            normalized_property_ast,
            protocol_ir,
            expected_lemmas=expected_lemmas,
        )
        property_report["normalizations"] = property_normalizations
        supply_violations: list[dict[str, Any]] = []
        if not isinstance(raw_units, list):
            model_rule_units: list[dict[str, Any]] = []
        else:
            model_rule_units = [
                dict(item)
                for item in raw_units
                if isinstance(item, Mapping) and item.get("kind") == "rule"
            ]
            for index, item in enumerate(raw_units):
                if not isinstance(item, Mapping) or item.get("kind") != "rule":
                    supply_violations.append(
                        {
                            "code": "codegen.property.rules_only",
                            "path": f"codegen_units[{index}]",
                            "message": "the model may supply rule units only; lemma units are compiled from PropertyAST",
                            "facts": {"observed_kind": item.get("kind") if isinstance(item, Mapping) else None},
                        }
                    )
        compiled_lemmas = [
            dict(item)
            for item in property_report.get("lemma_units", [])
            if isinstance(item, Mapping)
        ]
        report = validate_codegen_units(
            [*model_rule_units, *compiled_lemmas], protocol_ir, tamarin_plan
        )
        report["violations"] = [
            *property_report.get("violations", []),
            *supply_violations,
            *report.get("violations", []),
        ]
        report["passed"] = bool(
            property_report.get("passed")
            and not supply_violations
            and not report["violations"]
        )
        report["property_ast"] = property_report.get("property_ast")
        report["property_ast_validation"] = {
            key: value
            for key, value in property_report.items()
            if key not in {"lemma_units", "rendered_lemmas"}
        }
        public_report = {
            key: value for key, value in report.items() if key != "rendered_units"
        }
        units = [
            dict(item)
            for item in report.get("codegen_units", [])
            if isinstance(item, Mapping)
        ]
        if not report["passed"]:
            return None, units, public_report
        source = render_deterministic_theory(protocol_ir, tamarin_plan, units)
        return source, units, public_report

    def _vost_patch_prompt_messages(
        self,
        *,
        input_packet: Mapping[str, Any],
        protocol_ir: Mapping[str, Any],
        tamarin_plan: Mapping[str, Any],
        parent_source: str,
        proof_state: Mapping[str, Any],
        repair_diagnosis: Mapping[str, Any] | None,
        retrieval_context: Mapping[str, Any],
        failed_patch_signatures: Sequence[str],
        candidate_index: int,
        extra_instruction: str,
    ) -> list[dict[str, str]]:
        open_obligations = [
            item
            for item in proof_state.get("open_obligations", [])
            if isinstance(item, str)
        ]
        if not open_obligations and repair_diagnosis:
            open_obligations = [
                item
                for item in repair_diagnosis.get("failed_obligations", [])
                if isinstance(item, str)
            ]
        target = open_obligations[0] if open_obligations else "Tamarin_check"
        property_ast_frozen = bool(proof_state.get("property_ast_frozen"))
        strategies = {
            1: "minimal_diagnostic_repair",
            2: "retrieved_analogous_repair",
            3: "structural_alternative",
            4: "conservative_binding_repair",
        }
        repair_strategy = strategies.get(candidate_index, "diverse_local_repair")
        return [
            {
                "role": "system",
                "content": (
                    "You are VOST-CoT's local Tamarin patch synthesizer. Return one JSON "
                    "object with typed_patch, diagnostics, assumptions, and explanation. "
                    "typed_patch must use schema_version 2.0 and unit_ast objects; source text "
                    "inside patch changes is forbidden. Do not regenerate the whole theory. "
                    "The backend deterministically renders the AST, applies the hash-bound delta, "
                    "and Tamarin—not you—judges it."
                ),
            },
            {
                "role": "user",
                "content": json.dumps(
                    {
                        "stage": "vost_local_patch",
                        "candidate_index": candidate_index,
                        "repair_strategy": repair_strategy,
                        "input_packet": dict(input_packet),
                        "protocol_ir": dict(protocol_ir),
                        "tamarin_plan": dict(tamarin_plan),
                        "proof_state": dict(proof_state),
                        "repair_diagnosis": dict(repair_diagnosis or {}),
                        "retrieval_context": dict(retrieval_context),
                        "parent_model_spthy": parent_source,
                        "typed_ast_patch_contract": typed_ast_patch_contract(
                            base_source_sha256=source_sha256(parent_source),
                            obligation_id=target,
                        ),
                        "property_ast_frozen": property_ast_frozen,
                        "allowed_obligations": open_obligations or [target],
                        "failed_patch_signatures": list(failed_patch_signatures)[-32:],
                        "extra_instruction": extra_instruction,
                        "rules": [
                            "Return a schema 2.0 typed_patch JSON, not model_spthy or Markdown.",
                            (
                                "Use 1..4 replace_rule AST changes."
                                if property_ast_frozen
                                else "Use 1..4 replace/insert rule, lemma, source_lemma, or restriction AST changes."
                            ),
                            "Never put Tamarin source in changes[].content; provide changes[].unit_ast.",
                            "Use structured facts and structured lemma formulas; terms alone remain scalar strings.",
                            "base_source_sha256 must exactly match the supplied contract.",
                            "Do not change the theory name, builtins, message order, action/state signatures, or goal map.",
                            "Prefer a different local repair from failed transitions and other beam candidates.",
                            "For retrieved regressed/no_progress trajectories, treat the patch as an anti-pattern.",
                            (
                                "PropertyAST and every compiled lemma are frozen: use replace_rule only; "
                                "never modify, insert, or weaken a lemma/restriction and never insert a new rule."
                                if property_ast_frozen
                                else "Keep security-property semantics unchanged during repair."
                            ),
                        ],
                    },
                    ensure_ascii=False,
                    indent=2,
                ),
            },
        ]

    def _two_stage_deepseek_result(
        self,
        *,
        input_packet: Mapping[str, Any],
        retrieval_context: Mapping[str, Any],
        model: str,
        temperature: float,
        max_tokens: int,
        timeout_seconds: int,
        extra_instruction: str,
        existing_ir: Any = None,
        previous_model: str | None = None,
        enforce_source_gate: bool,
    ) -> dict[str, Any]:
        protocol_ir, ir_validation, ir_calls = self._validated_protocol_ir(
            input_packet=input_packet,
            retrieval_context=retrieval_context,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            existing_ir=existing_ir,
        )
        tamarin_plan = derive_tamarin_plan(protocol_ir)
        plan_validation = validate_tamarin_plan(tamarin_plan, protocol_ir)
        if not plan_validation["passed"]:
            raise DeepSeekIntegrationError(
                "Backend-derived TamarinPlan failed deterministic validation: "
                + ", ".join(
                    str(item.get("code"))
                    for item in plan_validation["violations"][:8]
                ),
                debug={"tamarin_plan_validation": plan_validation},
            )
        constraint_feedback: Sequence[Mapping[str, Any]] = ()
        code_calls = 0
        latest_model = previous_model
        latest_units: list[dict[str, Any]] = []
        latest_property_ast: dict[str, Any] | None = None
        latest_codegen_validation: dict[str, Any] | None = None
        latest_payload: dict[str, Any] | None = None
        latest_gate: dict[str, Any] | None = None
        attempts = 3 if enforce_source_gate else 1
        for _attempt in range(attempts):
            code_calls += 1
            response = self._call_deepseek_chat(
                messages=self._tamarin_prompt_messages(
                    input_packet=input_packet,
                    protocol_ir=protocol_ir,
                    ir_validation=ir_validation,
                    retrieval_context=retrieval_context,
                    extra_instruction=extra_instruction,
                    tamarin_plan=tamarin_plan,
                    tamarin_plan_validation=plan_validation,
                    previous_model=latest_model,
                    previous_codegen_units=latest_units,
                    previous_property_ast=latest_property_ast,
                    constraint_feedback=constraint_feedback,
                ),
                model=model,
                temperature=temperature,
                max_tokens=max_tokens,
                timeout_seconds=timeout_seconds,
            )
            parsed = self._extract_deepseek_result(response)
            rendered, latest_units, latest_codegen_validation = (
                self._deterministic_codegen_candidate(
                    parsed,
                    protocol_ir=protocol_ir,
                    tamarin_plan=tamarin_plan,
                )
            )
            latest_property_ast = latest_codegen_validation.get("property_ast")
            if rendered is None:
                constraint_feedback = latest_codegen_validation["violations"]
                continue
            parsed = dict(parsed)
            parsed["model_spthy"] = rendered
            parsed["codegen_units"] = latest_units
            parsed["codegen_validation"] = latest_codegen_validation
            parsed["property_ast"] = latest_property_ast
            parsed["property_ast_validation"] = latest_codegen_validation[
                "property_ast_validation"
            ]
            parsed["confirmed_ir"] = protocol_ir
            parsed["ir_validation"] = ir_validation
            latest_payload = self._parse_generation_agent_result(parsed)
            latest_model = latest_payload["model_spthy"]
            latest_gate = generation_constraint_report(
                source=latest_model,
                confirmed_ir=protocol_ir,
                input_packet=input_packet,
            )
            if latest_gate["passed"] or not enforce_source_gate:
                break
            constraint_feedback = latest_gate["violations"]

        if latest_payload is None or latest_gate is None:
            raise DeepSeekIntegrationError(
                "two-stage deterministic codegen produced no valid typed candidate",
                debug={
                    "confirmed_ir": protocol_ir,
                    "tamarin_plan": tamarin_plan,
                    "codegen_validation": latest_codegen_validation,
                },
            )
        if enforce_source_gate and not latest_gate["passed"]:
            codes = ", ".join(
                str(item.get("code")) for item in latest_gate["violations"][:8]
            )
            raise DeepSeekIntegrationError(
                "Tamarin source failed the two-stage static constraint gate after three attempts"
                + (f": {codes}" if codes else ""),
                debug={
                    "model_spthy": latest_model,
                    "confirmed_ir": protocol_ir,
                    "ir_validation": ir_validation,
                    "tamarin_plan": tamarin_plan,
                    "tamarin_plan_validation": plan_validation,
                    "codegen_units": latest_units,
                    "codegen_validation": latest_codegen_validation,
                    "source_constraint_report": latest_gate,
                },
            )
        latest_payload.update(
            {
                "tamarin_plan": tamarin_plan,
                "tamarin_plan_validation": plan_validation,
                "codegen_units": latest_units,
                "codegen_validation": latest_codegen_validation,
                "property_ast": latest_property_ast,
                "property_ast_validation": latest_codegen_validation[
                    "property_ast_validation"
                ],
            }
        )
        latest_payload["generation_pipeline"] = {
            "schema_version": "1.0",
            "mode": "two_stage",
            "stages": [
                {
                    "name": "protocol_interpretation",
                    "status": "validated",
                    "model_calls": ir_calls,
                    "protocol_ir_sha256": ir_validation["protocol_ir_sha256"],
                    "input_packet_sha256": ir_validation["input_packet_sha256"],
                },
                {
                    "name": "deterministic_planning",
                    "status": "validated",
                    "model_calls": 0,
                    "tamarin_plan_sha256": plan_validation["tamarin_plan_sha256"],
                },
                {
                    "name": "tamarin_codegen",
                    "status": "constraint_passed" if latest_gate["passed"] else "generated",
                    "model_calls": code_calls,
                    "source_sha256": latest_gate["source_sha256"],
                    "renderer": "typed-ast-deterministic-v1",
                    "codegen_units_sha256": latest_codegen_validation[
                        "codegen_units_sha256"
                    ],
                },
            ],
            "ir_reused": ir_calls == 0,
            "source_constraint_report": latest_gate,
            "tamarin_plan": tamarin_plan,
            "tamarin_plan_validation": plan_validation,
            "codegen_units": latest_units,
            "codegen_validation": latest_codegen_validation,
        }
        return latest_payload

    def _structured_cot_deepseek_result(
        self,
        *,
        input_packet: Mapping[str, Any],
        retrieval_context: Mapping[str, Any],
        model: str,
        temperature: float,
        max_tokens: int,
        timeout_seconds: int,
        extra_instruction: str,
        required_obligations: Sequence[str] = DEFAULT_OBLIGATIONS,
        existing_analysis: Any = None,
        existing_ir: Any = None,
        existing_plan: Any = None,
        repair_diagnosis: Mapping[str, Any] | None = None,
        previous_model: str | None = None,
        enforce_source_gate: bool,
    ) -> dict[str, Any]:
        obligation_ids = list(dict.fromkeys(required_obligations)) or list(DEFAULT_OBLIGATIONS)
        analysis, analysis_validation, analysis_calls = self._validated_requirement_analysis(
            input_packet=input_packet,
            required_obligations=obligation_ids,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            existing_analysis=existing_analysis,
        )
        planned_context = self._planned_retrieval_context(
            requirement_analysis=analysis,
            base_context=retrieval_context,
        )
        protocol_ir, ir_validation, ir_calls = self._validated_protocol_ir(
            input_packet=input_packet,
            retrieval_context=planned_context,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            existing_ir=existing_ir,
        )
        tamarin_plan, plan_validation, plan_calls = self._validated_tamarin_plan(
            input_packet=input_packet,
            requirement_analysis=analysis,
            protocol_ir=protocol_ir,
            retrieval_context=planned_context,
            required_obligations=obligation_ids,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            existing_plan=existing_plan,
        )

        constraint_feedback: Sequence[Mapping[str, Any]] = ()
        code_calls = 0
        latest_model = previous_model
        latest_units: list[dict[str, Any]] = []
        latest_property_ast: dict[str, Any] | None = None
        latest_codegen_validation: dict[str, Any] | None = None
        latest_payload: dict[str, Any] | None = None
        latest_gate: dict[str, Any] | None = None
        attempts = 3 if enforce_source_gate else 1
        for _attempt in range(attempts):
            code_calls += 1
            response = self._call_deepseek_chat(
                messages=self._tamarin_prompt_messages(
                    input_packet=input_packet,
                    protocol_ir=protocol_ir,
                    ir_validation=ir_validation,
                    retrieval_context=planned_context,
                    extra_instruction=extra_instruction,
                    requirement_analysis=analysis,
                    tamarin_plan=tamarin_plan,
                    tamarin_plan_validation=plan_validation,
                    repair_diagnosis=repair_diagnosis,
                    previous_model=latest_model,
                    previous_codegen_units=latest_units,
                    previous_property_ast=latest_property_ast,
                    constraint_feedback=constraint_feedback,
                ),
                model=model,
                temperature=temperature,
                max_tokens=max_tokens,
                timeout_seconds=timeout_seconds,
            )
            parsed = self._extract_deepseek_result(response)
            rendered, latest_units, latest_codegen_validation = (
                self._deterministic_codegen_candidate(
                    parsed,
                    protocol_ir=protocol_ir,
                    tamarin_plan=tamarin_plan,
                )
            )
            latest_property_ast = latest_codegen_validation.get("property_ast")
            if rendered is None:
                constraint_feedback = latest_codegen_validation["violations"]
                continue
            parsed = dict(parsed)
            parsed["model_spthy"] = rendered
            parsed["codegen_units"] = latest_units
            parsed["codegen_validation"] = latest_codegen_validation
            parsed["property_ast"] = latest_property_ast
            parsed["property_ast_validation"] = latest_codegen_validation[
                "property_ast_validation"
            ]
            parsed["confirmed_ir"] = protocol_ir
            parsed["ir_validation"] = ir_validation
            latest_payload = self._parse_generation_agent_result(parsed)
            latest_model = latest_payload["model_spthy"]
            ir_gate = generation_constraint_report(
                source=latest_model,
                confirmed_ir=protocol_ir,
                input_packet=input_packet,
            )
            plan_gate = tamarin_plan_source_report(latest_model, tamarin_plan)
            latest_gate = {
                "schema_version": "1.0",
                "passed": bool(ir_gate["passed"] and plan_gate["passed"]),
                "violations": [*ir_gate["violations"], *plan_gate["violations"]],
                "source_sha256": ir_gate["source_sha256"],
                "protocol_ir_report": ir_gate,
                "tamarin_plan_report": plan_gate,
            }
            if latest_gate["passed"] or not enforce_source_gate:
                break
            constraint_feedback = latest_gate["violations"]

        if latest_payload is None or latest_gate is None:
            raise DeepSeekIntegrationError(
                "structured CoT deterministic codegen produced no valid typed candidate",
                debug={
                    "requirement_analysis": analysis,
                    "confirmed_ir": protocol_ir,
                    "tamarin_plan": tamarin_plan,
                    "codegen_validation": latest_codegen_validation,
                },
            )
        if enforce_source_gate and not latest_gate["passed"]:
            raise DeepSeekIntegrationError(
                "Tamarin source failed the structured CoT constraint gates after three attempts: "
                + ", ".join(str(item.get("code")) for item in latest_gate["violations"][:8]),
                debug={
                    "model_spthy": latest_model,
                    "requirement_analysis": analysis,
                    "requirement_validation": analysis_validation,
                    "confirmed_ir": protocol_ir,
                    "ir_validation": ir_validation,
                    "tamarin_plan": tamarin_plan,
                    "tamarin_plan_validation": plan_validation,
                    "codegen_units": latest_units,
                    "codegen_validation": latest_codegen_validation,
                    "source_constraint_report": latest_gate,
                },
            )
        latest_payload.update(
            {
                "requirement_analysis": analysis,
                "requirement_validation": analysis_validation,
                "retrieval_plan": list(analysis.get("retrieval_plan", [])),
                "confirmed_ir": protocol_ir,
                "ir_validation": ir_validation,
                "tamarin_plan": tamarin_plan,
                "tamarin_plan_validation": plan_validation,
                "codegen_units": latest_units,
                "codegen_validation": latest_codegen_validation,
                "property_ast": latest_property_ast,
                "property_ast_validation": latest_codegen_validation[
                    "property_ast_validation"
                ],
                "repair_diagnosis": dict(repair_diagnosis or {}),
            }
        )
        latest_payload["generation_pipeline"] = {
            "schema_version": "1.0",
            "mode": "structured_cot",
            "reasoning_policy": "inspectable structured artifacts; no private free-form chain-of-thought persisted",
            "stages": [
                {
                    "name": "requirement_analysis",
                    "status": "validated",
                    "model_calls": analysis_calls,
                    "requirement_analysis_sha256": analysis_validation["requirement_analysis_sha256"],
                },
                {
                    "name": "planned_retrieval",
                    "status": "completed",
                    "model_calls": 0,
                    "query_count": len(planned_context.get("planned_queries", [])),
                    "hit_count": len(planned_context.get("hits", [])),
                    "corpus_hash": planned_context.get("corpus_hash"),
                },
                {
                    "name": "protocol_interpretation",
                    "status": "validated",
                    "model_calls": ir_calls,
                    "protocol_ir_sha256": ir_validation["protocol_ir_sha256"],
                },
                {
                    "name": "tamarin_planning",
                    "status": "validated",
                    "model_calls": plan_calls,
                    "tamarin_plan_sha256": plan_validation["tamarin_plan_sha256"],
                },
                {
                    "name": "tamarin_codegen",
                    "status": "constraint_passed" if latest_gate["passed"] else "generated",
                    "model_calls": code_calls,
                    "source_sha256": latest_gate["source_sha256"],
                    "renderer": "typed-ast-deterministic-v1",
                    "codegen_units_sha256": latest_codegen_validation[
                        "codegen_units_sha256"
                    ],
                },
            ],
            "artifacts_reused": {
                "requirement_analysis": analysis_calls == 0,
                "protocol_ir": ir_calls == 0,
                "tamarin_plan": plan_calls == 0,
            },
            "source_constraint_report": latest_gate,
            "planned_retrieval": {
                **{
                    key: value
                    for key, value in planned_context.items()
                    if key != "hits"
                },
                "hits": [
                    {
                        key: value
                        for key, value in hit.items()
                        if key != "text"
                    }
                    for hit in planned_context.get("hits", [])
                    if isinstance(hit, Mapping)
                ],
            },
        }
        return latest_payload

    def _vost_cot_deepseek_result(
        self,
        *,
        input_packet: Mapping[str, Any],
        retrieval_context: Mapping[str, Any],
        model: str,
        temperature: float,
        max_tokens: int,
        timeout_seconds: int,
        extra_instruction: str,
        required_obligations: Sequence[str] = DEFAULT_OBLIGATIONS,
        existing_analysis: Any = None,
        existing_ir: Any = None,
        existing_plan: Any = None,
        repair_diagnosis: Mapping[str, Any] | None = None,
        previous_model: str | None = None,
        proof_state: Mapping[str, Any] | None = None,
        failed_patch_signatures: Sequence[str] = (),
        candidate_count: int = 3,
        enforce_source_gate: bool,
    ) -> dict[str, Any]:
        """Generate a verifier-rankable beam of hash-bound candidate transitions."""

        beam_width = max(1, min(4, int(candidate_count)))
        obligation_ids = list(dict.fromkeys(required_obligations)) or list(DEFAULT_OBLIGATIONS)
        analysis, analysis_validation, analysis_calls = self._validated_requirement_analysis(
            input_packet=input_packet,
            required_obligations=obligation_ids,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            existing_analysis=existing_analysis,
        )
        planned_context = self._planned_retrieval_context(
            requirement_analysis=analysis,
            base_context=retrieval_context,
        )
        protocol_ir, ir_validation, ir_calls = self._validated_protocol_ir(
            input_packet=input_packet,
            retrieval_context=planned_context,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            existing_ir=existing_ir,
        )
        tamarin_plan, plan_validation, plan_calls = self._validated_tamarin_plan(
            input_packet=input_packet,
            requirement_analysis=analysis,
            protocol_ir=protocol_ir,
            retrieval_context=planned_context,
            required_obligations=obligation_ids,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            existing_plan=existing_plan,
        )

        state = dict(proof_state or {})
        allowed_patch_obligations = [
            item for item in state.get("open_obligations", []) if isinstance(item, str)
        ] or obligation_ids
        candidates: list[dict[str, Any]] = []
        patch_failures: list[dict[str, Any]] = []
        seen_sources: set[str] = set()
        for index in range(1, beam_width + 1):
            codegen_units: list[dict[str, Any]] = []
            codegen_validation: dict[str, Any] | None = None
            if previous_model:
                response = self._call_deepseek_chat(
                    messages=self._vost_patch_prompt_messages(
                        input_packet=input_packet,
                        protocol_ir=protocol_ir,
                        tamarin_plan=tamarin_plan,
                        parent_source=previous_model,
                        proof_state=state,
                        repair_diagnosis=repair_diagnosis,
                        retrieval_context=planned_context,
                        failed_patch_signatures=failed_patch_signatures,
                        candidate_index=index,
                        extra_instruction=extra_instruction,
                    ),
                    model=model,
                    temperature=max(float(temperature), 0.2 if beam_width > 1 else 0.0),
                    max_tokens=min(max_tokens, 8_000),
                    timeout_seconds=timeout_seconds,
                )
                parsed = self._extract_deepseek_result(response)
                raw_patch = parsed.get("typed_patch")
                if not isinstance(raw_patch, Mapping) or raw_patch.get("schema_version") != "2.0":
                    patch_failures.append(
                        {
                            "candidate_index": index,
                            "violations": [
                                {
                                    "code": "vost.patch.ast_schema_required",
                                    "message": "repair transitions require a V3 schema 2.0 AST patch",
                                }
                            ],
                        }
                    )
                    continue
                patch_report = validate_typed_patch(
                    raw_patch,
                    base_source=previous_model,
                    allowed_obligations=allowed_patch_obligations,
                )
                if state.get("property_ast_frozen"):
                    forbidden = [
                        {
                            "index": change_index,
                            "operation": change.get("operation"),
                        }
                        for change_index, change in enumerate(
                            raw_patch.get("changes", [])
                            if isinstance(raw_patch.get("changes"), list)
                            else []
                        )
                        if not isinstance(change, Mapping)
                        or change.get("operation") != "replace_rule"
                    ]
                    if forbidden:
                        patch_report = {
                            **patch_report,
                            "passed": False,
                            "violations": [
                                *patch_report.get("violations", []),
                                {
                                    "code": "vost.patch.property_ast_frozen",
                                    "message": "Tamarin-in-the-loop repair may replace planned rules only; PropertyAST lemmas are immutable",
                                    "facts": {"forbidden_changes": forbidden},
                                },
                            ],
                        }
                if not patch_report["passed"]:
                    patch_failures.append(
                        {"candidate_index": index, "violations": patch_report["violations"]}
                    )
                    continue
                typed_patch = patch_report["typed_patch"]
                candidate_source = apply_typed_patch(previous_model, typed_patch)
            else:
                diversity = (
                    f"VOST beam candidate {index}/{beam_width}. Construct an independent, minimal "
                    "theory from the frozen plan. Vary only implementation choices, never semantics. "
                    + extra_instruction
                )
                response = self._call_deepseek_chat(
                    messages=self._tamarin_prompt_messages(
                        input_packet=input_packet,
                        protocol_ir=protocol_ir,
                        ir_validation=ir_validation,
                        retrieval_context=planned_context,
                        extra_instruction=diversity,
                        requirement_analysis=analysis,
                        tamarin_plan=tamarin_plan,
                        tamarin_plan_validation=plan_validation,
                    ),
                    model=model,
                    temperature=max(float(temperature), 0.2 if beam_width > 1 else 0.0),
                    max_tokens=max_tokens,
                    timeout_seconds=timeout_seconds,
                )
                parsed = self._extract_deepseek_result(response)
                candidate_source, codegen_units, codegen_validation = (
                    self._deterministic_codegen_candidate(
                        parsed,
                        protocol_ir=protocol_ir,
                        tamarin_plan=tamarin_plan,
                    )
                )
                if candidate_source is None:
                    patch_failures.append(
                        {
                            "candidate_index": index,
                            "violations": codegen_validation["violations"],
                        }
                    )
                    continue
                typed_patch = {
                    "schema_version": "1.0",
                    "target_obligation": (
                        "O_sim" if "O_sim" in obligation_ids else obligation_ids[0]
                    ),
                    "base_source_sha256": None,
                    "changes": [
                        {
                            "operation": "initialize_theory",
                            "target_name": str(protocol_ir.get("theory_name", "Theory")),
                            "content": candidate_source,
                        }
                    ],
                    "expected_effects": ["create a frozen-IR protocol skeleton and mapped lemmas"],
                }
                patch_report = validate_typed_patch(
                    typed_patch,
                    base_source=None,
                    allowed_obligations=obligation_ids,
                )
                if not patch_report["passed"]:
                    patch_failures.append(
                        {"candidate_index": index, "violations": patch_report["violations"]}
                    )
                    continue

            digest = _sha256_text(candidate_source)
            if digest in seen_sources:
                continue
            seen_sources.add(digest)
            ir_gate = generation_constraint_report(
                source=candidate_source,
                confirmed_ir=protocol_ir,
                input_packet=input_packet,
            )
            plan_gate = tamarin_plan_source_report(candidate_source, tamarin_plan)
            source_report = {
                "schema_version": "1.0",
                "passed": bool(ir_gate["passed"] and plan_gate["passed"]),
                "violations": [*ir_gate["violations"], *plan_gate["violations"]],
                "source_sha256": digest,
                "protocol_ir_report": ir_gate,
                "tamarin_plan_report": plan_gate,
            }
            payload = {
                "model_spthy": candidate_source,
                "confirmed_ir": protocol_ir,
                "ir_validation": ir_validation,
                "explanation": str(parsed.get("explanation", "VOST typed transition")),
                "diagnostics": list(parsed.get("diagnostics", [])),
                "assumptions": list(parsed.get("assumptions", [])),
                "codegen_units": codegen_units,
                "codegen_validation": codegen_validation,
                "property_ast": (
                    codegen_validation.get("property_ast")
                    if isinstance(codegen_validation, Mapping)
                    else None
                ),
                "property_ast_validation": (
                    codegen_validation.get("property_ast_validation")
                    if isinstance(codegen_validation, Mapping)
                    else None
                ),
                "typed_patch": typed_patch,
                "patch_validation": patch_report,
                "patch_signature": patch_signature(typed_patch),
                "repair_strategy": {
                    1: "minimal_diagnostic_repair",
                    2: "retrieved_analogous_repair",
                    3: "structural_alternative",
                    4: "conservative_binding_repair",
                }.get(index, "diverse_local_repair"),
                "source_constraint_report": source_report,
                "source_sha256": digest,
                "score": list(
                    candidate_score(
                        source=candidate_source,
                        static_report=source_report,
                    )
                ),
            }
            candidates.append(payload)

        if not candidates:
            failure_details = [
                {
                    "candidate_index": failure.get("candidate_index"),
                    "violations": [
                        {
                            key: violation.get(key)
                            for key in ("code", "path", "message", "facts")
                            if key in violation
                        }
                        for violation in failure.get("violations", [])[:8]
                        if isinstance(violation, Mapping)
                    ],
                }
                for failure in patch_failures[:4]
            ]
            failure_codes = list(
                dict.fromkeys(
                    str(violation.get("code", "unknown"))
                    for failure in patch_failures
                    for violation in failure.get("violations", [])
                    if isinstance(violation, Mapping)
                )
            )
            raise DeepSeekIntegrationError(
                "VOST-CoT produced no valid typed candidate transition"
                + (f": {', '.join(failure_codes[:12])}" if failure_codes else "")
                + "; details="
                + json.dumps(failure_details, ensure_ascii=False, separators=(",", ":")),
                debug={
                    "patch_failures": patch_failures,
                    "failure_details": failure_details,
                },
            )
        candidates.sort(key=lambda item: tuple(item["score"]), reverse=True)
        selected = next(
            (item for item in candidates if item["source_constraint_report"]["passed"]),
            candidates[0],
        )
        if enforce_source_gate and not selected["source_constraint_report"]["passed"]:
            raise DeepSeekIntegrationError(
                "VOST-CoT beam contained no candidate passing the static gates",
                debug={
                    "candidate_reports": [item["source_constraint_report"] for item in candidates],
                    "patch_failures": patch_failures,
                },
            )
        result = {
            **selected,
            "requirement_analysis": analysis,
            "requirement_validation": analysis_validation,
            "retrieval_plan": list(analysis.get("retrieval_plan", [])),
            "tamarin_plan": tamarin_plan,
            "tamarin_plan_validation": plan_validation,
            "repair_diagnosis": dict(repair_diagnosis or {}),
            "candidates": candidates,
        }
        result["generation_pipeline"] = {
            "schema_version": "3.0",
            "mode": "vost_cot",
            "reasoning_policy": "verifier-guided obligation search over typed, hash-bound deltas",
            "model_calls": analysis_calls + ir_calls + plan_calls + beam_width,
            "stages": [
                {"name": "semantic_contract", "status": "validated", "model_calls": analysis_calls},
                {"name": "proof_state_retrieval", "status": "completed", "model_calls": 0},
                {"name": "protocol_interpretation", "status": "validated", "model_calls": ir_calls},
                {"name": "typed_plan", "status": "validated", "model_calls": plan_calls},
                {
                    "name": "beam_transition",
                    "status": "candidate_pool_ready",
                    "model_calls": beam_width,
                    "candidate_count": len(candidates),
                    "beam_width": beam_width,
                    "renderer": "typed-ast-deterministic-v1",
                },
                {
                    "name": "verifier_selection",
                    "status": "pending" if not enforce_source_gate else "static_only",
                    "model_calls": 0,
                },
            ],
            "search": {
                "algorithm": "persistent_and_or_dag",
                "beam_width": beam_width,
                "parent_source_sha256": _sha256_text(previous_model) if previous_model else None,
                "failed_patch_signatures": len(failed_patch_signatures),
                "patch_failures": patch_failures,
                "typed_ast_repairs": bool(previous_model),
                "candidate_summaries": [
                    {
                        "source_sha256": item["source_sha256"],
                        "patch_signature": item["patch_signature"],
                        "static_passed": item["source_constraint_report"]["passed"],
                        "score": item["score"],
                        "repair_strategy": item["repair_strategy"],
                    }
                    for item in candidates
                ],
            },
            "source_constraint_report": selected["source_constraint_report"],
            "planned_retrieval": {
                key: value for key, value in planned_context.items() if key != "hits"
            },
        }
        return result

    def _vost_tamarin_in_loop_result(
        self,
        *,
        request_id: str,
        input_packet: Mapping[str, Any],
        retrieval_context: Mapping[str, Any],
        model: str,
        temperature: float,
        max_tokens: int,
        timeout_seconds: int,
        verification_timeout_seconds: int,
        extra_instruction: str,
        candidate_count: int = 3,
        max_repair_rounds: int = 1,
        required_obligations: Sequence[str] = DEFAULT_OBLIGATIONS,
        enforce_verification: bool = True,
        verifier_fingerprint_override: str | None = None,
    ) -> dict[str, Any]:
        """Run a bounded VOST generate/check/repair loop using real Tamarin.

        The asynchronous obligation workflow already performs this loop.  This
        method gives the synchronous ``deepseek-run`` VOST route the same
        fail-closed semantics and verifier-based candidate ranking.
        """

        existing_analysis: Any = None
        existing_ir: Any = None
        existing_plan: Any = None
        previous_model: str | None = None
        current_proof: dict[str, Any] | None = None
        repair_diagnosis: dict[str, Any] | None = None
        failed_patch_signatures: list[str] = []
        frozen_property_ast: dict[str, Any] | None = None
        frozen_property_validation: dict[str, Any] | None = None
        all_candidates: list[dict[str, Any]] = []
        verification_rounds: list[dict[str, Any]] = []
        verifier_calls = 0
        verifier_cache_hits = 0
        last_generation: dict[str, Any] | None = None
        selected: dict[str, Any] | None = None
        verifier_key = verifier_fingerprint_override or verifier_cache_fingerprint(
            self.tamarin,
            timeout_seconds=verification_timeout_seconds,
            extra_args=WEB_TAMARIN_EXTRA_ARGS,
            scope="inline-full",
        )
        store = getattr(self, "_vost_store", None)

        for round_index in range(max_repair_rounds + 1):
            generated = self._vost_cot_deepseek_result(
                input_packet=input_packet,
                retrieval_context=retrieval_context,
                model=model,
                temperature=temperature,
                max_tokens=max_tokens,
                timeout_seconds=timeout_seconds,
                extra_instruction=extra_instruction,
                required_obligations=required_obligations,
                existing_analysis=existing_analysis,
                existing_ir=existing_ir,
                existing_plan=existing_plan,
                repair_diagnosis=repair_diagnosis,
                previous_model=previous_model,
                proof_state=current_proof,
                failed_patch_signatures=failed_patch_signatures,
                candidate_count=candidate_count,
                enforce_source_gate=False,
            )
            last_generation = generated
            existing_analysis = generated.get("requirement_analysis")
            existing_ir = generated.get("confirmed_ir")
            existing_plan = generated.get("tamarin_plan")
            evaluated: list[dict[str, Any]] = []

            for candidate_index, raw_candidate in enumerate(
                generated.get("candidates", []), start=1
            ):
                if not isinstance(raw_candidate, Mapping):
                    continue
                candidate = dict(raw_candidate)
                static_report = candidate.get("source_constraint_report", {})
                if not isinstance(static_report, Mapping):
                    static_report = {"passed": False, "violations": []}
                if frozen_property_ast and not isinstance(
                    candidate.get("property_ast"), Mapping
                ):
                    candidate["property_ast"] = frozen_property_ast
                    candidate["property_ast_validation"] = frozen_property_validation
                if isinstance(candidate.get("property_ast"), Mapping):
                    frozen_property_ast = dict(candidate["property_ast"])
                if isinstance(candidate.get("property_ast_validation"), Mapping):
                    frozen_property_validation = dict(
                        candidate["property_ast_validation"]
                    )

                verification: dict[str, Any] | None = None
                cache_hit = False
                if static_report.get("passed"):
                    digest = str(
                        candidate.get("source_sha256")
                        or source_sha256(str(candidate.get("model_spthy", "")))
                    )
                    cached = (
                        store.get_cached_verification(
                            source_sha256=digest,
                            verifier_key=verifier_key,
                        )
                        if store is not None
                        else None
                    )
                    if cached is not None:
                        verification = dict(cached)
                        cache_hit = True
                        verifier_cache_hits += 1
                    else:
                        try:
                            verification = dict(
                                self._workflow_verifier(
                                    str(candidate["model_spthy"]),
                                    workflow_id=(
                                        f"inline-{request_id}-r{round_index + 1}"
                                        f"-c{candidate_index}"
                                    ),
                                    timeout_seconds=verification_timeout_seconds,
                                )
                            )
                        except Exception as exc:
                            verification = {
                                "return_code": 2,
                                "message": f"{type(exc).__name__}: {exc}",
                                "summary": {},
                                "results": [],
                                "stdout": "",
                                "stderr": str(exc)[-4_000:],
                                "checker": {
                                    "name": "tamarin-prover",
                                    "scope": "full_regression",
                                    "status": "tool_error",
                                },
                            }
                        verifier_calls += 1
                        if (
                            store is not None
                            and verification.get("return_code") == 0
                        ):
                            store.put_cached_verification(
                                source_sha256=digest,
                                verifier_key=verifier_key,
                                report=verification,
                            )

                feedback = (
                    _tamarin_feedback_from_report(verification)
                    if verification is not None
                    else _static_feedback(static_report)
                )
                score = candidate_score(
                    source=str(candidate.get("model_spthy", "")),
                    static_report=static_report,
                    verification=verification,
                )
                obligation_status = obligation_status_from_report(
                    verification,
                    static_report=static_report,
                    feedback=feedback,
                )
                node = build_vost_proof_state(
                    node_id=_canonical_hash(
                        {
                            "request_id": request_id,
                            "round": round_index + 1,
                            "candidate": candidate_index,
                            "source_sha256": candidate.get("source_sha256"),
                            "verification": verification.get("return_code")
                            if verification
                            else None,
                        }
                    )[:24],
                    parent_id=(
                        str(current_proof.get("node_id"))
                        if isinstance(current_proof, Mapping)
                        and current_proof.get("node_id")
                        else None
                    ),
                    protocol_ir_sha256=(
                        generated.get("ir_validation", {}).get(
                            "protocol_ir_sha256"
                        )
                        if isinstance(generated.get("ir_validation"), Mapping)
                        else None
                    ),
                    source=str(candidate.get("model_spthy", "")),
                    static_report=static_report,
                    verification=verification,
                    feedback=feedback,
                    depth=round_index + 1,
                )
                node["obligation_status"] = obligation_status
                node["property_ast_frozen"] = bool(frozen_property_ast)
                closed = bool(
                    static_report.get("passed")
                    and verification is not None
                    and verification.get("return_code") == 0
                    and not feedback
                )
                candidate.update(
                    {
                        "tamarin_verification": verification,
                        "tamarin_feedback": feedback,
                        "verification_cache_hit": cache_hit,
                        "proof_state": node,
                        "score": list(score),
                        "verified_closed": closed,
                    }
                )
                evaluated.append(candidate)
                all_candidates.append(candidate)

            if not evaluated:
                raise DeepSeekIntegrationError(
                    "Tamarin-in-the-loop produced no assessable VOST candidate",
                    debug={"round": round_index + 1},
                )
            evaluated.sort(
                key=lambda item: tuple(item.get("score", [])), reverse=True
            )
            round_selected = evaluated[0]
            global_ranked = sorted(
                all_candidates,
                key=lambda item: tuple(item.get("score", [])),
                reverse=True,
            )
            selected = global_ranked[0]
            verification_rounds.append(
                {
                    "round": round_index + 1,
                    "kind": "initial" if round_index == 0 else "repair",
                    "candidate_count": len(evaluated),
                    "selected_source_sha256": round_selected.get("source_sha256"),
                    "selected_score": round_selected.get("score"),
                    "selected_verified": round_selected.get("verified_closed"),
                    "candidates": [
                        {
                            "source_sha256": item.get("source_sha256"),
                            "patch_signature": item.get("patch_signature"),
                            "static_passed": item.get(
                                "source_constraint_report", {}
                            ).get("passed"),
                            "tamarin_return_code": (
                                item.get("tamarin_verification") or {}
                            ).get("return_code"),
                            "feedback_codes": [
                                feedback_item.get("code")
                                for feedback_item in item.get(
                                    "tamarin_feedback", []
                                )
                                if isinstance(feedback_item, Mapping)
                            ],
                            "score": item.get("score"),
                        }
                        for item in evaluated
                    ],
                }
            )
            if selected.get("verified_closed"):
                break
            if round_index >= max_repair_rounds:
                break

            repair_parent = round_selected
            if isinstance(repair_parent.get("property_ast"), Mapping):
                frozen_property_ast = dict(repair_parent["property_ast"])
            if isinstance(
                repair_parent.get("property_ast_validation"), Mapping
            ):
                frozen_property_validation = dict(
                    repair_parent["property_ast_validation"]
                )
            current_proof = dict(repair_parent["proof_state"])
            previous_model = str(repair_parent["model_spthy"])
            failed_signature = repair_parent.get("patch_signature")
            if isinstance(failed_signature, str):
                failed_patch_signatures.append(failed_signature)
            plan_validation = generated.get("tamarin_plan_validation", {})
            repair_diagnosis = build_repair_diagnosis(
                repair_parent.get("tamarin_feedback", []),
                protocol_ir_sha256=(
                    generated.get("ir_validation", {}).get("protocol_ir_sha256")
                    if isinstance(generated.get("ir_validation"), Mapping)
                    else None
                ),
                tamarin_plan_sha256=(
                    plan_validation.get("tamarin_plan_sha256")
                    if isinstance(plan_validation, Mapping)
                    else None
                ),
            )
            repair_diagnosis["allowed_changes"] = [
                "replace_rule AST nodes directly connected to failed Tamarin obligations"
            ]
            repair_diagnosis["must_preserve"] = {
                **dict(repair_diagnosis.get("must_preserve", {})),
                "property_ast": True,
                "compiled_lemmas": True,
                "tamarin_plan_rule_set": True,
            }

        if selected is None or last_generation is None:
            raise DeepSeekIntegrationError(
                "Tamarin-in-the-loop produced no selected candidate"
            )
        if enforce_verification and not selected.get("verified_closed"):
            raise DeepSeekIntegrationError(
                "Tamarin-in-the-loop exhausted its repair budget without a verified candidate",
                debug={
                    "verification_rounds": verification_rounds,
                    "best_source_sha256": selected.get("source_sha256"),
                    "best_feedback": selected.get("tamarin_feedback", []),
                },
            )

        pipeline = dict(last_generation.get("generation_pipeline", {}))
        stages = [
            dict(item)
            for item in pipeline.get("stages", [])
            if isinstance(item, Mapping) and item.get("name") != "verifier_selection"
        ]
        stages.append(
            {
                "name": "verifier_selection",
                "status": (
                    "verified_closed"
                    if selected.get("verified_closed")
                    else "repair_budget_exhausted"
                ),
                "model_calls": 0,
                "tamarin_calls": verifier_calls,
                "cache_hits": verifier_cache_hits,
                "repair_rounds_used": max(0, len(verification_rounds) - 1),
            }
        )
        pipeline.update(
            {
                "schema_version": "4.0",
                "mode": "vost_cot_tamarin_in_loop",
                "stages": stages,
                "tamarin_in_loop": {
                    "enabled": True,
                    "fail_closed": enforce_verification,
                    "verification_timeout_seconds": verification_timeout_seconds,
                    "candidate_count": candidate_count,
                    "max_repair_rounds": max_repair_rounds,
                    "verifier_calls": verifier_calls,
                    "cache_hits": verifier_cache_hits,
                    "rounds": verification_rounds,
                },
            }
        )
        return {
            **last_generation,
            **selected,
            "candidates": sorted(
                all_candidates,
                key=lambda item: tuple(item.get("score", [])),
                reverse=True,
            ),
            "tamarin_verification": selected.get("tamarin_verification"),
            "tamarin_feedback": selected.get("tamarin_feedback", []),
            "verification_rounds": verification_rounds,
            "repair_diagnosis": dict(repair_diagnosis or {}),
            "generation_pipeline": pipeline,
        }

    def _call_deepseek_chat(
        self,
        *,
        messages: list[dict[str, str]],
        model: str,
        temperature: float,
        max_tokens: int,
        timeout_seconds: int,
    ) -> Mapping[str, Any]:
        if not self.deepseek_api_key:
            raise DeepSeekIntegrationError(
                "DEEPSEEK_API_KEY is not configured on the backend"
            )
        url = f"{self.deepseek_base_url}/chat/completions"
        body = json.dumps(
            {
                "model": model,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_tokens,
                "response_format": {"type": "json_object"},
            },
            ensure_ascii=False,
        ).encode("utf-8")
        for attempt in range(3):
            request = Request(
                url,
                data=body,
                method="POST",
                headers={
                    "Authorization": f"Bearer {self.deepseek_api_key}",
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                },
            )
            try:
                with urlopen(request, timeout=timeout_seconds) as response:
                    return json.loads(response.read().decode("utf-8"))
            except HTTPError as exc:
                detail = exc.read().decode("utf-8", errors="replace")[:1_000]
                if attempt < 2 and (exc.code == 429 or 500 <= exc.code < 600):
                    time.sleep(2**attempt)
                    continue
                raise DeepSeekIntegrationError(
                    f"DeepSeek API returned HTTP {exc.code}: {detail}"
                ) from exc
            except (URLError, TimeoutError, OSError) as exc:
                if attempt < 2:
                    time.sleep(2**attempt)
                    continue
                raise DeepSeekIntegrationError(f"DeepSeek API request failed: {exc}") from exc
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                raise DeepSeekIntegrationError(
                    "DeepSeek API returned a non-JSON response"
                ) from exc
        raise DeepSeekIntegrationError("DeepSeek API request exhausted retry budget")

    def _extract_deepseek_result(self, response: Mapping[str, Any]) -> dict[str, Any]:
        choices = response.get("choices")
        if not isinstance(choices, list) or not choices:
            raise DeepSeekIntegrationError("DeepSeek response has no choices")
        first = choices[0]
        if not isinstance(first, Mapping):
            raise DeepSeekIntegrationError("DeepSeek choice is malformed")
        message = first.get("message")
        if not isinstance(message, Mapping):
            raise DeepSeekIntegrationError("DeepSeek message is malformed")
        content = message.get("content")
        if isinstance(content, list):
            content = "".join(
                part.get("text", "")
                for part in content
                if isinstance(part, Mapping) and isinstance(part.get("text"), str)
            )
        if not isinstance(content, str) or not content.strip():
            finish_reason = first.get("finish_reason", "unknown")
            reasoning = message.get("reasoning_content")
            reasoning_length = len(reasoning) if isinstance(reasoning, str) else 0
            tool_calls = message.get("tool_calls")
            has_tool_calls = isinstance(tool_calls, list) and bool(tool_calls)
            raise DeepSeekIntegrationError(
                "DeepSeek 未返回可用的代码内容"
                f"（finish_reason={finish_reason!s}, "
                f"reasoning_chars={reasoning_length}, "
                f"tool_calls={str(has_tool_calls).lower()}）。"
                "请改用 deepseek-chat 后重试；若 finish_reason=length，"
                "请同时提高 max_tokens。"
            )
        content = content.strip()
        if content.startswith("```"):
            lines = content.splitlines()
            if lines and lines[0].startswith("```"):
                lines = lines[1:]
            if lines and lines[-1].strip() == "```":
                lines = lines[:-1]
            content = "\n".join(lines).strip()
        try:
            parsed = json.loads(content)
        except json.JSONDecodeError as exc:
            raise DeepSeekIntegrationError(
                "DeepSeek did not return the required JSON object"
            ) from exc
        if not isinstance(parsed, dict):
            raise DeepSeekIntegrationError("DeepSeek JSON result must be an object")
        return parsed

    def run_deepseek_generation(
        self,
        request_id: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        model = payload.get("model", self.deepseek_model)
        if not isinstance(model, str) or not model.strip() or len(model) > 120:
            raise ValueError("model must be a bounded string")
        temperature = payload.get("temperature", 0.1)
        if (
            isinstance(temperature, bool)
            or not isinstance(temperature, (int, float))
            or not 0 <= float(temperature) <= 2
        ):
            raise ValueError("temperature must be a number between 0 and 2")
        max_tokens = _bounded_int(
            payload.get("max_tokens"),
            default=8_000,
            minimum=512,
            maximum=MAX_DEEPSEEK_TOKENS,
        )
        timeout_seconds = _bounded_int(
            payload.get("timeout_seconds"),
            default=90,
            minimum=10,
            maximum=240,
        )
        extra_instruction = payload.get("extra_instruction", "")
        if not isinstance(extra_instruction, str) or len(extra_instruction) > 8_000:
            raise ValueError("extra_instruction must be a bounded string")
        reasoning_mode = payload.get("reasoning_mode", "two_stage")
        if reasoning_mode not in {
            "two_stage",
            "structured_cot",
            "vost_cot",
            "verifier_guided_search",
        }:
            raise ValueError(
                "reasoning_mode must be two_stage, structured_cot, vost_cot, or verifier_guided_search"
            )
        vost_candidate_count = _bounded_int(
            payload.get("candidate_count"),
            default=3,
            minimum=1,
            maximum=4,
        )
        vost_repair_rounds = _bounded_int(
            payload.get("repair_rounds"),
            default=1,
            minimum=0,
            maximum=3,
        )
        verification_timeout_seconds = _bounded_int(
            payload.get("verification_timeout_seconds"),
            default=min(timeout_seconds, 60),
            minimum=10,
            maximum=180,
        )
        with self._lock:
            request = self._generation_requests.get(request_id)
        if request is None:
            raise GenerationRequestNotFoundError(request_id)
        input_packet = {
            "natural_language": request.natural_language,
            "threat_model": request.threat_model,
            "security_goals": list(request.security_goals),
            "modeling_notes": request.modeling_notes,
        }
        retrieval_context = request.prompt_bundle.get("retrieval_context", {})
        if not isinstance(retrieval_context, Mapping):
            retrieval_context = {}
        if reasoning_mode == "verifier_guided_search":
            search_budget = SearchBudget(
                beam_width=_bounded_int(payload.get("beam_width"), default=4, minimum=1, maximum=8),
                candidates_per_node=_bounded_int(payload.get("candidates_per_node"), default=4, minimum=1, maximum=5),
                max_depth=_bounded_int(payload.get("max_depth"), default=6, minimum=1, maximum=12),
                max_model_calls=_bounded_int(payload.get("max_model_calls"), default=40, minimum=1, maximum=100),
                max_tamarin_calls=_bounded_int(payload.get("max_tamarin_calls"), default=30, minimum=1, maximum=100),
                max_wall_seconds=_bounded_int(payload.get("max_wall_seconds"), default=600, minimum=10, maximum=1_800),
                per_tamarin_timeout=_bounded_int(payload.get("per_tamarin_timeout"), default=60, minimum=5, maximum=180),
            )
            agent_payload = self._verifier_guided_test_time_search_result(
                request_id=request_id,
                input_packet=input_packet,
                retrieval_context=retrieval_context,
                model=model.strip(),
                temperature=float(temperature),
                max_tokens=max_tokens,
                timeout_seconds=timeout_seconds,
                extra_instruction=extra_instruction.strip(),
                budget=search_budget,
            )
        elif reasoning_mode == "vost_cot":
            agent_payload = self._vost_tamarin_in_loop_result(
                request_id=request_id,
                input_packet=input_packet,
                retrieval_context=retrieval_context,
                model=model.strip(),
                temperature=float(temperature),
                max_tokens=max_tokens,
                timeout_seconds=timeout_seconds,
                verification_timeout_seconds=verification_timeout_seconds,
                extra_instruction=extra_instruction.strip(),
                candidate_count=vost_candidate_count,
                max_repair_rounds=vost_repair_rounds,
                enforce_verification=True,
            )
        elif reasoning_mode == "structured_cot":
            agent_payload = self._structured_cot_deepseek_result(
                input_packet=input_packet,
                retrieval_context=retrieval_context,
                model=model.strip(),
                temperature=float(temperature),
                max_tokens=max_tokens,
                timeout_seconds=timeout_seconds,
                extra_instruction=extra_instruction.strip(),
                enforce_source_gate=True,
            )
        else:
            agent_payload = self._two_stage_deepseek_result(
                input_packet=input_packet,
                retrieval_context=retrieval_context,
                model=model.strip(),
                temperature=float(temperature),
                max_tokens=max_tokens,
                timeout_seconds=timeout_seconds,
                extra_instruction=extra_instruction.strip(),
                enforce_source_gate=True,
            )
        diagnostics = agent_payload.get("diagnostics", [])
        if isinstance(diagnostics, list):
            agent_payload["diagnostics"] = [
                *diagnostics,
                f"generated_by_deepseek_model={model.strip()}",
            ]
        return self._apply_generation_agent_result(
            request_id,
            agent_payload,
            received_via=f"deepseek_{reasoning_mode}",
        )

    def _workflow_generator(
        self,
        payload: Mapping[str, Any],
        *,
        model: str,
        reasoning_mode: str,
        extra_instruction: str,
    ) -> Mapping[str, Any]:
        input_packet = payload.get("input_packet", {})
        if not isinstance(input_packet, Mapping):
            raise ValueError("workflow input_packet must be an object")
        retrieval_context = payload.get("retrieval_context", {})
        if not isinstance(retrieval_context, Mapping):
            retrieval_context = {}
        feedback_instruction = json.dumps(
            {
                "workflow_feedback": payload.get("feedback", []),
                "required_obligations": payload.get("required_obligations", []),
                "user_instruction": extra_instruction,
            },
            ensure_ascii=False,
        )
        previous_model = (
            payload.get("previous_model_spthy")
            if isinstance(payload.get("previous_model_spthy"), str)
            else None
        )
        if reasoning_mode in {"structured_cot", "vost_cot"}:
            obligation_ids = [
                str(item.get("id"))
                for item in payload.get("required_obligations", [])
                if isinstance(item, Mapping) and isinstance(item.get("id"), str)
            ]
            common = {
                "input_packet": input_packet,
                "retrieval_context": retrieval_context,
                "model": model,
                "temperature": 0.1,
                "max_tokens": 16_000,
                "timeout_seconds": 180,
                "extra_instruction": feedback_instruction,
                "required_obligations": obligation_ids or DEFAULT_OBLIGATIONS,
                "existing_analysis": payload.get("requirement_analysis"),
                "existing_ir": payload.get("confirmed_ir"),
                "existing_plan": payload.get("tamarin_plan"),
                "repair_diagnosis": (
                    payload.get("repair_diagnosis")
                    if isinstance(payload.get("repair_diagnosis"), Mapping)
                    else None
                ),
                "previous_model": previous_model,
                "enforce_source_gate": False,
            }
            if reasoning_mode == "vost_cot":
                search_config = payload.get("search_config", {})
                return self._vost_cot_deepseek_result(
                    **common,
                    proof_state=(
                        payload.get("proof_state")
                        if isinstance(payload.get("proof_state"), Mapping)
                        else None
                    ),
                    failed_patch_signatures=[
                        item
                        for item in payload.get("failed_patch_signatures", [])
                        if isinstance(item, str)
                    ],
                    candidate_count=(
                        int(search_config.get("beam_width", 3))
                        if isinstance(search_config, Mapping)
                        else 3
                    ),
                )
            return self._structured_cot_deepseek_result(
                **common,
            )
        return self._two_stage_deepseek_result(
            input_packet=input_packet,
            retrieval_context=retrieval_context,
            model=model,
            temperature=0.1,
            max_tokens=16_000,
            timeout_seconds=180,
            extra_instruction=feedback_instruction,
            existing_ir=payload.get("confirmed_ir"),
            previous_model=previous_model,
            enforce_source_gate=False,
        )

    def rag_payload(self) -> dict[str, Any]:
        try:
            stats = self.rag.stats()
            probe = self.rag.retrieve(
                query="Tamarin executable trace",
                obligation_ids=["O_proof"],
                top_k_per_obligation=1,
                max_total_hits=2,
            )
            hit_count = len(probe.get("hits", [])) if isinstance(probe.get("hits"), list) else 0
            if hit_count < 1:
                raise RuntimeError("RAG probe returned no results")
            return {**stats, "probe": {"passed": True, "hit_count": hit_count}}
        except RAG_RUNTIME_ERRORS as exc:
            blocker = _rag_blocker(exc)
            raise RagNotReadyError("RAG runtime is not ready", blockers=[blocker]) from exc

    def retrieve_rag(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        query = payload.get("query")
        if not isinstance(query, str) or not query.strip():
            raise ValueError("query must be a non-empty string")
        if len(query) > 40_000:
            raise ValueError("query is too long")
        raw_obligations = payload.get("obligation_ids", ["O_proof"])
        if isinstance(raw_obligations, str):
            obligation_ids = [raw_obligations]
        elif isinstance(raw_obligations, list) and all(
            isinstance(item, str) for item in raw_obligations
        ):
            obligation_ids = raw_obligations
        else:
            raise ValueError("obligation_ids must be a string or string list")
        if not obligation_ids:
            obligation_ids = ["O_proof"]
        raw_categories = payload.get("categories", [])
        if isinstance(raw_categories, str):
            categories = [raw_categories]
        elif isinstance(raw_categories, list) and all(
            isinstance(item, str) for item in raw_categories
        ):
            categories = raw_categories
        else:
            raise ValueError("categories must be a string or string list")
        raw_families = payload.get("property_families", [])
        if isinstance(raw_families, str):
            property_families = [raw_families]
        elif isinstance(raw_families, list) and all(
            isinstance(item, str) for item in raw_families
        ):
            property_families = raw_families
        else:
            raise ValueError("property_families must be a string or string list")
        top_k_per_obligation = _bounded_int(
            payload.get("top_k_per_obligation"),
            default=3,
            minimum=1,
            maximum=8,
        )
        max_total_hits = _bounded_int(
            payload.get("max_total_hits"),
            default=12,
            minimum=1,
            maximum=30,
        )
        try:
            return self.rag.retrieve(
                query=query.strip(), obligation_ids=obligation_ids,
                categories=categories, property_families=property_families,
                top_k_per_obligation=top_k_per_obligation,
                max_total_hits=max_total_hits,
            )
        except RAG_RUNTIME_ERRORS as exc:
            blocker = _rag_blocker(exc)
            raise RagNotReadyError("RAG query runtime is not ready", blockers=[blocker]) from exc

    def _workflow_retriever(
        self, payload: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        query, obligation_ids = retrieval_query_from_workflow(payload)
        result = self.rag.retrieve(
            query=query,
            obligation_ids=obligation_ids,
            top_k_per_obligation=2,
            max_total_hits=8,
        )
        proof = payload.get("proof_state")
        failure_codes = [
            str(item)
            for item in (proof.get("failure_codes", []) if isinstance(proof, Mapping) else [])
            if isinstance(item, str)
        ]
        trajectory_hits = self._vost_store.search_trajectories(
            query,
            obligation_ids=obligation_ids,
            failure_codes=failure_codes,
            top_k=4,
        )
        if not trajectory_hits:
            return result
        existing_hits = [
            dict(item) for item in result.get("hits", []) if isinstance(item, Mapping)
        ]
        result = dict(result)
        result["schema_version"] = "4.0"
        result["retriever"] = "hybrid-tamarin-rag-v1+vost-trajectories"
        result["hits"] = [*trajectory_hits, *existing_hits][:12]
        channels = dict(result.get("channels", {}))
        channels["repair_trajectory"] = len(trajectory_hits)
        result["channels"] = channels
        result["trajectory_retrieval"] = {
            "enabled": True,
            "failure_codes": failure_codes,
            "hit_count": len(trajectory_hits),
            "policy": "improved trajectories first; regressed trajectories are labeled anti-patterns",
        }
        return result

    def _verifier_guided_test_time_search_result(
        self,
        *,
        request_id: str,
        input_packet: Mapping[str, Any],
        retrieval_context: Mapping[str, Any],
        model: str,
        temperature: float,
        max_tokens: int,
        timeout_seconds: int,
        extra_instruction: str,
        budget: SearchBudget,
    ) -> dict[str, Any]:
        """Run true verifier-guided beam search after typed deterministic bootstrap.

        Bootstrap uses the existing ProtocolIR/Plan/PropertyAST pipeline: the
        model never emits a complete theory and the backend renders the source.
        Every search expansion after that is a constrained repair decision;
        only the backend compiles an accepted decision into a schema-2 patch.
        """

        search_started = time.monotonic()
        bootstrap = self._vost_cot_deepseek_result(
            input_packet=input_packet,
            retrieval_context=retrieval_context,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            candidate_count=1,
            enforce_source_gate=True,
        )
        protocol_ir = bootstrap.get("confirmed_ir", {})
        tamarin_plan = bootstrap.get("tamarin_plan", {})
        if not isinstance(protocol_ir, Mapping) or not isinstance(tamarin_plan, Mapping):
            raise DeepSeekIntegrationError(
                "verifier-guided search bootstrap did not produce bound Protocol IR and Tamarin Plan"
            )
        initial_source = str(bootstrap.get("model_spthy", ""))
        if not initial_source.strip():
            raise DeepSeekIntegrationError("verifier-guided search bootstrap produced no source")
        required_lemmas = [
            f"lemma:{row.get('name')}"
            for row in tamarin_plan.get("lemmas", [])
            if isinstance(row, Mapping) and isinstance(row.get("name"), str)
        ]
        if not required_lemmas:
            raise DeepSeekIntegrationError(
                "verifier-guided search requires at least one planned lemma"
            )
        frozen_lemmas = [item.split(":", 1)[1] for item in required_lemmas]

        def propose_decision(search_request: Mapping[str, Any]) -> Mapping[str, Any]:
            prompt = dict(search_request)
            response = self._call_deepseek_chat(
                messages=[
                    {
                        "role": "system",
                        "content": repair_decision_system_prompt(),
                    },
                    {
                        "role": "user",
                        "content": json.dumps(prompt, ensure_ascii=False, indent=2),
                    },
                ],
                model=model,
                temperature=max(float(temperature), 0.1),
                max_tokens=min(max_tokens, 8_000),
                timeout_seconds=max(
                    1,
                    min(
                        timeout_seconds,
                        int(search_request.get("remaining_wall_seconds", timeout_seconds)),
                    ),
                ),
            )
            parsed = self._extract_deepseek_result(response)
            return {
                "repair_decision": (
                    parsed.get("repair_decision")
                    if isinstance(parsed.get("repair_decision"), Mapping)
                    else parsed
                ),
                "_usage": (
                    dict(response.get("usage", {}))
                    if isinstance(response.get("usage"), Mapping)
                    else {}
                ),
            }

        def verify(source: str, *, timeout_seconds: int) -> Mapping[str, Any]:
            return self._workflow_verifier(
                source,
                workflow_id=f"vgt-search-{request_id}",
                timeout_seconds=timeout_seconds,
            )

        def static_check(source: str) -> Mapping[str, Any]:
            ir_report = generation_constraint_report(
                source=source,
                confirmed_ir=protocol_ir,
                input_packet=input_packet,
            )
            return ir_report

        def semantic_check(source: str) -> Mapping[str, Any]:
            plan_report = tamarin_plan_source_report(source, tamarin_plan)
            return {
                **plan_report,
                "constraint_count": 1 if plan_report.get("passed") else 0,
            }

        search = VerifierGuidedTestTimeSearch(
            proposer=propose_decision,
            verifier=verify,
            static_checker=static_check,
            semantic_checker=semantic_check,
            store=self._vost_store,
            verifier_fingerprint=verifier_cache_fingerprint(
                self.tamarin,
                timeout_seconds=budget.per_tamarin_timeout,
                extra_args=WEB_TAMARIN_EXTRA_ARGS,
                scope="test-time-search-full",
            ),
            trajectory_retriever=lambda request: self._vost_store.search_trajectories(
                " ".join(str(item) for item in request.get("failure_codes", [])),
                obligation_ids=[str(request.get("target_obligation"))],
                failure_codes=[str(item) for item in request.get("failure_codes", [])],
                top_k=4,
            ),
            budget=budget,
        )
        search_result = search.run(
            workflow_id=f"vgt-{request_id}",
            protocol_ir=protocol_ir,
            tamarin_plan=tamarin_plan,
            initial_source=initial_source,
            initial_codegen_units=[
                dict(item) for item in bootstrap.get("codegen_units", [])
                if isinstance(item, Mapping)
            ],
            property_ast=(
                dict(bootstrap["property_ast"])
                if isinstance(bootstrap.get("property_ast"), Mapping)
                else None
            ),
            required_obligations=required_lemmas,
            frozen_lemmas=frozen_lemmas,
            initial_model_calls=int(
                bootstrap.get("generation_pipeline", {}).get("model_calls", 0)
            ),
            initial_wall_seconds=time.monotonic() - search_started,
        )
        best = search_result["best_candidate"]
        result = {
            **bootstrap,
            "model_spthy": best["source"],
            "tamarin_verification": best["verification_report"],
            "proof_state": best,
            "test_time_search": search_result,
            "verification_rounds": search_result["search_dag"].get("verifier_calls", []),
            "tamarin_feedback": [],
        }
        result["generation_pipeline"] = {
            "schema_version": "5.0",
            "mode": "verifier_guided_test_time_search",
            "bootstrap": "typed_ast_deterministic_renderer",
            "llm_self_score": False,
            "verified_success": search_result["verified_success"],
            "terminal_reason": search_result["terminal_reason"],
            "consumed_budget": search_result["consumed_budget"],
            "stages": [
                *bootstrap.get("generation_pipeline", {}).get("stages", []),
                {
                    "name": "verifier_guided_beam_search",
                    "status": search_result["terminal_reason"],
                    "model_calls": search_result["consumed_budget"]["model_calls"],
                    "tamarin_calls": search_result["consumed_budget"]["tamarin_calls"],
                },
            ],
        }
        if not search_result["verified_success"]:
            result["diagnostics"] = [
                *[
                    str(item)
                    for item in bootstrap.get("diagnostics", [])
                    if isinstance(item, str)
                ],
                "verifier_guided_search_not_verified",
                f"terminal_reason={search_result['terminal_reason']}",
                "The returned best candidate is an auditable search result, not a verified model.",
            ]
        return result

    def _workflow_verifier(
        self,
        model_spthy: str,
        *,
        workflow_id: str,
        timeout_seconds: int,
        lemma_names: Sequence[str] | None = None,
    ) -> Mapping[str, Any]:
        self.artifacts_root.mkdir(parents=True, exist_ok=True)
        tamarin_binary = str(resolve_tamarin_binary(self.tamarin))
        tamarin_version = get_tamarin_version(tamarin_binary)
        with tempfile.TemporaryDirectory(
            prefix=f"workflow-{workflow_id}-",
            dir=self.artifacts_root,
        ) as temp_name:
            temp_root = Path(temp_name)
            entry = temp_root / "candidate.spthy"
            entry.write_text(model_spthy, encoding="utf-8")
            report = run_generic_check(
                candidate=CandidateSource(entry_path=entry, project_root=temp_root),
                display_name="candidate.spthy",
                tamarin=tamarin_binary,
                timeout_seconds=timeout_seconds,
                extra_args=WEB_TAMARIN_EXTRA_ARGS,
                lemma_names=lemma_names,
            )
        return {
            "return_code": report.return_code,
            "message": report.message,
            "summary": report.summary_payload,
            "results": report.results,
            "stdout": report.stdout,
            "stderr": report.stderr,
            "checker": {
                "name": "tamarin-prover",
                "version": tamarin_version,
                "command": (
                    f"{tamarin_binary} candidate.spthy "
                    f"{WEB_TAMARIN_EXTRA_ARGS[0]}"
                    + (
                        " " + " ".join(f"--prove={name}" for name in lemma_names)
                        if lemma_names
                        else ""
                    )
                ),
                "scope": "targeted" if lemma_names is not None else "full_regression",
                "targeted_lemmas": list(lemma_names or ()),
            },
        }

    def _workflow_job_dir(self, workflow_id: str) -> Path:
        if (
            not isinstance(workflow_id, str)
            or len(workflow_id) != 24
            or any(ch not in "0123456789abcdef" for ch in workflow_id)
        ):
            raise ValueError("invalid workflow id")
        parent = (self.artifacts_root / "generation-workflows").resolve()
        path = (parent / workflow_id).resolve()
        if path.parent != parent:
            raise ValueError("invalid workflow path")
        return path

    def _update_workflow_job(self, workflow_id: str, **changes: Any) -> None:
        with self._lock:
            job = self._workflow_jobs[workflow_id]
            for key, value in changes.items():
                setattr(job, key, value)
            job.updated_at = _utc_now()
            snapshot = job.public_dict()
        directory = self._workflow_job_dir(workflow_id)
        directory.mkdir(parents=True, exist_ok=True)
        (directory / "workflow.json").write_text(
            json.dumps(snapshot, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def get_generation_workflow(
        self,
        workflow_id: str,
    ) -> GenerationWorkflowJob | None:
        with self._lock:
            return self._workflow_jobs.get(workflow_id)

    def start_generation_workflow(
        self,
        payload: Mapping[str, Any],
    ) -> GenerationWorkflowJob:
        self._require_capability("verifier_guided_test_time_search")
        if not self.deepseek_api_key:
            raise DeepSeekIntegrationError(
                "DEEPSEEK_API_KEY is not configured on the backend"
            )
        parsed = self._parse_generation_input(payload)
        max_rounds = _bounded_int(
            payload.get("max_rounds"), default=3, minimum=1, maximum=5
        )
        timeout_seconds = _bounded_int(
            payload.get("timeout_seconds"), default=180, minimum=10, maximum=600
        )
        model = payload.get("model", self.deepseek_model)
        if not isinstance(model, str) or not model.strip() or len(model) > 120:
            raise ValueError("model must be a bounded string")
        reasoning_mode = payload.get("reasoning_mode", "vost_cot")
        if reasoning_mode not in {"vost_cot", "structured_cot", "two_stage"}:
            raise ValueError("reasoning_mode must be vost_cot, structured_cot, or two_stage")
        extra_instruction = payload.get("extra_instruction", "")
        if not isinstance(extra_instruction, str) or len(extra_instruction) > 8_000:
            raise ValueError("extra_instruction must be a bounded string")
        now = _utc_now()
        job = GenerationWorkflowJob(
            workflow_id=uuid.uuid4().hex[:24],
            state="queued",
            created_at=now,
            updated_at=now,
            input_packet=parsed,
            max_rounds=max_rounds,
            timeout_seconds=timeout_seconds,
            model=model.strip(),
            reasoning_mode=reasoning_mode,
            extra_instruction=extra_instruction.strip(),
        )
        with self._lock:
            self._workflow_jobs[job.workflow_id] = job
        self._update_workflow_job(job.workflow_id)
        worker = threading.Thread(
            target=self._execute_generation_workflow,
            args=(job.workflow_id,),
            name=f"generation-workflow-{job.workflow_id}",
            daemon=True,
        )
        worker.start()
        return job

    def _execute_generation_workflow(self, workflow_id: str) -> None:
        with self._run_lock:
            job = self.get_generation_workflow(workflow_id)
            if job is None:
                return
            self._update_workflow_job(workflow_id, state="running")
            try:
                workflow = ObligationGuidedLangGraph(
                    service=self.obligations,
                    checker_token=self._workflow_checker_token,
                    generator=lambda payload: self._workflow_generator(
                        payload,
                        model=job.model,
                        reasoning_mode=job.reasoning_mode,
                        extra_instruction=job.extra_instruction,
                    ),
                    verifier=lambda model: self._workflow_verifier(
                        model,
                        workflow_id=workflow_id,
                        timeout_seconds=job.timeout_seconds,
                    ),
                    targeted_verifier=lambda model, lemmas: self._workflow_verifier(
                        model,
                        workflow_id=workflow_id,
                        timeout_seconds=job.timeout_seconds,
                        lemma_names=lemmas,
                    ),
                    retriever=self._workflow_retriever,
                    beam_width=3 if job.reasoning_mode == "vost_cot" else 1,
                    search_store=(
                        self._vost_store if job.reasoning_mode == "vost_cot" else None
                    ),
                    verifier_key=verifier_cache_fingerprint(
                        self.tamarin,
                        timeout_seconds=job.timeout_seconds,
                        extra_args=WEB_TAMARIN_EXTRA_ARGS,
                        scope="langgraph-targeted-and-full",
                    ),
                )
                final: dict[str, Any] | None = None
                for state in workflow.stream(
                    workflow_id=workflow_id,
                    input_packet=job.input_packet,
                    max_rounds=job.max_rounds,
                ):
                    final = dict(state)
                    self._update_workflow_job(
                        workflow_id,
                        state="running",
                        result=final,
                    )
                if final is None:
                    raise RuntimeError("LangGraph produced no state")
                self._update_workflow_job(
                    workflow_id,
                    state="succeeded" if final.get("accepted") else "rejected",
                    result=final,
                    error=None,
                )
            except Exception as exc:
                self._update_workflow_job(
                    workflow_id,
                    state="failed",
                    error=f"{type(exc).__name__}: {exc}",
                )

    def _queue_job(self, job: BenchmarkJob) -> BenchmarkJob:
        with self._lock:
            self._jobs[job.job_id] = job
        worker = threading.Thread(
            target=self._execute_run,
            args=(job.job_id,),
            name=f"benchmark-{job.job_id}",
            daemon=True,
        )
        worker.start()
        return job

    def start_run(self, payload: Mapping[str, Any]) -> BenchmarkJob:
        include_variants = payload.get("include_variants", True)
        if not isinstance(include_variants, bool):
            raise ValueError("include_variants 必须是布尔值")
        timeout_seconds = _bounded_int(
            payload.get("timeout_seconds"),
            default=180,
            minimum=10,
            maximum=900,
        )
        jobs = _bounded_int(payload.get("jobs"), default=1, minimum=1, maximum=4)

        self._require_capability("run_benchmark")

        now = _utc_now()
        job = BenchmarkJob(
            job_id=uuid.uuid4().hex[:16],
            state="queued",
            created_at=now,
            updated_at=now,
            include_variants=include_variants,
            timeout_seconds=timeout_seconds,
            jobs=jobs,
            mode="self_test",
        )
        return self._queue_job(job)

    def _decode_candidate(self, payload: Mapping[str, Any]) -> tuple[str, bytes]:
        candidate = payload.get("candidate")
        if not isinstance(candidate, dict):
            raise ValueError("缺少 candidate 文件")
        filename = candidate.get("name")
        encoded = candidate.get("content_base64")
        if not isinstance(filename, str) or not filename.strip():
            raise ValueError("候选文件名无效")
        if not isinstance(encoded, str) or not encoded:
            raise ValueError("候选文件内容为空")
        try:
            data = base64.b64decode(encoded, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise ValueError("候选文件不是有效的 Base64 数据") from exc
        if not data:
            raise ValueError("候选文件内容为空")
        if len(data) > MAX_CANDIDATE_BYTES:
            raise ValueError("候选文件不能超过 5 MiB")

        safe_filename = Path(filename).name
        suffix = Path(safe_filename).suffix.lower()
        if suffix not in {".spthy", ".zip"}:
            raise ValueError("只支持 .spthy 或 .zip 文件")
        return safe_filename, data

    def start_candidate_run(self, payload: Mapping[str, Any]) -> BenchmarkJob:
        self._require_capability("candidate_upload")
        timeout_seconds = _bounded_int(
            payload.get("timeout_seconds"),
            default=180,
            minimum=10,
            maximum=900,
        )
        jobs = _bounded_int(payload.get("jobs"), default=1, minimum=1, maximum=4)

        case_id = payload.get("case_id")
        if not isinstance(case_id, str) or not case_id:
            raise ValueError("case_id 必须是非空字符串")
        definitions = load_cases([self.cases_path])
        known_cases = {case.case_id for case in definitions}
        if case_id not in known_cases:
            raise ValueError(f"未知 benchmark 案例：{case_id}")

        safe_filename, data = self._decode_candidate(payload)

        now = _utc_now()
        job = BenchmarkJob(
            job_id=uuid.uuid4().hex[:16],
            state="queued",
            created_at=now,
            updated_at=now,
            include_variants=False,
            timeout_seconds=timeout_seconds,
            jobs=jobs,
            mode="candidate",
            case_id=case_id,
            candidate_filename=safe_filename,
        )
        job_dir = (self.artifacts_root / job.job_id).resolve()
        expected_parent = self.artifacts_root.resolve()
        if job_dir.parent != expected_parent:
            raise RuntimeError("无法创建隔离任务目录")
        try:
            self._prepare_candidate(
                job_dir=job_dir,
                case_id=case_id,
                filename=safe_filename,
                data=data,
            )
        except Exception:
            if job_dir.is_dir() and job_dir.parent == expected_parent:
                shutil.rmtree(job_dir)
            raise
        return self._queue_job(job)

    def start_generic_check(self, payload: Mapping[str, Any]) -> BenchmarkJob:
        self._require_capability("generic_check")
        timeout_seconds = _bounded_int(
            payload.get("timeout_seconds"),
            default=180,
            minimum=10,
            maximum=900,
        )
        safe_filename, data = self._decode_candidate(payload)
        now = _utc_now()
        job = BenchmarkJob(
            job_id=uuid.uuid4().hex[:16],
            state="queued",
            created_at=now,
            updated_at=now,
            include_variants=False,
            timeout_seconds=timeout_seconds,
            jobs=1,
            mode="generic",
            candidate_filename=safe_filename,
        )
        job_dir = (self.artifacts_root / job.job_id).resolve()
        expected_parent = self.artifacts_root.resolve()
        if job_dir.parent != expected_parent:
            raise RuntimeError("无法创建隔离任务目录")
        try:
            self._prepare_candidate(
                job_dir=job_dir,
                case_id="generic_candidate",
                filename=safe_filename,
                data=data,
            )
        except Exception:
            if job_dir.is_dir() and job_dir.parent == expected_parent:
                shutil.rmtree(job_dir)
            raise
        return self._queue_job(job)

    def _prepare_candidate(
        self,
        *,
        job_dir: Path,
        case_id: str,
        filename: str,
        data: bytes,
    ) -> None:
        candidates_dir = job_dir / "candidates"
        suffix = Path(filename).suffix.lower()
        if suffix == ".spthy":
            candidates_dir.mkdir(parents=True)
            (candidates_dir / f"{case_id}.spthy").write_bytes(data)
            return

        project_dir = candidates_dir / case_id
        project_dir.mkdir(parents=True)
        try:
            archive = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile as exc:
            raise ValueError("ZIP 文件损坏或格式无效") from exc

        with archive:
            entries = [
                info
                for info in archive.infolist()
                if not info.is_dir()
                and not info.filename.replace("\\", "/").startswith("__MACOSX/")
            ]
            if not entries:
                raise ValueError("ZIP 中没有候选代码")
            if len(entries) > MAX_ARCHIVE_FILES:
                raise ValueError(f"ZIP 最多允许 {MAX_ARCHIVE_FILES} 个文件")
            if sum(info.file_size for info in entries) > MAX_CANDIDATE_BYTES:
                raise ValueError("ZIP 解压后的候选代码不能超过 5 MiB")

            parsed: list[tuple[zipfile.ZipInfo, PurePosixPath]] = []
            for info in entries:
                if info.flag_bits & 0x1:
                    raise ValueError("不允许加密 ZIP")
                unix_mode = info.external_attr >> 16
                if stat.S_ISLNK(unix_mode):
                    raise ValueError("ZIP 中不允许符号链接")
                raw_name = info.filename.replace("\\", "/")
                path = PurePosixPath(raw_name)
                if path.is_absolute() or ".." in path.parts or not path.parts:
                    raise ValueError("ZIP 中包含不安全路径")
                if path.suffix.lower() != ".spthy":
                    raise ValueError(f"ZIP 中只允许 .spthy 文件：{raw_name}")
                parsed.append((info, path))

            first_parts = {path.parts[0] for _, path in parsed if len(path.parts) > 1}
            has_root_file = any(len(path.parts) == 1 for _, path in parsed)
            strip_prefix = len(first_parts) == 1 and not has_root_file
            written: set[PurePosixPath] = set()
            for info, archive_path in parsed:
                relative = (
                    PurePosixPath(*archive_path.parts[1:])
                    if strip_prefix
                    else archive_path
                )
                if not relative.parts or relative in written:
                    raise ValueError("ZIP 中包含重复或无效路径")
                written.add(relative)
                target = (project_dir / Path(*relative.parts)).resolve()
                if project_dir.resolve() not in target.parents:
                    raise ValueError("ZIP 文件路径越出候选工程")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(archive.read(info))

        main_path = project_dir / "main.spthy"
        if not main_path.is_file():
            files = list(project_dir.rglob("*.spthy"))
            if len(files) == 1:
                files[0].replace(main_path)
            else:
                raise ValueError("模块化 ZIP 根目录必须包含 main.spthy")

    def get_job(self, job_id: str) -> BenchmarkJob | None:
        with self._lock:
            return self._jobs.get(job_id)

    def _update_job(self, job_id: str, **changes: Any) -> None:
        with self._lock:
            job = self._jobs[job_id]
            for key, value in changes.items():
                setattr(job, key, value)
            job.updated_at = _utc_now()
            snapshot = job.public_dict()

        job_dir = self.artifacts_root / job_id
        job_dir.mkdir(parents=True, exist_ok=True)
        (job_dir / "job.json").write_text(
            json.dumps(snapshot, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )

    def _execute_run(self, job_id: str) -> None:
        with self._run_lock:
            job = self.get_job(job_id)
            if job is None:
                return
            self._update_job(job_id, state="running")

            job_dir = self.artifacts_root / job_id
            output_dir = job_dir / "report"
            if job.mode == "generic":
                try:
                    candidates_dir = job_dir / "candidates"
                    flat_entry = candidates_dir / "generic_candidate.spthy"
                    project_entry = (
                        candidates_dir / "generic_candidate" / "main.spthy"
                    )
                    entry_path = (
                        flat_entry if flat_entry.is_file() else project_entry
                    )
                    if not entry_path.is_file():
                        raise FileNotFoundError("通用检查任务缺少候选入口文件")
                    project_root = (
                        candidates_dir
                        if entry_path == flat_entry
                        else project_entry.parent
                    )
                    report = run_generic_check(
                        candidate=CandidateSource(
                            entry_path=entry_path,
                            project_root=project_root,
                        ),
                        display_name=job.candidate_filename or entry_path.name,
                        tamarin=str(resolve_tamarin_binary(self.tamarin)),
                        timeout_seconds=job.timeout_seconds,
                        extra_args=WEB_TAMARIN_EXTRA_ARGS,
                    )
                    output_dir.mkdir(parents=True, exist_ok=True)
                    (output_dir / "summary.json").write_text(
                        json.dumps(
                            report.summary_payload,
                            ensure_ascii=False,
                            indent=2,
                        ),
                        encoding="utf-8",
                    )
                    (output_dir / "per_case.jsonl").write_text(
                        "".join(
                            f"{json.dumps(result, ensure_ascii=False)}\n"
                            for result in report.results
                        ),
                        encoding="utf-8",
                    )
                    (job_dir / "stdout.log").write_text(
                        report.stdout,
                        encoding="utf-8",
                    )
                    (job_dir / "stderr.log").write_text(
                        report.stderr,
                        encoding="utf-8",
                    )
                    candidate_root = (job_dir / "candidates").resolve()
                    if (
                        candidate_root.parent == job_dir.resolve()
                        and candidate_root.is_dir()
                    ):
                        shutil.rmtree(candidate_root)
                    self._update_job(
                        job_id,
                        state="succeeded" if report.return_code == 0 else "failed",
                        return_code=report.return_code,
                        error=report.message,
                        summary=report.summary_payload,
                        results=report.results,
                    )
                except Exception as exc:
                    self._update_job(
                        job_id,
                        state="failed",
                        return_code=None,
                        error=f"{type(exc).__name__}: {exc}",
                    )
                finally:
                    candidate_root = (job_dir / "candidates").resolve()
                    if (
                        candidate_root.parent == job_dir.resolve()
                        and candidate_root.is_dir()
                    ):
                        shutil.rmtree(candidate_root)
                return

            case_input = self.cases_path
            candidates_dir: Path | None = None
            if job.mode == "candidate":
                if not job.case_id:
                    self._update_job(job_id, state="failed", error="任务缺少 case_id")
                    return
                case_input = next(
                    case.root
                    for case in load_cases([self.cases_path])
                    if case.case_id == job.case_id
                )
                candidates_dir = job_dir / "candidates"
            command = [
                sys.executable,
                "-m",
                "sylph_tr",
                "benchmark",
                "run",
                str(case_input),
                "--tamarin",
                str(resolve_tamarin_binary(self.tamarin)),
                "--timeout",
                str(job.timeout_seconds),
                "--jobs",
                str(job.jobs),
                "--output-dir",
                str(output_dir),
                f"--extra-arg={WEB_TAMARIN_EXTRA_ARGS[0]}",
                "--fail-on-case-failure",
                "--fail-on-unknown",
            ]
            if candidates_dir is not None:
                command.extend(["--candidates", str(candidates_dir)])
            elif job.include_variants:
                command.append("--include-variants")

            try:
                completed = subprocess.run(
                    command,
                    cwd=self.repository_root,
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    check=False,
                )
                job_dir.mkdir(parents=True, exist_ok=True)
                (job_dir / "stdout.log").write_text(completed.stdout, encoding="utf-8")
                (job_dir / "stderr.log").write_text(completed.stderr, encoding="utf-8")

                summary_path = output_dir / "summary.json"
                results_path = output_dir / "per_case.jsonl"
                summary_payload = (
                    json.loads(summary_path.read_text(encoding="utf-8"))
                    if summary_path.is_file()
                    else None
                )
                results = (
                    [
                        json.loads(line)
                        for line in results_path.read_text(encoding="utf-8").splitlines()
                        if line.strip()
                    ]
                    if results_path.is_file()
                    else None
                )
                error = None
                state = "succeeded"
                if completed.returncode != 0:
                    state = "failed"
                    diagnostic = completed.stderr.strip() or completed.stdout.strip()
                    error = diagnostic[-2000:] or f"benchmark 退出码 {completed.returncode}"
                if job.mode in {"candidate", "generic"}:
                    candidate_root = (job_dir / "candidates").resolve()
                    if (
                        candidate_root.parent == job_dir.resolve()
                        and candidate_root.is_dir()
                    ):
                        shutil.rmtree(candidate_root)
                self._update_job(
                    job_id,
                    state=state,
                    return_code=completed.returncode,
                    error=error,
                    summary=summary_payload,
                    results=results,
                )
            except Exception as exc:  # pragma: no cover - defensive service boundary
                self._update_job(
                    job_id,
                    state="failed",
                    return_code=None,
                    error=f"{type(exc).__name__}: {exc}",
                )
            finally:
                if job.mode in {"candidate", "generic"}:
                    candidate_root = (job_dir / "candidates").resolve()
                    if candidate_root.parent == job_dir.resolve() and candidate_root.is_dir():
                        shutil.rmtree(candidate_root)


class BenchmarkApiServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        server_address: tuple[str, int],
        runtime: BenchmarkApiRuntime,
    ) -> None:
        super().__init__(server_address, BenchmarkApiHandler)
        self.runtime = runtime

    def server_close(self) -> None:
        try:
            self.runtime.close()
        finally:
            super().server_close()

class BenchmarkApiHandler(BaseHTTPRequestHandler):
    server: BenchmarkApiServer
    protocol_version = "HTTP/1.1"
    server_version = "SylphTRBenchmarkAPI/1.0"
    sys_version = ""

    def _origin(self) -> str | None:
        return self.headers.get("Origin")

    def _origin_allowed(self) -> bool:
        origin = self._origin()
        return origin is None or origin in self.server.runtime.allowed_origins

    def _cors_headers(self) -> dict[str, str]:
        origin = self._origin()
        headers = {
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": (
                "Content-Type, X-Sylph-TR-Client, X-Sylph-TR-Checker-Token, "
                "X-Sylph-TR-Agent-Token"
            ),
            "Access-Control-Max-Age": "600",
            "Access-Control-Allow-Private-Network": "true",
            "Vary": "Origin",
        }
        if origin and origin in self.server.runtime.allowed_origins:
            headers["Access-Control-Allow-Origin"] = origin
        return headers

    def _send_json(
        self,
        status: HTTPStatus,
        payload: Mapping[str, Any],
        *,
        extra_headers: Mapping[str, str] | None = None,
    ) -> None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.close_connection = True
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for key, value in self._cors_headers().items():
            self.send_header(key, value)
        for key, value in (extra_headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _reject_disallowed_origin(self) -> bool:
        if self._origin_allowed():
            return False
        self._send_json(
            HTTPStatus.FORBIDDEN,
            {"error": "origin_not_allowed", "message": "这个前端来源未获授权。"},
        )
        return True

    def do_OPTIONS(self) -> None:  # noqa: N802
        if self._reject_disallowed_origin():
            return
        self.close_connection = True
        self.send_response(HTTPStatus.NO_CONTENT)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        for key, value in self._cors_headers().items():
            self.send_header(key, value)
        self.end_headers()

    def do_GET(self) -> None:  # noqa: N802
        if self._reject_disallowed_origin():
            return
        path = urlsplit(self.path).path.rstrip("/") or "/"
        if path == "/api/health":
            status, payload = self.server.runtime.health()
            self._send_json(status, payload)
            return
        if path == "/api/obligation-graph":
            self._send_json(
                HTTPStatus.OK,
                self.server.runtime.obligations.graph_payload(),
            )
            return
        if path == "/api/rag":
            try:
                self._send_json(HTTPStatus.OK, self.server.runtime.rag_payload())
            except RagNotReadyError as exc:
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "rag_not_ready", "message": str(exc), "blockers": exc.blockers})
            return
        if path == "/api/generation-agent":
            self._send_json(
                HTTPStatus.OK,
                self.server.runtime.generation_agent_payload(),
            )
            return
        workflow_prefix = "/api/generation-workflows/"
        if path.startswith(workflow_prefix):
            workflow_id = path[len(workflow_prefix) :]
            if not workflow_id or "/" in workflow_id:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {
                        "error": "not_found",
                        "message": "generation workflow was not found",
                    },
                )
                return
            workflow = self.server.runtime.get_generation_workflow(workflow_id)
            if workflow is None:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {
                        "error": "not_found",
                        "message": "generation workflow was not found",
                    },
                )
                return
            self._send_json(HTTPStatus.OK, workflow.public_dict())
            return
        generation_prefix = "/api/generation-requests/"
        if path.startswith(generation_prefix):
            request_id = path[len(generation_prefix) :]
            if not request_id or "/" in request_id:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {
                        "error": "not_found",
                        "message": "generation request was not found",
                    },
                )
                return
            generation = self.server.runtime.get_generation_request(request_id)
            if generation is None:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {
                        "error": "not_found",
                        "message": "generation request was not found",
                    },
                )
                return
            self._send_json(HTTPStatus.OK, generation)
            return
        obligation_prefix = "/api/obligation-attempts/"
        if path.startswith(obligation_prefix):
            attempt_id = path[len(obligation_prefix) :]
            if not attempt_id or "/" in attempt_id:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "not_found", "message": "认证尝试不存在。"},
                )
                return
            attempt = self.server.runtime.obligations.get_attempt(attempt_id)
            if attempt is None:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "not_found", "message": "认证尝试不存在。"},
                )
                return
            self._send_json(HTTPStatus.OK, attempt)
            return
        prefix = "/api/runs/"
        if path.startswith(prefix):
            job_id = path[len(prefix) :]
            if not job_id or "/" in job_id:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "not_found", "message": "任务不存在。"},
                )
                return
            job = self.server.runtime.get_job(job_id)
            if job is None:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "not_found", "message": "任务不存在。"},
                )
                return
            self._send_json(HTTPStatus.OK, job.public_dict())
            return
        self._send_json(
            HTTPStatus.NOT_FOUND,
            {"error": "not_found", "message": "接口不存在。"},
        )

    def do_POST(self) -> None:  # noqa: N802
        if self._reject_disallowed_origin():
            return
        path = urlsplit(self.path).path.rstrip("/") or "/"
        obligation_action: tuple[str, str | None] | None = None
        if path == "/api/obligation-attempts":
            obligation_action = ("create", None)
        else:
            prefix = "/api/obligation-attempts/"
            if path.startswith(prefix):
                suffix = path[len(prefix) :].split("/")
                if len(suffix) == 2 and suffix[0] and suffix[1] in {
                    "candidates",
                    "evidence",
                }:
                    obligation_action = (suffix[1], suffix[0])
        generation_action: tuple[str, str | None] | None = None
        if path == "/api/generation-requests":
            generation_action = ("create", None)
        else:
            prefix = "/api/generation-requests/"
            if path.startswith(prefix):
                suffix = path[len(prefix) :].split("/")
                if len(suffix) == 2 and suffix[0] and suffix[1] in {
                    "agent-result",
                    "deepseek-run",
                }:
                    generation_action = (suffix[1], suffix[0])
        if (
            path
            not in {
                "/api/runs",
                "/api/candidate-runs",
                "/api/checks",
                "/api/generation-workflows",
                "/api/rag/retrieve",
            }
            and obligation_action is None
            and generation_action is None
        ):
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": "not_found", "message": "接口不存在。"},
            )
            return
        requires_console_header = (
            generation_action is None or generation_action[0] != "agent-result"
        )
        if (
            requires_console_header
            and self.headers.get("X-Sylph-TR-Client") != "benchmark-console"
        ):
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {
                    "error": "client_header_required",
                    "message": "缺少 Benchmark Console 客户端标识。",
                },
            )
            return
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            content_length = -1
        if path in {"/api/candidate-runs", "/api/checks"}:
            request_limit = MAX_CANDIDATE_REQUEST_BYTES
        elif path == "/api/generation-workflows":
            request_limit = MAX_GENERATION_REQUEST_BYTES
        elif path == "/api/rag/retrieve":
            request_limit = MAX_RAG_REQUEST_BYTES
        elif generation_action is not None and generation_action[0] == "create":
            request_limit = MAX_GENERATION_REQUEST_BYTES
        elif generation_action is not None and generation_action[0] == "agent-result":
            request_limit = MAX_AGENT_RESULT_BYTES
        elif generation_action is not None and generation_action[0] == "deepseek-run":
            request_limit = MAX_DEEPSEEK_REQUEST_BYTES
        elif obligation_action is not None:
            request_limit = 262_144
        else:
            request_limit = 16_384
        if not 0 <= content_length <= request_limit:
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": "request_too_large", "message": "请求体过大。"},
            )
            return
        try:
            raw = self.rfile.read(content_length)
            payload = json.loads(raw.decode("utf-8") or "{}")
            if not isinstance(payload, dict):
                raise ValueError("请求体必须是 JSON object")
            response_status = HTTPStatus.ACCEPTED
            response_headers: dict[str, str] = {}
            if path == "/api/generation-workflows":
                workflow = self.server.runtime.start_generation_workflow(payload)
                response_payload = workflow.public_dict()
                response_status = HTTPStatus.ACCEPTED
                response_headers["Location"] = (
                    f"/api/generation-workflows/{workflow.workflow_id}"
                )
            elif path == "/api/rag/retrieve":
                response_payload = self.server.runtime.retrieve_rag(payload)
                response_status = HTTPStatus.OK
            elif obligation_action is not None:
                action, attempt_id = obligation_action
                if action == "create":
                    response_payload = self.server.runtime.obligations.create_attempt(
                        payload
                    )
                    response_status = HTTPStatus.CREATED
                    response_headers["Location"] = (
                        "/api/obligation-attempts/"
                        + response_payload["attempt_id"]
                    )
                elif action == "candidates" and attempt_id is not None:
                    response_payload = (
                        self.server.runtime.obligations.submit_candidate(
                            attempt_id,
                            payload,
                        )
                    )
                    response_status = HTTPStatus.OK
                elif action == "evidence" and attempt_id is not None:
                    response_payload, idempotent = (
                        self.server.runtime.obligations.record_evidence(
                            attempt_id,
                            payload,
                            checker_token=self.headers.get(
                                "X-Sylph-TR-Checker-Token"
                            ),
                        )
                    )
                    response_payload = {
                        **response_payload,
                        "idempotent_replay": idempotent,
                    }
                    response_status = HTTPStatus.OK
                else:  # pragma: no cover - route parser makes this unreachable
                    raise ValueError("未知义务操作")
            elif generation_action is not None:
                action, request_id = generation_action
                if action == "create":
                    response_payload = self.server.runtime.create_generation_request(
                        payload
                    )
                    response_status = HTTPStatus.CREATED
                    response_headers["Location"] = (
                        "/api/generation-requests/"
                        + response_payload["request_id"]
                    )
                elif action == "agent-result" and request_id is not None:
                    response_payload = self.server.runtime.record_generation_agent_result(
                        request_id,
                        payload,
                        agent_token=self.headers.get("X-Sylph-TR-Agent-Token"),
                    )
                    response_status = HTTPStatus.OK
                elif action == "deepseek-run" and request_id is not None:
                    response_payload = self.server.runtime.run_deepseek_generation(
                        request_id,
                        payload,
                    )
                    response_status = HTTPStatus.OK
                else:  # pragma: no cover - route parser makes this unreachable
                    raise ValueError("unknown generation action")
            elif path == "/api/candidate-runs":
                job = self.server.runtime.start_candidate_run(payload)
            elif path == "/api/checks":
                job = self.server.runtime.start_generic_check(payload)
            else:
                job = self.server.runtime.start_run(payload)
            if (
                path != "/api/generation-workflows"
                and path != "/api/rag/retrieve"
                and obligation_action is None
                and generation_action is None
            ):
                response_payload = job.public_dict()
                response_headers["Location"] = f"/api/runs/{job.job_id}"
        except AttemptNotFoundError:
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": "not_found", "message": "认证尝试不存在。"},
            )
            return
        except GenerationRequestNotFoundError:
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {
                    "error": "not_found",
                    "message": "generation request was not found",
                },
            )
            return
        except CheckerAuthorizationError as exc:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "checker_not_authorized", "message": str(exc)},
            )
            return
        except AgentAuthorizationError as exc:
            self._send_json(
                HTTPStatus.FORBIDDEN,
                {"error": "agent_not_authorized", "message": str(exc)},
            )
            return
        except DeepSeekIntegrationError as exc:
            self._send_json(
                HTTPStatus.BAD_GATEWAY,
                {"error": "deepseek_generation_failed", "message": str(exc)},
            )
            return
        except RagNotReadyError as exc:
            self._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "rag_not_ready", "message": str(exc), "blockers": exc.blockers},
            )
            return
        except EvidenceBindingError as exc:
            self._send_json(
                HTTPStatus.CONFLICT,
                {"error": "evidence_binding_mismatch", "message": str(exc)},
            )
            return
        except EvidenceConflictError as exc:
            self._send_json(
                HTTPStatus.CONFLICT,
                {
                    "error": "evidence_conflict",
                    "message": str(exc),
                    "attempt": exc.attempt,
                },
            )
            return
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
            self._send_json(
                HTTPStatus.BAD_REQUEST,
                {"error": "invalid_request", "message": str(exc)},
            )
            return
        except RuntimeError as exc:
            self._send_json(
                HTTPStatus.SERVICE_UNAVAILABLE,
                {"error": "backend_not_ready", "message": str(exc)},
            )
            return
        self._send_json(
            response_status,
            response_payload,
            extra_headers=response_headers,
        )

    def log_message(self, format: str, *args: object) -> None:
        sys.stderr.write(
            f"{self.log_date_time_string()} {self.client_address[0]} "
            f"{format % args}\n"
        )


def serve_benchmark_api(
    *,
    host: str,
    port: int,
    repository_root: str | Path,
    cases_path: str | Path,
    artifacts_root: str | Path,
    tamarin: str | None,
    allowed_origins: Sequence[str],
) -> None:
    runtime = BenchmarkApiRuntime(
        repository_root=Path(repository_root),
        cases_path=Path(cases_path),
        artifacts_root=Path(artifacts_root),
        tamarin=tamarin,
        allowed_origins=frozenset(allowed_origins),
    )
    server = BenchmarkApiServer((host, port), runtime)
    print(f"Sylph-TR Benchmark API listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def allowed_origins_from_environment(extra: Sequence[str] = ()) -> tuple[str, ...]:
    configured = [
        origin.strip()
        for origin in os.environ.get("SYLPH_TR_ALLOWED_ORIGINS", "").split(",")
        if origin.strip()
    ]
    return tuple(dict.fromkeys((*DEFAULT_ALLOWED_ORIGINS, *configured, *extra)))
