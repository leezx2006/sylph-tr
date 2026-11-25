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
from collections import Counter
from copy import deepcopy
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Sequence, cast
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

from sylph_tr import __version__
from sylph_tr.training.v7 import release_status as v7_release_status
from sylph_tr.training.v7 import prepare_candidate_input as prepare_v7_candidate_input
from sylph_tr.runtime.providers.local_lora_provider import runtime_status as local_lora_runtime_status
from sylph_tr.acceptance.host_contracts import HostContractStore
from sylph_tr.acceptance.host_contracts import REGISTRY_SCHEMA
from sylph_tr.runtime.api import runtime_clarification as _runtime_clarification
from sylph_tr.acceptance.strict_verdict import guarded_public_dict
from sylph_tr.acceptance.strict_verdict import evaluate_strict_verdict
from sylph_tr.acceptance.strict_verdict import strict_review_binding
from sylph_tr.acceptance.strict_verdict import verified_model_bytes
from sylph_tr.acceptance.strict_verdict import verdict as unverified_verdict
from sylph_tr.rag.benchmark_rag_isolation import resolve_benchmark_rag_policy
from sylph_tr.rag.benchmark_rag_isolation import validate_retrieval_for_task
from sylph_tr.rag.benchmark_rag_isolation import validate_retrieval_context
from sylph_tr.evaluation.generic import run_generic_check
from sylph_tr.evaluation.capability_smoke import broken_state_payload_dsl
from sylph_tr.evaluation.capability_smoke import capability_smoke_analysis
from sylph_tr.evaluation.capability_smoke import capability_smoke_dsl
from sylph_tr.evaluation.capability_smoke import capability_smoke_input
from sylph_tr.evaluation.capability_smoke import capability_smoke_intent
from sylph_tr.evaluation.capability_smoke import falsified_property_dsl
from sylph_tr.evaluation.preparation import CandidateSource
from sylph_tr.evaluation.schema import CaseValidationError
from sylph_tr.evaluation.schema import expand_case_variants
from sylph_tr.evaluation.schema import load_cases
from sylph_tr.runtime.api.security import ApiSecurityPolicy
from sylph_tr.verification.bounded_process import execution_runtime_identity
from sylph_tr.verification.proof_input_json import strict_json_loads
from sylph_tr.runtime.api.security import validate_bind_security
from sylph_tr.evaluation.release import ReleaseIdentity
from sylph_tr.runtime.workflow.task_runtime import BoundedTaskExecutor
from sylph_tr.runtime.workflow.task_runtime import TaskCancelledError
from sylph_tr.runtime.workflow.task_runtime import TaskQueueFullError
from sylph_tr.verification.model_call_evidence import build_model_call_record
from sylph_tr.verification.model_call_evidence import derive_prompt_context
from sylph_tr.verification.model_call_evidence import derive_source_text
from sylph_tr.verification.model_call_evidence import model_call_evidence_root
from sylph_tr.verification.model_call_evidence import persist_model_call_evidence
from sylph_tr.runtime.providers.codex_cli_provider import CodexCliProvider
from sylph_tr.generation.planning.semantic_action_context import public_requirement_environment
from sylph_tr.generation.search.retrieval_search import prepare_retrieval_search_context
from sylph_tr.generation.search.retrieval_search import search_with_retrieval_context
from sylph_tr.generation.search.retrieval_search import validate_retrieval_search_context
from sylph_tr.generation.search.search_budget import SearchBudget as ResourceSearchBudget
from sylph_tr.generation.search.search_budget import SearchStopped
from sylph_tr.generation.search.search_budget import STOP_STATUSES
from sylph_tr.compat.canonical_pipeline import CanonicalPipelineConfig
from sylph_tr.compat.canonical_pipeline import run_canonical_pipeline
from sylph_tr.compat.legacy_v3 import LegacyV3RetiredError
from sylph_tr.evaluation.local_repair import assess_proof_progress
from sylph_tr.evaluation.local_repair import previous_patch_feedback
from sylph_tr.runtime.workflow.semantic_action_pipeline import SemanticActionPipelineConfig
from sylph_tr.runtime.workflow.semantic_action_pipeline import build_operator_attack_slice
from sylph_tr.runtime.workflow.semantic_action_pipeline import run_semantic_action_pipeline
from sylph_tr.generation.repair.attack_causality import AttackCausalityError
from sylph_tr.requirements.protocol_document_contract import validate_document_contract
from sylph_tr.requirements.protocol_document_contract import frozen_document_model_admission
from sylph_tr.requirements.signature_source_admission import signature_source_admission
from sylph_tr.requirements.signature_source_admission import validate_task_mode
from sylph_tr.acceptance.paper_b_security_endpoint import evaluate_paper_b_security_endpoint
from sylph_tr.acceptance.paper_b_security_endpoint import load_semantic_fidelity_trust_store
from sylph_tr.acceptance.paper_b_security_endpoint import paper_b_required_actions_v2
from sylph_tr.obligations import (
    SEARCH_ABLATIONS,
    SEARCH_ABLATION_SCHEMA_VERSION,
    AttemptNotFoundError,
    CheckerAuthorizationError,
    EvidenceBindingError,
    EvidenceConflictError,
    ObligationService,
    ObligationGuidedLangGraph,
    generation_constraint_report,
)
from sylph_tr.generation import (
    ConstrainedRepairDecisionEngine,
    FAILURE_TAXONOMY,
    REPAIR_REGISTRY,
    DEFAULT_OBLIGATIONS,
    SearchBudget,
    VerifierGuidedTestTimeSearch,
    VostSearchStore,
    apply_typed_patch,
    build_repair_diagnosis,
    build_search_state,
    classify_verifier_failure,
    verifier_failure_model_context,
    allowed_repair_templates_for_failures,
    build_generation_constraint_set,
    evaluate_generation_hard_constraints,
    extract_known_protocol_symbols,
    candidate_score,
    compile_property_ast,
    compile_protocol_dsl,
    compile_protocol_sketch,
    RuleSealConfig,
    seal_compiled_protocol_rules,
    get_protocol_sketch,
    list_protocol_sketches,
    protocol_sketch_selection_contract,
    validate_llm_sketch_selection,
    verified_sketch_library,
    ProtocolSketchError,
    apply_dsl_repair,
    apply_protocol_dsl_patch,
    enumerate_dsl_repairs,
    derive_tamarin_plan,
    deterministic_codegen_contract,
    obligation_status_from_report,
    normalize_property_ast_event_aliases,
    normalize_protocol_dsl_representation,
    patch_signature,
    proof_state as build_vost_proof_state,
    protocol_ir_contract,
    protocol_dsl_contract,
    protocol_dsl_patch_contract,
    protocol_generation_schema,
    protocol_intent_contract,
    protocol_intent_from_requirement_analysis,
    protocol_ir_projection,
    requirement_analysis_contract,
    render_deterministic_theory,
    repair_json_structure,
    repair_decision_system_prompt,
    source_sha256,
    tamarin_plan_contract,
    tamarin_plan_source_report,
    typed_ast_patch_contract,
    validate_protocol_ir,
    validate_protocol_dsl,
    validate_protocol_dsl_patch,
    validate_protocol_intent,
    validate_json_schema,
    normalize_requirement_local_endpoint,
    validate_requirement_analysis,
    validate_codegen_units,
    validate_tamarin_plan,
    validate_typed_patch,
    LeanKernelClient,
    ProofBackedConstraintEngine,
    RequiredActionSpec,
    RetrievalScope,
    VerifierConditionedRag,
    run_direct_generation,
    SemanticActionError,
    apply_semantic_action_plan_patch,
    enforce_requirement_transcript_components_repair,
    reorder_local_value_producers_repair,
    apply_terminal_state_output_repair,
    split_same_transition_linear_state_repair,
    relocate_secret_events_after_confirmation_repair,
    classify_repair_escalation,
    elaborate_requirement_semantic_plan,
    semantic_action_plan_contract,
    semantic_action_plan_patch_contract,
    requirement_semantic_plan_contract,
    validate_requirement_environment,
)
from sylph_tr.rag import (
    DeterministicGraphRag,
    HybridTamarinRetriever,
    retrieval_query_from_workflow,
    rerank_with_protocol_semantic_graph,
)
from sylph_tr.verification.checker import get_tamarin_version, resolve_tamarin_binary
from sylph_tr.acceptance.workflow_projection import project_generation_pipeline
from sylph_tr.acceptance.workflow_projection import workflow_acceptance
from sylph_tr.hashing import canonical_sha256, text_sha256
# Explicit compatibility exports; data models do not import the HTTP runtime.
from sylph_tr.runtime.storage.workflow_models import DEFAULT_CODEX_REASONING_EFFORT
from sylph_tr.runtime.storage.workflow_models import GENERATION_PROMPT_VERSION
from sylph_tr.runtime.storage.workflow_models import BenchmarkJob
from sylph_tr.runtime.storage.workflow_models import CanonicalWorkflowJob
from sylph_tr.runtime.storage.workflow_models import DirectGenerationWorkflowJob
from sylph_tr.runtime.storage.workflow_models import GenerationRequest
from sylph_tr.runtime.storage.workflow_models import GenerationWorkflowJob
from sylph_tr.runtime.storage.workflow_models import OnlineWorkflowPayload
from sylph_tr.runtime.storage.workflow_models import SemanticActionWorkflowPayload
from sylph_tr.runtime.storage.workflow_models import SemanticV3WorkflowPayload
from sylph_tr.runtime.storage.workflow_models import SketchWorkflowPayload
from sylph_tr.runtime.storage.workflow_models import TypedDslWorkflowPayload
from sylph_tr.runtime.storage.workflow_models import generation_workflow_beam_width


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
DEFAULT_CODEX_APP_MODEL = "gpt-5.6-sol"
REQUIREMENT_CHECKPOINT_VERSION = "sylph-tr.requirement-checkpoint/1.0"
SEMANTIC_ACTION_CHECKPOINT_VERSION = "sylph-tr.semantic-action-checkpoint/1.0"
DIRECT_GENERATION_PROVIDERS = frozenset({"deepseek", "codex_app_cli"})
MAX_DEEPSEEK_REQUEST_BYTES = 64 * 1024
MAX_RAG_REQUEST_BYTES = 128 * 1024
MAX_DEEPSEEK_TOKENS = 32_000
MAX_ARCHIVE_FILES = 64


def _validated_requirement_checkpoint(
    raw_checkpoint: Mapping[str, Any],
    *,
    source_text: str,
    allow_environment_migration: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Re-elaborate and hash-check a model-candidate Requirement checkpoint.

    A checkpoint avoids repeating an already accepted model call after a later
    provider or verifier failure. It remains a candidate: this function does
    not turn it into an external requirement environment or fidelity evidence.
    """

    required = {
        "schema_version",
        "natural_language_sha256",
        "requirement_semantic_plan",
        "requirement_semantic_plan_sha256",
        "requirement_environment_sha256",
    }
    if set(raw_checkpoint) != required:
        raise ValueError("requirement checkpoint fields are not canonical")
    if raw_checkpoint.get("schema_version") != REQUIREMENT_CHECKPOINT_VERSION:
        raise ValueError("unsupported requirement checkpoint version")
    source_sha256 = text_sha256(source_text)
    if raw_checkpoint.get("natural_language_sha256") != source_sha256:
        raise ValueError("requirement checkpoint source hash mismatch")
    raw_plan = raw_checkpoint.get("requirement_semantic_plan")
    if not isinstance(raw_plan, Mapping):
        raise ValueError("requirement checkpoint plan is missing")
    plan = deepcopy(dict(raw_plan))
    elaboration = elaborate_requirement_semantic_plan(plan, source_text=source_text)
    if (
        raw_checkpoint.get("requirement_semantic_plan_sha256")
        != elaboration["requirement_semantic_plan_sha256"]
    ):
        raise ValueError("requirement checkpoint plan hash mismatch")
    environment_hash_matches = (
        raw_checkpoint.get("requirement_environment_sha256")
        == elaboration["requirement_environment_sha256"]
    )
    if not environment_hash_matches and not allow_environment_migration:
        raise ValueError("requirement checkpoint environment hash mismatch")
    normalized = {
        "schema_version": REQUIREMENT_CHECKPOINT_VERSION,
        "natural_language_sha256": source_sha256,
        "requirement_semantic_plan": plan,
        "requirement_semantic_plan_sha256": elaboration[
            "requirement_semantic_plan_sha256"
        ],
        "requirement_environment_sha256": elaboration[
            "requirement_environment_sha256"
        ],
    }
    return normalized, elaboration


def _validated_semantic_action_checkpoint(
    raw_checkpoint: Mapping[str, Any],
    *,
    source_text: str,
    requirement_environment: Mapping[str, Any],
    accepted_legacy_environment_sha256: str | None = None,
) -> dict[str, Any]:
    """Hash-check an untrusted action candidate for deterministic replay."""

    required = {
        "schema_version",
        "natural_language_sha256",
        "requirement_environment_sha256",
        "semantic_action_plan",
        "semantic_action_plan_sha256",
    }
    if set(raw_checkpoint) != required:
        raise ValueError("semantic action checkpoint fields are not canonical")
    if raw_checkpoint.get("schema_version") != SEMANTIC_ACTION_CHECKPOINT_VERSION:
        raise ValueError("unsupported semantic action checkpoint version")
    if raw_checkpoint.get("natural_language_sha256") != text_sha256(source_text):
        raise ValueError("semantic action checkpoint source hash mismatch")
    current_environment_sha256 = canonical_sha256(requirement_environment)
    observed_environment_sha256 = raw_checkpoint.get(
        "requirement_environment_sha256"
    )
    if (
        observed_environment_sha256 != current_environment_sha256
        and (
            accepted_legacy_environment_sha256 is None
            or observed_environment_sha256
            != accepted_legacy_environment_sha256
        )
    ):
        raise ValueError("semantic action checkpoint environment hash mismatch")
    raw_plan = raw_checkpoint.get("semantic_action_plan")
    if not isinstance(raw_plan, Mapping):
        raise ValueError("semantic action checkpoint plan is missing")
    plan = deepcopy(dict(raw_plan))
    if raw_checkpoint.get("semantic_action_plan_sha256") != canonical_sha256(plan):
        raise ValueError("semantic action checkpoint plan hash mismatch")
    if plan.get("protocol_id") != requirement_environment.get("protocol_id"):
        raise ValueError("semantic action checkpoint protocol mismatch")
    return {
        "schema_version": SEMANTIC_ACTION_CHECKPOINT_VERSION,
        "natural_language_sha256": text_sha256(source_text),
        "requirement_environment_sha256": current_environment_sha256,
        "semantic_action_plan": plan,
        "semantic_action_plan_sha256": canonical_sha256(plan),
    }


def _make_requirement_checkpoint(
    plan: Mapping[str, Any],
    elaboration: Mapping[str, Any],
    *,
    source_text: str,
) -> dict[str, Any]:
    return {
        "schema_version": REQUIREMENT_CHECKPOINT_VERSION,
        "natural_language_sha256": text_sha256(source_text),
        "requirement_semantic_plan": deepcopy(dict(plan)),
        "requirement_semantic_plan_sha256": elaboration[
            "requirement_semantic_plan_sha256"
        ],
        "requirement_environment_sha256": elaboration[
            "requirement_environment_sha256"
        ],
    }


def _make_semantic_action_checkpoint(
    plan: Mapping[str, Any],
    requirement_environment: Mapping[str, Any],
    *,
    source_text: str,
) -> dict[str, Any]:
    return {
        "schema_version": SEMANTIC_ACTION_CHECKPOINT_VERSION,
        "natural_language_sha256": text_sha256(source_text),
        "requirement_environment_sha256": canonical_sha256(
            requirement_environment
        ),
        "semantic_action_plan": deepcopy(dict(plan)),
        "semantic_action_plan_sha256": canonical_sha256(plan),
    }
DERIVATION_CHECK_TIMEOUT_SECONDS = 30
WEB_TAMARIN_EXTRA_ARGS = (
    f"--derivcheck-timeout={DERIVATION_CHECK_TIMEOUT_SECONDS}",
)
VERIFIER_CACHE_SCHEMA_VERSION = "3"
TYPED_PATCH_SCHEMA_VERSION = "2.0"
GENERATION_METRICS_SCHEMA_VERSION = "2.0"
from sylph_tr.source_layout import PACKAGE_ROOT, migration_source_files, source_path

_WORKFLOW_MODELS_SOURCE_FILE = source_path("sylph_tr.benchmark.workflow_models")
_SEMANTIC_EXECUTION_STAGE_FILES = tuple(
    source_path(f"sylph_tr.benchmark.semantic_execution_{part}")
    for part in ("requirements", "actions", "evaluation", "deterministic", "completion", "ports",
                 "cross_repair", "global_repair", "local_repair", "operator_search")
)
_BACKEND_RUNTIME_SOURCE_FILES = migration_source_files() + _SEMANTIC_EXECUTION_STAGE_FILES + (
    PACKAGE_ROOT / 'runtime' / 'providers' / 'cancellable_process.py',
    PACKAGE_ROOT / 'runtime' / 'providers' / 'http_transport_worker.py',
    PACKAGE_ROOT / 'requirements' / 'structured_requirement_review.py',
    PACKAGE_ROOT / 'requirements' / 'review_partial_checks.py',
    PACKAGE_ROOT / 'requirements' / 'source_semantics.py',
    PACKAGE_ROOT / 'requirements' / 'source_behavior.py',
    PACKAGE_ROOT / 'requirements' / 'atomic_behavior.py',
    PACKAGE_ROOT / 'requirements' / 'value_initialization.py',
    PACKAGE_ROOT / 'compiler' / 'symbols.py',
    PACKAGE_ROOT / 'generation' / 'planning' / 'source_atomic_plan.py',
    PACKAGE_ROOT / 'requirements' / 'source_secrecy.py',
    PACKAGE_ROOT / 'requirements' / 'review_schema_projection.py',
    PACKAGE_ROOT / 'requirements' / 'review_source_evidence.py',
    PACKAGE_ROOT / 'requirements' / 'review_semantic_audit.py',
    PACKAGE_ROOT / 'requirements' / 'review_diagnostics.py',
    PACKAGE_ROOT / 'requirements' / 'review_source_gaps.py',
    PACKAGE_ROOT / 'runtime' / 'providers' / 'failure_diagnostics.py',
    PACKAGE_ROOT / 'requirements' / 'threat_model.py',
    PACKAGE_ROOT / 'requirements' / 'threat_text_analysis.py',
    PACKAGE_ROOT / 'requirements' / 'requirement_review_correction.py',
    PACKAGE_ROOT / 'requirements' / 'requirement_relation_analysis.py',
    PACKAGE_ROOT / 'requirements' / 'review_dependencies.py',
    PACKAGE_ROOT / 'requirements' / 'review_choice_policy.py',
    PACKAGE_ROOT / 'requirements' / 'review_question_scope.py',
    PACKAGE_ROOT / 'requirements' / 'review_support_boundaries.py',
    PACKAGE_ROOT / 'compiler' / 'semantic_analysis.py',
    PACKAGE_ROOT / 'compiler' / 'semantic_evidence.py',
) + tuple(
    source_path(f"sylph_tr.benchmark.runtime_{part}")
    for part in (
        "recovery", "readiness", "requests", "prompts", "provider",
        "generation_strategies", "typed_generation", "retrieval",
        "workflow_store", "proof_control", "direct", "semantic_admission",
        "semantic_execution", "sketch", "workflow_lifecycle", "checks", "clarification", "repair_policy",
    )
)
_BACKEND_RUNTIME_SOURCE_FILES += tuple(PACKAGE_ROOT / relative for relative in (
    'compiler/semantic_action_compilation.py', 'domain/candidate_evidence.py',
    'domain/failure_taxonomy.py', 'execution/control.py', 'execution/process_owner.py',
    'execution/resident_worker.py', 'verification/candidate_projection.py',
    'verification/evidence_inventory.py', 'acceptance/semantic_fidelity.py',
    'verification/v6_evidence_inventory.py', 'verification/proof_input_json.py',
    'verification/surface_normalization.py',
    'verification/surface_trivia.py',
    'generation/planning/compiled_candidate.py', 'generation/repair/evidence_impact.py',
    'training/local_lora_worker.py', 'runtime/providers/local_lora_provider.py',
    'requirements/review_auto_repair.py', 'runtime/api/runtime_requirement_repair.py',
))
_SEMANTIC_ACTION_SOURCE_FILES = tuple(
    source_path("sylph_tr.generation." + filename.removesuffix(".py"))
    for filename in (
        "semantic_action_plan.py",
        "semantic_action_types.py",
        "semantic_action_environment.py",
        "semantic_action_schema.py",
        "semantic_action_scheduling.py",
        "semantic_action_elaboration.py",
        "semantic_action_repairs.py",
        "requirement_clarification.py",
        "requirement_outline.py",
        "repair_policy.py",
    )
)
_VERIFICATION_SEMANTICS_FILES = (
    PACKAGE_ROOT / 'verification' / 'canonical_source_obligations.py',
    Path(run_generic_check.__code__.co_filename).resolve(),
    Path(resolve_tamarin_binary.__code__.co_filename).resolve(),
    Path(__file__).resolve(),
    _WORKFLOW_MODELS_SOURCE_FILE,
    *_BACKEND_RUNTIME_SOURCE_FILES,
    *_SEMANTIC_ACTION_SOURCE_FILES,
)


def generation_workflow_retrieval_mode(
    *, requested_mode: str, search_ablation: str
) -> str:
    """Apply graph ablation without widening an explicit retrieval boundary."""

    if search_ablation == "full_search_no_graphrag" and requested_mode == "hybrid":
        return "hybrid_no_graph"
    return requested_mode


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_text(value: str) -> str:
    return text_sha256(value)


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


_LOADED_SERVER_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
_LOADED_AT = datetime.now(timezone.utc).isoformat()
_LOADED_SOURCE_FILES = {
    str(path.relative_to(PACKAGE_ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
    for path in PACKAGE_ROOT.rglob("*.py")
}
_LOADED_SOURCE_FINGERPRINT = hashlib.sha256(json.dumps(_LOADED_SOURCE_FILES, sort_keys=True).encode()).hexdigest()


def _server_source_identity(repository_root: Path) -> dict[str, Any]:
    """Bind the running API implementation to the selected repository tree."""

    root = repository_root.resolve()
    loaded = Path(__file__).resolve()
    expected = (root / "src" / "sylph_tr" / "runtime" / "api" / "server.py").resolve()
    if not expected.is_file():
        raise RuntimeError(
            f"repository source is missing: {expected}"
        )
    loaded_sha256 = _LOADED_SERVER_SHA256
    repository_sha256 = _sha256_file(expected)
    source_root = root / "src" / "sylph_tr"
    current_files = {str(path.relative_to(source_root)): _sha256_file(path) for path in source_root.rglob("*.py")}
    repository_fingerprint = hashlib.sha256(json.dumps(current_files, sort_keys=True).encode()).hexdigest()
    return {
        "loaded_module_path": str(loaded),
        "repository_source_path": str(expected),
        "loaded_module_sha256": loaded_sha256,
        "repository_source_sha256": repository_sha256,
        "matches_repository": loaded == expected and loaded_sha256 == repository_sha256 and current_files == _LOADED_SOURCE_FILES,
        "loaded_at": _LOADED_AT,
        "loaded_source_fingerprint": _LOADED_SOURCE_FINGERPRINT,
        "repository_source_fingerprint": repository_fingerprint,
        "changed_source_files": sorted(name for name in set(current_files) | set(_LOADED_SOURCE_FILES)
                                       if current_files.get(name) != _LOADED_SOURCE_FILES.get(name)),
    }


def _assert_server_source_matches_repository(repository_root: Path) -> dict[str, Any]:
    identity = _server_source_identity(repository_root)
    if identity["matches_repository"] is not True:
        raise RuntimeError(
            "loaded sylph_tr benchmark server does not match --repository-root; "
            "launch with the selected repository's src directory on PYTHONPATH"
        )
    return identity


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
    from sylph_tr.rag.deployment import load_release
    deployment = load_release(repository_root)
    data_root = deployment["paths"].get("data_root", repository_root) if deployment else repository_root
    active = data_root / "knowledge_base" / "active"
    if deployment is not None:
        vector = deployment["paths"]["vector_store"]
    elif os.environ.get("SYLPH_TR_VECTOR_STORE_ROOT"):
        vector = (repository_root / os.environ["SYLPH_TR_VECTOR_STORE_ROOT"]).resolve()
    semantic = data_root / "knowledge_base" / "hybrid_retrieval"
    governance = data_root / "knowledge_base" / "governance"
    vector_manifest = json.loads((vector / "manifest.json").read_text(encoding="utf-8"))
    active_manifest = (json.loads((active / "manifest.json").read_text(encoding="utf-8")) if (active / "manifest.json").is_file() else
                       {"counts": {"source_files": vector_manifest["document_types"]["model"], "chunks": vector_manifest["document_types"]["chunk"]}})
    if (semantic / "manifest.json").is_file():
        semantic_manifest = json.loads((semantic / "manifest.json").read_text(encoding="utf-8"))
    else:
        import sqlite3
        with sqlite3.connect(semantic / "semantic_vectors.sqlite3") as connection:
            semantic_manifest = json.loads(connection.execute("SELECT value_json FROM metadata WHERE key='manifest'").fetchone()[0])
    governance_manifest = json.loads((governance / "manifest.json").read_text(encoding="utf-8"))
    graph_manifest = json.loads(
        (governance / "cross_protocol_graph_manifest.json").read_text(encoding="utf-8")
    )
    model_level_manifest = json.loads(
        (governance / "model_level_manifest.json").read_text(encoding="utf-8")
    )
    template_count = int(vector_manifest["document_types"]["property_template"])
    fingerprint = _canonical_hash(
        {
            "active": active_manifest,
            "vector": vector_manifest,
            "semantic": semantic_manifest,
            "governance": governance_manifest,
            "cross_protocol_graph": graph_manifest,
            "model_level": model_level_manifest,
        }
    )
    counts = active_manifest["counts"]
    return {
        "retriever": "hybrid-tamarin-rag-v3-model-first",
        "property_template_count": template_count,
        "model_count": int(counts["source_files"]),
        "chunk_count": int(counts["chunks"]),
        "corpus_hash": fingerprint,
        "semantic_encoder": semantic_manifest["encoder"],
        "neural_model": vector_manifest["embedding_model"],
        "neural_documents": int(vector_manifest["document_count"]),
        "neural_vectors": int(vector_manifest.get("vector_count", vector_manifest["document_count"])),
        "governance_corpus_hash": governance_manifest["corpus_hash"],
        "knowledge_graph_hash": graph_manifest["graph_hash"],
        "model_level_index_sha256": model_level_manifest["index_sha256"],
        "model_level_models": int(model_level_manifest["model_count"]),
        "benchmark_generation_leakage_count": governance_manifest[
            "benchmark_generation_leakage_count"
        ],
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
    return canonical_sha256(value)


def _generation_runtime_code_sha256() -> str:
    files = {
        Path(__file__).resolve(),
        _WORKFLOW_MODELS_SOURCE_FILE,
        *_BACKEND_RUNTIME_SOURCE_FILES,
        *_SEMANTIC_ACTION_SOURCE_FILES,
        Path(ObligationGuidedLangGraph.__init__.__code__.co_filename).resolve(),
        Path(VostSearchStore.upsert_node.__code__.co_filename).resolve(),
        Path(validate_protocol_dsl_patch.__code__.co_filename).resolve(),
    }
    return _canonical_hash(
        [
            {"name": path.name, "sha256": _sha256_file(path)}
            for path in sorted(files, key=lambda item: str(item))
        ]
    )


def _tamarin_feedback_from_report(
    report: Mapping[str, Any],
    *,
    static_report: Mapping[str, Any] | None = None,
    obligation_status: Mapping[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Convert checker output into stable feedback without exposing raw prose."""

    classification = classify_verifier_failure(
        report,
        static_report=static_report,
        obligation_status=obligation_status,
    )
    context = verifier_failure_model_context(classification)
    feedback: list[dict[str, Any]] = []
    for failure in context["failures"]:
        failure_type = str(failure["failure_type"])
        obligations = [
            str(item) for item in failure.get("related_obligations", [])
            if isinstance(item, str)
        ] or ["Tamarin_check"]
        for obligation_id in obligations:
            feedback.append({
                "obligation_id": obligation_id,
                "verdict": "failed",
                "code": failure_type,
                "failure_type": failure_type,
                "facts": {
                    "failure_type": failure_type,
                    "return_code": context["diagnostics"].get("return_code"),
                    "failed_stages": context["diagnostics"].get("failed_stages", []),
                    "source_locations": failure.get("locations", []),
                    "repair_templates": failure.get("repair_templates", []),
                    "rerun_gates": failure.get("rerun_gates", []),
                    "terminal_policy": failure.get("terminal_policy"),
                    "verification_report_sha256": context["diagnostics"].get(
                        "verification_report_sha256"
                    ),
                },
                "evidence_refs": list(failure.get("evidence_refs", [])),
            })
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


def _atomic_write_json(path: Path, payload: Mapping[str, Any]) -> None:
    """Atomically replace a JSON snapshot in its destination directory."""

    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(payload, ensure_ascii=False, indent=2)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    try:
        with temporary.open("w", encoding="utf-8", newline="\n") as handle:
            handle.write(encoded)
            handle.flush()
            os.fsync(handle.fileno())
        for attempt in range(5):
            try:
                os.replace(temporary, path)
                break
            except PermissionError:
                if attempt == 4:
                    raise
                time.sleep(0.01 * (attempt + 1))
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass


def _terminate_process_tree(process: subprocess.Popen[str]) -> None:
    """Terminate an owned child process and its descendants."""

    if process.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/PID", str(process.pid), "/T", "/F"],
            capture_output=True,
            check=False,
        )
    else:
        try:
            import signal

            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    try:
        process.kill()
    except OSError:
        pass


def _run_cancellable_process(
    command: Sequence[str],
    *,
    cwd: Path,
    cancel_event: threading.Event,
) -> subprocess.CompletedProcess[str]:
    if cancel_event.is_set():
        raise TaskCancelledError("task cancellation requested before process start")
    popen_kwargs: dict[str, Any] = {}
    if os.name == "nt":
        popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        popen_kwargs["start_new_session"] = True
    process = subprocess.Popen(
        list(command),
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        **popen_kwargs,
    )
    while True:
        try:
            stdout, stderr = process.communicate(timeout=0.25)
            return subprocess.CompletedProcess(
                list(command), process.returncode, stdout, stderr
            )
        except subprocess.TimeoutExpired:
            if cancel_event.is_set():
                _terminate_process_tree(process)
                process.communicate()
                raise TaskCancelledError(
                    "task cancellation requested; child process tree terminated"
                )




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


RAG_RUNTIME_ERRORS = (OSError, RuntimeError, ValueError, KeyError, ImportError, sqlite3.Error)


from sylph_tr.runtime.storage import runtime_recovery as _runtime_recovery


def _runtime_recovery_dependencies() -> _runtime_recovery.Dependencies:
    return _runtime_recovery.Dependencies(
        BenchmarkJob=BenchmarkJob,
        CanonicalWorkflowJob=CanonicalWorkflowJob,
        DEFAULT_CODEX_APP_MODEL=DEFAULT_CODEX_APP_MODEL,
        DEFAULT_CODEX_REASONING_EFFORT=DEFAULT_CODEX_REASONING_EFFORT,
        GENERATION_PROMPT_VERSION=GENERATION_PROMPT_VERSION,
        GenerationRequest=GenerationRequest,
        GenerationWorkflowJob=GenerationWorkflowJob,
        LegacyV3RetiredError=LegacyV3RetiredError,
        OnlineWorkflowPayload=OnlineWorkflowPayload,
        SemanticActionWorkflowPayload=SemanticActionWorkflowPayload,
        SemanticV3WorkflowPayload=SemanticV3WorkflowPayload,
        SketchWorkflowPayload=SketchWorkflowPayload,
        _atomic_write_json=_atomic_write_json,
        _utc_now=_utc_now,
        _validated_requirement_checkpoint=_validated_requirement_checkpoint,
        _validated_semantic_action_checkpoint=_validated_semantic_action_checkpoint,
        canonical_sha256=canonical_sha256,
        get_protocol_sketch=get_protocol_sketch,
        validate_document_contract=validate_document_contract,
        validate_requirement_environment=validate_requirement_environment,
        validate_task_mode=validate_task_mode,
        workflow_acceptance=workflow_acceptance,
    )


from sylph_tr.runtime.api import runtime_readiness as _runtime_readiness


def _runtime_readiness_dependencies() -> _runtime_readiness.Dependencies:
    return _runtime_readiness.Dependencies(
        CanonicalWorkflowJob=CanonicalWorkflowJob,
        CaseValidationError=CaseValidationError,
        DERIVATION_CHECK_TIMEOUT_SECONDS=DERIVATION_CHECK_TIMEOUT_SECONDS,
        DeterministicGraphRag=DeterministicGraphRag,
        FAILURE_TAXONOMY=FAILURE_TAXONOMY,
        GENERATION_METRICS_SCHEMA_VERSION=GENERATION_METRICS_SCHEMA_VERSION,
        GENERATION_PROMPT_VERSION=GENERATION_PROMPT_VERSION,
        LegacyV3RetiredError=LegacyV3RetiredError,
        MAX_CANDIDATE_BYTES=MAX_CANDIDATE_BYTES,
        ObligationGuidedLangGraph=ObligationGuidedLangGraph,
        RAG_RUNTIME_ERRORS=RAG_RUNTIME_ERRORS,
        REPAIR_REGISTRY=REPAIR_REGISTRY,
        SEARCH_ABLATIONS=SEARCH_ABLATIONS,
        SEARCH_ABLATION_SCHEMA_VERSION=SEARCH_ABLATION_SCHEMA_VERSION,
        __version__=__version__,
        _assert_server_source_matches_repository=_assert_server_source_matches_repository,
        _atomic_write_json=_atomic_write_json,
        _canonical_hash=_canonical_hash,
        _generation_runtime_code_sha256=_generation_runtime_code_sha256,
        _persisted_rag_stats=_persisted_rag_stats,
        _rag_blocker=_rag_blocker,
        _sha256_file=_sha256_file,
        _utc_now=_utc_now,
        broken_state_payload_dsl=broken_state_payload_dsl,
        capability_smoke_analysis=capability_smoke_analysis,
        capability_smoke_dsl=capability_smoke_dsl,
        capability_smoke_input=capability_smoke_input,
        capability_smoke_intent=capability_smoke_intent,
        compile_protocol_dsl=compile_protocol_dsl,
        expand_case_variants=expand_case_variants,
        execution_runtime_identity=execution_runtime_identity,
        falsified_property_dsl=falsified_property_dsl,
        get_tamarin_version=get_tamarin_version,
        load_cases=load_cases,
        protocol_ir_projection=protocol_ir_projection,
        rerank_with_protocol_semantic_graph=rerank_with_protocol_semantic_graph,
        resolve_tamarin_binary=resolve_tamarin_binary,
        text_sha256=text_sha256,
        validate_protocol_dsl=validate_protocol_dsl,
        validate_protocol_intent=validate_protocol_intent,
        validate_requirement_analysis=validate_requirement_analysis,
        workflow_acceptance=workflow_acceptance,
    )


from sylph_tr.runtime.api import runtime_requests as _runtime_requests


def _runtime_requests_dependencies() -> _runtime_requests.Dependencies:
    return _runtime_requests.Dependencies(
        AgentAuthorizationError=AgentAuthorizationError,
        GenerationRequest=GenerationRequest,
        GenerationRequestNotFoundError=GenerationRequestNotFoundError,
        MAX_CANDIDATE_BYTES=MAX_CANDIDATE_BYTES,
        MAX_NATURAL_LANGUAGE_CHARS=MAX_NATURAL_LANGUAGE_CHARS,
        _atomic_write_json=_atomic_write_json,
        _canonical_hash=_canonical_hash,
        _sha256_text=_sha256_text,
        _utc_now=_utc_now,
        protocol_ir_contract=protocol_ir_contract,
    )


from sylph_tr.runtime.workflow import runtime_prompts as _runtime_prompts


def _runtime_prompts_dependencies() -> _runtime_prompts.Dependencies:
    return _runtime_prompts.Dependencies(
        DeepSeekIntegrationError=DeepSeekIntegrationError,
        _sha256_text=_sha256_text,
        compile_property_ast=compile_property_ast,
        deterministic_codegen_contract=deterministic_codegen_contract,
        normalize_property_ast_event_aliases=normalize_property_ast_event_aliases,
        normalize_requirement_local_endpoint=normalize_requirement_local_endpoint,
        protocol_ir_contract=protocol_ir_contract,
        render_deterministic_theory=render_deterministic_theory,
        requirement_analysis_contract=requirement_analysis_contract,
        source_sha256=source_sha256,
        tamarin_plan_contract=tamarin_plan_contract,
        typed_ast_patch_contract=typed_ast_patch_contract,
        validate_codegen_units=validate_codegen_units,
        validate_protocol_ir=validate_protocol_ir,
        validate_requirement_analysis=validate_requirement_analysis,
        validate_tamarin_plan=validate_tamarin_plan,
    )


from sylph_tr.runtime.providers import runtime_provider as _runtime_provider


def _runtime_provider_dependencies() -> _runtime_provider.Dependencies:
    return _runtime_provider.Dependencies(
        CodexCliProvider=CodexCliProvider,
        DeepSeekIntegrationError=DeepSeekIntegrationError,
        GenerationRequestNotFoundError=GenerationRequestNotFoundError,
        MAX_DEEPSEEK_TOKENS=MAX_DEEPSEEK_TOKENS,
        Request=Request,
        _canonical_hash=_canonical_hash,
        _utc_now=_utc_now,
        build_model_call_record=build_model_call_record,
        derive_prompt_context=derive_prompt_context,
        derive_source_text=derive_source_text,
        persist_model_call_evidence=persist_model_call_evidence,
        urlopen=urlopen,
    )


from sylph_tr.runtime.workflow import runtime_generation_strategies as _runtime_generation_strategies


def _runtime_generation_strategies_dependencies() -> _runtime_generation_strategies.Dependencies:
    return _runtime_generation_strategies.Dependencies(
        ConstrainedRepairDecisionEngine=ConstrainedRepairDecisionEngine,
        DEFAULT_OBLIGATIONS=DEFAULT_OBLIGATIONS,
        DeepSeekIntegrationError=DeepSeekIntegrationError,
        VerifierGuidedTestTimeSearch=VerifierGuidedTestTimeSearch,
        WEB_TAMARIN_EXTRA_ARGS=WEB_TAMARIN_EXTRA_ARGS,
        _canonical_hash=_canonical_hash,
        _sha256_text=_sha256_text,
        _static_feedback=_static_feedback,
        _tamarin_feedback_from_report=_tamarin_feedback_from_report,
        apply_typed_patch=apply_typed_patch,
        build_repair_diagnosis=build_repair_diagnosis,
        build_search_state=build_search_state,
        build_vost_proof_state=build_vost_proof_state,
        candidate_score=candidate_score,
        classify_verifier_failure=classify_verifier_failure,
        derive_tamarin_plan=derive_tamarin_plan,
        generation_constraint_report=generation_constraint_report,
        obligation_status_from_report=obligation_status_from_report,
        patch_signature=patch_signature,
        repair_decision_system_prompt=repair_decision_system_prompt,
        source_sha256=source_sha256,
        tamarin_plan_source_report=tamarin_plan_source_report,
        validate_codegen_units=validate_codegen_units,
        validate_tamarin_plan=validate_tamarin_plan,
        validate_typed_patch=validate_typed_patch,
        verifier_cache_fingerprint=verifier_cache_fingerprint,
        verifier_failure_model_context=verifier_failure_model_context,
    )


from sylph_tr.compat import runtime_typed_generation as _runtime_typed_generation


def _runtime_typed_generation_dependencies() -> _runtime_typed_generation.Dependencies:
    return _runtime_typed_generation.Dependencies(
        DEFAULT_OBLIGATIONS=DEFAULT_OBLIGATIONS,
        DeepSeekIntegrationError=DeepSeekIntegrationError,
        DeterministicGraphRag=DeterministicGraphRag,
        RuleSealConfig=RuleSealConfig,
        _canonical_hash=_canonical_hash,
        _sha256_text=_sha256_text,
        allowed_repair_templates_for_failures=allowed_repair_templates_for_failures,
        apply_dsl_repair=apply_dsl_repair,
        apply_protocol_dsl_patch=apply_protocol_dsl_patch,
        build_generation_constraint_set=build_generation_constraint_set,
        compile_protocol_dsl=compile_protocol_dsl,
        enumerate_dsl_repairs=enumerate_dsl_repairs,
        evaluate_generation_hard_constraints=evaluate_generation_hard_constraints,
        extract_known_protocol_symbols=extract_known_protocol_symbols,
        model_call_evidence_root=model_call_evidence_root,
        normalize_protocol_dsl_representation=normalize_protocol_dsl_representation,
        protocol_dsl_contract=protocol_dsl_contract,
        protocol_dsl_patch_contract=protocol_dsl_patch_contract,
        protocol_generation_schema=protocol_generation_schema,
        protocol_intent_contract=protocol_intent_contract,
        protocol_intent_from_requirement_analysis=protocol_intent_from_requirement_analysis,
        protocol_ir_projection=protocol_ir_projection,
        repair_json_structure=repair_json_structure,
        resolve_tamarin_binary=resolve_tamarin_binary,
        seal_compiled_protocol_rules=seal_compiled_protocol_rules,
        validate_json_schema=validate_json_schema,
        validate_protocol_dsl=validate_protocol_dsl,
        validate_protocol_dsl_patch=validate_protocol_dsl_patch,
        validate_protocol_intent=validate_protocol_intent,
    )


from sylph_tr.runtime.workflow import runtime_retrieval as _runtime_retrieval


def _runtime_retrieval_dependencies() -> _runtime_retrieval.Dependencies:
    return _runtime_retrieval.Dependencies(
        RAG_RUNTIME_ERRORS=RAG_RUNTIME_ERRORS,
        RagNotReadyError=RagNotReadyError,
        ResourceSearchBudget=ResourceSearchBudget,
        STOP_STATUSES=STOP_STATUSES,
        SearchStopped=SearchStopped,
        _atomic_write_json=_atomic_write_json,
        _bounded_int=_bounded_int,
        _canonical_hash=_canonical_hash,
        _rag_blocker=_rag_blocker,
        _sha256_text=_sha256_text,
        canonical_sha256=canonical_sha256,
        prepare_retrieval_search_context=prepare_retrieval_search_context,
        rerank_with_protocol_semantic_graph=rerank_with_protocol_semantic_graph,
        resolve_benchmark_rag_policy=resolve_benchmark_rag_policy,
        retrieval_query_from_workflow=retrieval_query_from_workflow,
        search_with_retrieval_context=search_with_retrieval_context,
        text_sha256=text_sha256,
        validate_retrieval_context=validate_retrieval_context,
        validate_retrieval_for_task=validate_retrieval_for_task,
        validate_retrieval_search_context=validate_retrieval_search_context,
    )


from sylph_tr.runtime.storage import runtime_workflow_store as _runtime_workflow_store


def _runtime_workflow_store_dependencies() -> _runtime_workflow_store.Dependencies:
    return _runtime_workflow_store.Dependencies(
        CanonicalWorkflowJob=CanonicalWorkflowJob,
        OnlineWorkflowPayload=OnlineWorkflowPayload,
        SemanticActionWorkflowPayload=SemanticActionWorkflowPayload,
        SemanticV3WorkflowPayload=SemanticV3WorkflowPayload,
        SketchWorkflowPayload=SketchWorkflowPayload,
        TypedDslWorkflowPayload=TypedDslWorkflowPayload,
        _atomic_write_json=_atomic_write_json,
        _utc_now=_utc_now,
        canonical_sha256=canonical_sha256,
        model_call_evidence_root=model_call_evidence_root,
    )


from sylph_tr.runtime.workflow import runtime_proof_control as _runtime_proof_control


def _runtime_proof_control_dependencies() -> _runtime_proof_control.Dependencies:
    return _runtime_proof_control.Dependencies(
        CandidateSource=CandidateSource,
        LegacyV3RetiredError=LegacyV3RetiredError,
        SemanticActionPipelineConfig=SemanticActionPipelineConfig,
        SemanticActionWorkflowPayload=SemanticActionWorkflowPayload,
        TaskQueueFullError=TaskQueueFullError,
        WEB_TAMARIN_EXTRA_ARGS=WEB_TAMARIN_EXTRA_ARGS,
        _atomic_write_json=_atomic_write_json,
        _canonical_hash=_canonical_hash,
        _server_source_identity=_server_source_identity,
        _utc_now=_utc_now,
        canonical_sha256=canonical_sha256,
        evaluate_strict_verdict=evaluate_strict_verdict,
        get_tamarin_version=get_tamarin_version,
        resolve_tamarin_binary=resolve_tamarin_binary,
        run_generic_check=run_generic_check,
        run_semantic_action_pipeline=run_semantic_action_pipeline,
        strict_review_binding=strict_review_binding,
        text_sha256=text_sha256,
        unverified_verdict=unverified_verdict,
        verified_model_bytes=verified_model_bytes,
    )


from sylph_tr.compat import runtime_direct as _runtime_direct


def _runtime_direct_dependencies() -> _runtime_direct.Dependencies:
    return _runtime_direct.Dependencies(
        CanonicalPipelineConfig=CanonicalPipelineConfig,
        CanonicalWorkflowJob=CanonicalWorkflowJob,
        CodexCliProvider=CodexCliProvider,
        DIRECT_GENERATION_PROVIDERS=DIRECT_GENERATION_PROVIDERS,
        DeepSeekIntegrationError=DeepSeekIntegrationError,
        LeanKernelClient=LeanKernelClient,
        OnlineWorkflowPayload=OnlineWorkflowPayload,
        ProofBackedConstraintEngine=ProofBackedConstraintEngine,
        RequiredActionSpec=RequiredActionSpec,
        RetrievalScope=RetrievalScope,
        TaskCancelledError=TaskCancelledError,
        TaskQueueFullError=TaskQueueFullError,
        VerifierConditionedRag=VerifierConditionedRag,
        _bounded_int=_bounded_int,
        _utc_now=_utc_now,
        canonical_sha256=canonical_sha256,
        evaluate_paper_b_security_endpoint=evaluate_paper_b_security_endpoint,
        paper_b_required_actions_v2=paper_b_required_actions_v2,
        resolve_tamarin_binary=resolve_tamarin_binary,
        run_canonical_pipeline=run_canonical_pipeline,
    )


from sylph_tr.runtime.workflow import runtime_semantic_admission as _runtime_semantic_admission


def _runtime_semantic_admission_dependencies() -> _runtime_semantic_admission.Dependencies:
    return _runtime_semantic_admission.Dependencies(
        CanonicalWorkflowJob=CanonicalWorkflowJob,
        DIRECT_GENERATION_PROVIDERS=DIRECT_GENERATION_PROVIDERS,
        DeepSeekIntegrationError=DeepSeekIntegrationError,
        MAX_NATURAL_LANGUAGE_CHARS=MAX_NATURAL_LANGUAGE_CHARS,
        ResourceSearchBudget=ResourceSearchBudget,
        SearchStopped=SearchStopped,
        SemanticActionWorkflowPayload=SemanticActionWorkflowPayload,
        TaskQueueFullError=TaskQueueFullError,
        _bounded_int=_bounded_int,
        _utc_now=_utc_now,
        _validated_requirement_checkpoint=_validated_requirement_checkpoint,
        _validated_semantic_action_checkpoint=_validated_semantic_action_checkpoint,
        frozen_document_model_admission=frozen_document_model_admission,
        resolve_benchmark_rag_policy=resolve_benchmark_rag_policy,
        signature_source_admission=signature_source_admission,
        text_sha256=text_sha256,
        validate_document_contract=validate_document_contract,
        validate_requirement_environment=validate_requirement_environment,
        validate_task_mode=validate_task_mode,
    )


from sylph_tr.runtime.workflow import runtime_semantic_execution as _runtime_semantic_execution


def _runtime_semantic_execution_dependencies() -> _runtime_semantic_execution.Dependencies:
    return _runtime_semantic_execution.Dependencies(
        AttackCausalityError=AttackCausalityError,
        LegacyV3RetiredError=LegacyV3RetiredError,
        SearchStopped=SearchStopped,
        SemanticActionError=SemanticActionError,
        SemanticActionPipelineConfig=SemanticActionPipelineConfig,
        TaskCancelledError=TaskCancelledError,
        _make_requirement_checkpoint=_make_requirement_checkpoint,
        _make_semantic_action_checkpoint=_make_semantic_action_checkpoint,
        _validated_requirement_checkpoint=_validated_requirement_checkpoint,
        _validated_semantic_action_checkpoint=_validated_semantic_action_checkpoint,
        _generation_runtime_code_sha256=_generation_runtime_code_sha256,
        _verification_semantics_sha256=_verification_semantics_sha256,
        apply_semantic_action_plan_patch=apply_semantic_action_plan_patch,
        apply_terminal_state_output_repair=apply_terminal_state_output_repair,
        assess_proof_progress=assess_proof_progress,
        build_operator_attack_slice=build_operator_attack_slice,
        canonical_sha256=canonical_sha256,
        classify_repair_escalation=classify_repair_escalation,
        elaborate_requirement_semantic_plan=elaborate_requirement_semantic_plan,
        enforce_requirement_transcript_components_repair=enforce_requirement_transcript_components_repair,
        frozen_document_model_admission=frozen_document_model_admission,
        previous_patch_feedback=previous_patch_feedback,
        public_requirement_environment=public_requirement_environment,
        relocate_secret_events_after_confirmation_repair=relocate_secret_events_after_confirmation_repair,
        reorder_local_value_producers_repair=reorder_local_value_producers_repair,
        requirement_semantic_plan_contract=requirement_semantic_plan_contract,
        resolve_tamarin_binary=resolve_tamarin_binary,
        semantic_action_plan_contract=semantic_action_plan_contract,
        semantic_action_plan_patch_contract=semantic_action_plan_patch_contract,
        signature_source_admission=signature_source_admission,
        split_same_transition_linear_state_repair=split_same_transition_linear_state_repair,
        validate_requirement_environment=validate_requirement_environment,
    )


from sylph_tr.compat import runtime_sketch as _runtime_sketch


def _runtime_sketch_dependencies() -> _runtime_sketch.Dependencies:
    return _runtime_sketch.Dependencies(
        CanonicalWorkflowJob=CanonicalWorkflowJob,
        RuleSealConfig=RuleSealConfig,
        SketchWorkflowPayload=SketchWorkflowPayload,
        TaskCancelledError=TaskCancelledError,
        TaskQueueFullError=TaskQueueFullError,
        _atomic_write_json=_atomic_write_json,
        _bounded_int=_bounded_int,
        _utc_now=_utc_now,
        compile_protocol_sketch=compile_protocol_sketch,
        get_protocol_sketch=get_protocol_sketch,
        resolve_tamarin_binary=resolve_tamarin_binary,
        seal_compiled_protocol_rules=seal_compiled_protocol_rules,
        validate_llm_sketch_selection=validate_llm_sketch_selection,
    )


from sylph_tr.runtime.workflow import runtime_workflow_lifecycle as _runtime_workflow_lifecycle


def _runtime_workflow_lifecycle_dependencies() -> _runtime_workflow_lifecycle.Dependencies:
    return _runtime_workflow_lifecycle.Dependencies(
        CanonicalWorkflowJob=CanonicalWorkflowJob,
        DIRECT_GENERATION_PROVIDERS=DIRECT_GENERATION_PROVIDERS,
        DeepSeekIntegrationError=DeepSeekIntegrationError,
        GENERATION_PROMPT_VERSION=GENERATION_PROMPT_VERSION,
        LegacyV3RetiredError=LegacyV3RetiredError,
        ObligationGuidedLangGraph=ObligationGuidedLangGraph,
        REQUIREMENT_CHECKPOINT_VERSION=REQUIREMENT_CHECKPOINT_VERSION,
        SEARCH_ABLATIONS=SEARCH_ABLATIONS,
        SEMANTIC_ACTION_CHECKPOINT_VERSION=SEMANTIC_ACTION_CHECKPOINT_VERSION,
        TaskCancelledError=TaskCancelledError,
        TaskQueueFullError=TaskQueueFullError,
        TypedDslWorkflowPayload=TypedDslWorkflowPayload,
        WEB_TAMARIN_EXTRA_ARGS=WEB_TAMARIN_EXTRA_ARGS,
        _bounded_int=_bounded_int,
        _utc_now=_utc_now,
        canonical_sha256=canonical_sha256,
        elaborate_requirement_semantic_plan=elaborate_requirement_semantic_plan,
        generation_workflow_beam_width=generation_workflow_beam_width,
        generation_workflow_retrieval_mode=generation_workflow_retrieval_mode,
        text_sha256=text_sha256,
        verifier_cache_fingerprint=verifier_cache_fingerprint,
        workflow_acceptance=workflow_acceptance,
    )


from sylph_tr.runtime.api import runtime_checks as _runtime_checks


def _runtime_checks_dependencies() -> _runtime_checks.Dependencies:
    return _runtime_checks.Dependencies(
        BenchmarkJob=BenchmarkJob,
        CandidateSource=CandidateSource,
        MAX_ARCHIVE_FILES=MAX_ARCHIVE_FILES,
        MAX_CANDIDATE_BYTES=MAX_CANDIDATE_BYTES,
        TaskCancelledError=TaskCancelledError,
        TaskQueueFullError=TaskQueueFullError,
        WEB_TAMARIN_EXTRA_ARGS=WEB_TAMARIN_EXTRA_ARGS,
        _atomic_write_json=_atomic_write_json,
        _bounded_int=_bounded_int,
        _run_cancellable_process=_run_cancellable_process,
        _utc_now=_utc_now,
        load_cases=load_cases,
        resolve_tamarin_binary=resolve_tamarin_binary,
        run_generic_check=run_generic_check,
    )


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
    codex_cli_path: str | None = None
    codex_model: str | None = None
    codex_reasoning_effort: str | None = None
    codex_isolated_generation: bool = False
    strict_json_schema_decoding: bool | None = None
    console_token: str | None = None
    offline_console: bool | None = None
    rate_limit_per_minute: int | None = None
    heavy_rate_limit_per_minute: int | None = None
    max_model_calls_per_workflow: int | None = None
    task_queue_capacity: int | None = None
    executable_operator_mode_default: bool = True
    host_task_registry: Mapping[str, Any] | None = None
    benchmark_rag_manifest: Mapping[str, Any] | None = None
    public_rag_manifest: Mapping[str, Any] | None = None
    trusted_public_rag_catalog: Sequence[Mapping[str, Any]] | None = None
    allowed_origins: frozenset[str] = field(
        default_factory=lambda: frozenset(DEFAULT_ALLOWED_ORIGINS)
    )
    _jobs: dict[str, BenchmarkJob] = field(default_factory=dict, init=False)
    _generation_requests: dict[str, GenerationRequest] = field(
        default_factory=dict,
        init=False,
    )
    _workflow_jobs: dict[str, CanonicalWorkflowJob] = field(
        default_factory=dict,
        init=False,
    )
    _lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    # Serializes control requests, never worker persistence. Keep lock ordering:
    # control -> store; workers must not block acquiring this control lock.
    _proof_control_lock: Any = field(default_factory=threading.RLock, init=False, repr=False)
    _run_lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    _obligations: ObligationService = field(init=False)
    _workflow_checker_token: str = field(init=False, repr=False)
    _external_checker_configured: bool = field(init=False)
    _rag: HybridTamarinRetriever | None = field(default=None, init=False)
    _rag_lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    _rag_probe_lock: threading.Lock = field(default_factory=threading.Lock, init=False)
    _vost_store: VostSearchStore = field(init=False, repr=False)
    _recovery_diagnostics: list[dict[str, str]] = field(default_factory=list, init=False)
    _readiness_cache: tuple[float, dict[str, Any]] | None = field(default=None, init=False, repr=False)
    _model_call_ledgers: dict[str, list[dict[str, Any]]] = field(default_factory=dict, init=False, repr=False)
    _patch_attempt_ledgers: dict[str, list[dict[str, Any]]] = field(default_factory=dict, init=False, repr=False)
    _model_call_context: threading.local = field(default_factory=threading.local, init=False, repr=False)
    _security: ApiSecurityPolicy = field(init=False, repr=False)
    _semantic_fidelity_trust: dict[str, str] = field(default_factory=dict, init=False, repr=False)
    _release: ReleaseIdentity = field(init=False, repr=False)
    _task_executor: BoundedTaskExecutor = field(init=False, repr=False)
    _lora_worker: Any = field(default=None, init=False, repr=False)
    _lora_worker_lock: Any = field(default_factory=threading.RLock, init=False, repr=False)

    def __post_init__(self) -> None:
        self.repository_root = self.repository_root.resolve()
        self.cases_path = self.cases_path.resolve()
        self.artifacts_root = self.artifacts_root.resolve()
        self._vost_store = VostSearchStore(
            self.artifacts_root / "vost" / "vost_search.sqlite3"
        )
        _load_env_file(self.repository_root / ".env")
        _load_env_file(self.repository_root / ".env.local")
        external_env_file = os.environ.get("SYLPH_TR_ENV_FILE", "").strip()
        if external_env_file:
            _load_env_file(Path(external_env_file).expanduser())
        if self.offline_console is None:
            offline_value = os.environ.get("SYLPH_TR_OFFLINE_CONSOLE", "0")
            if offline_value not in {"0", "1"}:
                raise ValueError("SYLPH_TR_OFFLINE_CONSOLE must be 0 or 1")
            self.offline_console = offline_value == "1"
        from sylph_tr.rag.deployment import load_release
        rag_release = load_release(self.repository_root)
        self._rag_release = rag_release
        release_configuration = ({"SYLPH_TR_PUBLIC_RAG_CATALOG": str(rag_release["paths"]["public_catalog"]),
            "SYLPH_TR_PUBLIC_RAG_MANIFEST": str(rag_release["paths"]["public_manifest"])} if rag_release else {})
        def host_configuration(value, environment_name, default):
            filename = release_configuration.get(environment_name, os.environ.get(environment_name, "")).strip()
            if value is not None:
                return deepcopy(value)
            if not filename:
                return default
            path = Path(filename).expanduser().resolve()
            if path.name == "blind-oracle.json":
                raise ValueError("hidden oracle is not a host configuration source")
            return json.loads(path.read_text(encoding="utf-8"))
        self.host_task_registry = host_configuration(self.host_task_registry, "SYLPH_TR_HOST_TASK_REGISTRY",
                                                     {"schema_version": REGISTRY_SCHEMA, "tasks": {}})
        self.benchmark_rag_manifest = host_configuration(self.benchmark_rag_manifest, "SYLPH_TR_BENCHMARK_RAG_MANIFEST", {})
        self.public_rag_manifest = host_configuration(self.public_rag_manifest, "SYLPH_TR_PUBLIC_RAG_MANIFEST", {})
        self.trusted_public_rag_catalog = host_configuration(self.trusted_public_rag_catalog, "SYLPH_TR_PUBLIC_RAG_CATALOG", None)
        self._contract_store = HostContractStore(self.artifacts_root / "host-trust-v1", self.host_task_registry,
                                                 source_fingerprint=_LOADED_SOURCE_FINGERPRINT)
        self._execution_receipts = {}
        self._proof_queues = {}
        self._rag_policies = {}
        self._retrieval_packets = {}
        self._retrieval_search_audit = {}
        self._retrieval_search_handles = {}
        self._workflow_search_budgets = {}
        self._workflow_search_budget_owners = {}
        self._workflow_search_budget_bindings = {}
        self._workflow_search_budget_locks = {}
        self._workflow_search_budget_leases = {}
        fidelity_trust_store = os.environ.get(
            "SYLPH_TR_SEMANTIC_FIDELITY_TRUST_STORE", ""
        ).strip()
        if fidelity_trust_store:
            self._semantic_fidelity_trust = load_semantic_fidelity_trust_store(
                Path(fidelity_trust_store).expanduser().resolve()
            )
        self._release = ReleaseIdentity.load(self.repository_root)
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
        configured_codex_cli = (
            self.codex_cli_path
            or os.environ.get("SYLPH_TR_CODEX_APP_CLI")
        )
        active_codex_cli = shutil.which("codex")
        default_codex_cli = (
            Path(active_codex_cli)
            if active_codex_cli
            else self.repository_root / "tools" / "environment" / (
                "codex-app-cli.exe" if os.name == "nt" else "codex-app-cli"
            )
        )
        self.codex_cli_path = str(
            Path(configured_codex_cli).expanduser()
            if configured_codex_cli
            else default_codex_cli
        )
        self.codex_model = (
            self.codex_model
            or os.environ.get("SYLPH_TR_CODEX_APP_MODEL")
            or DEFAULT_CODEX_APP_MODEL
        )
        self.codex_reasoning_effort = (
            self.codex_reasoning_effort
            or os.environ.get("SYLPH_TR_CODEX_REASONING_EFFORT")
            or DEFAULT_CODEX_REASONING_EFFORT
        )
        if self.codex_reasoning_effort not in {"low", "medium", "high", "xhigh", "max", "ultra"}:
            raise ValueError(
                "SYLPH_TR_CODEX_REASONING_EFFORT must be low, medium, high, xhigh, max, or ultra"
            )
        if self.strict_json_schema_decoding is None:
            self.strict_json_schema_decoding = os.environ.get(
                "SYLPH_TR_DEEPSEEK_STRICT_JSON_SCHEMA", ""
            ).strip().lower() in {"1", "true", "yes", "on"}
        environment_security = ApiSecurityPolicy.from_environment(self.console_token)
        self._security = ApiSecurityPolicy(
            console_token=environment_security.console_token,
            rate_limit_per_minute=(
                self.rate_limit_per_minute
                if self.rate_limit_per_minute is not None
                else environment_security.rate_limit_per_minute
            ),
            heavy_rate_limit_per_minute=(
                self.heavy_rate_limit_per_minute
                if self.heavy_rate_limit_per_minute is not None
                else environment_security.heavy_rate_limit_per_minute
            ),
            max_model_calls_per_workflow=(
                self.max_model_calls_per_workflow
                if self.max_model_calls_per_workflow is not None
                else environment_security.max_model_calls_per_workflow
            ),
        )
        queue_capacity = self.task_queue_capacity
        if queue_capacity is None:
            raw_capacity = os.environ.get("SYLPH_TR_TASK_QUEUE_CAPACITY", "32")
            try:
                queue_capacity = int(raw_capacity)
            except ValueError as exc:
                raise ValueError(
                    "SYLPH_TR_TASK_QUEUE_CAPACITY must be an integer"
                ) from exc
        if not 0 <= queue_capacity <= 10_000:
            raise ValueError(
                "SYLPH_TR_TASK_QUEUE_CAPACITY must be between 0 and 10000"
            )
        # Tamarin and the persisted retrieval stores are deliberately serialized.
        # The bounded queue replaces unbounded per-request daemon threads.
        self._task_executor = BoundedTaskExecutor(
            max_workers=1,
            max_queue=queue_capacity,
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
        probe = getattr(self, "_rag_async_probe", None)
        if probe is not None:
            probe.close(wait=True)
        self._task_executor.close()
        with self._lora_worker_lock:
            if self._lora_worker is not None:
                self._lora_worker[1].close()
                self._lora_worker = None
        for handle in self._workflow_search_budget_leases.values():
            handle.close()  # The OS releases the process-level owner lease.
        self._workflow_search_budget_leases.clear()
        self._workflow_search_budgets.clear()
        with self._rag_lock:
            if self._rag is not None:
                self._rag.close()
                self._rag = None
            if hasattr(self, "_paper_reference_index"):
                self._paper_reference_index.close()

    @property
    def obligations(self) -> ObligationService:
        return self._obligations

    @property
    def security(self) -> ApiSecurityPolicy:
        return self._security

    @staticmethod
    def _restored_state(value: Any) -> str:
        """Delegate to the recovery service using the same runtime."""
        return _runtime_recovery._restored_state(
            value, _ports=_runtime_recovery_dependencies(),
        )

    def _record_recovery_error(self, path: Path, exc: BaseException) -> None:
        """Delegate to the recovery service using the same runtime."""
        return _runtime_recovery._record_recovery_error(
            self, path, exc, _ports=_runtime_recovery_dependencies(),
        )

    def _snapshot_payloads(
        self,
        parent: Path,
        filename: str,
    ) -> list[tuple[Path, Mapping[str, Any]]]:
        """Delegate to the recovery service using the same runtime."""
        return _runtime_recovery._snapshot_payloads(
            self, parent, filename, _ports=_runtime_recovery_dependencies(),
        )

    def _restore_runtime_state(self) -> None:
        """Delegate to the recovery service using the same runtime."""
        return _runtime_recovery._restore_runtime_state(
            self, _ports=_runtime_recovery_dependencies(),
        )

    def _tamarin_readiness(self) -> dict[str, Any]:
        """Delegate to the readiness service using the same runtime."""
        return _runtime_readiness._tamarin_readiness(
            self, _ports=_runtime_readiness_dependencies(),
        )

    def _rag_readiness(self) -> dict[str, Any]:
        """Delegate to the readiness service using the same runtime."""
        return _runtime_readiness._rag_readiness(
            self, _ports=_runtime_readiness_dependencies(),
        )

    def _codex_app_readiness(self) -> dict[str, Any]:
        """Delegate to the readiness service using the same runtime."""
        return _runtime_readiness._codex_app_readiness(
            self, _ports=_runtime_readiness_dependencies(),
        )

    def _legacy_health(self) -> tuple[HTTPStatus, dict[str, Any]]:
        """Delegate to the readiness service using the same runtime."""
        return _runtime_readiness._legacy_health(
            self, _ports=_runtime_readiness_dependencies(),
        )

    def health(self) -> tuple[HTTPStatus, dict[str, Any]]:
        """Delegate to the readiness service using the same runtime."""
        if self.offline_console:
            from sylph_tr.runtime.api.offline_console import health
            identity = _assert_server_source_matches_repository(self.repository_root)
            return health(self, identity)
        return _runtime_readiness.health(
            self, _ports=_runtime_readiness_dependencies(),
        )

    def _require_healthy(self) -> None:
        """Delegate to the readiness service using the same runtime."""
        return _runtime_readiness._require_healthy(
            self, _ports=_runtime_readiness_dependencies(),
        )

    def _require_capability(self, name: str) -> None:
        """Delegate to the readiness service using the same runtime."""
        return _runtime_readiness._require_capability(
            self, name, _ports=_runtime_readiness_dependencies(),
        )

    def generation_agent_payload(self) -> dict[str, Any]:
        """Delegate to the requests service using the same runtime."""
        return _runtime_requests.generation_agent_payload(
            self, _ports=_runtime_requests_dependencies(),
        )

    def _generation_request_dir(self, request_id: str) -> Path:
        """Delegate to the requests service using the same runtime."""
        return _runtime_requests._generation_request_dir(
            self, request_id, _ports=_runtime_requests_dependencies(),
        )

    def _write_generation_request(self, request: GenerationRequest) -> None:
        """Delegate to the requests service using the same runtime."""
        return _runtime_requests._write_generation_request(
            self, request, _ports=_runtime_requests_dependencies(),
        )

    def _parse_generation_input(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Delegate to the requests service using the same runtime."""
        return _runtime_requests._parse_generation_input(
            self, payload, _ports=_runtime_requests_dependencies(),
        )

    def _build_prompt_bundle(
        self,
        *,
        request_id: str,
        parsed: Mapping[str, Any],
        input_sha256: str,
        source_sha256: str,
        retrieval_mode: str = 'hybrid',
    ) -> dict[str, Any]:
        """Delegate to the requests service using the same runtime."""
        return _runtime_requests._build_prompt_bundle(
            self,
            request_id=request_id,
            parsed=parsed,
            input_sha256=input_sha256,
            source_sha256=source_sha256,
            retrieval_mode=retrieval_mode,
            _ports=_runtime_requests_dependencies(),
        )

    def create_generation_request(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Delegate to the requests service using the same runtime."""
        return _runtime_requests.create_generation_request(
            self, payload, _ports=_runtime_requests_dependencies(),
        )

    def get_generation_request(self, request_id: str) -> dict[str, Any] | None:
        """Delegate to the requests service using the same runtime."""
        return _runtime_requests.get_generation_request(
            self, request_id, _ports=_runtime_requests_dependencies(),
        )

    def _authorize_agent(self, supplied_token: str | None) -> None:
        """Delegate to the requests service using the same runtime."""
        return _runtime_requests._authorize_agent(
            self, supplied_token, _ports=_runtime_requests_dependencies(),
        )

    def _parse_generation_agent_result(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Delegate to the requests service using the same runtime."""
        return _runtime_requests._parse_generation_agent_result(
            self, payload, _ports=_runtime_requests_dependencies(),
        )

    def _apply_generation_agent_result(
        self,
        request_id: str,
        payload: Mapping[str, Any],
        *,
        received_via: str = 'agent_callback',
    ) -> dict[str, Any]:
        """Delegate to the requests service using the same runtime."""
        return _runtime_requests._apply_generation_agent_result(
            self,
            request_id,
            payload,
            received_via=received_via,
            _ports=_runtime_requests_dependencies(),
        )

    def record_generation_agent_result(
        self,
        request_id: str,
        payload: Mapping[str, Any],
        *,
        agent_token: str | None,
    ) -> dict[str, Any]:
        """Delegate to the requests service using the same runtime."""
        return _runtime_requests.record_generation_agent_result(
            self,
            request_id,
            payload,
            agent_token=agent_token,
            _ports=_runtime_requests_dependencies(),
        )

    def _deepseek_prompt_messages(
        self,
        request: GenerationRequest,
        *,
        extra_instruction: str,
    ) -> list[dict[str, str]]:
        """Delegate to the prompts service using the same runtime."""
        return _runtime_prompts._deepseek_prompt_messages(
            self,
            request,
            extra_instruction=extra_instruction,
            _ports=_runtime_prompts_dependencies(),
        )

    def _protocol_ir_prompt_messages(
        self,
        *,
        input_packet: Mapping[str, Any],
        retrieval_context: Mapping[str, Any],
        extra_instruction: str,
        previous_ir: Mapping[str, Any] | None = None,
        validation_feedback: Sequence[Mapping[str, Any]] = (),
    ) -> list[dict[str, str]]:
        """Delegate to the prompts service using the same runtime."""
        return _runtime_prompts._protocol_ir_prompt_messages(
            self,
            input_packet=input_packet,
            retrieval_context=retrieval_context,
            extra_instruction=extra_instruction,
            previous_ir=previous_ir,
            validation_feedback=validation_feedback,
            _ports=_runtime_prompts_dependencies(),
        )

    def _requirement_analysis_prompt_messages(
        self,
        *,
        input_packet: Mapping[str, Any],
        required_obligations: Sequence[str],
        extra_instruction: str,
        previous_analysis: Mapping[str, Any] | None = None,
        validation_feedback: Sequence[Mapping[str, Any]] = (),
    ) -> list[dict[str, str]]:
        """Delegate to the prompts service using the same runtime."""
        return _runtime_prompts._requirement_analysis_prompt_messages(
            self,
            input_packet=input_packet,
            required_obligations=required_obligations,
            extra_instruction=extra_instruction,
            previous_analysis=previous_analysis,
            validation_feedback=validation_feedback,
            _ports=_runtime_prompts_dependencies(),
        )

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
        """Delegate to the prompts service using the same runtime."""
        return _runtime_prompts._validated_requirement_analysis(
            self,
            input_packet=input_packet,
            required_obligations=required_obligations,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            existing_analysis=existing_analysis,
            _ports=_runtime_prompts_dependencies(),
        )

    def _planned_retrieval_context(
        self,
        *,
        requirement_analysis: Mapping[str, Any],
        base_context: Mapping[str, Any],
        graph_enabled: bool = True,
        channel_mode: str = 'hybrid',
    ) -> dict[str, Any]:
        """Delegate to the retrieval service using the same runtime."""
        return _runtime_retrieval._planned_retrieval_context(
            self,
            requirement_analysis=requirement_analysis,
            base_context=base_context,
            graph_enabled=graph_enabled,
            channel_mode=channel_mode,
            _ports=_runtime_retrieval_dependencies(),
        )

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
        """Delegate to the prompts service using the same runtime."""
        return _runtime_prompts._tamarin_plan_prompt_messages(
            self,
            input_packet=input_packet,
            requirement_analysis=requirement_analysis,
            protocol_ir=protocol_ir,
            retrieval_context=retrieval_context,
            required_obligations=required_obligations,
            extra_instruction=extra_instruction,
            previous_plan=previous_plan,
            validation_feedback=validation_feedback,
            _ports=_runtime_prompts_dependencies(),
        )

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
        """Delegate to the prompts service using the same runtime."""
        return _runtime_prompts._validated_tamarin_plan(
            self,
            input_packet=input_packet,
            requirement_analysis=requirement_analysis,
            protocol_ir=protocol_ir,
            retrieval_context=retrieval_context,
            required_obligations=required_obligations,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            existing_plan=existing_plan,
            _ports=_runtime_prompts_dependencies(),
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
        """Delegate to the prompts service using the same runtime."""
        return _runtime_prompts._validated_protocol_ir(
            self,
            input_packet=input_packet,
            retrieval_context=retrieval_context,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            existing_ir=existing_ir,
            _ports=_runtime_prompts_dependencies(),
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
        """Delegate to the prompts service using the same runtime."""
        return _runtime_prompts._tamarin_prompt_messages(
            self,
            input_packet=input_packet,
            protocol_ir=protocol_ir,
            ir_validation=ir_validation,
            retrieval_context=retrieval_context,
            extra_instruction=extra_instruction,
            requirement_analysis=requirement_analysis,
            tamarin_plan=tamarin_plan,
            tamarin_plan_validation=tamarin_plan_validation,
            repair_diagnosis=repair_diagnosis,
            previous_model=previous_model,
            previous_codegen_units=previous_codegen_units,
            previous_property_ast=previous_property_ast,
            constraint_feedback=constraint_feedback,
            _ports=_runtime_prompts_dependencies(),
        )

    def _deterministic_codegen_candidate(
        self,
        parsed: Mapping[str, Any],
        *,
        protocol_ir: Mapping[str, Any],
        tamarin_plan: Mapping[str, Any],
    ) -> tuple[str | None, list[dict[str, Any]], dict[str, Any]]:
        """Delegate to the prompts service using the same runtime."""
        return _runtime_prompts._deterministic_codegen_candidate(
            self,
            parsed,
            protocol_ir=protocol_ir,
            tamarin_plan=tamarin_plan,
            _ports=_runtime_prompts_dependencies(),
        )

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
        """Delegate to the prompts service using the same runtime."""
        return _runtime_prompts._vost_patch_prompt_messages(
            self,
            input_packet=input_packet,
            protocol_ir=protocol_ir,
            tamarin_plan=tamarin_plan,
            parent_source=parent_source,
            proof_state=proof_state,
            repair_diagnosis=repair_diagnosis,
            retrieval_context=retrieval_context,
            failed_patch_signatures=failed_patch_signatures,
            candidate_index=candidate_index,
            extra_instruction=extra_instruction,
            _ports=_runtime_prompts_dependencies(),
        )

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
        """Delegate to the generation strategies service using the same runtime."""
        return _runtime_generation_strategies._two_stage_deepseek_result(
            self,
            input_packet=input_packet,
            retrieval_context=retrieval_context,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            existing_ir=existing_ir,
            previous_model=previous_model,
            enforce_source_gate=enforce_source_gate,
            _ports=_runtime_generation_strategies_dependencies(),
        )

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
        """Delegate to the generation strategies service using the same runtime."""
        return _runtime_generation_strategies._structured_cot_deepseek_result(
            self,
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
            enforce_source_gate=enforce_source_gate,
            _ports=_runtime_generation_strategies_dependencies(),
        )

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
        parent_codegen_units: Sequence[Mapping[str, Any]] = (),
        property_ast: Mapping[str, Any] | None = None,
        machine_diagnostics: Mapping[str, Any] | None = None,
        proof_state: Mapping[str, Any] | None = None,
        failed_patch_signatures: Sequence[str] = (),
        candidate_count: int = 3,
        enforce_source_gate: bool,
    ) -> dict[str, Any]:
        """Delegate to the generation strategies service using the same runtime."""
        return _runtime_generation_strategies._vost_cot_deepseek_result(
            self,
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
            parent_codegen_units=parent_codegen_units,
            property_ast=property_ast,
            machine_diagnostics=machine_diagnostics,
            proof_state=proof_state,
            failed_patch_signatures=failed_patch_signatures,
            candidate_count=candidate_count,
            enforce_source_gate=enforce_source_gate,
            _ports=_runtime_generation_strategies_dependencies(),
        )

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
        """Delegate to the generation strategies service using the same runtime."""
        return _runtime_generation_strategies._vost_tamarin_in_loop_result(
            self,
            request_id=request_id,
            input_packet=input_packet,
            retrieval_context=retrieval_context,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            verification_timeout_seconds=verification_timeout_seconds,
            extra_instruction=extra_instruction,
            candidate_count=candidate_count,
            max_repair_rounds=max_repair_rounds,
            required_obligations=required_obligations,
            enforce_verification=enforce_verification,
            verifier_fingerprint_override=verifier_fingerprint_override,
            _ports=_runtime_generation_strategies_dependencies(),
        )

    def _call_generation_chat(
        self,
        *,
        messages: list[dict[str, str]],
        model: str,
        temperature: float,
        max_tokens: int,
        timeout_seconds: int,
        response_schema: Mapping[str, Any] | None = None,
        schema_name: str = 'sylph_tr_response',
    ) -> Mapping[str, Any]:
        """Delegate to the provider service using the same runtime."""
        return _runtime_provider._call_generation_chat(
            self,
            messages=messages,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            response_schema=response_schema,
            schema_name=schema_name,
            _ports=_runtime_provider_dependencies(),
        )

    def _call_deepseek_chat(
        self,
        *,
        messages: list[dict[str, str]],
        model: str,
        temperature: float,
        max_tokens: int,
        timeout_seconds: int,
        response_schema: Mapping[str, Any] | None = None,
        schema_name: str = 'sylph_tr_response',
    ) -> Mapping[str, Any]:
        """Delegate to the provider service using the same runtime."""
        return _runtime_provider._call_deepseek_chat(
            self,
            messages=messages,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            response_schema=response_schema,
            schema_name=schema_name,
            _ports=_runtime_provider_dependencies(),
        )

    def _extract_deepseek_result(self, response: Mapping[str, Any]) -> dict[str, Any]:
        """Delegate to the provider service using the same runtime."""
        return _runtime_provider._extract_deepseek_result(
            self, response, _ports=_runtime_provider_dependencies(),
        )

    def run_deepseek_generation(
        self,
        request_id: str,
        payload: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Delegate to the provider service using the same runtime."""
        return _runtime_provider.run_deepseek_generation(
            self, request_id, payload, _ports=_runtime_provider_dependencies(),
        )

    def _typed_dsl_context_evidence(
        self,
        retrieval_context: Mapping[str, Any],
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        """Delegate to the typed generation service using the same runtime."""
        return _runtime_typed_generation._typed_dsl_context_evidence(
            self, retrieval_context, _ports=_runtime_typed_generation_dependencies(),
        )

    def _typed_dsl_prompt_messages(
        self,
        *,
        input_packet: Mapping[str, Any],
        requirement_analysis: Mapping[str, Any],
        retrieval_context: Mapping[str, Any],
        previous_dsl: Mapping[str, Any] | None,
        feedback: Sequence[Mapping[str, Any]],
        extra_instruction: str,
        generation_constraints: Mapping[str, Any] | None = None,
    ) -> tuple[list[dict[str, str]], dict[str, Any]]:
        """Delegate to the typed generation service using the same runtime."""
        return _runtime_typed_generation._typed_dsl_prompt_messages(
            self,
            input_packet=input_packet,
            requirement_analysis=requirement_analysis,
            retrieval_context=retrieval_context,
            previous_dsl=previous_dsl,
            feedback=feedback,
            extra_instruction=extra_instruction,
            generation_constraints=generation_constraints,
            _ports=_runtime_typed_generation_dependencies(),
        )

    def _typed_dsl_patch_prompt_messages(
        self,
        *,
        input_packet: Mapping[str, Any],
        requirement_analysis: Mapping[str, Any],
        retrieval_context: Mapping[str, Any],
        protocol_intent: Mapping[str, Any],
        previous_dsl: Mapping[str, Any],
        feedback: Sequence[Mapping[str, Any]],
        extra_instruction: str,
        required_template: str,
        generation_constraints: Mapping[str, Any] | None = None,
    ) -> tuple[list[dict[str, str]], dict[str, Any]]:
        """Delegate to the typed generation service using the same runtime."""
        return _runtime_typed_generation._typed_dsl_patch_prompt_messages(
            self,
            input_packet=input_packet,
            requirement_analysis=requirement_analysis,
            retrieval_context=retrieval_context,
            protocol_intent=protocol_intent,
            previous_dsl=previous_dsl,
            feedback=feedback,
            extra_instruction=extra_instruction,
            required_template=required_template,
            generation_constraints=generation_constraints,
            _ports=_runtime_typed_generation_dependencies(),
        )

    def _typed_dsl_patch_deepseek_result(
        self,
        *,
        input_packet: Mapping[str, Any],
        requirement_analysis: Mapping[str, Any],
        retrieval_context: Mapping[str, Any],
        protocol_intent: Mapping[str, Any],
        previous_dsl: Mapping[str, Any],
        feedback: Sequence[Mapping[str, Any]],
        required_template: str,
        model: str,
        timeout_seconds: int,
        extra_instruction: str,
        temperature: float = 0.0,
        max_attempts: int = 3,
        generation_constraints: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Delegate to the typed generation service using the same runtime."""
        return _runtime_typed_generation._typed_dsl_patch_deepseek_result(
            self,
            input_packet=input_packet,
            requirement_analysis=requirement_analysis,
            retrieval_context=retrieval_context,
            protocol_intent=protocol_intent,
            previous_dsl=previous_dsl,
            feedback=feedback,
            required_template=required_template,
            model=model,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            temperature=temperature,
            max_attempts=max_attempts,
            generation_constraints=generation_constraints,
            _ports=_runtime_typed_generation_dependencies(),
        )

    def _seal_typed_compilation(
        self,
        compiled: Mapping[str, Any],
        *,
        workflow_id: str,
        attempt: int,
        phase: str,
        timeout_seconds: int,
    ) -> dict[str, Any]:
        """Delegate to the typed generation service using the same runtime."""
        return _runtime_typed_generation._seal_typed_compilation(
            self,
            compiled,
            workflow_id=workflow_id,
            attempt=attempt,
            phase=phase,
            timeout_seconds=timeout_seconds,
            _ports=_runtime_typed_generation_dependencies(),
        )

    def _typed_dsl_deepseek_result(
        self,
        *,
        input_packet: Mapping[str, Any],
        requirement_analysis: Mapping[str, Any],
        retrieval_context: Mapping[str, Any],
        model: str,
        timeout_seconds: int,
        extra_instruction: str,
        temperature: float = 0.0,
        previous_dsl: Mapping[str, Any] | None = None,
        feedback: Sequence[Mapping[str, Any]] = (),
        max_attempts: int = 3,
        generation_constraints: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Delegate to the typed generation service using the same runtime."""
        return _runtime_typed_generation._typed_dsl_deepseek_result(
            self,
            input_packet=input_packet,
            requirement_analysis=requirement_analysis,
            retrieval_context=retrieval_context,
            model=model,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            temperature=temperature,
            previous_dsl=previous_dsl,
            feedback=feedback,
            max_attempts=max_attempts,
            generation_constraints=generation_constraints,
            _ports=_runtime_typed_generation_dependencies(),
        )

    def _workflow_generator(
        self,
        payload: Mapping[str, Any],
        *,
        model: str,
        reasoning_mode: str,
        extra_instruction: str,
        timeout_seconds: int = 180,
    ) -> Mapping[str, Any]:
        """Delegate to the typed generation service using the same runtime."""
        return _runtime_typed_generation._workflow_generator(
            self,
            payload,
            model=model,
            reasoning_mode=reasoning_mode,
            extra_instruction=extra_instruction,
            timeout_seconds=timeout_seconds,
            _ports=_runtime_typed_generation_dependencies(),
        )

    def _workflow_requirement_analyzer(
        self,
        payload: Mapping[str, Any],
        *,
        model: str,
        extra_instruction: str,
        timeout_seconds: int,
    ) -> Mapping[str, Any]:
        """Delegate to the typed generation service using the same runtime."""
        return _runtime_typed_generation._workflow_requirement_analyzer(
            self,
            payload,
            model=model,
            extra_instruction=extra_instruction,
            timeout_seconds=timeout_seconds,
            _ports=_runtime_typed_generation_dependencies(),
        )

    @staticmethod
    def _capability_smoke_candidate(
        dsl: Mapping[str, Any],
        *,
        input_packet: Mapping[str, Any],
        protocol_intent: Mapping[str, Any],
        rag_evidence: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Delegate to the readiness service using the same runtime."""
        return _runtime_readiness._capability_smoke_candidate(
            dsl,
            input_packet=input_packet,
            protocol_intent=protocol_intent,
            rag_evidence=rag_evidence,
            _ports=_runtime_readiness_dependencies(),
        )

    @staticmethod
    def _workflow_acceptance_diagnostics(
        result: Mapping[str, Any],
        input_packet: Mapping[str, Any],
    ) -> dict[str, Any]:
        """Delegate to the readiness service using the same runtime."""
        return _runtime_readiness._workflow_acceptance_diagnostics(
            result, input_packet, _ports=_runtime_readiness_dependencies(),
        )

    def _capability_smoke_dir(self, smoke_id: str) -> Path:
        """Delegate to the readiness service using the same runtime."""
        return _runtime_readiness._capability_smoke_dir(
            self, smoke_id, _ports=_runtime_readiness_dependencies(),
        )

    def get_capability_smoke(self, smoke_id: str) -> dict[str, Any] | None:
        """Delegate to the readiness service using the same runtime."""
        return _runtime_readiness.get_capability_smoke(
            self, smoke_id, _ports=_runtime_readiness_dependencies(),
        )

    def run_capability_smoke(self) -> dict[str, Any]:
        """Delegate to the readiness service using the same runtime."""
        return _runtime_readiness.run_capability_smoke(
            self, _ports=_runtime_readiness_dependencies(),
        )

    def rag_payload(self) -> dict[str, Any]:
        """Delegate to the retrieval service using the same runtime."""
        return _runtime_retrieval.rag_payload(
            self, _ports=_runtime_retrieval_dependencies(),
        )

    def retrieve_rag(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Delegate to the retrieval service using the same runtime."""
        return _runtime_retrieval.retrieve_rag(
            self, payload, _ports=_runtime_retrieval_dependencies(),
        )

    def _workflow_retriever(self, payload: Mapping[str, Any]) -> Mapping[str, Any]:
        """Delegate to the retrieval service using the same runtime."""
        return _runtime_retrieval._workflow_retriever(
            self, payload, _ports=_runtime_retrieval_dependencies(),
        )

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
        """Delegate to the generation strategies service using the same runtime."""
        return _runtime_generation_strategies._verifier_guided_test_time_search_result(
            self,
            request_id=request_id,
            input_packet=input_packet,
            retrieval_context=retrieval_context,
            model=model,
            temperature=temperature,
            max_tokens=max_tokens,
            timeout_seconds=timeout_seconds,
            extra_instruction=extra_instruction,
            budget=budget,
            _ports=_runtime_generation_strategies_dependencies(),
        )

    def _workflow_verifier(
        self,
        model_spthy: str,
        *,
        workflow_id: str,
        timeout_seconds: int,
        lemma_names: Sequence[str] | None = None,
    ) -> Mapping[str, Any]:
        """Delegate to the proof control service using the same runtime."""
        return _runtime_proof_control._workflow_verifier(
            self,
            model_spthy,
            workflow_id=workflow_id,
            timeout_seconds=timeout_seconds,
            lemma_names=lemma_names,
            _ports=_runtime_proof_control_dependencies(),
        )

    def _workflow_job_dir(self, workflow_id: str) -> Path:
        """Delegate to the workflow store service using the same runtime."""
        return _runtime_workflow_store._workflow_job_dir(
            self, workflow_id, _ports=_runtime_workflow_store_dependencies(),
        )

    @staticmethod
    def _canonicalize_workflow_job(value: Any) -> CanonicalWorkflowJob:
        """Delegate to the workflow store service using the same runtime."""
        return _runtime_workflow_store._canonicalize_workflow_job(
            value, _ports=_runtime_workflow_store_dependencies(),
        )

    def _update_workflow_job(self, workflow_id: str, **changes: Any) -> None:
        """Delegate to the workflow store service using the same runtime."""
        return _runtime_workflow_store._update_workflow_job(
            self, workflow_id, _ports=_runtime_workflow_store_dependencies(), **changes,
        )

    def _workflow_verdict(self, payload, *, receipt=None) -> dict[str, Any]:
        """Delegate to the proof control service using the same runtime."""
        return _runtime_proof_control._workflow_verdict(
            self, payload, receipt=receipt, _ports=_runtime_proof_control_dependencies(),
        )

    def _queue_for_job(self, job):
        """Delegate to the proof control service using the same runtime."""
        return _runtime_proof_control._queue_for_job(
            self, job, _ports=_runtime_proof_control_dependencies(),
        )

    def _frozen_properties(self, job):
        """Delegate to the proof control service using the same runtime."""
        return _runtime_proof_control._frozen_properties(
            self, job, _ports=_runtime_proof_control_dependencies(),
        )

    def _run_bound_semantic_pipeline(self, job, **kwargs):
        """Delegate to the proof control service using the same runtime."""
        return _runtime_proof_control._run_bound_semantic_pipeline(
            self, job, _ports=_runtime_proof_control_dependencies(), **kwargs,
        )

    def pause_semantic_action_workflow(self, workflow_id):
        """Delegate to the proof control service using the same runtime."""
        return _runtime_proof_control.pause_semantic_action_workflow(
            self, workflow_id, _ports=_runtime_proof_control_dependencies(),
        )

    def resume_semantic_action_workflow(self, workflow_id, payload):
        """Delegate to the proof control service using the same runtime."""
        return _runtime_proof_control.resume_semantic_action_workflow(
            self, workflow_id, payload, _ports=_runtime_proof_control_dependencies(),
        )

    def _rag_policy(self, job, *, include_paper_references=True):
        """Delegate to the retrieval service using the same runtime."""
        return _runtime_retrieval._rag_policy(
            self, job, include_paper_references=include_paper_references, _ports=_runtime_retrieval_dependencies(),
        )

    def _validate_workflow_rag(self, job, result):
        """Delegate to the retrieval service using the same runtime."""
        return _runtime_retrieval._validate_workflow_rag(
            self, job, result, _ports=_runtime_retrieval_dependencies(),
        )

    def _build_workflow_retrieval(self, job, *, phase, **kwargs):
        """Delegate to the retrieval service using the same runtime."""
        return _runtime_retrieval._build_workflow_retrieval(
            self, job, phase=phase, _ports=_runtime_retrieval_dependencies(), **kwargs,
        )

    def _workflow_retrieval_context(self, job, packet):
        """Delegate to the retrieval service using the same runtime."""
        return _runtime_retrieval._workflow_retrieval_context(
            self, job, packet, _ports=_runtime_retrieval_dependencies(),
        )

    def _workflow_prompt_guidance(self, job, packet):
        """Delegate to the retrieval service using the same runtime."""
        return _runtime_retrieval._workflow_prompt_guidance(
            self, job, packet, _ports=_runtime_retrieval_dependencies(),
        )

    def _workflow_search_budget(self, job):
        """Delegate to the retrieval service using the same runtime."""
        return _runtime_retrieval._workflow_search_budget(
            self, job, _ports=_runtime_retrieval_dependencies(),
        )

    def _acquire_workflow_search_budget_lease(self, owner):
        """Delegate to the retrieval service using the same runtime."""
        return _runtime_retrieval._acquire_workflow_search_budget_lease(
            self, owner, _ports=_runtime_retrieval_dependencies(),
        )

    def _persist_workflow_search_budget(self, owner):
        """Delegate to the retrieval service using the same runtime."""
        return _runtime_retrieval._persist_workflow_search_budget(
            self, owner, _ports=_runtime_retrieval_dependencies(),
        )

    def _run_workflow_search(self, workflow_id, search_input, *, audit_retrieval=False, **kwargs):
        """Delegate to the retrieval service using the same runtime."""
        return _runtime_retrieval._run_workflow_search(
            self,
            workflow_id,
            search_input,
            audit_retrieval=audit_retrieval,
            _ports=_runtime_retrieval_dependencies(),
            **kwargs,
        )

    def _search_workflow_candidate(self, job, search_input, *, retrieval, synthesis_constraints):
        """Delegate to the retrieval service using the same runtime."""
        return _runtime_retrieval._search_workflow_candidate(
            self,
            job,
            search_input,
            retrieval=retrieval,
            synthesis_constraints=synthesis_constraints,
            _ports=_runtime_retrieval_dependencies(),
        )

    def download_generation_model(self, workflow_id: str) -> bytes:
        """Delegate to the proof control service using the same runtime."""
        return _runtime_proof_control.download_generation_model(
            self, workflow_id, _ports=_runtime_proof_control_dependencies(),
        )

    def runtime_identity(self) -> dict[str, Any]:
        """Delegate to the proof control service using the same runtime."""
        return _runtime_proof_control.runtime_identity(
            self, _ports=_runtime_proof_control_dependencies(),
        )

    def get_generation_workflow(self, workflow_id: str) -> CanonicalWorkflowJob | None:
        """Delegate to the workflow store service using the same runtime."""
        return _runtime_workflow_store.get_generation_workflow(
            self, workflow_id, _ports=_runtime_workflow_store_dependencies(),
        )

    def _model_ledger_snapshot(self, workflow_id: str) -> dict[str, Any]:
        """Delegate to the workflow store service using the same runtime."""
        return _runtime_workflow_store._model_ledger_snapshot(
            self, workflow_id, _ports=_runtime_workflow_store_dependencies(),
        )

    def _direct_workflow_job_dir(self, workflow_id: str) -> Path:
        """Delegate to the workflow store service using the same runtime."""
        return _runtime_workflow_store._direct_workflow_job_dir(
            self, workflow_id, _ports=_runtime_workflow_store_dependencies(),
        )

    def _update_direct_workflow_job(self, workflow_id: str, **changes: Any) -> None:
        """Delegate to the workflow store service using the same runtime."""
        return _runtime_workflow_store._update_direct_workflow_job(
            self, workflow_id, _ports=_runtime_workflow_store_dependencies(), **changes,
        )

    def get_direct_generation_workflow(self, workflow_id: str) -> CanonicalWorkflowJob | None:
        """Delegate to the workflow store service using the same runtime."""
        return _runtime_workflow_store.get_direct_generation_workflow(
            self, workflow_id, _ports=_runtime_workflow_store_dependencies(),
        )

    def start_direct_generation_workflow(self, payload: Mapping[str, Any]) -> CanonicalWorkflowJob:
        """Delegate to the direct service using the same runtime."""
        return _runtime_direct.start_direct_generation_workflow(
            self, payload, _ports=_runtime_direct_dependencies(),
        )

    def cancel_direct_generation_workflow(
        self,
        workflow_id: str,
    ) -> tuple[CanonicalWorkflowJob, bool]:
        """Delegate to the direct service using the same runtime."""
        return _runtime_direct.cancel_direct_generation_workflow(
            self, workflow_id, _ports=_runtime_direct_dependencies(),
        )

    def _execute_direct_generation_workflow(
        self,
        workflow_id: str,
        cancel_event: threading.Event,
    ) -> None:
        """Delegate to the direct service using the same runtime."""
        return _runtime_direct._execute_direct_generation_workflow(
            self, workflow_id, cancel_event, _ports=_runtime_direct_dependencies(),
        )

    def submit_direct_semantic_fidelity(
        self,
        workflow_id: str,
        evidence: Mapping[str, Any],
    ) -> CanonicalWorkflowJob:
        """Delegate to the direct service using the same runtime."""
        return _runtime_direct.submit_direct_semantic_fidelity(
            self, workflow_id, evidence, _ports=_runtime_direct_dependencies(),
        )

    def history_payload(
        self,
        *,
        limit: int = 25,
        cursor: str | None = None,
        types: Sequence[str] = (),
        states: Sequence[str] = (),
    ) -> dict[str, Any]:
        """Delegate to the workflow store service using the same runtime."""
        return _runtime_workflow_store.history_payload(
            self,
            limit=limit,
            cursor=cursor,
            types=types,
            states=states,
            _ports=_runtime_workflow_store_dependencies(),
        )

    def prepare_requirement_clarification(self, payload: Mapping[str, Any], *, asynchronous=False) -> dict[str, Any]:
        return _runtime_clarification.prepare_requirement_clarification(self, payload, asynchronous=asynchronous)

    def cancel_requirement_clarification(self, identity: str) -> dict[str, Any]:
        return _runtime_clarification.cancel_requirement_clarification(self, identity)

    def get_requirement_clarification(self, identity: str) -> dict[str, Any]:
        return _runtime_clarification.get_requirement_clarification(self, identity)

    def resolve_requirement_clarification(self, identity: str, payload: Mapping[str, Any]) -> dict[str, Any]:
        return _runtime_clarification.resolve_requirement_clarification(self, identity, payload)

    def start_semantic_action_workflow(
        self,
        payload: Mapping[str, Any],
        *,
        retry_of: str | None = None,
        requirement_checkpoint: Mapping[str, Any] | None = None,
        semantic_action_checkpoint: Mapping[str, Any] | None = None,
    ) -> CanonicalWorkflowJob:
        """Delegate to the semantic admission service using the same runtime."""
        return _runtime_semantic_admission.start_semantic_action_workflow(
            self,
            payload,
            retry_of=retry_of,
            requirement_checkpoint=requirement_checkpoint,
            semantic_action_checkpoint=semantic_action_checkpoint,
            _ports=_runtime_semantic_admission_dependencies(),
        )

    def _execute_semantic_action_workflow(
        self,
        workflow_id: str,
        cancel_event: threading.Event,
    ) -> None:
        """Delegate to the semantic execution service using the same runtime."""
        return _runtime_semantic_execution._execute_semantic_action_workflow(
            self, workflow_id, cancel_event, _ports=_runtime_semantic_execution_dependencies(),
        )

    def _execute_frozen_document_model(self, job: CanonicalWorkflowJob, *, cancelled=None) -> None:
        """Delegate to the semantic execution service using the same runtime."""
        return _runtime_semantic_execution._execute_frozen_document_model(
            self, job, cancelled=cancelled, _ports=_runtime_semantic_execution_dependencies(),
        )

    def submit_semantic_action_fidelity(
        self,
        workflow_id: str,
        evidence: Mapping[str, Any],
    ) -> CanonicalWorkflowJob:
        """Delegate to the proof control service using the same runtime."""
        return _runtime_proof_control.submit_semantic_action_fidelity(
            self, workflow_id, evidence, _ports=_runtime_proof_control_dependencies(),
        )


    def start_semantic_v3_workflow(
        self,
        payload: Mapping[str, Any],
        *,
        retry_of: str | None = None,
    ) -> CanonicalWorkflowJob:
        """Delegate to the workflow lifecycle service using the same runtime."""
        return _runtime_workflow_lifecycle.start_semantic_v3_workflow(
            self, payload, retry_of=retry_of, _ports=_runtime_workflow_lifecycle_dependencies(),
        )

    def resume_semantic_v3_workflow(
        self,
        workflow_id: str,
        payload: Mapping[str, Any],
    ) -> CanonicalWorkflowJob:
        """Delegate to the workflow lifecycle service using the same runtime."""
        return _runtime_workflow_lifecycle.resume_semantic_v3_workflow(
            self, workflow_id, payload, _ports=_runtime_workflow_lifecycle_dependencies(),
        )

    def _execute_semantic_v3_workflow(
        self,
        workflow_id: str,
        cancel_event: threading.Event,
    ) -> None:
        """Delegate to the workflow lifecycle service using the same runtime."""
        return _runtime_workflow_lifecycle._execute_semantic_v3_workflow(
            self, workflow_id, cancel_event, _ports=_runtime_workflow_lifecycle_dependencies(),
        )

    def start_sketch_workflow(
        self,
        payload: Mapping[str, Any],
        *,
        retry_of: str | None = None,
    ) -> CanonicalWorkflowJob:
        """Delegate to the sketch service using the same runtime."""
        return _runtime_sketch.start_sketch_workflow(
            self, payload, retry_of=retry_of, _ports=_runtime_sketch_dependencies(),
        )

    @staticmethod
    def _sketch_proof_endpoint(verification: Mapping[str, Any]) -> dict[str, Any]:
        """Delegate to the sketch service using the same runtime."""
        return _runtime_sketch._sketch_proof_endpoint(
            verification, _ports=_runtime_sketch_dependencies(),
        )

    def _execute_sketch_workflow(self, workflow_id: str, cancel_event: threading.Event) -> None:
        """Delegate to the sketch service using the same runtime."""
        return _runtime_sketch._execute_sketch_workflow(
            self, workflow_id, cancel_event, _ports=_runtime_sketch_dependencies(),
        )

    def start_generation_workflow(
        self,
        payload: Mapping[str, Any],
        *,
        retry_of: str | None = None,
    ) -> CanonicalWorkflowJob:
        """Delegate to the workflow lifecycle service using the same runtime."""
        return _runtime_workflow_lifecycle.start_generation_workflow(
            self, payload, retry_of=retry_of, _ports=_runtime_workflow_lifecycle_dependencies(),
        )

    def retry_generation_workflow(self, workflow_id: str) -> CanonicalWorkflowJob:
        """Delegate to the workflow lifecycle service using the same runtime."""
        return _runtime_workflow_lifecycle.retry_generation_workflow(
            self, workflow_id, _ports=_runtime_workflow_lifecycle_dependencies(),
        )

    def cancel_generation_workflow(self, workflow_id: str) -> tuple[CanonicalWorkflowJob, bool]:
        """Delegate to the workflow lifecycle service using the same runtime."""
        return _runtime_workflow_lifecycle.cancel_generation_workflow(
            self, workflow_id, _ports=_runtime_workflow_lifecycle_dependencies(),
        )

    def _execute_generation_workflow(self, workflow_id: str, cancel_event: threading.Event) -> None:
        """Delegate to the workflow lifecycle service using the same runtime."""
        return _runtime_workflow_lifecycle._execute_generation_workflow(
            self, workflow_id, cancel_event, _ports=_runtime_workflow_lifecycle_dependencies(),
        )

    def _queue_job(self, job: BenchmarkJob) -> BenchmarkJob:
        """Delegate to the checks service using the same runtime."""
        return _runtime_checks._queue_job(
            self, job, _ports=_runtime_checks_dependencies(),
        )

    def start_run(self, payload: Mapping[str, Any]) -> BenchmarkJob:
        """Delegate to the checks service using the same runtime."""
        return _runtime_checks.start_run(
            self, payload, _ports=_runtime_checks_dependencies(),
        )

    def _decode_candidate(self, payload: Mapping[str, Any]) -> tuple[str, bytes]:
        """Delegate to the checks service using the same runtime."""
        return _runtime_checks._decode_candidate(
            self, payload, _ports=_runtime_checks_dependencies(),
        )

    def start_candidate_run(self, payload: Mapping[str, Any]) -> BenchmarkJob:
        """Delegate to the checks service using the same runtime."""
        return _runtime_checks.start_candidate_run(
            self, payload, _ports=_runtime_checks_dependencies(),
        )

    def start_generic_check(self, payload: Mapping[str, Any]) -> BenchmarkJob:
        """Delegate to the checks service using the same runtime."""
        return _runtime_checks.start_generic_check(
            self, payload, _ports=_runtime_checks_dependencies(),
        )

    def _prepare_candidate(
        self,
        *,
        job_dir: Path,
        case_id: str,
        filename: str,
        data: bytes,
    ) -> None:
        """Delegate to the checks service using the same runtime."""
        return _runtime_checks._prepare_candidate(
            self,
            job_dir=job_dir,
            case_id=case_id,
            filename=filename,
            data=data,
            _ports=_runtime_checks_dependencies(),
        )

    def get_job(self, job_id: str) -> BenchmarkJob | None:
        """Delegate to the checks service using the same runtime."""
        return _runtime_checks.get_job(
            self, job_id, _ports=_runtime_checks_dependencies(),
        )

    def cancel_job(self, job_id: str) -> tuple[BenchmarkJob, bool]:
        """Delegate to the checks service using the same runtime."""
        return _runtime_checks.cancel_job(
            self, job_id, _ports=_runtime_checks_dependencies(),
        )

    def _update_job(self, job_id: str, **changes: Any) -> None:
        """Delegate to the checks service using the same runtime."""
        return _runtime_checks._update_job(
            self, job_id, _ports=_runtime_checks_dependencies(), **changes,
        )

    def _execute_run(self, job_id: str, cancel_event: threading.Event) -> None:
        """Delegate to the checks service using the same runtime."""
        return _runtime_checks._execute_run(
            self, job_id, cancel_event, _ports=_runtime_checks_dependencies(),
        )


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
    request_read_seconds = 15.0
    rejected_body_seconds = 0.1

    def setup(self) -> None:
        super().setup()
        from sylph_tr.runtime.api.http_io import DeadlineSocketReader
        self.rfile.close()
        self._request_reader = DeadlineSocketReader(self.connection, self.request_read_seconds)
        self.rfile = io.BufferedReader(self._request_reader)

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
                "Authorization, Content-Type, Prefer, X-Sylph-TR-Client, "
                "X-Sylph-TR-Checker-Token, "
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
        # Request deadlines do not become the response's write allowance.
        self.connection.settimeout(self.request_read_seconds)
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

    @staticmethod
    def _trusted_callback(path: str, method: str) -> bool:
        if method != "POST":
            return False
        return bool(
            re.fullmatch(r"/api/generation-requests/[0-9a-f]{24}/agent-result", path)
            or re.fullmatch(r"/api/obligation-attempts/[0-9a-f]{24}/evidence", path)
        )

    @staticmethod
    def _heavy_request(path: str, method: str) -> bool:
        if method != "POST":
            return False
        return path in {
            "/api/runs",
            "/api/candidate-runs",
            "/api/checks",
            "/api/generation-workflows",
            "/api/direct-generation-workflows",
            "/api/rag/retrieve",
            "/api/capability-smokes",
            "/api/lora/v7/prepare",
        } or bool(
            re.fullmatch(r"/api/generation-requests/[0-9a-f]{24}/deepseek-run", path)
            or re.fullmatch(r"/api/generation-workflows/[0-9a-f]{24}/retry", path)
        )

    def _admit_request(self, path: str, method: str) -> bool:
        if path == "/api/health":
            return self._admit_offline_request(path, method)
        if not self._trusted_callback(path, method) and not self.server.runtime.security.authorize(
            self.headers.get("Authorization")
        ):
            self._discard_rejected_request_body(method)
            self._send_json(
                HTTPStatus.UNAUTHORIZED,
                {
                    "error": "authentication_required",
                    "message": "需要有效的 Sylph-TR Console Bearer token。",
                },
                extra_headers={"WWW-Authenticate": 'Bearer realm="sylph-tr"'},
            )
            return False
        if not self._admit_offline_request(path, method):
            return False
        admitted, retry_after = self.server.runtime.security.admit(
            self.client_address[0], heavy=self._heavy_request(path, method)
        )
        if not admitted:
            self._discard_rejected_request_body(method)
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {
                    "error": "rate_limit_exceeded",
                    "message": "请求频率超过后端安全策略，请稍后重试。",
                    "retry_after_seconds": retry_after,
                },
                extra_headers={"Retry-After": str(retry_after)},
            )
            return False
        return True

    def _admit_offline_request(self, path: str, method: str) -> bool:
        if not getattr(self.server.runtime, "offline_console", False):
            return True
        from sylph_tr.runtime.api.offline_console import request_allowed
        if request_allowed(path, method, parse_qs(urlsplit(self.path).query, keep_blank_values=True)):
            return True
        self._discard_rejected_request_body(method)
        self._send_json(HTTPStatus.FORBIDDEN, {
            "error": "offline_console_operation_disabled", "accepted": False,
            "message": "离线展示模式禁止该操作；可运行公开编译准备或查看已保存报告。模型、检索初始化和证明未执行。"})
        return False

    def _discard_rejected_request_body(self, method: str) -> None:
        """Drain bounded POST bodies so Windows does not reset the JSON response."""

        if method != "POST":
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return
        maximum = max(MAX_CANDIDATE_REQUEST_BYTES, MAX_GENERATION_REQUEST_BYTES)
        if 0 < length <= maximum:
            self._request_reader.shorten(self.rejected_body_seconds)
            try:
                self.rfile.read(length)
            except (TimeoutError, OSError):
                # The response closes the connection. Never reuse a reader
                # after a partial/timed-out request, including on Windows.
                self.close_connection = True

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
        if not self._admit_request(path, "GET"):
            return
        clarification_match = re.fullmatch(r"/api/requirement-clarifications/([0-9a-f]{24})", path)
        if clarification_match:
            try:
                value = self.server.runtime.get_requirement_clarification(clarification_match[1])
            except KeyError:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "clarification_not_found"})
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_clarification", "message": str(exc)})
            else:
                self._send_json(HTTPStatus.OK, value)
            return
        if path == "/api/history":
            query = parse_qs(urlsplit(self.path).query)
            try:
                raw_limit = query.get("limit", [None])[0]
                limit = 25 if raw_limit is None else int(raw_limit)
                if not 1 <= limit <= 100:
                    raise ValueError("history limit must be between 1 and 100")
                types = [item for raw in query.get("type", []) for item in raw.split(",") if item]
                states = [item for raw in query.get("state", []) for item in raw.split(",") if item]
                payload = self.server.runtime.history_payload(
                    limit=limit, cursor=query.get("cursor", [None])[0], types=types, states=states,
                )
            except ValueError as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request", "message": str(exc)})
                return
            self._send_json(HTTPStatus.OK, payload)
            return
        if path == "/api/health":
            if parse_qs(urlsplit(self.path).query).get("probe") == ["rag"]:
                from sylph_tr.rag.readiness import asynchronous_retrieval_probe
                state = asynchronous_retrieval_probe(self.server.runtime, start=True)
                status = HTTPStatus.OK if state["ready"] else HTTPStatus.ACCEPTED if state["state"] == "initializing" else HTTPStatus.SERVICE_UNAVAILABLE
                self._send_json(status, {"schema_version": "sylph-tr.rag-async-readiness/1.0", "rag": state})
                return
            if parse_qs(urlsplit(self.path).query).get("probe") == ["liveness"]:
                from sylph_tr.rag.readiness import lightweight_rag_state
                self._send_json(HTTPStatus.OK, {"schema_version": "sylph-tr.liveness/1.0",
                    "status": "alive", "readiness_attested": False,
                    "rag": lightweight_rag_state(self.server.runtime)})
                return
            try:
                status, payload = self.server.runtime.health()
            except RuntimeError as exc:
                if not (str(exc).startswith("loaded sylph_tr benchmark server does not match")
                        or str(exc).startswith("repository source is missing")):
                    raise
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {
                    "schema_version": "2.5", "status": "degraded", "error": "runtime_restart_required",
                    "message": "后台源码已变更，请受控重启服务后重试。",
                    "checks": {"sylph_tr": {"ok": False, "ready": False,
                        "message": "后台源码身份与工作区不一致，需要重启；旧证据不获得验收资格。"}},
                    "capabilities": {}, "accepted": False})
                return
            self._send_json(status, payload)
            return
        if path == "/api/runtime-identity":
            self._send_json(HTTPStatus.OK, self.server.runtime.runtime_identity())
            return
        if path == "/api/lora/v7":
            try:
                inventory = local_lora_runtime_status(self.server.runtime.repository_root)
                self._send_json(HTTPStatus.OK, {**v7_release_status(), "runtime": inventory,
                    "workflow_provider_implemented": True,
                    "production_workflow_enabled": inventory["configured"]})
            except (OSError, ValueError, KeyError, TypeError):
                self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "v7_evidence_unavailable", "accepted": False})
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
        if path == "/api/semantic-sketches-v3":
            self._send_json(HTTPStatus.SERVICE_UNAVAILABLE, {"error": "legacy_catalog_requires_hidden_oracle",
                "message": "Legacy catalog is unavailable without hidden-oracle access; configure a reviewed public RAG snapshot.",
                "sketches": [], "count": 0})
            return
        if path == "/api/protocol-sketches":
            sketches = list_protocol_sketches()
            library = verified_sketch_library()
            self._send_json(
                HTTPStatus.OK,
                {
                    "schema_version": "sylph-tr.protocol-sketch-registry/1.0",
                    "items": sketches,
                    "count": len(sketches),
                    "security_pattern_count": library["counts"]["security_patterns"],
                    "library_sha256": library["library_sha256"],
                    "authority_separation": library["authority_separation"],
                    "llm_selection_contract": protocol_sketch_selection_contract(),
                    "raw_tamarin_from_caller_allowed": False,
                    "raw_protocol_dsl_from_caller_allowed": False,
                },
            )
            return
        sketch_prefix = "/api/protocol-sketches/"
        if path.startswith(sketch_prefix):
            sketch_id = path[len(sketch_prefix) :]
            try:
                self._send_json(HTTPStatus.OK, get_protocol_sketch(sketch_id))
            except ProtocolSketchError as exc:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "not_found", "message": str(exc)},
                )
            return
        direct_workflow_prefix = "/api/direct-generation-workflows/"
        if path.startswith(direct_workflow_prefix):
            workflow_id = path[len(direct_workflow_prefix) :]
            if not re.fullmatch(r"[0-9a-f]{24}", workflow_id):
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "not_found", "message": "direct generation workflow was not found"},
                )
                return
            workflow = self.server.runtime.get_direct_generation_workflow(workflow_id)
            if workflow is None:
                self._send_json(
                    HTTPStatus.NOT_FOUND,
                    {"error": "not_found", "message": "direct generation workflow was not found"},
                )
                return
            self._send_json(HTTPStatus.OK, workflow.public_dict())
            return
        capability_smoke_prefix = "/api/capability-smokes/"
        if path.startswith(capability_smoke_prefix):
            smoke_id = path[len(capability_smoke_prefix) :]
            if not smoke_id or "/" in smoke_id:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "message": "capability smoke was not found"})
                return
            try:
                smoke = self.server.runtime.get_capability_smoke(smoke_id)
            except (OSError, ValueError, json.JSONDecodeError):
                smoke = None
            if smoke is None:
                self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "message": "capability smoke was not found"})
                return
            self._send_json(HTTPStatus.OK, smoke)
            return
        workflow_prefix = "/api/generation-workflows/"
        if path.startswith(workflow_prefix):
            workflow_id = path[len(workflow_prefix) :]
            if workflow_id.endswith("/model"):
                target_id = workflow_id[:-6]
                try:
                    raw = self.server.runtime.download_generation_model(target_id)
                except KeyError:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found"})
                    return
                except (ValueError, OSError) as exc:
                    self._send_json(HTTPStatus.CONFLICT, {"error": "needs_revalidation", "message": str(exc)})
                    return
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Content-Disposition", f'attachment; filename="{target_id}.spthy"')
                self.send_header("X-Content-SHA256", hashlib.sha256(raw).hexdigest())
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(raw)
                return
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
        if not self._admit_request(path, "POST"):
            return
        clarification_match = re.fullmatch(r"/api/requirement-clarifications/([0-9a-f]{24})/(resolve|cancel)", path)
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
        workflow_action: tuple[str, str] | None = None
        workflow_prefix = "/api/generation-workflows/"
        if path.startswith(workflow_prefix):
            suffix = path[len(workflow_prefix) :].split("/")
            if (
                len(suffix) == 2
                and re.fullmatch(r"[0-9a-f]{24}", suffix[0])
                and suffix[1] in {"cancel", "retry", "pause", "resume", "semantic-fidelity"}
            ):
                workflow_action = (suffix[1], suffix[0])
        direct_workflow_action: tuple[str, str] | None = None
        direct_workflow_prefix = "/api/direct-generation-workflows/"
        if path.startswith(direct_workflow_prefix):
            suffix = path[len(direct_workflow_prefix) :].split("/")
            if (
                len(suffix) == 2
                and re.fullmatch(r"[0-9a-f]{24}", suffix[0])
                and suffix[1] in {"cancel", "semantic-fidelity"}
            ):
                direct_workflow_action = (suffix[1], suffix[0])
        run_action: tuple[str, str] | None = None
        run_prefix = "/api/runs/"
        if path.startswith(run_prefix):
            suffix = path[len(run_prefix) :].split("/")
            if (
                len(suffix) == 2
                and re.fullmatch(r"[0-9a-f]{16}", suffix[0])
                and suffix[1] == "cancel"
            ):
                run_action = (suffix[1], suffix[0])
        if (
            path
            not in {
                "/api/runs",
                "/api/candidate-runs",
                "/api/checks",
                "/api/generation-workflows",
                "/api/requirement-clarifications",
                "/api/direct-generation-workflows",
                "/api/rag/retrieve",
                "/api/capability-smokes",
                "/api/lora/v7/prepare",
            }
            and obligation_action is None
            and generation_action is None
            and workflow_action is None
            and direct_workflow_action is None
            and run_action is None
            and clarification_match is None
        ):
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": "not_found", "message": "接口不存在。"},
            )
            return
        requires_console_header = not self._trusted_callback(path, "POST")
        if (
            requires_console_header
            and self.headers.get("X-Sylph-TR-Client") != "benchmark-console"
        ):
            self._discard_rejected_request_body("POST")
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
        elif path == "/api/lora/v7/prepare":
            request_limit = 256000
        elif path in {"/api/generation-workflows", "/api/direct-generation-workflows", "/api/requirement-clarifications"} or clarification_match:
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
            # A body may exceed this route's limit yet remain within the global
            # bounded drain limit. Discard it under the rejection deadline so
            # Windows can deliver the 413 response before closing the socket.
            self._discard_rejected_request_body("POST")
            self._send_json(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE,
                {"error": "request_too_large", "message": "请求体过大。"},
            )
            return
        try:
            raw = self.rfile.read(content_length)
        except TimeoutError:
            self._send_json(HTTPStatus.REQUEST_TIMEOUT, {"error": "request_read_timeout", "message": "请求读取超时。"})
            return
        except OSError:
            self.close_connection = True
            return
        try:
            if len(raw) != content_length:
                raise ValueError("请求体不完整")
            # Reject duplicate keys before interpretation/confirmation can lose
            # the original meaning through last-value-wins JSON decoding.
            # Route-specific schemas still own their distinct input contracts.
            payload = strict_json_loads(raw or b"{}", max_bytes=request_limit)
            if not isinstance(payload, dict):
                raise ValueError("请求体必须是 JSON object")
            response_status = HTTPStatus.ACCEPTED
            response_headers: dict[str, str] = {}
            if path == "/api/lora/v7/prepare":
                response_payload = prepare_v7_candidate_input(payload)
                response_status = HTTPStatus.OK
            elif path == "/api/requirement-clarifications":
                asynchronous = self.headers.get('Prefer') == 'respond-async' and payload.get('intent') in (
                    'extract_protocol_requirements', 'start_requirement_auto_repair', 'resume_requirement_auto_repair')
                response_payload = self.server.runtime.prepare_requirement_clarification(payload, asynchronous=asynchronous)
                response_status = HTTPStatus.ACCEPTED if asynchronous else HTTPStatus.OK
                if asynchronous:
                    response_headers['Location'] = '/api/requirement-clarifications/' + response_payload['clarification_id']
            elif clarification_match:
                if clarification_match[2] == 'cancel':
                    if payload:
                        raise ValueError('clarification cancellation requires an empty request')
                    response_payload = self.server.runtime.cancel_requirement_clarification(clarification_match[1])
                else:
                    response_payload = self.server.runtime.resolve_requirement_clarification(clarification_match[1], payload)
                response_status = HTTPStatus.OK
            elif path == "/api/generation-workflows":
                # Omitted kind remains a wire-compatibility alias for legacy
                # clients. New UI, CLI, and experiments send semantic_action
                # explicitly and share this same storage/query endpoint.
                workflow_kind = str(payload.get("workflow_kind", "typed_dsl"))
                if workflow_kind == "online":
                    workflow = self.server.runtime.start_direct_generation_workflow(payload)
                elif workflow_kind == "semantic_action":
                    workflow = self.server.runtime.start_semantic_action_workflow(payload)
                elif workflow_kind == "semantic_v3":
                    workflow = self.server.runtime.start_semantic_v3_workflow(payload)
                elif workflow_kind == "typed_dsl":
                    workflow = self.server.runtime.start_generation_workflow(payload)
                elif workflow_kind == "sketch":
                    workflow = self.server.runtime.start_sketch_workflow(payload)
                else:
                    raise ValueError("workflow_kind must be semantic_action (canonical); semantic_v3, sketch, typed_dsl, and online are compatibility-only")
                response_payload = workflow.public_dict()
                response_status = HTTPStatus.ACCEPTED
                response_headers["Location"] = (
                    f"/api/generation-workflows/{workflow.workflow_id}"
                )
            elif path == "/api/direct-generation-workflows":
                workflow = self.server.runtime.start_direct_generation_workflow(payload)
                response_payload = workflow.public_dict()
                response_status = HTTPStatus.ACCEPTED
                response_headers["Location"] = (
                    f"/api/direct-generation-workflows/{workflow.workflow_id}"
                )
            elif direct_workflow_action is not None:
                action, workflow_id = direct_workflow_action
                if action == "cancel":
                    if payload:
                        raise ValueError("direct workflow cancel request body must be empty")
                    workflow, idempotent = self.server.runtime.cancel_direct_generation_workflow(
                        workflow_id
                    )
                    response_payload = {
                        **workflow.public_dict(),
                        "idempotent_replay": idempotent,
                    }
                    response_status = HTTPStatus.ACCEPTED
                else:
                    workflow = self.server.runtime.submit_direct_semantic_fidelity(
                        workflow_id, payload
                    )
                    response_payload = workflow.public_dict()
                    response_status = HTTPStatus.OK
            elif workflow_action is not None:
                action, workflow_id = workflow_action
                if action not in {"semantic-fidelity", "resume"} and payload:
                    raise ValueError(f"workflow {action} request body must be empty")
                if action == "semantic-fidelity":
                    target = self.server.runtime.get_generation_workflow(workflow_id)
                    if target is None:
                        raise KeyError(workflow_id)
                    if target.workflow_kind == "semantic_action":
                        workflow = self.server.runtime.submit_semantic_action_fidelity(
                            workflow_id, payload
                        )
                    elif target.workflow_kind == "online":
                        workflow = self.server.runtime.submit_direct_semantic_fidelity(
                            workflow_id, payload
                        )
                    else:
                        raise ValueError("semantic-fidelity submission is supported only for semantic_action and online workflows")
                    response_payload = workflow.public_dict()
                    response_status = HTTPStatus.OK
                elif action == "cancel":
                    workflow, idempotent = (
                        self.server.runtime.cancel_generation_workflow(workflow_id)
                    )
                    response_payload = {
                        **workflow.public_dict(),
                        "idempotent_replay": idempotent,
                    }
                    response_status = HTTPStatus.ACCEPTED
                elif action == "pause":
                    workflow = self.server.runtime.pause_semantic_action_workflow(workflow_id)
                    response_payload = workflow.public_dict()
                    response_status = HTTPStatus.ACCEPTED
                elif action == "resume":
                    target = self.server.runtime.get_generation_workflow(workflow_id)
                    if target is not None and target.workflow_kind == "semantic_v3":
                        raise LegacyV3RetiredError()
                    if target is None or target.workflow_kind != "semantic_action":
                        raise ValueError("legacy resume requires migration to current frozen host context")
                    workflow = self.server.runtime.resume_semantic_action_workflow(workflow_id, payload)
                    response_payload = workflow.public_dict()
                    response_status = HTTPStatus.ACCEPTED
                else:
                    workflow = self.server.runtime.retry_generation_workflow(
                        workflow_id
                    )
                    response_payload = workflow.public_dict()
                    response_status = HTTPStatus.ACCEPTED
                    response_headers["Location"] = (
                        f"/api/generation-workflows/{workflow.workflow_id}"
                    )
            elif run_action is not None:
                if payload:
                    raise ValueError("run cancel request body must be empty")
                job, idempotent = self.server.runtime.cancel_job(run_action[1])
                response_payload = {
                    **job.public_dict(),
                    "idempotent_replay": idempotent,
                }
                response_status = HTTPStatus.ACCEPTED
            elif path == "/api/capability-smokes":
                if payload:
                    raise ValueError("capability smoke request body must be empty")
                response_payload = self.server.runtime.run_capability_smoke()
                response_status = HTTPStatus.OK
                response_headers["Location"] = (
                    f"/api/capability-smokes/{response_payload['smoke_id']}"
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
                    response_status = HTTPStatus.ACCEPTED
                    response_headers["Location"] = str(
                        response_payload.get("links", {}).get("workflow", "")
                    )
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
                and path != "/api/direct-generation-workflows"
                and path != "/api/requirement-clarifications"
                and path != "/api/rag/retrieve"
                and path != "/api/capability-smokes"
                and path != "/api/lora/v7/prepare"
                and obligation_action is None
                and generation_action is None
                and workflow_action is None
                and direct_workflow_action is None
                and run_action is None
                and clarification_match is None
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
        except KeyError:
            self._send_json(
                HTTPStatus.NOT_FOUND,
                {"error": "not_found", "message": "task was not found"},
            )
            return
        except TaskQueueFullError as exc:
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {
                    "error": "task_queue_full",
                    "message": str(exc),
                    "task_id": exc.task_id,
                },
                extra_headers={"Retry-After": "5"},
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
        except LegacyV3RetiredError as exc:
            self._send_json(
                HTTPStatus.GONE,
                {"error": exc.code, "message": str(exc), "workflow_kind": "semantic_v3"},
            )
            return
        except (json.JSONDecodeError, UnicodeDecodeError, ValueError, RecursionError) as exc:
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
    _assert_server_source_matches_repository(Path(repository_root))
    runtime = BenchmarkApiRuntime(
        repository_root=Path(repository_root),
        cases_path=Path(cases_path),
        artifacts_root=Path(artifacts_root),
        tamarin=tamarin,
        allowed_origins=frozenset(allowed_origins),
    )
    validate_bind_security(host, runtime.security.console_token)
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
