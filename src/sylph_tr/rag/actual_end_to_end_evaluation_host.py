"""Pinned inputs for a pre-acceptance, local-only end-to-end evaluation host.

This is an evaluation binding, not an alternate formal activation gate. The
ordinary API service still requires all five release-acceptance gates.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import os
from http import HTTPStatus
from http.server import ThreadingHTTPServer
from pathlib import Path
import re
from typing import Any, Mapping
from urllib.parse import urlsplit

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.actual_end_to_end_acceptance import (
    HOST_MAX_MODEL_CALL_BUDGET, HOST_TAMARIN_PROOF_ATTEMPT_BUDGET, SPEC_SCHEMA,
)
from sylph_tr.rag.actual_end_to_end_capture import _SPEC_FIELDS
from sylph_tr.rag.actual_end_to_end_preparation import (
    _check_config_pins, _validate_runtime_config,
)
from sylph_tr.runtime.api.security import is_loopback_host
from sylph_tr.acceptance.host_contracts import REGISTRY_SCHEMA
from sylph_tr.rag.reviewed_card_runtime import load_reviewed_card_runtime
from sylph_tr.rag.layer1_native_receipt import verify_layer1_submission
from sylph_tr.rag.evaluation_layer1_slot import (
    STAGE as EVALUATION_LAYER1_STAGE, evaluation_layer1_slot_identity,
    expected_evaluation_layer1_slot_record, verify_evaluation_layer1_slot,
)
from sylph_tr.rag.evaluation_arm_receipt import (
    STAGE as EVALUATION_ARM_STAGE, SLOT_STAGE as EVALUATION_SLOT_STAGE,
    CLAIM_STAGE as EVALUATION_CLAIM_STAGE,
    expected_evaluation_arm_record, expected_evaluation_slot_record,
    expected_evaluation_slot_claim_record,
)
from sylph_tr.runtime.api.server import (
    BenchmarkApiHandler, BenchmarkApiRuntime, BenchmarkApiServer,
)
from sylph_tr.requirements.requirement_outline import validate_outline_request


_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_ARMS = ("no_rag", "bm25", "selected")


def _pinned_json(path: Path, digest: str, label: str) -> Mapping[str, Any]:
    if (not path.is_absolute() or path.is_symlink() or not path.is_file()
            or not isinstance(digest, str) or not _SHA256.fullmatch(digest)):
        raise ValueError(f"evaluation {label} needs a direct absolute file and SHA-256")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError(f"evaluation {label} changed from its external SHA-256")
    try:
        value = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"evaluation {label} is not JSON") from exc
    if not isinstance(value, Mapping):
        raise ValueError(f"evaluation {label} must be a JSON object")
    return value


@dataclass(frozen=True)
class EvaluationHostBinding:
    run_spec_path: Path
    run_spec_sha256: str
    selected_config_path: Path
    selected_config_file_sha256: str
    bm25_config_path: Path
    bm25_config_file_sha256: str
    host_artifacts_root: Path
    arm: str
    bind_host: str
    console_token: str = field(repr=False)

    @property
    def config_path(self) -> Path | None:
        if self.arm == "no_rag":
            return None
        return self.bm25_config_path if self.arm == "bm25" else self.selected_config_path

    @property
    def formal_release_activated(self) -> bool:
        return False

    def revalidate(self) -> None:
        for path, digest, label in (
            (self.run_spec_path, self.run_spec_sha256, "run spec"),
            (self.selected_config_path, self.selected_config_file_sha256,
             "selected config"),
            (self.bm25_config_path, self.bm25_config_file_sha256, "BM25 config"),
        ):
            _pinned_json(path, digest, label)
        root = self.host_artifacts_root / "host-trust-v1"
        key_path = root / ".host-evidence-key"
        spec = _pinned_json(self.run_spec_path, self.run_spec_sha256, "run spec")
        if (root.is_symlink() or key_path.is_symlink() or not key_path.is_file()
                or hashlib.sha256(key_path.read_bytes()).hexdigest() !=
                   spec["host_evidence_key_sha256"]):
            raise ValueError("evaluation host evidence key changed during runtime")


def validate_evaluation_host_binding(
    *,
    run_spec_path: Path,
    expected_run_spec_sha256: str,
    selected_config_path: Path,
    expected_selected_config_sha256: str,
    bm25_config_path: Path,
    expected_bm25_config_sha256: str,
    host_artifacts_root: Path,
    arm: str,
    bind_host: str,
    console_token: str,
) -> EvaluationHostBinding:
    """Check externally pinned experiment inputs before a local host may start."""
    run_spec_path = Path(run_spec_path)
    selected_config_path = Path(selected_config_path)
    bm25_config_path = Path(bm25_config_path)
    host_artifacts_root = Path(host_artifacts_root)
    if (arm not in _ARMS or not isinstance(bind_host, str)
            or not is_loopback_host(bind_host)
            or not isinstance(console_token, str) or len(console_token.strip()) < 32):
        raise ValueError("evaluation host needs a known arm, loopback bind and strong console token")
    if (not host_artifacts_root.is_absolute() or host_artifacts_root.is_symlink()
            or not host_artifacts_root.is_dir()):
        raise ValueError("evaluation host artifacts root must be an existing direct absolute directory")
    trust_root = host_artifacts_root / "host-trust-v1"
    key_path = trust_root / ".host-evidence-key"
    if (trust_root.is_symlink() or not trust_root.is_dir()
            or key_path.is_symlink() or not key_path.is_file()):
        raise ValueError("evaluation host evidence key is missing or redirected")
    key = key_path.read_bytes()
    if len(key) != 32:
        raise ValueError("evaluation host evidence key must be 32 bytes")

    spec = _pinned_json(run_spec_path, expected_run_spec_sha256, "run spec")
    selected = _pinned_json(selected_config_path, expected_selected_config_sha256,
                            "selected config")
    bm25 = _pinned_json(bm25_config_path, expected_bm25_config_sha256,
                        "BM25 config")
    if (set(spec) != _SPEC_FIELDS or spec.get("schema_version") != SPEC_SCHEMA
            or spec.get("arms") != list(_ARMS)
            or spec.get("host_contract_root") != str(trust_root)
            or spec.get("host_evidence_key_sha256") != hashlib.sha256(key).hexdigest()
            or spec.get("host_config_sha256") != canonical_sha256(selected)
            or spec.get("bm25_host_config_sha256") != canonical_sha256(bm25)
            or spec.get("selected_backend") != selected.get("backend")
            or spec.get("release_sha256") != selected.get("expected_release_sha256")
            or spec.get("provider") not in {"deepseek", "codex_app_cli"}
            or not isinstance(spec.get("model"), str) or not spec["model"].strip()
            or spec.get("sampling_seed_control") not in {
                "provider_seed_verified", "provider_seed_unavailable_repeated_runs"}
            or type(spec.get("model_call_budget")) is not int
            or not 1 <= spec["model_call_budget"] <= HOST_MAX_MODEL_CALL_BUDGET
            or type(spec.get("tamarin_call_budget")) is not int
            or spec["tamarin_call_budget"] != HOST_TAMARIN_PROOF_ATTEMPT_BUDGET):
        raise ValueError("evaluation run spec differs from the host, release or budget pins")
    options = spec.get("common_workflow_options")
    if (not isinstance(options, Mapping)
            or options.get("provider") != spec["provider"]
            or options.get("model") != spec["model"]
            or type(options.get("model_call_budget")) is not int
            or options["model_call_budget"] != spec["model_call_budget"]
            or type(options.get("tamarin_call_budget")) is not int
            or options["tamarin_call_budget"] != spec["tamarin_call_budget"]
            or "text_rag_enabled" in options):
        raise ValueError("evaluation common workflow options differ from the run spec")
    tasks, repetitions = spec.get("tasks"), spec.get("repetitions")
    if (not isinstance(tasks, list) or not 12 <= len(tasks) <= 24
            or any(not isinstance(row, Mapping)
                   or set(row) != {"task_id", "source_request_sha256"}
                   or not isinstance(row["task_id"], str) or not row["task_id"].strip()
                   or not isinstance(row["source_request_sha256"], str)
                   or not _SHA256.fullmatch(row["source_request_sha256"])
                   for row in tasks)
            or len({row["task_id"] for row in tasks}) != len(tasks)
            or len({row["source_request_sha256"] for row in tasks}) != len(tasks)
            or not isinstance(repetitions, list) or len(repetitions) < 3
            or any(type(value) is not int or value < 0 for value in repetitions)
            or len(set(repetitions)) != len(repetitions)):
        raise ValueError("evaluation run spec task or repetition coverage is invalid")

    _check_config_pins(selected, bm25)
    # The lexical configuration also verifies the shared release, source and
    # hierarchy for no-RAG. Control arms must not open the selected vector
    # artifacts or encoder; full backend validation belongs to preparation.
    if arm == "selected":
        _validate_runtime_config(selected_config_path, selected)
    else:
        _validate_runtime_config(bm25_config_path, bm25)
    if (hashlib.sha256(run_spec_path.read_bytes()).hexdigest() != expected_run_spec_sha256
            or hashlib.sha256(selected_config_path.read_bytes()).hexdigest() !=
               expected_selected_config_sha256
            or hashlib.sha256(bm25_config_path.read_bytes()).hexdigest() !=
               expected_bm25_config_sha256
            or hashlib.sha256(key_path.read_bytes()).hexdigest() !=
               spec["host_evidence_key_sha256"]):
        raise ValueError("evaluation pinned files changed during host preflight")
    return EvaluationHostBinding(
        run_spec_path, expected_run_spec_sha256,
        selected_config_path, expected_selected_config_sha256,
        bm25_config_path, expected_bm25_config_sha256,
        host_artifacts_root, arm, bind_host, console_token,
    )


class _PinnedReviewedRuntime:
    """Recheck the experiment pin alongside the ordinary card-runtime pin."""

    def __init__(self, runtime: Any, binding: EvaluationHostBinding) -> None:
        self._runtime = runtime
        self._binding = binding

    def __getattr__(self, name: str) -> Any:
        return getattr(self._runtime, name)

    def revalidate(self) -> None:
        self._binding.revalidate()
        self._runtime.revalidate()

    def close(self) -> None:
        self._runtime.close()


class EvaluationApiRuntime(BenchmarkApiRuntime):
    """The ordinary host workflow, admitted only for one frozen experiment arm."""

    _evaluation_binding: EvaluationHostBinding

    def _experiment_spec(self) -> Mapping[str, Any]:
        self._evaluation_binding.revalidate()
        return _pinned_json(self._evaluation_binding.run_spec_path,
                            self._evaluation_binding.run_spec_sha256, "run spec")

    def _frozen_clarification(self, identity: Any, spec: Mapping[str, Any]) -> dict[str, Any]:
        submitted = (self._contract_store.load_clarification(identity, "async-submission")
                     if isinstance(identity, str) else None)
        expected = {row["source_request_sha256"] for row in spec["tasks"]}
        digest = submitted.get("request_sha256") if isinstance(submitted, Mapping) else None
        if digest not in expected:
            raise ValueError("evaluation requires a frozen clarification submission")
        verified = verify_layer1_submission(
            self._evaluation_binding.host_artifacts_root / "host-trust-v1", identity,
            expected_request_sha256=digest)
        if verified["outcome"] != "ready":
            raise ValueError("evaluation requires a ready frozen clarification")
        task = next(row for row in spec["tasks"]
                    if row["source_request_sha256"] == digest)
        verify_evaluation_layer1_slot(
            self._evaluation_binding.host_artifacts_root / "host-trust-v1",
            spec, self._evaluation_binding.run_spec_sha256,
            task_id=task["task_id"], clarification_id=identity)
        return verified

    def prepare_requirement_clarification(self, payload: Mapping[str, Any]):
        spec = self._experiment_spec()
        request = {key: value for key, value in payload.items()
                   if key not in {"execution_mode", "submission_id",
                                  "evaluation_task_id"}}
        digest = canonical_sha256(request)
        if (payload.get("execution_mode") != "async"
                or digest not in {
                    row["source_request_sha256"] for row in spec["tasks"]}):
            raise ValueError("evaluation frozen Layer1 request is outside the task set")
        task_id = payload.get("evaluation_task_id")
        if (not isinstance(task_id, str)
                or not any(row["task_id"] == task_id
                           and row["source_request_sha256"] == digest
                           for row in spec["tasks"])):
            raise ValueError("evaluation Layer1 slot differs from frozen task")
        validate_outline_request(request)
        identity = payload.get("submission_id")
        record = expected_evaluation_layer1_slot_record(
            spec, self._evaluation_binding.run_spec_sha256,
            task_id=task_id, clarification_id=identity)
        slot_id = evaluation_layer1_slot_identity(
            self._evaluation_binding.run_spec_sha256, task_id)
        existing = self._contract_store.load_clarification(slot_id, EVALUATION_LAYER1_STAGE)
        if existing is None:
            try:
                self._contract_store.save_clarification(
                    slot_id, EVALUATION_LAYER1_STAGE, record)
            except FileExistsError:
                existing = self._contract_store.load_clarification(
                    slot_id, EVALUATION_LAYER1_STAGE)
        if existing is not None and existing != record:
            raise ValueError("evaluation Layer1 slot is already claimed by another submission")
        verify_evaluation_layer1_slot(
            self._evaluation_binding.host_artifacts_root / "host-trust-v1",
            spec, self._evaluation_binding.run_spec_sha256,
            task_id=task_id, clarification_id=identity)
        return super().prepare_requirement_clarification({
            **request, "execution_mode": "async", "submission_id": identity})

    def resolve_requirement_clarification(self, identity: str, payload: Mapping[str, Any]):
        spec = self._experiment_spec()
        submitted = self._contract_store.load_clarification(identity, "async-submission")
        if (not isinstance(submitted, Mapping)
                or submitted.get("request_sha256") not in {
                    row["source_request_sha256"] for row in spec["tasks"]}):
            raise ValueError("evaluation resolution needs a frozen Layer1 submission")
        task = next(row for row in spec["tasks"]
                    if row["source_request_sha256"] == submitted["request_sha256"])
        verify_evaluation_layer1_slot(
            self._evaluation_binding.host_artifacts_root / "host-trust-v1",
            spec, self._evaluation_binding.run_spec_sha256,
            task_id=task["task_id"], clarification_id=identity)
        return super().resolve_requirement_clarification(identity, payload)

    def start_semantic_action_workflow(self, payload: Mapping[str, Any], **kwargs: Any):
        binding = self._evaluation_binding
        spec = self._experiment_spec()
        expected = binding.arm != "no_rag"
        if payload.get("text_rag_enabled") is not expected:
            raise ValueError("evaluation arm requires the frozen text_rag_enabled value")
        options = {key: value for key, value in spec["common_workflow_options"].items()
                   if key not in {"model_call_budget", "tamarin_call_budget"}}
        dynamic = {"workflow_kind", "clarification_id", "natural_language",
                   "evaluation_task_id", "evaluation_repetition",
                   "document_contract", "requirement_environment", "layer1_output"}
        if (any(payload.get(key) != value for key, value in options.items())
                or set(payload) - set(options) - dynamic - {"text_rag_enabled"}
                or payload.get("workflow_kind", "semantic_action") != "semantic_action"
                or kwargs.get("retry_of") is not None
                or kwargs.get("requirement_checkpoint") is not None
                or kwargs.get("semantic_action_checkpoint") is not None):
            raise ValueError("evaluation workflow differs from frozen workflow options")
        frozen = self._frozen_clarification(payload.get("clarification_id"), spec)
        task_id = payload.get("evaluation_task_id")
        repetition = payload.get("evaluation_repetition")
        if (not isinstance(task_id, str)
                or type(repetition) is not int
                or repetition not in spec["repetitions"]
                or not any(row["task_id"] == task_id
                           and row["source_request_sha256"] == frozen["request_sha256"]
                           for row in spec["tasks"])):
            raise ValueError("evaluation workflow slot differs from the frozen task or repetition")
        claim = expected_evaluation_slot_claim_record(
            spec, binding.run_spec_sha256,
            clarification_id=payload["clarification_id"],
            source_request_sha256=frozen["request_sha256"], arm=binding.arm,
            task_id=task_id, repetition=repetition)
        slot_id = claim["slot_id"]
        if self._contract_store.load_clarification(slot_id, EVALUATION_SLOT_STAGE) is not None:
            raise ValueError("evaluation workflow slot is already claimed")
        if self._reviewed_card_runtime is not None:
            self._reviewed_card_runtime.revalidate()
        try:
            self._contract_store.save_clarification(
                slot_id, EVALUATION_CLAIM_STAGE, claim)
        except FileExistsError as exc:
            raise ValueError("evaluation workflow slot is already claimed") from exc
        runtime_payload = {name: value for name, value in payload.items()
                           if name not in {"evaluation_task_id", "evaluation_repetition"}}
        job = super().start_semantic_action_workflow(runtime_payload, **kwargs)
        record = expected_evaluation_arm_record(
            spec, binding.run_spec_sha256, workflow_id=job.workflow_id,
            clarification_id=payload["clarification_id"],
            source_request_sha256=frozen["request_sha256"], arm=binding.arm,
            task_id=task_id, repetition=repetition)
        try:
            self._contract_store.save_clarification(
                job.workflow_id, EVALUATION_ARM_STAGE, record)
            self._contract_store.save_clarification(
                slot_id, EVALUATION_SLOT_STAGE,
                expected_evaluation_slot_record(record))
        except Exception as exc:
            # A scheduled but unreceipted job must never be eligible for capture.
            # Cancellation is best-effort because the worker may already be active.
            try:
                self.cancel_generation_workflow(job.workflow_id)
            except Exception:
                pass
            if isinstance(exc, FileExistsError):
                raise ValueError("evaluation workflow or slot receipt already exists") from exc
            raise
        return job

    def start_generation_workflow(self, *args: Any, **kwargs: Any):
        raise ValueError("evaluation host only permits semantic_action workflows")

    def start_semantic_v3_workflow(self, *args: Any, **kwargs: Any):
        raise ValueError("evaluation host only permits semantic_action workflows")

    def start_sketch_workflow(self, *args: Any, **kwargs: Any):
        raise ValueError("evaluation host only permits semantic_action workflows")

    def start_direct_generation_workflow(self, *args: Any, **kwargs: Any):
        raise ValueError("evaluation host only permits semantic_action workflows")

    def retry_generation_workflow(self, *args: Any, **kwargs: Any):
        raise ValueError("evaluation host does not admit an unfrozen retry workflow")


class _EvaluationApiHandler(BenchmarkApiHandler):
    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path.rstrip("/") or "/"
        if (path not in {"/api/requirement-clarifications", "/api/generation-workflows"}
                and re.fullmatch(
                    r"/api/requirement-clarifications/[0-9a-f]{24}/resolve", path
                ) is None):
            self._discard_rejected_request_body("POST")
            self._send_json(HTTPStatus.NOT_FOUND,
                            {"error": "evaluation_endpoint_not_available"})
            return
        super().do_POST()


class EvaluationApiServer(BenchmarkApiServer):
    """The existing HTTP host with only the three experiment write endpoints."""

    def __init__(self, address: tuple[str, int], runtime: EvaluationApiRuntime) -> None:
        if address[0] != runtime._evaluation_binding.bind_host:
            raise ValueError("evaluation API bind differs from its frozen local host")
        ThreadingHTTPServer.__init__(self, address, _EvaluationApiHandler)
        self.runtime = runtime


def open_evaluation_runtime(
    binding: EvaluationHostBinding, *, tamarin: str | None = None,
) -> EvaluationApiRuntime:
    """Open the actual six-module host in a separate pre-acceptance process.

    Callers must expose it only on ``binding.bind_host`` with the bound token.
    The ordinary service startup path never calls this function.
    """
    if (os.environ.get("SYLPH_TR_REVIEWED_CARD_RUNTIME", "").strip()
            or os.environ.get("SYLPH_TR_REVIEWED_CARD_ACCEPTANCE", "").strip()):
        raise ValueError("evaluation host cannot inherit formal service activation environment")
    binding.revalidate()
    spec = _pinned_json(binding.run_spec_path, binding.run_spec_sha256, "run spec")
    repository_root = Path(__file__).resolve().parents[3]
    runtime = EvaluationApiRuntime(
        repository_root=repository_root,
        cases_path=repository_root / "benchmarks/sylph_tr_legacy/cases/smoke_executable",
        artifacts_root=binding.host_artifacts_root,
        tamarin=tamarin,
        console_token=binding.console_token,
        allowed_origins=frozenset(),
        max_model_calls_per_workflow=spec["model_call_budget"],
        host_task_registry={"schema_version": REGISTRY_SCHEMA, "tasks": {}},
        benchmark_rag_manifest={}, public_rag_manifest={},
        trusted_public_rag_catalog=[],
        deepseek_model=spec["model"] if spec["provider"] == "deepseek" else None,
        codex_model=spec["model"] if spec["provider"] == "codex_app_cli" else None,
    )
    try:
        if runtime._reviewed_card_runtime is not None:
            raise ValueError("evaluation host inherited a formal reviewed-card service")
        runtime._evaluation_binding = binding
        if binding.config_path is not None:
            reviewed = load_reviewed_card_runtime(
                binding.config_path, repository_root=repository_root)
            runtime._reviewed_card_runtime = _PinnedReviewedRuntime(reviewed, binding)
            runtime.public_rag_manifest = reviewed.snapshot.release.manifest
            runtime.trusted_public_rag_catalog = reviewed.snapshot.documents
        return runtime
    except BaseException:
        runtime.close()
        raise


__all__ = ["EvaluationHostBinding", "EvaluationApiRuntime", "EvaluationApiServer",
           "validate_evaluation_host_binding", "open_evaluation_runtime"]
