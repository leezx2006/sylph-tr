"""Bind end-to-end proof jobs to the host's authenticated proof queue."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.verification.resumable_proofs import (
    ResumableProofConfig, ResumableProofQueue,
)


_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


class NativeProofValidationBatch:
    """Authenticate many receipts under one live toolchain check per batch.

    Call ``finish`` before accepting any result. It rechecks every persisted
    manifest and the live toolchain after the batch; direct verification without
    a batch retains the stronger per-call check.
    """

    def __init__(self) -> None:
        self._queues: dict[tuple[Any, ...], ResumableProofQueue] = {}
        self._receipts: list[tuple[ResumableProofQueue, Mapping[str, Any]]] = []
        self._references: dict[tuple[str, str, str], dict[str, str]] = {}
        self._budget_groups: dict[tuple[ResumableProofQueue, str, int], int] = {}
        self._closed = False

    def queue(self, identity: tuple[Any, ...],
              config: ResumableProofConfig) -> ResumableProofQueue:
        if self._closed:
            raise ValueError("native proof queue validation batch is closed")
        if identity not in self._queues:
            # Construction fingerprints the currently live toolchain.
            self._queues[identity] = ResumableProofQueue(config)
        return self._queues[identity]

    @staticmethod
    def _persisted_receipt_matches(queue: ResumableProofQueue,
                                   manifest: Mapping[str, Any]) -> bool:
        try:
            run_id = manifest.get("run_id")
            if not isinstance(run_id, str):
                return False
            # The queue's HMAC, model, obligations and result checks still run
            # for every receipt. Only the expensive live fingerprint is batched.
            queue._validate_manifest(manifest, run_id)
            return dict(manifest) == queue._read(run_id)
        except (ValueError, OSError, TypeError, KeyError):
            return False

    def validate(self, queue: ResumableProofQueue,
                 manifest: Mapping[str, Any]) -> bool:
        if self._closed or queue not in self._queues.values():
            raise ValueError("native proof queue validation batch is invalid")
        if not self._persisted_receipt_matches(queue, manifest):
            return False
        self._receipts.append((queue, manifest))
        return True

    def track_reference(self, ref: Mapping[str, Any], label: str) -> None:
        if self._closed or label not in {"model", "result"}:
            raise ValueError("native proof queue validation batch is invalid")
        _read_ref(ref, label)
        key = (ref["path"], ref["sha256"], label)
        self._references[key] = {"path": ref["path"], "sha256": ref["sha256"]}

    def track_budget_group(self, queue: ResumableProofQueue, group: str,
                           limit: int, used: int) -> None:
        if self._closed or queue not in self._queues.values():
            raise ValueError("native proof queue validation batch is invalid")
        key = (queue, group, limit)
        previous = self._budget_groups.setdefault(key, used)
        if previous != used:
            raise ValueError("native proof queue group changed during batch validation")

    def finish(self) -> None:
        if self._closed:
            raise ValueError("native proof queue validation batch is closed")
        self._closed = True
        for queue, manifest in self._receipts:
            if not self._persisted_receipt_matches(queue, manifest):
                raise ValueError("native proof queue changed during batch validation")
        for (_, _, label), ref in self._references.items():
            _read_ref(ref, label)
        for (queue, group, limit), used in self._budget_groups.items():
            if queue._group_attempt_count(group, limit) != used:
                raise ValueError("native proof queue group changed during batch validation")
        for queue in self._queues.values():
            try:
                queue._assert_live_toolchain()
            except (ValueError, OSError, TypeError, KeyError) as exc:
                raise ValueError(
                    "native proof queue live toolchain changed during validation") from exc


def _read_ref(ref: Any, label: str) -> Any:
    if (not isinstance(ref, Mapping) or set(ref) != {"path", "sha256"}
            or not isinstance(ref["path"], str)
            or not Path(ref["path"]).is_absolute()
            or not isinstance(ref["sha256"], str)
            or not _SHA256.fullmatch(ref["sha256"])):
        raise ValueError(f"native proof queue {label} reference is invalid")
    path = Path(ref["path"])
    if path.is_symlink() or not path.is_file():
        raise ValueError(f"native proof queue {label} is missing or redirected")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != ref["sha256"]:
        raise ValueError(f"native proof queue {label} bytes changed")
    if label == "model":
        return raw
    try:
        return json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("native proof queue result is not JSON") from exc


def _authenticated_manifest(
    workflow: Mapping[str, Any], host_contract_root: Path,
    validation_batch: NativeProofValidationBatch | None = None,
) -> tuple[Mapping[str, Any], list[Mapping[str, Any]], Path]:
    if not isinstance(workflow, Mapping):
        raise ValueError("native proof queue workflow is invalid")
    root = Path(host_contract_root)
    if not root.is_absolute() or root.is_symlink() or not root.is_dir():
        raise ValueError("native proof queue host root is missing or redirected")
    expected_store = root.parent / "canonical-proof-store-v1"
    private = workflow.get("_semantic_action_result")
    if (not isinstance(private, Mapping)
            or private.get("schema_version") !=
               "sylph-tr.semantic-action-result-snapshot/1.0"
            or not isinstance(private.get("result"), Mapping)
            or private.get("sha256") != canonical_sha256(private["result"])):
        raise ValueError("native proof queue workflow result snapshot is missing or changed")
    result = private["result"]
    manifest = result.get("proof_queue")
    store_value = result.get("proof_queue_store_dir")
    if (not isinstance(store_value, str) or not Path(store_value).is_absolute()
            or not isinstance(manifest, Mapping)
            or not isinstance(manifest.get("lemmas"), list)
            or result.get("proofs") != workflow.get("proofs")):
        raise ValueError("native proof queue is missing from workflow result")
    options = workflow.get("options")
    if isinstance(options, Mapping) and type(options.get("tamarin_call_budget")) is int:
        expected_budget = {"policy": "workflow_proof_attempts/1",
                           "group": workflow.get("workflow_id"),
                           "limit": options["tamarin_call_budget"]}
        if manifest.get("attempt_budget") != expected_budget:
            raise ValueError("native proof queue budget differs from host workflow")
    store = Path(store_value)
    key = store / ".proof-evidence-key"
    if (store.is_symlink() or not store.is_dir()
            or store.resolve() != expected_store.resolve()
            or key.is_symlink() or not key.is_file()
            or len(key.read_bytes()) != 32
            or not (store / "jobs").is_dir()
            or not (store / "verified-cache").is_dir()):
        raise ValueError("native proof queue trust store is missing or redirected")
    rows = [row for row in manifest["lemmas"]
            if isinstance(row, Mapping) and isinstance(row.get("result"), Mapping)]
    if (not rows or not isinstance(workflow.get("proofs"), list)
            or workflow["proofs"] != [
                {**row["result"], "property_kind": row.get("property_kind")}
                for row in rows]):
        raise ValueError("native proof queue job coverage differs from workflow")
    first = rows[0]["result"]
    parameters = first.get("proof_parameters")
    command = first.get("command")
    if (not isinstance(parameters, Mapping)
            or not isinstance(parameters.get("extra_args"), list)
            or not all(isinstance(arg, str) for arg in parameters["extra_args"])
            or type(parameters.get("max_output_chars")) is not int
            or type(parameters.get("max_attempts_per_lemma")) is not int
            or type(parameters.get("max_memory_bytes")) is not int
            or not isinstance(command, list) or not command
            or not isinstance(command[0], str)
            or not isinstance(first.get("timeout_seconds"), (int, float))):
        raise ValueError("native proof queue lacks a reproducible invocation")
    identity = (str(store.resolve()), command[0],
                tuple(parameters["extra_args"]), parameters["max_output_chars"],
                parameters["max_attempts_per_lemma"], parameters["max_memory_bytes"])
    config = ResumableProofConfig(
        tamarin=command[0], store_dir=store,
        timeout_seconds=float(first["timeout_seconds"]),
        extra_args=tuple(parameters["extra_args"]),
        max_output_chars=parameters["max_output_chars"],
        max_attempts_per_lemma=parameters["max_attempts_per_lemma"],
        max_memory_bytes=parameters["max_memory_bytes"])
    try:
        queue = (validation_batch.queue(identity, config)
                 if validation_batch is not None else ResumableProofQueue(config))
    except (OSError, ValueError, TypeError, KeyError) as exc:
        raise ValueError("native proof queue toolchain or contract cannot be loaded") from exc
    valid = (validation_batch.validate(queue, manifest)
             if validation_batch is not None else queue.validate_evidence(manifest))
    if not valid:
        raise ValueError("native proof queue authentication or live toolchain failed")
    if isinstance(options, Mapping) and type(options.get("tamarin_call_budget")) is int:
        try:
            used = queue._group_attempt_count(
                workflow["workflow_id"], options["tamarin_call_budget"])
        except (ValueError, OSError, TypeError, KeyError) as exc:
            raise ValueError("native proof queue group budget cannot be authenticated") from exc
        if used > options["tamarin_call_budget"]:
            raise ValueError("native proof queue exceeded its host budget")
        if validation_batch is not None:
            validation_batch.track_budget_group(
                queue, workflow["workflow_id"], options["tamarin_call_budget"], used)
    if workflow.get("model_sha256") != manifest.get("model_sha256"):
        raise ValueError("native proof queue model differs from workflow")
    return manifest, rows, store


def verify_native_proof_manifest(
    workflow: Mapping[str, Any], host_contract_root: Path,
    validation_batch: NativeProofValidationBatch | None = None,
) -> int:
    """Verify the workflow's HMAC proof queue against its live host trust store."""
    _, rows, _ = _authenticated_manifest(workflow, host_contract_root,
                                         validation_batch)
    return len(rows)


def verify_native_proof_queue(
    workflow: Mapping[str, Any], proof_jobs: list[Any], host_contract_root: Path,
    validation_batch: NativeProofValidationBatch | None = None,
) -> int:
    """Bind copied raw proof jobs to the authenticated host queue.

    The host's existing local key is the trust anchor. Its OS-account owner and
    the external Tamarin installation are not independently attested here.
    """
    if not isinstance(proof_jobs, list):
        raise ValueError("native proof queue job list is invalid")
    if not proof_jobs:
        return 0
    manifest, rows, store = _authenticated_manifest(
        workflow, host_contract_root, validation_batch)
    if len(rows) != len(proof_jobs):
        raise ValueError("native proof queue job coverage differs from bundle")
    proof_root = (store / "jobs").resolve()
    for job, row in zip(proof_jobs, rows):
        native = row["result"]
        if (not isinstance(job, Mapping) or set(job) != {"model", "result"}
                or not isinstance(native.get("snapshot_path"), str)):
            raise ValueError("native proof queue result differs from workflow proof")
        model_ref = job["model"]
        snapshot = Path(native["snapshot_path"])
        if (not isinstance(model_ref, Mapping)
                or model_ref.get("path") != str(snapshot)
                or snapshot.is_symlink() or not snapshot.is_file()
                or not snapshot.resolve().is_relative_to(proof_root)
                or _read_ref(model_ref, "model") != snapshot.read_bytes()
                or model_ref.get("sha256") != manifest["model_sha256"]
                or _read_ref(job["result"], "result") != native):
            raise ValueError("native proof queue authenticated result or model differs from bundle")
        if validation_batch is not None:
            validation_batch.track_reference(model_ref, "model")
            validation_batch.track_reference(job["result"], "result")
    return len(rows)


__all__ = ["NativeProofValidationBatch", "verify_native_proof_manifest",
           "verify_native_proof_queue"]
