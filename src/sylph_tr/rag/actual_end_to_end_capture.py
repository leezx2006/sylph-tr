"""Collect a frozen comparison from the host's existing native artifacts.

This is a read-only host capture. It writes an unreviewed runs file and a blank
review template, never a release-acceptable end-to-end bundle.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.actual_end_to_end_acceptance import (
    HOST_MAX_MODEL_CALL_BUDGET, HOST_TAMARIN_PROOF_ATTEMPT_BUDGET,
    RUNS_SCHEMA, REVIEW_SCHEMA, SPEC_SCHEMA, _verify_budget_denial, _verify_model_call,
)
from sylph_tr.rag.layer1_native_receipt import verify_layer1_submission
from sylph_tr.rag.evaluation_layer1_slot import verify_evaluation_layer1_slot
from sylph_tr.rag.evaluation_arm_receipt import verify_evaluation_arm_receipt
from sylph_tr.rag.native_proof_receipt import (
    NativeProofValidationBatch, verify_native_proof_manifest,
)
from sylph_tr.runtime.providers.call_evidence import verify_native_retrieval_message


CAPTURE_PLAN_SCHEMA = "sylph-tr.rag-actual-end-to-end-capture-plan/1.0"
CAPTURE_REPORT_SCHEMA = "sylph-tr.rag-actual-end-to-end-capture-report/1.0"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[0-9a-f]{24}\Z")
_ARMS = ("no_rag", "bm25", "selected")
_TERMINAL = {"succeeded", "rejected", "failed", "cancelled", "interrupted"}
_SPEC_FIELDS = {
    "schema_version", "release_sha256", "host_config_sha256",
    "bm25_host_config_sha256", "selected_backend", "tasks", "repetitions",
    "sampling_seed_control", "arms", "provider", "model",
    "common_workflow_options", "model_call_budget", "tamarin_call_budget",
    "host_contract_root", "host_evidence_key_sha256",
}


def _bytes(value: Any) -> bytes:
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def _pinned_json(path: Path, expected_sha256: str, label: str) -> Any:
    if (not path.is_absolute() or path.is_symlink() or not path.is_file()
            or not isinstance(expected_sha256, str)
            or not _SHA256.fullmatch(expected_sha256)):
        raise ValueError(f"{label} path or external SHA-256 is invalid")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError(f"{label} changed from its external SHA-256")
    try:
        return json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{label} is not JSON") from exc


def _host_file(path: Path, root: Path, label: str) -> tuple[dict[str, str], Any]:
    base = root.resolve()
    if (path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(base)):
        raise ValueError(f"native {label} file is missing or redirected")
    raw = path.read_bytes()
    try:
        value = json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"native {label} file is not JSON") from exc
    return {"path": str(path), "sha256": hashlib.sha256(raw).hexdigest()}, value


def _model_directory(root: Path, relative: Any, *, provider: str) -> Path:
    if not isinstance(relative, str) or not relative or "\\" in relative:
        raise ValueError("native model-call directory identity is invalid")
    candidate = Path(relative)
    if (candidate.is_absolute() or candidate.drive or
            any(part in {"", ".", ".."} for part in candidate.parts)):
        raise ValueError("native model-call directory identity is invalid")
    if provider == "deepseek":
        if (len(candidate.parts) != 3 or candidate.parts[0] != "model-calls"
                or not all(_ID.fullmatch(part) for part in candidate.parts[1:])):
            raise ValueError("native model-call directory identity is invalid")
        base = root / "model-calls"
        directory = base / candidate.parts[1] / candidate.parts[2]
    elif provider == "codex_app_cli":
        if (len(candidate.parts) != 2
                or not _ID.fullmatch(candidate.parts[0])
                or not re.fullmatch(r"call-[0-9]{2,}-[0-9a-f]{24}", candidate.parts[1])):
            raise ValueError("native model-call directory identity is invalid")
        base = root / "generation-model-calls"
        directory = base / candidate
    else:
        raise ValueError("native model-call provider is invalid")
    host_base = root.resolve()
    if (base.is_symlink() or not base.resolve().is_relative_to(host_base)
            or not directory.resolve().is_relative_to(base.resolve())
            or directory.is_symlink() or not directory.is_dir()):
        raise ValueError("native model-call directory is missing or redirected")
    return directory


def _native_result(workflow: Mapping[str, Any]) -> Mapping[str, Any]:
    snapshot = workflow.get("_semantic_action_result")
    if (not isinstance(snapshot, Mapping)
            or snapshot.get("schema_version") != "sylph-tr.semantic-action-result-snapshot/1.0"
            or not isinstance(snapshot.get("result"), Mapping)
            or snapshot.get("sha256") != canonical_sha256(snapshot["result"])):
        raise ValueError("native workflow result snapshot is missing or changed")
    return snapshot["result"]


def _native_model_calls(workflow: Mapping[str, Any], spec: Mapping[str, Any],
                        root: Path) -> list[tuple[Path, bool]]:
    records = workflow.get("model_call_records")
    if not isinstance(records, list):
        raise ValueError("native workflow has no model-call ledger")
    calls: list[tuple[Path, bool]] = []
    denied = False
    for record in records:
        if isinstance(record, Mapping) and record.get("provider_called") is False:
            _verify_budget_denial(
                record, workflow_id=workflow["workflow_id"], model=spec["model"],
                native_count=len(calls), budget=spec["model_call_budget"],
                provider=spec["provider"])
            denied = True
            continue
        if denied or not isinstance(record, Mapping):
            raise ValueError("native model-call ledger changed after budget denial")
        key = "artifact_directory" if spec["provider"] == "deepseek" else "artifact_dir"
        directory = _model_directory(root, record.get(key), provider=spec["provider"])
        actual, _, succeeded = _verify_model_call(
            str(directory), workflow_id=workflow["workflow_id"],
            provider=spec["provider"], model=spec["model"])
        if actual != record:
            raise ValueError("native model-call ledger differs from its artifact directory")
        calls.append((directory, succeeded))
    if len(calls) > spec["model_call_budget"]:
        raise ValueError("native model calls exceed frozen budget")
    return calls


def _native_delivery(workflow: Mapping[str, Any], result: Mapping[str, Any],
                     calls: list[tuple[Path, bool]]) -> tuple[str, Mapping[str, Any]] | None:
    if not calls:
        return None
    contexts = result.get("retrieval_search_audit")
    if not isinstance(contexts, list):
        raise ValueError("native workflow lacks actual retrieval contexts")
    matches = []
    provider = workflow["options"]["provider"]
    request_name = "request.json" if provider == "deepseek" else "prompt.json"
    for directory, succeeded in calls:
        try:
            request = json.loads((directory / request_name).read_text(encoding="utf-8"))
            retrieval = json.loads((directory / "retrieval.json").read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("native model call lacks saved delivery inputs") from exc
        for context in contexts:
            if (isinstance(context, Mapping)
                    and context.get("schema_version") == "sylph-tr.retrieval-search-context/1.0"
                    and verify_native_retrieval_message(context, request, retrieval).get("passed") is True):
                matches.append((directory, succeeded, context))
    if not matches:
        raise ValueError("native workflow lacks a matching six-module model delivery")
    strict_claim = all(workflow.get(name) is True for name in (
        "accepted", "executability_proved", "security_goal_proved",
        "semantic_fidelity_passed"))
    eligible = [row for row in matches if row[1]] if strict_claim else matches
    if not eligible:
        raise ValueError("native accepted workflow has no successful model delivery")
    directory, _, context = eligible[-1]
    return str(directory), context


def _proof_results(workflow: Mapping[str, Any], result: Mapping[str, Any],
                   host_root: Path,
                   validation_batch: NativeProofValidationBatch | None = None,
                   ) -> list[tuple[dict[str, str], Mapping[str, Any]]]:
    rows = workflow.get("proofs")
    if not isinstance(rows, list):
        raise ValueError("native workflow proof list is missing")
    if "proofs" not in result:
        if (rows or workflow.get("state") not in {
                "failed", "rejected", "cancelled", "interrupted"}
                or workflow.get("accepted") is not False
                or "proof_queue" in result):
            raise ValueError("native workflow proof list differs from its result snapshot")
    elif result["proofs"] != rows:
        raise ValueError("native workflow proof list differs from its result snapshot")
    if not rows:
        return []
    verify_native_proof_manifest(
        workflow, host_root / "host-trust-v1",
        validation_batch=validation_batch)
    manifest = result.get("proof_queue")
    lemmas = manifest.get("lemmas") if isinstance(manifest, Mapping) else None
    if not isinstance(lemmas, list) or len(lemmas) != len(rows):
        raise ValueError("native proof queue coverage differs from workflow proofs")
    proof_root = (host_root / "canonical-proof-store-v1" / "jobs").resolve()
    output = []
    for row, lemma in zip(rows, lemmas):
        native = lemma.get("result") if isinstance(lemma, Mapping) else None
        if (not isinstance(row, Mapping) or not isinstance(native, Mapping)
                or row != {**native, "property_kind": lemma.get("property_kind")}
                or not isinstance(native.get("snapshot_path"), str)):
            raise ValueError("native proof queue result differs from workflow proof")
        model_path = Path(native["snapshot_path"])
        if (model_path.is_symlink() or not model_path.is_file()
                or not model_path.resolve().is_relative_to(proof_root)):
            raise ValueError("native proof execution snapshot is missing or redirected")
        model_ref = {"path": str(model_path),
                     "sha256": hashlib.sha256(model_path.read_bytes()).hexdigest()}
        if model_ref["sha256"] != workflow.get("model_sha256"):
            raise ValueError("native proof model differs from workflow model")
        if validation_batch is not None:
            validation_batch.track_reference(model_ref, "model")
        output.append((model_ref, native))
    return output


def capture_native_end_to_end_runs(
    run_spec_path: Path, expected_run_spec_sha256: str,
    capture_plan_path: Path, expected_capture_plan_sha256: str,
    host_artifacts_root: Path, output_dir: Path,
) -> dict[str, Any]:
    """Create a native runs file and an explicitly unapproved review template."""
    run_spec_path, capture_plan_path = Path(run_spec_path), Path(capture_plan_path)
    host_artifacts_root, output_dir = Path(host_artifacts_root), Path(output_dir)
    if (not host_artifacts_root.is_absolute() or host_artifacts_root.is_symlink()
            or not host_artifacts_root.is_dir() or not output_dir.is_absolute()
            or output_dir.exists() or output_dir.is_symlink()):
        raise ValueError("native host root or unused capture output path is invalid")
    spec = _pinned_json(run_spec_path, expected_run_spec_sha256, "run spec")
    plan = _pinned_json(capture_plan_path, expected_capture_plan_sha256, "capture plan")
    if (not isinstance(spec, Mapping) or set(spec) != _SPEC_FIELDS
            or spec.get("schema_version") != SPEC_SCHEMA
            or any(not isinstance(spec.get(name), str) or not _SHA256.fullmatch(spec[name])
                   for name in ("release_sha256", "host_config_sha256",
                                "bm25_host_config_sha256"))
            or not isinstance(spec.get("tasks"), list)
            or not 12 <= len(spec["tasks"]) <= 24
            or not isinstance(spec.get("repetitions"), list)
            or len(spec["repetitions"]) < 3
            or any(type(value) is not int or value < 0 for value in spec["repetitions"])
            or len(set(spec["repetitions"])) != len(spec["repetitions"])
            or spec.get("arms") != list(_ARMS)
            or spec.get("sampling_seed_control") not in {
                "provider_seed_verified", "provider_seed_unavailable_repeated_runs"}
            or spec.get("provider") not in {"deepseek", "codex_app_cli"}
            or not isinstance(spec.get("model"), str) or not spec["model"].strip()
            or type(spec.get("model_call_budget")) is not int
            or not 1 <= spec["model_call_budget"] <= HOST_MAX_MODEL_CALL_BUDGET
            or type(spec.get("tamarin_call_budget")) is not int
            or spec["tamarin_call_budget"] != HOST_TAMARIN_PROOF_ATTEMPT_BUDGET
            or not isinstance(spec.get("common_workflow_options"), Mapping)
            or spec["common_workflow_options"].get("provider") != spec["provider"]
            or spec["common_workflow_options"].get("model") != spec["model"]
            or type(spec["common_workflow_options"].get("model_call_budget")) is not int
            or type(spec["common_workflow_options"].get("tamarin_call_budget")) is not int
            or spec["common_workflow_options"].get("model_call_budget") !=
               spec["model_call_budget"]
            or spec["common_workflow_options"].get("tamarin_call_budget") !=
               spec["tamarin_call_budget"]
            or "text_rag_enabled" in spec["common_workflow_options"]
            or not isinstance(spec.get("host_contract_root"), str)
            or Path(spec["host_contract_root"]).resolve() !=
               (host_artifacts_root / "host-trust-v1").resolve()
            or not isinstance(spec.get("host_evidence_key_sha256"), str)
            or not _SHA256.fullmatch(spec["host_evidence_key_sha256"])):
        raise ValueError("capture run spec is incomplete or not bound to the native host")
    tasks = spec["tasks"]
    if (any(not isinstance(row, Mapping)
            or set(row) != {"task_id", "source_request_sha256"}
            or not isinstance(row["task_id"], str) or not row["task_id"]
            or not isinstance(row["source_request_sha256"], str)
            or not _SHA256.fullmatch(row["source_request_sha256"])
            for row in tasks)
            or len({row["task_id"] for row in tasks}) != len(tasks)
            or len({row["source_request_sha256"] for row in tasks}) != len(tasks)):
        raise ValueError("capture task identities are invalid")
    expected = {(row["task_id"], repetition, arm)
                for row in tasks for repetition in spec["repetitions"] for arm in _ARMS}
    if (not isinstance(plan, Mapping)
            or set(plan) != {"schema_version", "run_spec_sha256", "layer1_trials", "cells"}
            or plan["schema_version"] != CAPTURE_PLAN_SCHEMA
            or plan["run_spec_sha256"] != expected_run_spec_sha256
            or not isinstance(plan["layer1_trials"], list)
            or len(plan["layer1_trials"]) != len(tasks)
            or not isinstance(plan["cells"], list)
            or len(plan["cells"]) != len(expected)):
        raise ValueError("capture plan does not cover frozen tasks and cells")
    task_hashes = {row["task_id"]: row["source_request_sha256"] for row in tasks}
    trust_root = Path(spec["host_contract_root"])
    trials: dict[str, dict[str, Any]] = {}
    identities: set[str] = set()
    outcomes = {status: 0 for status in ("ready", "failed", "interrupted", "not_ready")}
    for row in plan["layer1_trials"]:
        if (not isinstance(row, Mapping) or set(row) != {"task_id", "clarification_id"}
                or not isinstance(row["task_id"], str)
                or row["task_id"] not in task_hashes or row["task_id"] in trials
                or not isinstance(row["clarification_id"], str)
                or not _ID.fullmatch(row["clarification_id"])
                or row["clarification_id"] in identities):
            raise ValueError("capture Layer1 trial identities are invalid")
        identities.add(row["clarification_id"])
        verified = verify_layer1_submission(
            trust_root, row["clarification_id"],
            expected_request_sha256=task_hashes[row["task_id"]])
        if (not isinstance(verified, Mapping)
                or verified.get("request_sha256") != task_hashes[row["task_id"]]
                or verified.get("outcome") not in outcomes
                or verified.get("host_evidence_key_sha256") !=
                   spec["host_evidence_key_sha256"]):
            raise ValueError("capture Layer1 native receipt differs from frozen host")
        verify_evaluation_layer1_slot(
            trust_root, spec, expected_run_spec_sha256,
            task_id=row["task_id"], clarification_id=row["clarification_id"])
        if (verified["outcome"] == "ready"
                and (not isinstance(verified.get("request"), Mapping)
                     or not isinstance(verified.get("generation_input"), Mapping)
                     or not isinstance(verified.get("handoff"), Mapping))):
            raise ValueError("capture ready Layer1 receipt lacks a reviewed handoff")
        outcomes[verified["outcome"]] += 1
        trials[row["task_id"]] = {"clarification_id": row["clarification_id"],
                                   "verified": verified}
    if set(trials) != set(task_hashes):
        raise ValueError("capture Layer1 task coverage is incomplete")
    assignments: dict[tuple[str, int, str], str | None] = {}
    workflow_ids: set[str] = set()
    for row in plan["cells"]:
        if (not isinstance(row, Mapping)
                or set(row) != {"task_id", "repetition", "arm", "workflow_id"}):
            raise ValueError("capture cell assignment is malformed")
        if (not isinstance(row["task_id"], str)
                or type(row["repetition"]) is not int
                or not isinstance(row["arm"], str)):
            raise ValueError("capture cell assignment has an invalid identity")
        key = (row["task_id"], row["repetition"], row["arm"])
        if key not in expected or key in assignments:
            raise ValueError("capture cell assignment is duplicated or outside frozen coverage")
        identity = row["workflow_id"]
        if identity is not None:
            if (not isinstance(identity, str) or not _ID.fullmatch(identity)
                    or identity in workflow_ids):
                raise ValueError("capture workflow identity is missing or reused")
            workflow_ids.add(identity)
        assignments[key] = identity
    derived: dict[str, bytes] = {}
    cells = []
    review_cells = []
    unavailable = 0
    call_count = 0
    proof_count = 0
    proof_queue_batch = NativeProofValidationBatch()
    for task in tasks:
        task_id = task["task_id"]
        trial = trials[task_id]
        verified = trial["verified"]
        for repetition in spec["repetitions"]:
            for arm in _ARMS:
                key = task_id, repetition, arm
                identity = assignments[key]
                body = {"task_id": task_id, "repetition": repetition, "arm": arm}
                if verified["outcome"] != "ready":
                    if identity is not None:
                        raise ValueError("capture unavailable Layer1 task has a workflow assignment")
                    cells.append({**body, "workflow": None, "model_calls": [],
                                  "proof_jobs": [], "delivery": None})
                    unavailable += 1
                    fidelity = "not_evaluable_layer1"
                else:
                    if identity is None:
                        raise ValueError("capture ready Layer1 task lacks a native workflow")
                    workflow_path = (host_artifacts_root / "generation-workflows" /
                                     identity / "workflow.json")
                    workflow_ref, workflow = _host_file(
                        workflow_path, host_artifacts_root, "workflow snapshot")
                    if (not isinstance(workflow, Mapping)
                            or workflow.get("schema_version") !=
                               "sylph-tr.semantic-action-workflow/1.0"
                            or workflow.get("workflow_id") != identity
                            or workflow.get("state") not in _TERMINAL
                            or not isinstance(workflow.get("input"), Mapping)
                            or workflow["input"].get("clarification_id") !=
                               trial["clarification_id"]
                            or workflow["input"].get("natural_language") !=
                               verified.get("generation_input", {}).get("natural_language")
                            or workflow["input"].get("document_contract") !=
                               verified.get("generation_input", {}).get("document_contract")
                            or workflow["input"].get("layer1_output") !=
                               verified.get("handoff")
                            or not isinstance(workflow.get("options"), Mapping)
                            or workflow["options"].get("provider") != spec["provider"]
                            or workflow["options"].get("model") != spec["model"]
                            or type(workflow["options"].get("model_call_budget")) is not int
                            or workflow["options"].get("model_call_budget") !=
                               spec["model_call_budget"]
                            or type(workflow["options"].get("tamarin_call_budget")) is not int
                            or workflow["options"].get("tamarin_call_budget") !=
                               spec["tamarin_call_budget"]
                            or workflow["options"].get("task_mode") !=
                               verified.get("request", {}).get("task_mode")
                            or workflow["options"].get("text_rag_enabled") is not
                               (arm != "no_rag")
                            or {name: value for name, value in workflow["options"].items()
                                if name != "text_rag_enabled"} !=
                               spec["common_workflow_options"]):
                        raise ValueError("native workflow differs from frozen Layer1 task or arm")
                    verify_evaluation_arm_receipt(
                        trust_root, identity, spec, expected_run_spec_sha256,
                        arm=arm, clarification_id=trial["clarification_id"],
                        source_request_sha256=task_hashes[task_id],
                        task_id=task_id, repetition=repetition)
                    result = _native_result(workflow)
                    calls = _native_model_calls(workflow, spec, host_artifacts_root)
                    if (not calls and (workflow["state"] not in {
                            "failed", "rejected", "cancelled", "interrupted"}
                            or workflow.get("accepted") is not False
                            or not (isinstance(workflow.get("error"), str)
                                    and workflow["error"].strip()
                                    or isinstance(workflow.get("diagnostic"), Mapping)
                                    and workflow["diagnostic"].get("code")))):
                        raise ValueError("native zero-call workflow lacks a terminal failure")
                    delivery = _native_delivery(workflow, result, calls)
                    proof_rows = _proof_results(
                        workflow, result, host_artifacts_root,
                        validation_batch=proof_queue_batch)
                    proof_jobs = []
                    for index, (model_ref, proof_result) in enumerate(proof_rows):
                        name = f"proof-results/{identity}-{index:02d}.json"
                        raw = _bytes(proof_result)
                        derived[name] = raw
                        proof_jobs.append({"model": model_ref,
                                           "result": {"path": str(output_dir / name),
                                                      "sha256": hashlib.sha256(raw).hexdigest()}})
                    if delivery is None:
                        delivery_ref = None
                    else:
                        directory, context = delivery
                        name = f"native-contexts/{identity}.json"
                        raw = _bytes(context)
                        derived[name] = raw
                        delivery_ref = {"model_call_directory": directory,
                                        "native_context": {"path": str(output_dir / name),
                                                           "sha256": hashlib.sha256(raw).hexdigest()}}
                    cells.append({**body, "workflow": workflow_ref,
                                  "model_calls": [str(directory) for directory, _ in calls],
                                  "proof_jobs": proof_jobs, "delivery": delivery_ref})
                    call_count += len(calls)
                    proof_count += len(proof_jobs)
                    fidelity = ("unassessed" if any(succeeded for _, succeeded in calls)
                                else "not_evaluable_model")
                review_cells.append({**body, "source_fidelity": fidelity,
                                     "semantic_fidelity": fidelity, "notes": ""})
    proof_queue_batch.finish()
    runs = {"schema_version": RUNS_SCHEMA,
            "run_spec_sha256": expected_run_spec_sha256,
            "layer1_trials": [{"task_id": row["task_id"],
                               "host_contract_root": str(trust_root),
                               "clarification_id": trials[row["task_id"]]["clarification_id"]}
                              for row in tasks],
            "cells": cells}
    runs_raw = _bytes(runs)
    derived["runs.json"] = runs_raw
    review = {"schema_version": REVIEW_SCHEMA,
              "run_spec_sha256": expected_run_spec_sha256,
              "runs_sha256": hashlib.sha256(runs_raw).hexdigest(),
              "author_id": "", "reviewer_id": "", "cells": review_cells,
              "decision": "pending_review"}
    derived["review-template.json"] = _bytes(review)
    report = {"schema_version": CAPTURE_REPORT_SCHEMA,
              "status": "pending_independent_review", "tasks": len(tasks),
              "cells": len(cells), "layer1_outcomes_by_task": outcomes,
              "layer1_unavailable_cells": unavailable,
              "native_model_calls": call_count, "proof_jobs": proof_count,
              "formal_bundle_created": False,
              "run_spec_sha256": expected_run_spec_sha256,
              "capture_plan_sha256": expected_capture_plan_sha256,
              "runs_sha256": hashlib.sha256(runs_raw).hexdigest()}
    derived["capture-report.json"] = _bytes(report)
    output_dir.parent.mkdir(parents=True, exist_ok=True)
    parent = output_dir.parent.resolve()
    if output_dir.resolve().parent != parent or output_dir.exists():
        raise ValueError("capture output moved or already exists")
    staging = Path(tempfile.mkdtemp(prefix=".rag-e2e-capture-", dir=parent))
    try:
        if staging.resolve().parent != parent:
            raise ValueError("capture staging directory escaped output parent")
        for name, raw in derived.items():
            target = staging / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        if output_dir.exists() or output_dir.resolve().parent != parent:
            raise ValueError("capture output moved during staging")
        staging.rename(output_dir)
    except Exception:
        if staging.exists() and staging.resolve().parent == parent:
            shutil.rmtree(staging)
        raise
    return report


__all__ = ["capture_native_end_to_end_runs", "CAPTURE_PLAN_SCHEMA"]
