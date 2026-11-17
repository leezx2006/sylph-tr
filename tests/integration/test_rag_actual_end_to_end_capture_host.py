"""The capture path consumes durable host Layer1 failures after host shutdown."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import subprocess
import sys
import threading
import time
from unittest.mock import patch

import pytest

from integration.test_layer1_runtime import proposal
from integration.test_semantic_action_server_adapter import _runtime
from unit.test_layer1_outline import payload, response
from unit.test_knowledge_claim_review import release_v2
from unit.test_semantic_action_plan import base_environment

from sylph_tr.hashing import canonical_sha256
from sylph_tr.acceptance.host_contracts import HostContractStore, REGISTRY_SCHEMA
from sylph_tr.rag.evaluation_arm_receipt import (
    STAGE as EVALUATION_ARM_STAGE, SLOT_STAGE as EVALUATION_SLOT_STAGE,
    CLAIM_STAGE as EVALUATION_CLAIM_STAGE, expected_evaluation_arm_record,
    expected_evaluation_slot_claim_record, expected_evaluation_slot_record,
)
from sylph_tr.rag.evaluation_layer1_slot import (
    STAGE as EVALUATION_LAYER1_STAGE,
    expected_evaluation_layer1_slot_record,
)


def _write(path: Path, value: object) -> str:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_capture_keeps_twelve_real_host_layer1_failures_in_all_arms(tmp_path: Path):
    runtime = _runtime(tmp_path)
    root = runtime.artifacts_root
    trust_root = runtime._contract_store.root
    try:
        tasks = []
        trials = []
        with patch.object(runtime, "_call_generation_chat",
                          side_effect=RuntimeError("synthetic provider unavailable")):
            for index in range(12):
                request = {**payload(),
                           "natural_language": payload()["natural_language"] +
                           f"\nCapture task {index}"}
                identity = f"{index:024x}"
                tasks.append({"task_id": f"task-{index:02d}",
                              "source_request_sha256": canonical_sha256(request)})
                trials.append({"task_id": f"task-{index:02d}",
                               "clarification_id": identity})
                runtime.prepare_requirement_clarification({
                    **request, "execution_mode": "async", "submission_id": identity})
                deadline = time.monotonic() + 5
                while runtime._contract_store.load_clarification(identity, "async-result") is None:
                    assert time.monotonic() < deadline
                    time.sleep(0.02)
        runtime._task_executor.close()
    finally:
        runtime.close()
    spec = {"schema_version": "sylph-tr.rag-actual-end-to-end-run-spec/1.1",
            "release_sha256": "a" * 64, "host_config_sha256": "b" * 64,
            "bm25_host_config_sha256": "c" * 64,
            "selected_backend": "bm25_dense_rrf", "tasks": tasks,
            "repetitions": [0, 1, 2],
            "sampling_seed_control": "provider_seed_unavailable_repeated_runs",
            "arms": ["no_rag", "bm25", "selected"],
            "provider": "deepseek", "model": "synthetic-model",
            "common_workflow_options": {"provider": "deepseek",
                                        "model": "synthetic-model",
                                        "model_call_budget": 2,
                                        "tamarin_call_budget": 12,
                                        "task_mode": "synthesize_new"},
            "model_call_budget": 2, "tamarin_call_budget": 12,
            "host_contract_root": str(trust_root),
            "host_evidence_key_sha256": hashlib.sha256(
                (trust_root / ".host-evidence-key").read_bytes()).hexdigest()}
    spec_path = tmp_path / "run-spec.json"
    spec_sha = _write(spec_path, spec)
    # Ordinary-host fixture: synthetic experiment claims exercise native capture.
    store = HostContractStore(
        trust_root, {"schema_version": REGISTRY_SCHEMA, "tasks": {}})
    for trial in trials:
        slot = expected_evaluation_layer1_slot_record(
            spec, spec_sha, task_id=trial["task_id"],
            clarification_id=trial["clarification_id"])
        store.save_clarification(slot["slot_id"], EVALUATION_LAYER1_STAGE, slot)
    plan = {"schema_version": "sylph-tr.rag-actual-end-to-end-capture-plan/1.0",
            "run_spec_sha256": spec_sha, "layer1_trials": trials,
            "cells": [{"task_id": task["task_id"], "repetition": repetition,
                       "arm": arm, "workflow_id": None}
                      for task in tasks for repetition in (0, 1, 2)
                      for arm in ("no_rag", "bm25", "selected")]}
    plan_path = tmp_path / "capture-plan.json"
    plan_sha = _write(plan_path, plan)
    output = tmp_path / "captured"
    script = Path(__file__).resolve().parents[2] / "tools/rag/capture_actual_end_to_end.py"
    command = [sys.executable, str(script),
               "--run-spec", str(spec_path),
               "--expected-run-spec-sha256", spec_sha,
               "--capture-plan", str(plan_path),
               "--expected-capture-plan-sha256", plan_sha,
               "--host-artifacts-root", str(root),
               "--output-dir", str(output)]
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    runs = json.loads((output / "runs.json").read_text(encoding="utf-8"))
    assert report["layer1_outcomes_by_task"]["failed"] == 12
    assert report["layer1_unavailable_cells"] == 108
    assert len(runs["cells"]) == 108
    assert all(row["workflow"] is None for row in runs["cells"])


@pytest.mark.parametrize("wire_mode", [
    "pre_model_failure", "synthetic_deepseek_wire", "synthetic_codex_wire",
])
def test_capture_keeps_ready_host_task_and_nine_native_terminal_workflows(
    tmp_path: Path, wire_mode: str, monkeypatch,
) -> None:
    """A ready Layer1 denominator survives native terminal workflows across arms."""
    runtime = _runtime(tmp_path)
    root = runtime.artifacts_root
    trust_root = runtime._contract_store.root
    tasks = []
    trials = []
    assignments = {}
    common_options = None
    release = None
    reviewed_config = None
    wire_requests = []
    synthetic_wire = wire_mode != "pre_model_failure"
    provider_name = "codex_app_cli" if wire_mode == "synthetic_codex_wire" else "deepseek"
    if wire_mode == "synthetic_codex_wire":
        (tmp_path / "exec").write_text(
            "import json, sys\n"
            "sys.stdin.buffer.read()\n"
            "print(json.dumps({'type': 'turn.failed'}))\n"
            "sys.exit(1)\n",
            encoding="utf-8",
        )
        monkeypatch.chdir(tmp_path)
    try:
        for index in range(12):
            request = payload()
            if index:
                request["natural_language"] += f"\nCapture task {index}"
            identity = f"{index:024x}"
            task_id = f"task-{index:02d}"
            tasks.append({"task_id": task_id,
                          "source_request_sha256": canonical_sha256(request)})
            trials.append({"task_id": task_id, "clarification_id": identity})
            if index == 0:
                completion = {"choices": [{"message": {
                    "content": json.dumps(proposal())}, "finish_reason": "stop"}]}
                provider = patch.object(runtime, "_call_generation_chat",
                                        return_value=completion)
            else:
                provider = patch.object(runtime, "_call_generation_chat",
                                        side_effect=RuntimeError(
                                            "synthetic provider unavailable"))
            with patch.object(runtime, "_codex_app_readiness",
                              return_value={"ready": True}), provider:
                runtime.prepare_requirement_clarification({
                    **request, "execution_mode": "async", "submission_id": identity})
                deadline = time.monotonic() + 10
                while runtime._contract_store.load_clarification(
                        identity, "async-result") is None:
                    assert time.monotonic() < deadline
                    time.sleep(0.02)
        draft = runtime.get_requirement_clarification("0" * 24)
        reviewed = runtime.resolve_requirement_clarification(
            "0" * 24, response(draft))
        if synthetic_wire:
            release = release_v2()
            policy = {**release["manifest"],
                      "tasks": {**release["manifest"]["tasks"],
                                "ordinary": {"usage": "ordinary",
                                             "target_family_ids": [],
                                             "excluded_document_ids": [],
                                             "excluded_source_ids": [],
                                             "excluded_content_sha256": []}}}
            runtime.public_rag_manifest = policy
            runtime.trusted_public_rag_catalog = release["documents"]
            reviewed_config = {
                "layer1_query_strategy": "A",
                "document_analysis_revision": "1.2",
                "delivery_token_budget": 16000,
                "layer1_query_revision": "1.8",
                "query_analysis_revision": "1.1",
                "candidate_limit": 20,
                "min_dense_score": 0.4,
                "fallback": "error",
                "expected_release_sha256": release["release_sha256"],
                "expected_source_ledger_sha256": "b" * 64}

            class SyntheticReviewedRuntime:
                backend = "bm25"
                query_engine = None
                config = reviewed_config

                def revalidate(self):
                    return None  # In-memory synthetic fixture; no formal release.

                def close(self):
                    return None

            runtime._reviewed_card_runtime = SyntheticReviewedRuntime()

        def local_http(request, **kwargs):
            wire_requests.append(json.loads(request.data))
            return io.BytesIO(json.dumps({
                "choices": [{"message": {"content": "{}"},
                             "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 7, "completion_tokens": 2,
                          "total_tokens": 9}}).encode("utf-8"))

        for repetition in (0, 1, 2):
            for arm in ("no_rag", "bm25", "selected"):
                with patch.object(runtime, "_require_capability"), patch.object(
                    runtime, "_codex_app_readiness", return_value={"ready": True}
                ), patch.object(runtime._task_executor, "submit"):
                    job = runtime.start_semantic_action_workflow({
                        **reviewed["generation_input"],
                        "clarification_id": "0" * 24,
                        "requirement_environment": base_environment(),
                        "text_rag_enabled": arm != "no_rag",
                        "executable_operator_mode": False,
                        "provider": provider_name, "model": "synthetic-model"})
                if wire_mode == "synthetic_deepseek_wire":
                    with patch("sylph_tr.benchmark.server.urlopen",
                               side_effect=local_http):
                        runtime._execute_semantic_action_workflow(
                            job.workflow_id, threading.Event())
                elif wire_mode == "synthetic_codex_wire":
                    runtime._execute_semantic_action_workflow(
                        job.workflow_id, threading.Event())
                else:
                    with patch.object(runtime, "_call_generation_chat",
                                      side_effect=RuntimeError(
                                          "synthetic provider unavailable")):
                        runtime._execute_semantic_action_workflow(
                            job.workflow_id, threading.Event())
                workflow = runtime.get_generation_workflow(job.workflow_id).public_dict()
                if synthetic_wire:
                    assert workflow["state"] in {"failed", "rejected"}
                    assert len(workflow["model_call_records"]) == 1
                    assert workflow["model_call_records"][0]["provider_called"] is True
                else:
                    assert workflow["state"] == "failed"
                    assert workflow["model_call_records"] == []
                options = {name: value for name, value in workflow["options"].items()
                           if name != "text_rag_enabled"}
                if common_options is None:
                    common_options = options
                assert options == common_options
                assignments[("task-00", repetition, arm)] = job.workflow_id
        runtime._task_executor.close()
    finally:
        runtime.close()
    assert common_options is not None
    spec = {"schema_version": "sylph-tr.rag-actual-end-to-end-run-spec/1.1",
            "release_sha256": (release["release_sha256"] if release else "a" * 64),
            "host_config_sha256": (canonical_sha256(reviewed_config)
                                   if reviewed_config else "b" * 64),
            "bm25_host_config_sha256": (canonical_sha256(reviewed_config)
                                        if reviewed_config else "c" * 64),
            "selected_backend": "bm25" if release else "bm25_dense_rrf",
            "tasks": tasks,
            "repetitions": [0, 1, 2],
            "sampling_seed_control": "provider_seed_unavailable_repeated_runs",
            "arms": ["no_rag", "bm25", "selected"],
            "provider": provider_name, "model": "synthetic-model",
            "common_workflow_options": common_options,
            "model_call_budget": common_options["model_call_budget"],
            "tamarin_call_budget": common_options["tamarin_call_budget"],
            "host_contract_root": str(trust_root),
            "host_evidence_key_sha256": hashlib.sha256(
                (trust_root / ".host-evidence-key").read_bytes()).hexdigest()}
    spec_path = tmp_path / "ready-run-spec.json"
    spec_sha = _write(spec_path, spec)
    # This fixture uses the ordinary host plus a local provider stand-in. Its
    # synthetic experiment-arm records exercise capture, not formal admission.
    store = HostContractStore(
        trust_root, {"schema_version": REGISTRY_SCHEMA, "tasks": {}})
    for trial in trials:
        slot = expected_evaluation_layer1_slot_record(
            spec, spec_sha, task_id=trial["task_id"],
            clarification_id=trial["clarification_id"])
        store.save_clarification(slot["slot_id"], EVALUATION_LAYER1_STAGE, slot)
    for (task_id, repetition, arm), workflow_id in assignments.items():
        arm_record = expected_evaluation_arm_record(
            spec, spec_sha, workflow_id=workflow_id,
            clarification_id=trials[0]["clarification_id"],
            source_request_sha256=tasks[0]["source_request_sha256"],
            arm=arm, task_id=task_id, repetition=repetition)
        slot_record = expected_evaluation_slot_record(arm_record)
        claim = expected_evaluation_slot_claim_record(
            spec, spec_sha, clarification_id=trials[0]["clarification_id"],
            source_request_sha256=tasks[0]["source_request_sha256"],
            arm=arm, task_id=task_id, repetition=repetition)
        store.save_clarification(claim["slot_id"], EVALUATION_CLAIM_STAGE, claim)
        store.save_clarification(workflow_id, EVALUATION_ARM_STAGE, arm_record)
        store.save_clarification(
            slot_record["slot_id"], EVALUATION_SLOT_STAGE, slot_record)
    plan = {"schema_version": "sylph-tr.rag-actual-end-to-end-capture-plan/1.0",
            "run_spec_sha256": spec_sha, "layer1_trials": trials,
            "cells": [{"task_id": task["task_id"], "repetition": repetition,
                       "arm": arm,
                       "workflow_id": assignments.get((task["task_id"], repetition, arm))}
                      for task in tasks for repetition in (0, 1, 2)
                      for arm in ("no_rag", "bm25", "selected")]}
    plan_path = tmp_path / "ready-capture-plan.json"
    plan_sha = _write(plan_path, plan)
    output = tmp_path / "ready-captured"
    script = Path(__file__).resolve().parents[2] / "tools/rag/capture_actual_end_to_end.py"
    completed = subprocess.run([
        sys.executable, str(script), "--run-spec", str(spec_path),
        "--expected-run-spec-sha256", spec_sha,
        "--capture-plan", str(plan_path),
        "--expected-capture-plan-sha256", plan_sha,
        "--host-artifacts-root", str(root),
        "--output-dir", str(output)],
        capture_output=True, text=True, check=False)
    assert completed.returncode == 0, completed.stderr
    report = json.loads(completed.stdout)
    runs = json.loads((output / "runs.json").read_text(encoding="utf-8"))
    review = json.loads((output / "review-template.json").read_text(encoding="utf-8"))
    assert report["layer1_outcomes_by_task"] == {
        "ready": 1, "failed": 11, "interrupted": 0, "not_ready": 0}
    assert report["layer1_unavailable_cells"] == 99
    assert report["native_model_calls"] == (9 if synthetic_wire else 0)
    assert sum(row["workflow"] is not None for row in runs["cells"]) == 9
    assert all(row["workflow"] is not None for row in runs["cells"]
               if row["task_id"] == "task-00")
    assert all(row["workflow"] is None for row in runs["cells"]
               if row["task_id"] != "task-00")
    if synthetic_wire:
        assert len(wire_requests) == (9 if wire_mode == "synthetic_deepseek_wire" else 0)
        ready_cells = [row for row in runs["cells"]
                       if row["task_id"] == "task-00"]
        assert all(len(row["model_calls"]) == 1 and row["delivery"] is not None
                   for row in ready_cells)
        for row in ready_cells:
            context = json.loads(Path(row["delivery"]["native_context"]["path"])
                                 .read_text(encoding="utf-8"))
            delivered = context["prompt_context"]["retrieved_cross_family_semantics"]
            assert bool(delivered) is (row["arm"] != "no_rag")
    assert review["decision"] == "pending_review"
    expected_ready_fidelity = ("unassessed" if wire_mode == "synthetic_deepseek_wire"
                               else "not_evaluable_model")
    assert all(row["source_fidelity"] == expected_ready_fidelity
               and row["semantic_fidelity"] == expected_ready_fidelity
               for row in review["cells"] if row["task_id"] == "task-00")
    assert report["formal_bundle_created"] is False
