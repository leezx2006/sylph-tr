"""A capture plan must preserve every frozen task, including failed Layer1."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.acceptance.host_contracts import HostContractStore, REGISTRY_SCHEMA
from sylph_tr.rag import actual_end_to_end_capture as capture
from sylph_tr.rag.evaluation_arm_receipt import (
    STAGE as EVALUATION_ARM_STAGE, SLOT_STAGE as EVALUATION_SLOT_STAGE,
    CLAIM_STAGE as EVALUATION_CLAIM_STAGE, expected_evaluation_arm_record,
    expected_evaluation_slot_claim_record, expected_evaluation_slot_record,
)
from sylph_tr.rag.evaluation_layer1_slot import (
    STAGE as EVALUATION_LAYER1_STAGE,
    evaluation_layer1_slot_identity, expected_evaluation_layer1_slot_record,
)


def _write(path: Path, value: object) -> str:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _fixture(tmp_path: Path) -> tuple[Path, str, Path, str, Path]:
    host_root = tmp_path / "host-artifacts"
    trust_root = host_root / "host-trust-v1"
    trust_root.mkdir(parents=True)
    key = b"k" * 32
    (trust_root / ".host-evidence-key").write_bytes(key)
    tasks = [{"task_id": f"task-{index:02d}",
              "source_request_sha256": canonical_sha256({"task": index})}
             for index in range(12)]
    spec = {"schema_version": "sylph-tr.rag-actual-end-to-end-run-spec/1.1",
            "release_sha256": "a" * 64,
            "host_config_sha256": "b" * 64,
            "bm25_host_config_sha256": "c" * 64,
            "selected_backend": "bm25_dense_rrf",
            "tasks": tasks, "repetitions": [0, 1, 2],
            "sampling_seed_control": "provider_seed_unavailable_repeated_runs",
            "arms": ["no_rag", "bm25", "selected"],
            "provider": "deepseek", "model": "synthetic-model",
            "model_call_budget": 2,
            "tamarin_call_budget": 12,
            "common_workflow_options": {"provider": "deepseek",
                                        "model": "synthetic-model",
                                        "model_call_budget": 2,
                                        "tamarin_call_budget": 12,
                                        "task_mode": "synthesize_new"},
            "host_contract_root": str(trust_root),
            "host_evidence_key_sha256": hashlib.sha256(key).hexdigest()}
    spec_path = tmp_path / "run-spec.json"
    spec_sha = _write(spec_path, spec)
    store = HostContractStore(
        trust_root, {"schema_version": REGISTRY_SCHEMA, "tasks": {}})
    for index, task in enumerate(tasks):
        record = expected_evaluation_layer1_slot_record(
            spec, spec_sha, task_id=task["task_id"],
            clarification_id=f"{index:024x}")
        store.save_clarification(record["slot_id"], EVALUATION_LAYER1_STAGE, record)
    plan = {"schema_version": "sylph-tr.rag-actual-end-to-end-capture-plan/1.0",
            "run_spec_sha256": spec_sha,
            "layer1_trials": [{"task_id": row["task_id"],
                                "clarification_id": f"{index:024x}"}
                               for index, row in enumerate(tasks)],
            "cells": [{"task_id": task["task_id"], "repetition": repetition,
                       "arm": arm, "workflow_id": None}
                      for task in tasks for repetition in spec["repetitions"]
                      for arm in spec["arms"]]}
    plan_path = tmp_path / "capture-plan.json"
    plan_sha = _write(plan_path, plan)
    return spec_path, spec_sha, plan_path, plan_sha, host_root


def test_native_model_directory_uses_provider_evidence_layout(tmp_path: Path) -> None:
    workflow_id = "a" * 24
    call_id = "b" * 24
    deepseek = tmp_path / "model-calls" / workflow_id / call_id
    codex = tmp_path / "generation-model-calls" / workflow_id / f"call-01-{call_id}"
    deepseek.mkdir(parents=True)
    codex.mkdir(parents=True)

    assert capture._model_directory(
        tmp_path, f"model-calls/{workflow_id}/{call_id}", provider="deepseek"
    ) == deepseek
    assert capture._model_directory(
        tmp_path, f"{workflow_id}/call-01-{call_id}", provider="codex_app_cli"
    ) == codex
    with pytest.raises(ValueError, match="identity is invalid"):
        capture._model_directory(
            tmp_path, f"model-calls/{workflow_id}/{call_id}", provider="codex_app_cli"
        )


def test_capture_preserves_failed_layer1_tasks_and_leaves_review_pending(
    tmp_path: Path, monkeypatch,
) -> None:
    spec_path, spec_sha, plan_path, plan_sha, host_root = _fixture(tmp_path)
    def failed_layer1(root, clarification_id, *, expected_request_sha256):
        return {"outcome": "failed", "request_sha256": expected_request_sha256,
                "handoff": None, "generation_input": None,
                "host_evidence_key_sha256": hashlib.sha256(
                    (Path(root) / ".host-evidence-key").read_bytes()).hexdigest()}
    monkeypatch.setattr(capture, "verify_layer1_submission", failed_layer1)
    output = tmp_path / "capture"
    result = capture.capture_native_end_to_end_runs(
        spec_path, spec_sha, plan_path, plan_sha, host_root, output)
    runs = json.loads((output / "runs.json").read_text(encoding="utf-8"))
    review = json.loads((output / "review-template.json").read_text(encoding="utf-8"))
    assert result["status"] == "pending_independent_review"
    assert result["layer1_unavailable_cells"] == 108
    assert len(runs["layer1_trials"]) == 12
    assert len(runs["cells"]) == 108
    assert all(row["workflow"] is None and row["model_calls"] == []
               for row in runs["cells"])
    assert review["decision"] == "pending_review"
    assert all(row["source_fidelity"] == "not_evaluable_layer1"
               for row in review["cells"])
    class DriftingBatch:
        def finish(self):
            raise ValueError("native proof queue live toolchain changed")
    monkeypatch.setattr(capture, "NativeProofValidationBatch", DriftingBatch,
                        raising=False)
    declined = tmp_path / "capture-final-check-failed"
    with pytest.raises(ValueError, match="toolchain changed"):
        capture.capture_native_end_to_end_runs(
            spec_path, spec_sha, plan_path, plan_sha, host_root, declined)
    assert not declined.exists()


def test_capture_rejects_missing_native_layer1_task_slot(
    tmp_path: Path, monkeypatch,
) -> None:
    spec_path, spec_sha, plan_path, plan_sha, host_root = _fixture(tmp_path)
    slot_id = evaluation_layer1_slot_identity(spec_sha, "task-00")
    (host_root / "host-trust-v1" / "clarifications" / slot_id /
     f"{EVALUATION_LAYER1_STAGE}.json").unlink()
    monkeypatch.setattr(capture, "verify_layer1_submission",
                        lambda root, clarification_id, *, expected_request_sha256: {
                            "outcome": "failed",
                            "request_sha256": expected_request_sha256,
                            "host_evidence_key_sha256": hashlib.sha256(
                                (Path(root) / ".host-evidence-key").read_bytes()).hexdigest()})
    output = tmp_path / "capture"
    with pytest.raises(ValueError, match="Layer1 slot"):
        capture.capture_native_end_to_end_runs(
            spec_path, spec_sha, plan_path, plan_sha, host_root, output)
    assert not output.exists()


@pytest.mark.parametrize("budget_field, invalid_value", [
    ("model_call_budget", 8), ("tamarin_call_budget", 11),
])
def test_capture_rejects_budget_unavailable_on_host(
    tmp_path: Path, monkeypatch, budget_field: str, invalid_value: int,
) -> None:
    spec_path, _, plan_path, _, host_root = _fixture(tmp_path)
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    spec[budget_field] = invalid_value
    spec["common_workflow_options"][budget_field] = invalid_value
    spec_sha = _write(spec_path, spec)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    plan["run_spec_sha256"] = spec_sha
    plan_sha = _write(plan_path, plan)
    output = tmp_path / "capture"
    monkeypatch.setattr(capture, "verify_layer1_submission",
                        lambda root, clarification_id, *, expected_request_sha256: {
                            "outcome": "failed",
                            "request_sha256": expected_request_sha256,
                            "host_evidence_key_sha256": spec["host_evidence_key_sha256"]})
    with pytest.raises(ValueError, match="capture run spec"):
        capture.capture_native_end_to_end_runs(
            spec_path, spec_sha, plan_path, plan_sha, host_root, output)
    assert not output.exists()


def test_capture_rejects_boolean_common_budget(tmp_path: Path, monkeypatch) -> None:
    spec_path, _, plan_path, _, host_root = _fixture(tmp_path)
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    spec["model_call_budget"] = 1
    spec["common_workflow_options"]["model_call_budget"] = True
    spec_sha = _write(spec_path, spec)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    plan["run_spec_sha256"] = spec_sha
    plan_sha = _write(plan_path, plan)
    output = tmp_path / "capture"
    monkeypatch.setattr(capture, "verify_layer1_submission",
                        lambda root, clarification_id, *, expected_request_sha256: {
                            "outcome": "failed",
                            "request_sha256": expected_request_sha256,
                            "host_evidence_key_sha256": spec["host_evidence_key_sha256"]})
    with pytest.raises(ValueError, match="capture run spec"):
        capture.capture_native_end_to_end_runs(
            spec_path, spec_sha, plan_path, plan_sha, host_root, output)
    assert not output.exists()


def test_capture_rejects_missing_ready_workflow_before_writing_output(
    tmp_path: Path, monkeypatch,
) -> None:
    spec_path, spec_sha, plan_path, _, host_root = _fixture(tmp_path)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    for row in plan["cells"]:
        if row["task_id"] == "task-00":
            row["workflow_id"] = f"{row['repetition']:01x}{'0' * 22}{['no_rag', 'bm25', 'selected'].index(row['arm']):01x}"
    plan_sha = _write(plan_path, plan)
    def layer1(root, clarification_id, *, expected_request_sha256):
        return {"outcome": "ready" if clarification_id == "0" * 24 else "failed",
                "request_sha256": expected_request_sha256,
                "request": {"task_mode": "synthesize_new"},
                "handoff": {"content_sha256": "a" * 64},
                "generation_input": {"natural_language": "Synthetic task"},
                "host_evidence_key_sha256": hashlib.sha256(
                    (Path(root) / ".host-evidence-key").read_bytes()).hexdigest()}
    monkeypatch.setattr(capture, "verify_layer1_submission", layer1)
    output = tmp_path / "capture"
    with pytest.raises(ValueError, match="native workflow|workflow snapshot"):
        capture.capture_native_end_to_end_runs(
            spec_path, spec_sha, plan_path, plan_sha, host_root, output)
    assert not output.exists()


@pytest.mark.parametrize("native_model_budget", [2, True])
def test_capture_reads_native_ready_workflow_snapshots_without_model_calls(
    tmp_path: Path, monkeypatch, native_model_budget: int | bool,
) -> None:
    spec_path, spec_sha, plan_path, _, host_root = _fixture(tmp_path)
    plan = json.loads(plan_path.read_text(encoding="utf-8"))
    if native_model_budget is True:
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
        spec["model_call_budget"] = 1
        spec["common_workflow_options"]["model_call_budget"] = 1
        spec_sha = _write(spec_path, spec)
        plan["run_spec_sha256"] = spec_sha
        # Keep the synthetic host task claims aligned with the deliberately
        # changed spec so this case reaches its native-workflow budget check.
        store = HostContractStore(
            host_root / "host-trust-v1",
            {"schema_version": REGISTRY_SCHEMA, "tasks": {}})
        for index, task in enumerate(spec["tasks"]):
            slot = expected_evaluation_layer1_slot_record(
                spec, spec_sha, task_id=task["task_id"],
                clarification_id=f"{index:024x}")
            store.save_clarification(
                slot["slot_id"], EVALUATION_LAYER1_STAGE, slot)
    for row in plan["cells"]:
        if row["task_id"] != "task-00":
            continue
        arm_number = _ARMS.index(row["arm"])
        identity = f"{row['repetition']:01x}{'0' * 22}{arm_number:01x}"
        row["workflow_id"] = identity
        result = {"proofs": []}
        workflow = {"schema_version": "sylph-tr.semantic-action-workflow/1.0",
                    "workflow_id": identity, "state": "failed",
                    "accepted": False, "error": "Synthetic preparation failure",
                    "input": {"clarification_id": "0" * 24,
                              "natural_language": "Synthetic task",
                              "document_contract": None,
                              "layer1_output": {"content_sha256": "a" * 64}},
                    "options": {"provider": "deepseek", "model": "synthetic-model",
                                "model_call_budget": native_model_budget,
                                "tamarin_call_budget": 12,
                                "task_mode": "synthesize_new",
                                "text_rag_enabled": row["arm"] != "no_rag"},
                    "model_call_records": [], "proofs": [],
                    "_semantic_action_result": {
                        "schema_version": "sylph-tr.semantic-action-result-snapshot/1.0",
                        "result": result, "sha256": canonical_sha256(result)}}
        directory = host_root / "generation-workflows" / identity
        directory.mkdir(parents=True)
        _write(directory / "workflow.json", workflow)
    plan_sha = _write(plan_path, plan)
    def layer1(root, clarification_id, *, expected_request_sha256):
        return {"outcome": "ready" if clarification_id == "0" * 24 else "failed",
                "request_sha256": expected_request_sha256,
                "request": {"task_mode": "synthesize_new"},
                "handoff": {"content_sha256": "a" * 64},
                "generation_input": {"natural_language": "Synthetic task",
                                     "document_contract": None},
                "host_evidence_key_sha256": hashlib.sha256(
                    (Path(root) / ".host-evidence-key").read_bytes()).hexdigest()}
    monkeypatch.setattr(capture, "verify_layer1_submission", layer1)
    output = tmp_path / "capture"
    if native_model_budget is True:
        with pytest.raises(ValueError, match="native workflow"):
            capture.capture_native_end_to_end_runs(
                spec_path, spec_sha, plan_path, plan_sha, host_root, output)
        assert not output.exists()
        return
    with pytest.raises(ValueError, match="evaluation arm receipt"):
        capture.capture_native_end_to_end_runs(
            spec_path, spec_sha, plan_path, plan_sha, host_root, output)
    assert not output.exists()
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    store = HostContractStore(
        host_root / "host-trust-v1",
        {"schema_version": REGISTRY_SCHEMA, "tasks": {}})
    for row in plan["cells"]:
        if row["workflow_id"] is None:
            continue
        arm_record = expected_evaluation_arm_record(
            spec, spec_sha, workflow_id=row["workflow_id"],
            clarification_id="0" * 24,
            source_request_sha256=spec["tasks"][0]["source_request_sha256"],
            arm=row["arm"], task_id=row["task_id"],
            repetition=row["repetition"])
        slot_record = expected_evaluation_slot_record(arm_record)
        claim = expected_evaluation_slot_claim_record(
            spec, spec_sha, clarification_id="0" * 24,
            source_request_sha256=spec["tasks"][0]["source_request_sha256"],
            arm=row["arm"], task_id=row["task_id"],
            repetition=row["repetition"])
        store.save_clarification(claim["slot_id"], EVALUATION_CLAIM_STAGE, claim)
        store.save_clarification(row["workflow_id"], EVALUATION_ARM_STAGE, arm_record)
        store.save_clarification(
            slot_record["slot_id"], EVALUATION_SLOT_STAGE, slot_record)
    swapped_plan = json.loads(json.dumps(plan))
    no_rag = [row for row in swapped_plan["cells"]
              if row["task_id"] == "task-00" and row["arm"] == "no_rag"]
    no_rag[0]["workflow_id"], no_rag[1]["workflow_id"] = (
        no_rag[1]["workflow_id"], no_rag[0]["workflow_id"])
    swapped_path = tmp_path / "swapped-plan.json"
    swapped_sha = _write(swapped_path, swapped_plan)
    with pytest.raises(ValueError, match="repetition"):
        capture.capture_native_end_to_end_runs(
            spec_path, spec_sha, swapped_path, swapped_sha, host_root, output)
    assert not output.exists()
    result = capture.capture_native_end_to_end_runs(
        spec_path, spec_sha, plan_path, plan_sha, host_root, output)
    runs = json.loads((output / "runs.json").read_text(encoding="utf-8"))
    review = json.loads((output / "review-template.json").read_text(encoding="utf-8"))
    assert result["layer1_unavailable_cells"] == 99
    assert sum(row["workflow"] is not None for row in runs["cells"]) == 9
    assert all(Path(row["workflow"]["path"]).is_file()
               for row in runs["cells"] if row["workflow"] is not None)
    assert all(row["source_fidelity"] == "not_evaluable_model"
               and row["semantic_fidelity"] == "not_evaluable_model"
               for row in review["cells"] if row["task_id"] == "task-00")


def test_capture_rejects_plausible_proof_without_authenticated_queue(
    tmp_path: Path,
) -> None:
    host_root = tmp_path / "host-artifacts"
    (host_root / "host-trust-v1").mkdir(parents=True)
    model = host_root / "canonical-proof-store-v1" / "jobs" / "run" / "model.spthy"
    model.parent.mkdir(parents=True)
    model.write_text("theory X\nbegin\nend\n", encoding="utf-8")
    model_sha = hashlib.sha256(model.read_bytes()).hexdigest()
    result_row = {"snapshot_path": str(model), "lemma": "Goal",
                  "trace_quantifier": "all-traces", "status": "verified"}
    proofs = [{**result_row, "property_kind": "security_goal"}]
    result = {"proofs": proofs,
              "proof_queue": {"lemmas": [{"property_kind": "security_goal",
                                         "result": result_row}]}}
    workflow = {"proofs": proofs, "model_sha256": model_sha,
                "_semantic_action_result": {
                    "schema_version": "sylph-tr.semantic-action-result-snapshot/1.0",
                    "result": result, "sha256": canonical_sha256(result)}}
    with pytest.raises(ValueError, match="native proof queue"):
        capture._proof_results(workflow, result, host_root)


def test_capture_accepts_native_failure_before_any_proof(tmp_path: Path) -> None:
    workflow = {"state": "failed", "accepted": False, "proofs": []}
    assert capture._proof_results(workflow, {"error": "provider unavailable"},
                                  tmp_path) == []


@pytest.mark.parametrize("workflow, result", [
    ({"state": "succeeded", "accepted": True, "proofs": []}, {}),
    ({"state": "failed", "accepted": False, "proofs": []},
     {"proof_queue": {"lemmas": []}}),
    ({"state": "failed", "accepted": False, "proofs": []},
     {"proofs": None}),
])
def test_capture_does_not_erase_nonempty_or_ambiguous_proof_evidence(
    tmp_path: Path, workflow: dict, result: dict,
) -> None:
    with pytest.raises(ValueError, match="proof list"):
        capture._proof_results(workflow, result, tmp_path)


_ARMS = ("no_rag", "bm25", "selected")


def test_capture_cli_help_and_invalid_external_pin(tmp_path: Path) -> None:
    script = Path(__file__).resolve().parents[2] / "tools/rag/capture_actual_end_to_end.py"
    help_result = subprocess.run([sys.executable, str(script), "--help"],
                                 capture_output=True, text=True, check=False)
    assert help_result.returncode == 0
    assert "--expected-capture-plan-sha256" in help_result.stdout
    spec_path, _, plan_path, plan_sha, host_root = _fixture(tmp_path)
    output = tmp_path / "capture"
    bad = subprocess.run([
        sys.executable, str(script), "--run-spec", str(spec_path),
        "--expected-run-spec-sha256", "0" * 64,
        "--capture-plan", str(plan_path),
        "--expected-capture-plan-sha256", plan_sha,
        "--host-artifacts-root", str(host_root),
        "--output-dir", str(output)],
        capture_output=True, text=True, check=False)
    assert bad.returncode != 0
    assert "run spec changed" in bad.stderr
    assert not output.exists()
