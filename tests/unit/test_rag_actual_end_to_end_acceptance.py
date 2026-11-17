"""A release needs complete three-arm native evidence, not a passed label."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from sylph_tr.hashing import canonical_sha256
from sylph_tr.acceptance.host_contracts import HostContractStore, REGISTRY_SCHEMA
from sylph_tr.rag import actual_end_to_end_acceptance as e2e
from sylph_tr.rag.evaluation_arm_receipt import (
    STAGE as EVALUATION_ARM_STAGE, SLOT_STAGE as EVALUATION_SLOT_STAGE,
    CLAIM_STAGE as EVALUATION_CLAIM_STAGE, expected_evaluation_arm_record,
    expected_evaluation_slot_claim_record, expected_evaluation_slot_record,
)
from sylph_tr.rag.evaluation_layer1_slot import (
    STAGE as EVALUATION_LAYER1_STAGE,
    expected_evaluation_layer1_slot_record,
)
from sylph_tr.rag.native_proof_receipt import verify_native_proof_queue
from sylph_tr.runtime.providers.call_evidence import (
    build_model_call_record, persist_model_call_evidence,
)


def _write(path: Path, value: object) -> dict[str, str]:
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return {"path": str(path), "sha256": hashlib.sha256(path.read_bytes()).hexdigest()}


def _fixture(tmp_path: Path, *, sampling_seed_control: str =
             "provider_seed_unavailable_repeated_runs",
             model_budget: int = 2, config_overrides: dict | None = None,
             bm25_overrides: dict | None = None) -> tuple[Path, dict]:
    config = {"backend": "bm25_dense_rrf", "release_path": str(tmp_path / "release.json"),
              "expected_release_sha256": "a" * 64,
              "source_ledger_path": str(tmp_path / "source.json"),
              "expected_source_ledger_sha256": "b" * 64,
              "revocations_path": str(tmp_path / "revocations.json"),
              "layer1_query_strategy": "A", "layer1_query_revision": "1.8",
              "query_analysis_revision": "1.1", "document_analysis_revision": "1.2",
              "candidate_limit": 20, "delivery_token_budget": 2048}
    config.update(config_overrides or {})
    bm25_config = {**config, "backend": "bm25", **(bm25_overrides or {})}
    bm25_ref = _write(tmp_path / "bm25-config.json", bm25_config)
    host_root = tmp_path / "host-contracts"
    host_root.mkdir()
    host_key = b"k" * 32
    (host_root / ".host-evidence-key").write_bytes(host_key)
    tasks = []
    for index in range(12):
        tasks.append({"task_id": f"task-{index:02d}",
                      "source_request_sha256": canonical_sha256(
                          {"synthetic_source_task": index})})
    spec = {"schema_version": e2e.SPEC_SCHEMA,
            "release_sha256": config["expected_release_sha256"],
            "host_config_sha256": canonical_sha256(config),
            "bm25_host_config_sha256": canonical_sha256(bm25_config),
            "selected_backend": config["backend"], "tasks": tasks,
            "host_contract_root": str(host_root),
            "host_evidence_key_sha256": hashlib.sha256(host_key).hexdigest(),
            "repetitions": [0, 1, 2],
            "sampling_seed_control": sampling_seed_control,
            "arms": ["no_rag", "bm25", "selected"],
            "provider": "deepseek", "model": "synthetic-model",
            "common_workflow_options": {"provider": "deepseek", "model": "synthetic-model",
                                        "model_call_budget": model_budget,
                                        "tamarin_call_budget": 12,
                                        "model_timeout_seconds": 600,
                                        "task_mode": "synthesize_new"},
            "model_call_budget": model_budget, "tamarin_call_budget": 12}
    spec_ref = _write(tmp_path / "run-spec.json", spec)
    store = HostContractStore(
        host_root, {"schema_version": REGISTRY_SCHEMA, "tasks": {}})
    layer1_trials = [{"task_id": task["task_id"],
                      "host_contract_root": str(host_root),
                      "clarification_id": f"{int(task['task_id'].split('-')[-1]):024x}"}
                     for task in tasks]
    for trial in layer1_trials:
        layer1_record = expected_evaluation_layer1_slot_record(
            spec, spec_ref["sha256"], task_id=trial["task_id"],
            clarification_id=trial["clarification_id"])
        store.save_clarification(
            layer1_record["slot_id"], EVALUATION_LAYER1_STAGE, layer1_record)
    cells = []
    reviews = []
    for task in tasks:
        index = int(task["task_id"].split("-")[-1])
        task_input = {"layer1_output": {"content_sha256": f"{index:064x}"},
                      "natural_language": f"Synthetic task {index}",
                      "document_contract": None,
                      "clarification_id": f"{index:024x}"}
        for repetition in spec["repetitions"]:
            for arm in spec["arms"]:
                stem = f"{task['task_id']}-{repetition}-{arm}"
                workflow_id = hashlib.sha256(stem.encode("utf-8")).hexdigest()[:24]
                workflow = {"schema_version": "sylph-tr.semantic-action-workflow/1.0",
                            "workflow_id": workflow_id, "state": "succeeded", "input": task_input,
                             "options": {"provider": "deepseek", "model": "synthetic-model",
                                         "model_call_budget": model_budget,
                                         "tamarin_call_budget": 12,
                                         "model_timeout_seconds": 600,
                                         "task_mode": "synthesize_new",
                                         "text_rag_enabled": arm != "no_rag"},
                            "model_calls": 1, "model_sha256": "c" * 64,
                            "model_call_records": [{"synthetic": True}],
                            "proofs": [{"lemma": "Goal", "trace_quantifier": "all-traces",
                                        "status": "verified"}],
                            "accepted": True, "executability_proved": True,
                            "security_goal_proved": True, "semantic_fidelity_passed": True}
                arm_record = expected_evaluation_arm_record(
                    spec, spec_ref["sha256"], workflow_id=workflow_id,
                    clarification_id=task_input["clarification_id"],
                    source_request_sha256=task["source_request_sha256"],
                    arm=arm, task_id=task["task_id"], repetition=repetition)
                slot_record = expected_evaluation_slot_record(arm_record)
                claim = expected_evaluation_slot_claim_record(
                    spec, spec_ref["sha256"],
                    clarification_id=task_input["clarification_id"],
                    source_request_sha256=task["source_request_sha256"],
                    arm=arm, task_id=task["task_id"],
                    repetition=repetition)
                store.save_clarification(
                    claim["slot_id"], EVALUATION_CLAIM_STAGE, claim)
                store.save_clarification(workflow_id, EVALUATION_ARM_STAGE, arm_record)
                store.save_clarification(
                    slot_record["slot_id"], EVALUATION_SLOT_STAGE, slot_record)
                cells.append({"task_id": task["task_id"], "repetition": repetition,
                              "arm": arm,
                              "workflow": _write(tmp_path / f"{stem}.json", workflow),
                              "model_calls": [str(tmp_path / f"repetition-{repetition}" /
                                                  f"{stem}-model-call")],
                              "proof_jobs": [{"synthetic_proof_fixture_only": stem}],
                              "delivery": {"model_call_directory": str(
                                  tmp_path / f"repetition-{repetition}" /
                                  f"{stem}-model-call"),
                                  "native_context": {"synthetic_fixture_only": stem}}})
                reviews.append({"task_id": task["task_id"],
                                "repetition": repetition, "arm": arm,
                                "source_fidelity": "accepted",
                                "semantic_fidelity": "accepted",
                                "notes": "Synthetic review structure only; no human approval."})
    runs_ref = _write(tmp_path / "runs.json", {"schema_version": e2e.RUNS_SCHEMA,
        "run_spec_sha256": spec_ref["sha256"], "layer1_trials": layer1_trials,
        "cells": cells})
    review_ref = _write(tmp_path / "review.json", {
        "schema_version": e2e.REVIEW_SCHEMA, "run_spec_sha256": spec_ref["sha256"],
        "runs_sha256": runs_ref["sha256"], "author_id": "synthetic-author",
        "reviewer_id": "synthetic-reviewer", "cells": reviews,
        "decision": "accepted_for_local_runtime"})
    bundle = {"schema_version": e2e.BUNDLE_SCHEMA,
              "selected_backend": config["backend"],
              "files": {"run_spec": spec_ref, "runs": runs_ref, "review": review_ref,
                        "bm25_host_config": bm25_ref}}
    path = tmp_path / "bundle.json"
    _write(path, bundle)
    return path, config


@pytest.fixture
def synthetic_native_checks(monkeypatch):
    def verified_layer1(root, clarification_id, *, expected_request_sha256):
        index = int(clarification_id, 16)
        return {"clarification_id": clarification_id,
                "request_sha256": expected_request_sha256,
                "request": {"task_mode": "synthesize_new"},
                "outcome": "ready", "error": None,
                "handoff": {"content_sha256": f"{index:064x}"},
                "generation_input": {"natural_language": f"Synthetic task {index}",
                                     "document_contract": None},
                "host_evidence_key_sha256": hashlib.sha256(
                    (Path(root) / ".host-evidence-key").read_bytes()).hexdigest()}
    monkeypatch.setattr(e2e, "verify_layer1_submission", verified_layer1)
    monkeypatch.setattr(e2e, "_verify_model_call", lambda directory, **kwargs: (
        {"synthetic": True}, None, True))
    monkeypatch.setattr(e2e, "_verify_delivery", lambda *args, **kwargs: None)
    monkeypatch.setattr(e2e, "_verify_proof", lambda *args, **kwargs: {
        "lemma": "Goal", "trace_quantifier": "all-traces", "status": "verified"})
    monkeypatch.setattr(e2e, "verify_native_proof_queue", lambda *args, **kwargs: 1)


def test_complete_structural_comparison_has_exact_task_repetition_arm_coverage(
    tmp_path: Path, synthetic_native_checks,
) -> None:
    bundle, config = _fixture(tmp_path)
    result = e2e.validate_actual_end_to_end(bundle, config)
    assert result == {"cells": 108, "tasks": 12, "repetitions": 3,
                      "sampling_seed_control": "provider_seed_unavailable_repeated_runs",
                      "proof_jobs": 108, "no_model_call_cells": 0,
                      "failed_native_call_cells": 0,
                      "model_budget_denial_cells": 0,
                      "layer1_unavailable_cells": 0,
                      "layer1_outcomes_by_task": {"ready": 12, "failed": 0,
                                                  "interrupted": 0, "not_ready": 0},
                       "success_by_arm": {"no_rag": 36, "bm25": 36, "selected": 36}}


def test_formal_comparison_requires_native_workflow_arm_receipt(
    tmp_path: Path, synthetic_native_checks,
) -> None:
    bundle, config = _fixture(tmp_path)
    manifest = json.loads(bundle.read_text(encoding="utf-8"))
    runs = json.loads(Path(manifest["files"]["runs"]["path"]).read_text(encoding="utf-8"))
    workflow = json.loads(Path(runs["cells"][0]["workflow"]["path"]).read_text(
        encoding="utf-8"))
    receipt = (tmp_path / "host-contracts" / "clarifications" /
               workflow["workflow_id"] / f"{EVALUATION_ARM_STAGE}.json")
    receipt.unlink()
    with pytest.raises(ValueError, match="evaluation arm receipt"):
        e2e.validate_actual_end_to_end(bundle, config)


def test_formal_comparison_requires_single_native_layer1_task_slot(
    tmp_path: Path, synthetic_native_checks,
) -> None:
    bundle, config = _fixture(tmp_path)
    spec = json.loads((tmp_path / "run-spec.json").read_text(encoding="utf-8"))
    spec_sha = hashlib.sha256((tmp_path / "run-spec.json").read_bytes()).hexdigest()
    from sylph_tr.rag.evaluation_layer1_slot import evaluation_layer1_slot_identity
    slot_id = evaluation_layer1_slot_identity(spec_sha, spec["tasks"][0]["task_id"])
    (tmp_path / "host-contracts" / "clarifications" / slot_id /
     f"{EVALUATION_LAYER1_STAGE}.json").unlink()
    with pytest.raises(ValueError, match="Layer1 slot"):
        e2e.validate_actual_end_to_end(bundle, config)


def test_formal_comparison_rejects_workflows_without_native_budget_record(
    tmp_path: Path, synthetic_native_checks,
) -> None:
    bundle, config = _fixture(tmp_path)
    manifest = json.loads(bundle.read_text(encoding="utf-8"))
    runs_path = Path(manifest["files"]["runs"]["path"])
    runs = json.loads(runs_path.read_text(encoding="utf-8"))
    cell = runs["cells"][0]
    workflow_path = Path(cell["workflow"]["path"])
    workflow = json.loads(workflow_path.read_text(encoding="utf-8"))
    del workflow["options"]["model_call_budget"]
    cell["workflow"] = _write(workflow_path, workflow)
    manifest["files"]["runs"] = _write(runs_path, runs)
    review_path = Path(manifest["files"]["review"]["path"])
    review = json.loads(review_path.read_text(encoding="utf-8"))
    review["runs_sha256"] = manifest["files"]["runs"]["sha256"]
    manifest["files"]["review"] = _write(review_path, review)
    _write(bundle, manifest)
    with pytest.raises(ValueError, match="native.*budget|budget.*native"):
        e2e.validate_actual_end_to_end(bundle, config)


def test_formal_comparison_rejects_boolean_native_budget(
    tmp_path: Path, synthetic_native_checks,
) -> None:
    bundle, config = _fixture(tmp_path, model_budget=1)
    manifest = json.loads(bundle.read_text(encoding="utf-8"))
    runs_path = Path(manifest["files"]["runs"]["path"])
    runs = json.loads(runs_path.read_text(encoding="utf-8"))
    cell = runs["cells"][0]
    workflow_path = Path(cell["workflow"]["path"])
    workflow = json.loads(workflow_path.read_text(encoding="utf-8"))
    workflow["options"]["model_call_budget"] = True
    cell["workflow"] = _write(workflow_path, workflow)
    manifest["files"]["runs"] = _write(runs_path, runs)
    review_path = Path(manifest["files"]["review"]["path"])
    review = json.loads(review_path.read_text(encoding="utf-8"))
    review["runs_sha256"] = manifest["files"]["runs"]["sha256"]
    manifest["files"]["review"] = _write(review_path, review)
    _write(bundle, manifest)
    with pytest.raises(ValueError, match="native.*budget|budget.*native"):
        e2e.validate_actual_end_to_end(bundle, config)


@pytest.mark.parametrize("budget_field, invalid_value", [
    ("model_call_budget", 8), ("tamarin_call_budget", 11),
])
def test_formal_comparison_rejects_budget_unavailable_on_host(
    tmp_path: Path, synthetic_native_checks, budget_field: str, invalid_value: int,
) -> None:
    bundle, config = _fixture(tmp_path)
    manifest = json.loads(bundle.read_text(encoding="utf-8"))
    spec_path = Path(manifest["files"]["run_spec"]["path"])
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    spec[budget_field] = invalid_value
    spec["common_workflow_options"][budget_field] = invalid_value
    manifest["files"]["run_spec"] = _write(spec_path, spec)
    runs_path = Path(manifest["files"]["runs"]["path"])
    runs = json.loads(runs_path.read_text(encoding="utf-8"))
    runs["run_spec_sha256"] = manifest["files"]["run_spec"]["sha256"]
    manifest["files"]["runs"] = _write(runs_path, runs)
    review_path = Path(manifest["files"]["review"]["path"])
    review = json.loads(review_path.read_text(encoding="utf-8"))
    review["run_spec_sha256"] = manifest["files"]["run_spec"]["sha256"]
    review["runs_sha256"] = manifest["files"]["runs"]["sha256"]
    manifest["files"]["review"] = _write(review_path, review)
    _write(bundle, manifest)
    with pytest.raises(ValueError, match="run spec differs from host pins or common budget"):
        e2e.validate_actual_end_to_end(bundle, config)


def test_formal_comparison_rejects_proofs_without_authenticated_native_queue(
    tmp_path: Path, synthetic_native_checks, monkeypatch,
) -> None:
    bundle, config = _fixture(tmp_path)
    monkeypatch.setattr(e2e, "verify_native_proof_queue", verify_native_proof_queue,
                        raising=False)
    with pytest.raises(ValueError, match="native proof queue"):
        e2e.validate_actual_end_to_end(bundle, config)


def test_formal_comparison_rejects_toolchain_drift_at_batch_end(
    tmp_path: Path, synthetic_native_checks, monkeypatch,
) -> None:
    bundle, config = _fixture(tmp_path)
    class DriftingBatch:
        def finish(self):
            raise ValueError("native proof queue live toolchain changed")
    monkeypatch.setattr(e2e, "NativeProofValidationBatch", DriftingBatch, raising=False)
    with pytest.raises(ValueError, match="toolchain changed"):
        e2e.validate_actual_end_to_end(bundle, config)


def test_e2e_bundle_requires_pre_handoff_layer1_trials(
    tmp_path: Path, synthetic_native_checks,
) -> None:
    bundle, config = _fixture(tmp_path)
    manifest = json.loads(bundle.read_text(encoding="utf-8"))
    runs_path = Path(manifest["files"]["runs"]["path"])
    runs = json.loads(runs_path.read_text(encoding="utf-8"))
    runs.pop("layer1_trials")
    manifest["files"]["runs"] = _write(runs_path, runs)
    _write(bundle, manifest)
    with pytest.raises(ValueError, match="Layer1|layer1"):
        e2e.validate_actual_end_to_end(bundle, config)


def test_layer1_trials_must_use_the_frozen_host_root_and_key(
    tmp_path: Path, synthetic_native_checks,
) -> None:
    bundle_path, config = _fixture(tmp_path)
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    runs_path = Path(bundle["files"]["runs"]["path"])
    runs = json.loads(runs_path.read_text(encoding="utf-8"))
    runs["layer1_trials"][0]["host_contract_root"] = str(tmp_path / "other-host")
    bundle["files"]["runs"] = _write(runs_path, runs)
    _write(bundle_path, bundle)
    with pytest.raises(ValueError, match="Layer1 native trial"):
        e2e.validate_actual_end_to_end(bundle_path, config)
    runs["layer1_trials"][0]["host_contract_root"] = runs["layer1_trials"][1][
        "host_contract_root"]
    bundle["files"]["runs"] = _write(runs_path, runs)
    spec_path = Path(bundle["files"]["run_spec"]["path"])
    spec = json.loads(spec_path.read_text(encoding="utf-8"))
    (Path(spec["host_contract_root"]) / ".host-evidence-key").write_bytes(b"rotated")
    _write(bundle_path, bundle)
    with pytest.raises(ValueError, match="Layer1 native trial outcome"):
        e2e.validate_actual_end_to_end(bundle_path, config)


def test_failed_layer1_task_remains_in_every_arm_and_repetition(
    tmp_path: Path, synthetic_native_checks, monkeypatch,
) -> None:
    bundle_path, config = _fixture(tmp_path)
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    runs_path = Path(bundle["files"]["runs"]["path"])
    runs = json.loads(runs_path.read_text(encoding="utf-8"))
    affected = [row for row in runs["cells"] if row["task_id"] == "task-00"]
    assert len(affected) == 9
    for row in affected:
        row.update(workflow=None, model_calls=[], proof_jobs=[], delivery=None)
    bundle["files"]["runs"] = _write(runs_path, runs)
    review_path = Path(bundle["files"]["review"]["path"])
    review = json.loads(review_path.read_text(encoding="utf-8"))
    review["runs_sha256"] = bundle["files"]["runs"]["sha256"]
    for row in review["cells"]:
        if row["task_id"] == "task-00":
            row["source_fidelity"] = "not_evaluable_layer1"
            row["semantic_fidelity"] = "not_evaluable_layer1"
    bundle["files"]["review"] = _write(review_path, review)
    _write(bundle_path, bundle)
    original = e2e.verify_layer1_submission
    def native_layer1(root, clarification_id, *, expected_request_sha256):
        verified = original(root, clarification_id,
                            expected_request_sha256=expected_request_sha256)
        if clarification_id == "0" * 24:
            verified.update(outcome="failed", error="synthetic provider unavailable",
                            handoff=None, generation_input=None)
        return verified
    monkeypatch.setattr(e2e, "verify_layer1_submission", native_layer1)
    result = e2e.validate_actual_end_to_end(bundle_path, config)
    assert result["cells"] == 108
    assert result["layer1_unavailable_cells"] == 9
    assert result["layer1_outcomes_by_task"] == {
        "ready": 11, "failed": 1, "interrupted": 0, "not_ready": 0}
    assert result["success_by_arm"] == {"no_rag": 33, "bm25": 33, "selected": 33}
    runs["cells"][0]["workflow"] = _write(tmp_path / "invalid-workflow.json", {})
    bundle["files"]["runs"] = _write(runs_path, runs)
    _write(bundle_path, bundle)
    with pytest.raises(ValueError, match="unavailable Layer1 task"):
        e2e.validate_actual_end_to_end(bundle_path, config)


def test_failed_workflow_without_model_call_stays_in_experiment_denominator(
    tmp_path: Path, synthetic_native_checks,
) -> None:
    bundle_path, config = _fixture(tmp_path)
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    runs_path = Path(bundle["files"]["runs"]["path"])
    runs = json.loads(runs_path.read_text(encoding="utf-8"))
    cell = runs["cells"][0]
    workflow_path = Path(cell["workflow"]["path"])
    workflow = json.loads(workflow_path.read_text(encoding="utf-8"))
    workflow.update(state="failed", accepted=False, executability_proved=False,
                    security_goal_proved=False, semantic_fidelity_passed=False,
                    error="Model preparation failed before any provider call",
                    model_calls=0, model_call_records=[], proofs=[])
    cell["workflow"] = _write(workflow_path, workflow)
    cell["model_calls"] = []
    cell["proof_jobs"] = []
    cell["delivery"] = None
    bundle["files"]["runs"] = _write(runs_path, runs)
    review_path = Path(bundle["files"]["review"]["path"])
    review = json.loads(review_path.read_text(encoding="utf-8"))
    review["runs_sha256"] = bundle["files"]["runs"]["sha256"]
    review["cells"][0]["source_fidelity"] = "not_evaluable_model"
    review["cells"][0]["semantic_fidelity"] = "not_evaluable_model"
    bundle["files"]["review"] = _write(review_path, review)
    _write(bundle_path, bundle)
    result = e2e.validate_actual_end_to_end(bundle_path, config)
    assert result["cells"] == 108
    assert result["no_model_call_cells"] == 1
    assert result["success_by_arm"]["no_rag"] == 35

    review["cells"][0]["semantic_fidelity"] = "accepted"
    bundle["files"]["review"] = _write(review_path, review)
    _write(bundle_path, bundle)
    with pytest.raises(ValueError, match="per-cell source review"):
        e2e.validate_actual_end_to_end(bundle_path, config)


def test_all_failed_native_calls_have_no_fidelity_output_to_accept(
    tmp_path: Path, synthetic_native_checks, monkeypatch,
) -> None:
    bundle_path, config = _fixture(tmp_path)
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    runs_path = Path(bundle["files"]["runs"]["path"])
    runs = json.loads(runs_path.read_text(encoding="utf-8"))
    cell = runs["cells"][0]
    failed_directory = cell["model_calls"][0]
    workflow_path = Path(cell["workflow"]["path"])
    workflow = json.loads(workflow_path.read_text(encoding="utf-8"))
    workflow.update(state="failed", accepted=False, executability_proved=False,
                    security_goal_proved=False, semantic_fidelity_passed=False,
                    error="Native model call failed", proofs=[])
    cell["workflow"] = _write(workflow_path, workflow)
    cell["proof_jobs"] = []
    bundle["files"]["runs"] = _write(runs_path, runs)
    review_path = Path(bundle["files"]["review"]["path"])
    review = json.loads(review_path.read_text(encoding="utf-8"))
    review["runs_sha256"] = bundle["files"]["runs"]["sha256"]
    review["cells"][0]["source_fidelity"] = "not_evaluable_model"
    review["cells"][0]["semantic_fidelity"] = "not_evaluable_model"
    bundle["files"]["review"] = _write(review_path, review)
    _write(bundle_path, bundle)
    monkeypatch.setattr(e2e, "_verify_model_call", lambda directory, **kwargs: (
        {"synthetic": True}, None, directory != failed_directory))
    result = e2e.validate_actual_end_to_end(bundle_path, config)
    assert result["failed_native_call_cells"] == 1
    assert result["success_by_arm"]["no_rag"] == 35
    review["cells"][0]["source_fidelity"] = "accepted"
    bundle["files"]["review"] = _write(review_path, review)
    _write(bundle_path, bundle)
    with pytest.raises(ValueError, match="per-cell source review"):
        e2e.validate_actual_end_to_end(bundle_path, config)


def test_recovered_native_failure_remains_visible_but_can_succeed(
    tmp_path: Path, synthetic_native_checks, monkeypatch,
) -> None:
    bundle_path, config = _fixture(tmp_path)
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    runs_path = Path(bundle["files"]["runs"]["path"])
    runs = json.loads(runs_path.read_text(encoding="utf-8"))
    cell = runs["cells"][0]
    cell["model_calls"] = [cell["model_calls"][0] + "-failed",
                           cell["model_calls"][0] + "-recovered"]
    workflow_path = Path(cell["workflow"]["path"])
    workflow = json.loads(workflow_path.read_text(encoding="utf-8"))
    workflow["model_calls"] = 2
    workflow["model_call_records"] = [{"synthetic": "failed"},
                                      {"synthetic": "recovered"}]
    cell["workflow"] = _write(workflow_path, workflow)
    bundle["files"]["runs"] = _write(runs_path, runs)
    review_path = Path(bundle["files"]["review"]["path"])
    review = json.loads(review_path.read_text(encoding="utf-8"))
    review["runs_sha256"] = bundle["files"]["runs"]["sha256"]
    bundle["files"]["review"] = _write(review_path, review)
    _write(bundle_path, bundle)
    monkeypatch.setattr(e2e, "_verify_model_call", lambda directory, **kwargs: (
        ({"synthetic": "failed"}, None, False) if directory.endswith("-failed")
        else ({"synthetic": "recovered"}, None, True)
        if directory.endswith("-recovered") else ({"synthetic": True}, None, True)))
    result = e2e.validate_actual_end_to_end(bundle_path, config)
    assert result["failed_native_call_cells"] == 1
    assert result["success_by_arm"]["no_rag"] == 36


def test_model_budget_denial_after_native_calls_remains_in_denominator(
    tmp_path: Path, synthetic_native_checks,
) -> None:
    bundle_path, config = _fixture(tmp_path)
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    runs_path = Path(bundle["files"]["runs"]["path"])
    runs = json.loads(runs_path.read_text(encoding="utf-8"))
    cell = runs["cells"][0]
    cell["model_calls"].append(cell["model_calls"][0] + "-second")
    workflow_path = Path(cell["workflow"]["path"])
    workflow = json.loads(workflow_path.read_text(encoding="utf-8"))
    denial = {"call_id": "d" * 24, "workflow_id": workflow["workflow_id"],
              "node": "initial", "purpose": "generation",
              "model": "synthetic-model", "provider_attempt": 3,
              "started_at": "2026-09-29T00:00:00Z", "success": False,
              "provider_called": False, "usage_missing": True,
              "error_type": "model_call_budget_exhausted", "limit": 2}
    workflow.update(state="failed", accepted=False, executability_proved=False,
                    security_goal_proved=False, semantic_fidelity_passed=False,
                    model_calls=2, error="Model-call budget exhausted",
                    model_call_records=[{"synthetic": True}, {"synthetic": True}, denial])
    cell["workflow"] = _write(workflow_path, workflow)
    bundle["files"]["runs"] = _write(runs_path, runs)
    review_path = Path(bundle["files"]["review"]["path"])
    review = json.loads(review_path.read_text(encoding="utf-8"))
    review["runs_sha256"] = bundle["files"]["runs"]["sha256"]
    bundle["files"]["review"] = _write(review_path, review)
    _write(bundle_path, bundle)
    result = e2e.validate_actual_end_to_end(bundle_path, config)
    assert result["cells"] == 108
    assert result["model_budget_denial_cells"] == 1
    assert result["success_by_arm"]["no_rag"] == 35
    workflow["model_call_records"][-1]["limit"] = 3
    cell["workflow"] = _write(workflow_path, workflow)
    bundle["files"]["runs"] = _write(runs_path, runs)
    review["runs_sha256"] = bundle["files"]["runs"]["sha256"]
    bundle["files"]["review"] = _write(review_path, review)
    _write(bundle_path, bundle)
    with pytest.raises(ValueError, match="budget denial"):
        e2e.validate_actual_end_to_end(bundle_path, config)


def test_failed_deepseek_native_call_keeps_missing_usage_as_missing(tmp_path: Path) -> None:
    request = {"messages": []}
    record = build_model_call_record(
        model_call_id="call-failed", workflow_id="workflow-failed", round_index=0,
        langgraph_node="initial", purpose="generation", model="deepseek-chat",
        provider_attempt=1, request_payload=request, context_payload={},
        retrieval_payload={}, response_payload={"error_type": "TimeoutError"},
        source_text="synthetic task", provider_called=True, success=False, usage=None)
    stored = persist_model_call_evidence(
        artifacts_root=tmp_path, record=record, request_payload=request,
        context_payload={}, retrieval_payload={},
        response_payload={"error_type": "TimeoutError"}, source_text="synthetic task")
    directory = tmp_path / stored["artifact_directory"]
    checked, seed, succeeded = e2e._verify_model_call(
        str(directory), workflow_id="workflow-failed", provider="deepseek",
        model="deepseek-chat")
    assert checked == stored
    assert seed is None
    assert succeeded is False


def test_codex_timeout_native_call_does_not_require_a_final_message(tmp_path: Path) -> None:
    directory = tmp_path / "call-timeout"
    directory.mkdir()
    prompt = {"messages": [{"role": "user", "content": "synthetic"}]}
    retrieval = {}
    schema = {"type": "object"}
    _write(directory / "prompt.json", prompt)
    _write(directory / "retrieval.json", retrieval)
    _write(directory / "output-schema.json", schema)
    (directory / "events.jsonl").write_text('{"type":"turn.started"}\n', encoding="utf-8")
    stdin_bytes = (e2e._CODEX_STDIN_PREFIX + json.dumps(
        prompt, ensure_ascii=False, sort_keys=True)).encode("utf-8")
    record = {"schema_version": "sylph-tr.codex-cli-call/1.0",
              "workflow_id": "workflow-timeout", "model": "synthetic-model",
              "provider_called": True, "return_code": None, "timed_out": True,
              "tool_call_count": 0, "usage_missing": True,
              "prompt_sha256": canonical_sha256(prompt),
              "retrieval_sha256": canonical_sha256(retrieval),
              "transport_schema_sha256": canonical_sha256(schema),
              "stdin_encoding": "utf-8",
              "stdin_sha256": hashlib.sha256(stdin_bytes).hexdigest(),
              "stdin_utf8_bytes": len(stdin_bytes), "sampling_seed": None}
    record["record_sha256"] = canonical_sha256(record)
    _write(directory / "call-record.json", record)
    checked, seed, succeeded = e2e._verify_model_call(
        str(directory), workflow_id="workflow-timeout", provider="codex_app_cli",
        model="synthetic-model")
    assert checked == record
    assert seed is None
    assert succeeded is False


def test_no_rag_delivery_checks_native_wire_and_rejects_public_knowledge(
    tmp_path: Path, monkeypatch,
) -> None:
    directory = tmp_path / "model-call"
    directory.mkdir()
    layer1 = {"content_sha256": "a" * 64}
    _write(directory / "request.json", {"messages": [{"role": "user", "content":
        json.dumps({"schema_version": "sylph-tr.layer2-input/1.0",
                    "layer1_output": layer1})}]})
    _write(directory / "retrieval.json", {})
    native = {"schema_version": "sylph-tr.retrieval-search-context/1.0",
              "binding": {"rag_enabled": False},
              "retrieval": {"retrieved_units": []},
              "prompt_context": {"retrieved_cross_family_semantics": [],
                                 "retrieved_executable_operators": []}}
    context_path = tmp_path / "native-context.json"
    delivery = {"model_call_directory": str(directory),
                "native_context": _write(context_path, native)}
    workflow = {"options": {"provider": "deepseek"},
                "input": {"layer1_output": layer1}}
    monkeypatch.setattr(e2e, "verify_native_retrieval_message",
                        lambda *args: {"passed": True})
    monkeypatch.setattr(e2e, "validate_layer2_input", lambda packet: layer1)
    e2e._verify_delivery(delivery, directories=[str(directory)],
                         workflow=workflow, release_sha256="b" * 64,
                         host_config_sha256="c" * 64, require_rag=False)
    native["retrieval"]["retrieved_units"] = [{"unit_id": "forbidden"}]
    delivery["native_context"] = _write(context_path, native)
    with pytest.raises(ValueError, match="no-RAG|public knowledge"):
        e2e._verify_delivery(delivery, directories=[str(directory)],
                             workflow=workflow, release_sha256="b" * 64,
                             host_config_sha256="c" * 64, require_rag=False)


def test_provider_seed_claim_requires_matching_native_sampling_seed(
    tmp_path: Path, synthetic_native_checks, monkeypatch,
) -> None:
    bundle, config = _fixture(tmp_path, sampling_seed_control="provider_seed_verified")
    monkeypatch.setattr(e2e, "_verify_model_call",
                        lambda directory, **kwargs: ({"synthetic": True}, None, True))
    with pytest.raises(ValueError, match="sampling seed"):
        e2e.validate_actual_end_to_end(bundle, config)


@pytest.mark.parametrize("mutation,match", [
    ("missing_run", "coverage"),
    ("duplicate_run", "duplicated"),
    ("changed_input", "native Layer1"),
    ("wrong_rag_mode", "frozen task"),
    ("different_budget", "common workflow"),
    ("swapped_rag_arms", "evaluation arm receipt"),
    ("swapped_repetitions", "repetition"),
    ("changed_model_record", "model-call records"),
    ("changed_proof_claim", "proof records"),
    ("missing_no_rag_delivery", "native model delivery"),
    ("missing_review", "review"),
    ("missing_semantic_review", "review"),
    ("false_no_model_output", "review"),
    ("self_review", "review"),
    ("wrong_release", "host pins"),
])
def test_comparison_rejects_missing_or_mislabeled_native_coverage(
    tmp_path: Path, synthetic_native_checks, mutation: str, match: str,
) -> None:
    bundle_path, config = _fixture(tmp_path)
    bundle = json.loads(bundle_path.read_text(encoding="utf-8"))
    files = bundle["files"]
    if mutation in {"missing_run", "duplicate_run", "changed_input", "wrong_rag_mode",
                    "different_budget", "swapped_rag_arms", "swapped_repetitions",
                    "changed_model_record",
                    "changed_proof_claim",
                    "missing_no_rag_delivery"}:
        runs_path = Path(files["runs"]["path"])
        runs = json.loads(runs_path.read_text(encoding="utf-8"))
        if mutation == "missing_run":
            runs["cells"].pop()
        elif mutation == "duplicate_run":
            runs["cells"][1]["task_id"] = runs["cells"][0]["task_id"]
            runs["cells"][1]["repetition"] = runs["cells"][0]["repetition"]
            runs["cells"][1]["arm"] = runs["cells"][0]["arm"]
        elif mutation == "missing_no_rag_delivery":
            runs["cells"][0]["delivery"] = None
        elif mutation == "swapped_rag_arms":
            for name in ("workflow", "model_calls", "proof_jobs", "delivery"):
                runs["cells"][1][name], runs["cells"][2][name] = (
                    runs["cells"][2][name], runs["cells"][1][name])
        elif mutation == "swapped_repetitions":
            for name in ("workflow", "model_calls", "proof_jobs", "delivery"):
                runs["cells"][0][name], runs["cells"][3][name] = (
                    runs["cells"][3][name], runs["cells"][0][name])
        else:
            workflow_path = Path(runs["cells"][0]["workflow"]["path"])
            workflow = json.loads(workflow_path.read_text(encoding="utf-8"))
            if mutation == "changed_input":
                workflow["input"]["natural_language"] = "Altered input"
            elif mutation == "wrong_rag_mode":
                workflow["options"]["text_rag_enabled"] = True
            elif mutation == "different_budget":
                workflow["options"]["model_timeout_seconds"] = 900
            elif mutation == "changed_model_record":
                workflow["model_call_records"] = []
            else:
                workflow["proofs"][0]["lemma"] = "Unrelated"
            runs["cells"][0]["workflow"] = _write(workflow_path, workflow)
        files["runs"] = _write(runs_path, runs)
    elif mutation in {"missing_review", "missing_semantic_review",
                      "false_no_model_output", "self_review"}:
        review_path = Path(files["review"]["path"])
        review = json.loads(review_path.read_text(encoding="utf-8"))
        if mutation == "missing_review":
            review["cells"].pop()
        elif mutation == "missing_semantic_review":
            review["cells"][0]["semantic_fidelity"] = "unassessed"
        elif mutation == "false_no_model_output":
            review["cells"][0]["semantic_fidelity"] = "not_evaluable_model"
        else:
            review["reviewer_id"] = review["author_id"]
        files["review"] = _write(review_path, review)
    else:
        spec_path = Path(files["run_spec"]["path"])
        spec = json.loads(spec_path.read_text(encoding="utf-8"))
        spec["release_sha256"] = "f" * 64
        files["run_spec"] = _write(spec_path, spec)
    _write(bundle_path, bundle)
    with pytest.raises(ValueError, match=match):
        e2e.validate_actual_end_to_end(bundle_path, config)


def test_raw_tamarin_output_must_support_its_conclusive_verdict(tmp_path: Path) -> None:
    model = tmp_path / "model.spthy"
    model.write_text("theory Tiny begin end\n", encoding="utf-8")
    digest = hashlib.sha256(model.read_bytes()).hexdigest()
    result = {"lemma": "Goal", "trace_quantifier": "all-traces",
              "status": "verified", "return_code": 0, "output_truncated": False,
              "stdout": "summary of summaries:\n  Goal (all-traces): falsified - found trace (3 steps)\n",
              "stderr": "", "command": ["tamarin-prover", model.name,
                                      "--prove=Goal", "--quit-on-warning"],
              "execution_command": ["tamarin-prover", model.name],
              "runtime_identity": {"test": "synthetic"}}
    job = {"model": {"path": str(model), "sha256": digest},
           "result": _write(tmp_path / "proof.json", result)}
    with pytest.raises(ValueError, match="raw proof output"):
        e2e._verify_proof(job, workflow_model_sha256=digest)


def test_tamarin_timeout_remains_a_failed_proof_job(tmp_path: Path) -> None:
    model = tmp_path / "model.spthy"
    model.write_text("theory Tiny begin end\n", encoding="utf-8")
    digest = hashlib.sha256(model.read_bytes()).hexdigest()
    result = {"lemma": "Goal", "trace_quantifier": "all-traces",
              "status": "timeout", "return_code": None, "output_truncated": False,
              "stdout": "", "stderr": "", "diagnostic":
              "Goal: timeout; invocation stopped without conclusive evidence.",
              "command": ["tamarin-prover", model.name,
                          "--prove=Goal", "--quit-on-warning"],
              "execution_command": ["tamarin-prover", model.name],
              "runtime_identity": {"test": "synthetic timeout"}}
    job = {"model": {"path": str(model), "sha256": digest},
           "result": _write(tmp_path / "timeout.json", result)}
    assert e2e._verify_proof(job, workflow_model_sha256=digest) == {
        "lemma": "Goal", "trace_quantifier": "all-traces", "status": "timeout"}


def test_tamarin_timeout_claim_cannot_hide_a_verified_raw_result(tmp_path: Path) -> None:
    model = tmp_path / "model.spthy"
    model.write_text("theory Tiny begin end\n", encoding="utf-8")
    digest = hashlib.sha256(model.read_bytes()).hexdigest()
    result = {"lemma": "Goal", "trace_quantifier": "all-traces",
              "status": "timeout", "return_code": 0, "output_truncated": False,
              "stdout": "summary of summaries:\n  Goal (all-traces): verified\n",
              "stderr": "", "diagnostic": "Goal: timeout",
              "command": ["tamarin-prover", model.name,
                          "--prove=Goal", "--quit-on-warning"],
              "execution_command": ["tamarin-prover", model.name],
              "runtime_identity": {"test": "synthetic contradiction"}}
    job = {"model": {"path": str(model), "sha256": digest},
           "result": _write(tmp_path / "contradiction.json", result)}
    with pytest.raises(ValueError, match="raw proof output|contradicts"):
        e2e._verify_proof(job, workflow_model_sha256=digest)


def test_codex_call_rejects_stdin_digest_that_differs_from_saved_prompt(tmp_path: Path) -> None:
    directory = tmp_path / "call-01-synthetic"
    directory.mkdir()
    prompt = {"messages": [{"role": "user", "content": "synthetic"}],
              "provider_contract": {"model": "synthetic-model"}}
    retrieval = {}
    schema = {"type": "object"}
    _write(directory / "prompt.json", prompt)
    _write(directory / "retrieval.json", retrieval)
    _write(directory / "output-schema.json", schema)
    _write(directory / "last-message.json", {"result": {}})
    (directory / "events.jsonl").write_text('{"type":"turn.completed"}\n', encoding="utf-8")
    record = {"schema_version": "sylph-tr.codex-cli-call/1.0",
              "workflow_id": "synthetic-workflow", "model": "synthetic-model",
              "provider_called": True, "return_code": 0, "timed_out": False,
              "tool_call_count": 0, "usage_missing": False,
              "prompt_sha256": canonical_sha256(prompt),
              "retrieval_sha256": canonical_sha256(retrieval),
              "transport_schema_sha256": canonical_sha256(schema),
              "stdin_encoding": "utf-8", "stdin_sha256": "0" * 64,
              "stdin_utf8_bytes": 1}
    record["record_sha256"] = canonical_sha256(record)
    _write(directory / "call-record.json", record)
    with pytest.raises(ValueError, match="stdin|transport"):
        e2e._verify_model_call(str(directory), workflow_id="synthetic-workflow",
                               provider="codex_app_cli", model="synthetic-model")
