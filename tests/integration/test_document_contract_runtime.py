"""Document constraints must survive all adapters; model output is untrusted."""

from copy import deepcopy
import json
import threading
from unittest.mock import patch
import pytest

from integration.test_semantic_action_server_adapter import _runtime
from unit.test_semantic_action_plan import base_environment, base_plan
from unit.test_protocol_document_contract import document_contract, SOURCE
from integration.test_semantic_action_pipeline import adapter, _fixture_toolchain_identity  # noqa: F401
from current_requirements import current_import_fixture


def queue(runtime, doc, **overrides):
    with patch.object(runtime, "_require_capability"), patch.object(
        runtime, "_codex_app_readiness", return_value={"ready": True}
    ), patch.object(runtime._task_executor, "submit"):
        return runtime.start_semantic_action_workflow({
            "natural_language": SOURCE, "requirement_environment": current_import_fixture(base_environment(), SOURCE),
            "executable_operator_mode": False, "text_rag_enabled": False,
            "document_contract": doc, "task_mode": "synthesize_new", **overrides,
        })


def execute(runtime, job):
    with patch.object(runtime, "_call_generation_chat", return_value=base_plan()):
        runtime._execute_semantic_action_workflow(job.workflow_id, threading.Event())
    return runtime.get_generation_workflow(job.workflow_id)


def test_runtime_rejects_mismatch_and_retains_frozen_contract_after_restart_and_retry(tmp_path):
    runtime = _runtime(tmp_path)
    doc = document_contract()
    doc["obligations"][0]["expected"] = "Mallory"
    frozen = deepcopy(doc)
    try:
        job = queue(runtime, doc)
        doc["obligations"][0]["expected"] = "Alice"
        assert job.public_dict()["input"]["document_contract"] == frozen
        done = execute(runtime, job)
        assert done.state == "rejected"
        assert done.result["status"] == "document_contract_rejected"
        assert done.public_dict()["document_contract_check"]["constraints_satisfied"] is False
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    restored.executable_operator_mode_default = True
    try:
        assert restored.get_generation_workflow(job.workflow_id).document_contract == frozen
        with patch.object(restored, "_require_capability"), patch.object(
            restored, "_codex_app_readiness", return_value={"ready": True}
        ), patch.object(restored._task_executor, "submit"):
            retried = restored.retry_generation_workflow(job.workflow_id)
        assert retried.document_contract == frozen
        assert retried.executable_operator_mode is False
        assert retried.text_rag_enabled is False
        assert execute(restored, retried).result["status"] == "document_contract_rejected"
    finally:
        restored.close()


@pytest.mark.parametrize("field,value", [("task_mode", "model_existing"), ("protocol_id", "OtherProtocol")])
def test_contract_identity_must_match_workflow(tmp_path, field, value):
    runtime = _runtime(tmp_path)
    try:
        doc = document_contract()
        doc[field] = value
        with pytest.raises(ValueError, match=field):
            queue(runtime, doc)
    finally:
        runtime.close()


def test_runtime_fidelity_recheck_does_not_drop_document_obligations(tmp_path):
    runtime = _runtime(tmp_path)
    runtime.tamarin = str(adapter(tmp_path))
    try:
        job = queue(runtime, document_contract())
        done = execute(runtime, job)
        assert done.state == "awaiting_fidelity"
        assert done.public_dict()["document_contract_check"]["constraints_satisfied"] is True
        runtime._semantic_fidelity_trust = {"test-only": "invalid-key"}
        prior = deepcopy(done.result)
        with pytest.raises(ValueError, match='legacy/unregistered'):
            runtime.submit_semantic_action_fidelity(job.workflow_id, {})
        assert runtime.get_generation_workflow(job.workflow_id).result == prior
        assert prior["document_contract_check"]["constraints_satisfied"] is True
        assert prior["accepted"] is False
    finally:
        runtime.close()


def test_candidate_signing_binding_includes_document_and_source():
    from sylph_tr.benchmark.semantic_action_pipeline import semantic_action_fidelity_binding_for_candidate
    from sylph_tr.hashing import canonical_sha256
    doc = document_contract()
    binding = semantic_action_fidelity_binding_for_candidate(requirement_environment=base_environment(),
        semantic_action_plan=base_plan(), document_contract=doc, source_text=SOURCE)
    assert binding["document_contract_sha256"] == canonical_sha256(doc)
    assert binding["source_sha256"] == doc["source"]["sha256"]


@pytest.mark.parametrize("existing_model", [False, True])
def test_repeated_rejected_reviews_preserve_prior_proof_files_and_lineage(tmp_path, existing_model):
    """Invalid legacy reviews must not rerun proofs or replace their lineage."""
    from integration.test_frozen_document_model_workflow import frozen_payload, start, execute as execute_fixed
    from sylph_tr.hashing import canonical_sha256

    runtime = _runtime(tmp_path)
    runtime.tamarin = str(adapter(tmp_path))
    try:
        if existing_model:
            initial = execute_fixed(runtime, start(runtime, frozen_payload()))
        else:
            initial = execute(runtime, queue(runtime, document_contract()))
        assert initial.state == "awaiting_fidelity"
        parent = deepcopy(initial.result)
        root = runtime.artifacts_root / "semantic-action-workflows"
        for attempt in range(2):
            files_before = {path: path.read_bytes() for path in root.rglob("*") if path.is_file()}
            # An invalid/unregistered review cannot acquire a new proof run or
            # host authority. Current successful bound reviews have separate
            # coverage in test_canonical_offline_chain and frozen-model tests.
            runtime._semantic_fidelity_trust = {"test-only": "invalid-key"}
            with patch.object(runtime, '_run_bound_semantic_pipeline', side_effect=AssertionError('invalid review reran proof')):
                with pytest.raises(ValueError, match='legacy/unregistered'):
                    runtime.submit_semantic_action_fidelity(initial.workflow_id, {"test_attempt": attempt})
            result = deepcopy(runtime.get_generation_workflow(initial.workflow_id).result)
            assert result["run_id"] == parent["run_id"]
            assert result["accepted"] is False
            assert all(path.read_bytes() == content for path, content in files_before.items()), "review overwrote prior evidence"
            assert {path for path in root.rglob('*') if path.is_file()} == set(files_before), 'invalid review created proof artifacts'
            assert canonical_sha256(result) == canonical_sha256(parent), 'invalid review changed the prior result or its lineage'
            assert result["evaluation_run_id"] == result["run_id"]
        public = runtime.get_generation_workflow(initial.workflow_id).public_dict()
        assert public["evaluation_run_id"] == result["run_id"]
        assert public.get("fidelity_review_lineage") == parent.get("fidelity_review_lineage")
    finally:
        runtime.close()


def test_semantic_action_result_survives_restart_without_summary_projection(tmp_path):
    runtime = _runtime(tmp_path)
    runtime.tamarin = str(adapter(tmp_path))
    try:
        done = execute(runtime, queue(runtime, document_contract()))
        # Persistence is a JSON contract: internal tuple arguments are arrays
        # on the wire. Preserve every transported field and exact value.
        expected = json.loads(json.dumps(done.result))
    finally:
        runtime.close()
    restored = _runtime(tmp_path)
    try:
        actual = restored.get_generation_workflow(done.workflow_id).result
        assert actual == expected
    finally:
        restored.close()


def test_corrupt_result_snapshot_is_not_replaced_by_a_successful_public_summary(tmp_path):
    runtime = _runtime(tmp_path)
    try:
        job = queue(runtime, document_contract())
        runtime._update_workflow_job(job.workflow_id, state="awaiting_fidelity", result={"accepted": False})
        path = runtime._workflow_job_dir(job.workflow_id) / "workflow.json"
    finally:
        runtime.close()
    snapshot = json.loads(path.read_text(encoding="utf-8"))
    snapshot["_semantic_action_result"]["result"]["accepted"] = True
    snapshot["accepted"] = True
    path.write_text(json.dumps(snapshot), encoding="utf-8")
    restored = _runtime(tmp_path)
    try:
        assert restored.get_generation_workflow(job.workflow_id) is None
        assert any(row["code"] == "runtime.recovery.invalid_snapshot" for row in restored._recovery_diagnostics)
    finally:
        restored.close()


def test_legacy_summary_snapshot_still_restores_but_does_not_invent_run_identity(tmp_path):
    runtime = _runtime(tmp_path)
    runtime.tamarin = str(adapter(tmp_path))
    try:
        done = execute(runtime, queue(runtime, document_contract()))
        path = runtime._workflow_job_dir(done.workflow_id) / "workflow.json"
    finally:
        runtime.close()
    snapshot = json.loads(path.read_text(encoding="utf-8"))
    snapshot.pop("_semantic_action_result")
    snapshot.pop("evaluation_run_id", None)
    path.write_text(json.dumps(snapshot), encoding="utf-8")
    restored = _runtime(tmp_path)
    try:
        job = restored.get_generation_workflow(done.workflow_id)
        assert job.state == "awaiting_fidelity"
        assert job.result["accepted"] is False
        assert job.public_dict()["evaluation_run_id"] is None
    finally:
        restored.close()
