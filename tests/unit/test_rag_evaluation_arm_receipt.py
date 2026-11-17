"""Native evaluation-arm records must bind each workflow to the frozen run."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from sylph_tr.acceptance.host_contracts import HostContractStore, REGISTRY_SCHEMA
from sylph_tr.rag.evaluation_arm_receipt import (
    CLAIM_STAGE, SLOT_STAGE, evaluation_slot_identity,
    expected_evaluation_arm_record, expected_evaluation_slot_claim_record,
    expected_evaluation_slot_record, verify_evaluation_arm_receipt,
)


def _fixture(tmp_path: Path):
    root = tmp_path / "host-trust-v1"
    root.mkdir()
    key = b"k" * 32
    (root / ".host-evidence-key").write_bytes(key)
    store = HostContractStore(root, {"schema_version": REGISTRY_SCHEMA, "tasks": {}})
    spec = {"release_sha256": "a" * 64, "host_config_sha256": "b" * 64,
            "bm25_host_config_sha256": "c" * 64,
            "host_evidence_key_sha256": hashlib.sha256(key).hexdigest(),
            "repetitions": [0, 1, 2], "arms": ["no_rag", "bm25", "selected"],
            "tasks": [{"task_id": "task-00", "source_request_sha256": "d" * 64}]}
    workflow_id, clarification_id = "1" * 24, "2" * 24
    record = expected_evaluation_arm_record(
        spec, "e" * 64, workflow_id=workflow_id,
        clarification_id=clarification_id,
        source_request_sha256="d" * 64, arm="bm25",
        task_id="task-00", repetition=1)
    slot_id = evaluation_slot_identity("e" * 64, "task-00", 1, "bm25")
    store.save_clarification(slot_id, CLAIM_STAGE,
                             expected_evaluation_slot_claim_record(
                                 spec, "e" * 64,
                                 clarification_id=clarification_id,
                                 source_request_sha256="d" * 64,
                                 arm="bm25", task_id="task-00", repetition=1))
    store.save_clarification(workflow_id, "rag-evaluation-arm", record)
    store.save_clarification(slot_id, SLOT_STAGE,
                             expected_evaluation_slot_record(record))
    return root, spec, workflow_id, clarification_id, record


def test_native_arm_receipt_rechecks_hmac_frozen_arm_and_config(tmp_path: Path):
    root, spec, workflow_id, clarification_id, record = _fixture(tmp_path)
    result = verify_evaluation_arm_receipt(
        root, workflow_id, spec, "e" * 64, arm="bm25",
        clarification_id=clarification_id, source_request_sha256="d" * 64,
        task_id="task-00", repetition=1)
    assert result["record"] == record
    assert record["host_config_sha256"] == "c" * 64
    with pytest.raises(ValueError, match="arm"):
        verify_evaluation_arm_receipt(
            root, workflow_id, spec, "e" * 64, arm="selected",
            clarification_id=clarification_id, source_request_sha256="d" * 64,
            task_id="task-00", repetition=1)
    with pytest.raises(ValueError, match="spec"):
        verify_evaluation_arm_receipt(
            root, workflow_id, spec, "f" * 64, arm="bm25",
            clarification_id=clarification_id, source_request_sha256="d" * 64,
            task_id="task-00", repetition=1)
    path = root / "clarifications" / workflow_id / "rag-evaluation-arm.json"
    envelope = json.loads(path.read_text(encoding="utf-8"))
    envelope["record"]["arm"] = "selected"
    path.write_text(json.dumps(envelope), encoding="utf-8")
    with pytest.raises(ValueError, match="authentication"):
        verify_evaluation_arm_receipt(
            root, workflow_id, spec, "e" * 64, arm="bm25",
            clarification_id=clarification_id, source_request_sha256="d" * 64,
            task_id="task-00", repetition=1)


def test_native_slot_receipt_prevents_posthoc_repetition_reassignment(tmp_path: Path):
    root, spec, workflow_id, clarification_id, _ = _fixture(tmp_path)
    with pytest.raises(ValueError, match="repetition"):
        verify_evaluation_arm_receipt(
            root, workflow_id, spec, "e" * 64, arm="bm25",
            clarification_id=clarification_id, source_request_sha256="d" * 64,
            task_id="task-00", repetition=2)
    slot_id = evaluation_slot_identity("e" * 64, "task-00", 1, "bm25")
    (root / "clarifications" / slot_id / f"{SLOT_STAGE}.json").unlink()
    with pytest.raises(ValueError, match="slot"):
        verify_evaluation_arm_receipt(
            root, workflow_id, spec, "e" * 64, arm="bm25",
            clarification_id=clarification_id, source_request_sha256="d" * 64,
            task_id="task-00", repetition=1)


def test_native_arm_receipt_requires_preschedule_claim(tmp_path: Path):
    root, spec, workflow_id, clarification_id, _ = _fixture(tmp_path)
    slot_id = evaluation_slot_identity("e" * 64, "task-00", 1, "bm25")
    (root / "clarifications" / slot_id / f"{CLAIM_STAGE}.json").unlink(
        missing_ok=True)
    with pytest.raises(ValueError, match="claim"):
        verify_evaluation_arm_receipt(
            root, workflow_id, spec, "e" * 64, arm="bm25",
            clarification_id=clarification_id, source_request_sha256="d" * 64,
            task_id="task-00", repetition=1)


def test_native_arm_receipt_is_required_and_no_rag_has_no_card_config(tmp_path: Path):
    root, spec, workflow_id, clarification_id, _ = _fixture(tmp_path)
    other_workflow = "3" * 24
    with pytest.raises(ValueError, match="receipt"):
        verify_evaluation_arm_receipt(
            root, other_workflow, spec, "e" * 64, arm="no_rag",
            clarification_id=clarification_id, source_request_sha256="d" * 64,
            task_id="task-00", repetition=0)
    no_rag = expected_evaluation_arm_record(
        spec, "e" * 64, workflow_id=other_workflow,
        clarification_id=clarification_id, source_request_sha256="d" * 64,
        arm="no_rag", task_id="task-00", repetition=0)
    assert no_rag["host_config_sha256"] is None
