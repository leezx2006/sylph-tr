"""A frozen evaluation task has one native Layer1 submission identity."""
from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from sylph_tr.acceptance.host_contracts import HostContractStore, REGISTRY_SCHEMA
from sylph_tr.rag.evaluation_layer1_slot import (
    STAGE, evaluation_layer1_slot_identity,
    expected_evaluation_layer1_slot_record, verify_evaluation_layer1_slot,
)


def test_layer1_task_slot_authenticates_its_single_submission(tmp_path: Path):
    root = tmp_path / "host-trust-v1"
    root.mkdir()
    key = b"k" * 32
    (root / ".host-evidence-key").write_bytes(key)
    spec = {"tasks": [{"task_id": "task-00", "source_request_sha256": "a" * 64}],
            "release_sha256": "b" * 64,
            "host_evidence_key_sha256": hashlib.sha256(key).hexdigest()}
    spec_sha, clarification_id = "c" * 64, "1" * 24
    slot_id = evaluation_layer1_slot_identity(spec_sha, "task-00")
    assert len(slot_id) == 24
    record = expected_evaluation_layer1_slot_record(
        spec, spec_sha, task_id="task-00", clarification_id=clarification_id)
    store = HostContractStore(root, {"schema_version": REGISTRY_SCHEMA, "tasks": {}})
    store.save_clarification(slot_id, STAGE, record)
    assert verify_evaluation_layer1_slot(
        root, spec, spec_sha, task_id="task-00",
        clarification_id=clarification_id)["record"] == record
    with pytest.raises(ValueError, match="Layer1.*slot"):
        verify_evaluation_layer1_slot(
            root, spec, spec_sha, task_id="task-00", clarification_id="2" * 24)
    with pytest.raises(FileExistsError):
        store.save_clarification(slot_id, STAGE, {**record,
            "clarification_id": "2" * 24})
    (root / "clarifications" / slot_id / f"{STAGE}.json").unlink()
    with pytest.raises(ValueError, match="Layer1.*slot"):
        verify_evaluation_layer1_slot(
            root, spec, spec_sha, task_id="task-00",
            clarification_id=clarification_id)
