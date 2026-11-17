"""Bind one frozen experiment task to one host Layer1 submission.

The slot is claimed before extraction is queued. This host-local HMAC cannot
authenticate an external freeze or an independent experiment operator.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Any, Mapping

from sylph_tr.acceptance.host_contracts import HostContractStore, REGISTRY_SCHEMA
from sylph_tr.hashing import canonical_sha256


SCHEMA = "sylph-tr.rag-evaluation-layer1-slot/1.0"
STAGE = "rag-evaluation-layer1-slot"
_ID = re.compile(r"[0-9a-f]{24}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def evaluation_layer1_slot_identity(run_spec_sha256: str, task_id: str) -> str:
    if (not isinstance(run_spec_sha256, str)
            or not _SHA256.fullmatch(run_spec_sha256)
            or not isinstance(task_id, str) or not task_id.strip()):
        raise ValueError("evaluation Layer1 slot identity is invalid")
    return canonical_sha256({"kind": "layer1-submission",
                             "run_spec_sha256": run_spec_sha256,
                             "task_id": task_id})[:24]


def expected_evaluation_layer1_slot_record(
    spec: Mapping[str, Any], run_spec_sha256: str, *, task_id: str,
    clarification_id: str,
) -> dict[str, Any]:
    slot_id = evaluation_layer1_slot_identity(run_spec_sha256, task_id)
    if (not isinstance(clarification_id, str) or not _ID.fullmatch(clarification_id)
            or not isinstance(spec, Mapping)
            or not isinstance(spec.get("tasks"), list)
            or not isinstance(spec.get("release_sha256"), str)
            or not _SHA256.fullmatch(spec["release_sha256"])
            or not isinstance(spec.get("host_evidence_key_sha256"), str)
            or not _SHA256.fullmatch(spec["host_evidence_key_sha256"])):
        raise ValueError("evaluation Layer1 slot differs from frozen run spec")
    matches = [row for row in spec["tasks"]
               if isinstance(row, Mapping) and row.get("task_id") == task_id]
    if (len(matches) != 1
            or not isinstance(matches[0].get("source_request_sha256"), str)
            or not _SHA256.fullmatch(matches[0]["source_request_sha256"])):
        raise ValueError("evaluation Layer1 slot has no unique frozen source task")
    return {"schema_version": SCHEMA, "slot_id": slot_id,
            "run_spec_sha256": run_spec_sha256, "task_id": task_id,
            "clarification_id": clarification_id,
            "source_request_sha256": matches[0]["source_request_sha256"],
            "release_sha256": spec["release_sha256"],
            "host_evidence_key_sha256": spec["host_evidence_key_sha256"]}


def verify_evaluation_layer1_slot(
    host_contract_root: Path, spec: Mapping[str, Any], run_spec_sha256: str,
    *, task_id: str, clarification_id: str,
) -> dict[str, Any]:
    expected = expected_evaluation_layer1_slot_record(
        spec, run_spec_sha256, task_id=task_id,
        clarification_id=clarification_id)
    root = Path(host_contract_root)
    key_path = root / ".host-evidence-key"
    slot_dir = root / "clarifications" / expected["slot_id"]
    slot_path = slot_dir / f"{STAGE}.json"
    if (not root.is_absolute() or root.is_symlink() or not root.is_dir()
            or key_path.is_symlink() or not key_path.is_file()
            or (root / "clarifications").is_symlink()
            or slot_dir.is_symlink() or slot_path.is_symlink()):
        raise ValueError("evaluation Layer1 slot host path is missing or redirected")
    key = key_path.read_bytes()
    if (len(key) != 32
            or hashlib.sha256(key).hexdigest() != spec["host_evidence_key_sha256"]):
        raise ValueError("evaluation Layer1 slot host key differs from run spec")
    if not slot_path.is_file():
        raise ValueError("evaluation Layer1 slot receipt is missing")
    store = HostContractStore(
        root, {"schema_version": REGISTRY_SCHEMA, "tasks": {}},
        source_fingerprint="read-only-rag-layer1-experiment")
    record = store.load_clarification(expected["slot_id"], STAGE)
    if record != expected:
        raise ValueError("evaluation Layer1 slot differs from frozen task or submission")
    return {"record": record,
            "host_record_sha256": hashlib.sha256(slot_path.read_bytes()).hexdigest(),
            "host_evidence_key_sha256": hashlib.sha256(key).hexdigest()}


__all__ = ["SCHEMA", "STAGE", "evaluation_layer1_slot_identity",
           "expected_evaluation_layer1_slot_record", "verify_evaluation_layer1_slot"]
