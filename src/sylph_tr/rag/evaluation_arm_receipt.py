"""Read an authenticated workflow-to-arm binding from the local evaluation host.

The host key authenticates a local process record, not an independent reviewer,
external run-spec freeze, or remote model response.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Any, Mapping

from sylph_tr.acceptance.host_contracts import HostContractStore, REGISTRY_SCHEMA
from sylph_tr.hashing import canonical_sha256


SCHEMA = "sylph-tr.rag-evaluation-workflow-arm/1.1"
STAGE = "rag-evaluation-arm"
SLOT_SCHEMA = "sylph-tr.rag-evaluation-slot/1.0"
SLOT_STAGE = "rag-evaluation-slot"
CLAIM_SCHEMA = "sylph-tr.rag-evaluation-slot-claim/1.0"
CLAIM_STAGE = "rag-evaluation-slot-claim"
_ID = re.compile(r"[0-9a-f]{24}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_ARMS = ("no_rag", "bm25", "selected")


def evaluation_slot_identity(
    run_spec_sha256: str, task_id: str, repetition: int, arm: str,
) -> str:
    """A stable, single-writer host identity for a frozen experiment cell."""
    if (not isinstance(run_spec_sha256, str)
            or not _SHA256.fullmatch(run_spec_sha256)
            or not isinstance(task_id, str) or not task_id.strip()
            or type(repetition) is not int or repetition < 0
            or arm not in _ARMS):
        raise ValueError("evaluation slot identity is invalid")
    return canonical_sha256({"run_spec_sha256": run_spec_sha256,
                             "task_id": task_id, "repetition": repetition,
                             "arm": arm})[:24]


def _validated_arm_context(
    spec: Mapping[str, Any], run_spec_sha256: str, *,
    clarification_id: str, source_request_sha256: str, arm: str,
    task_id: str, repetition: int,
) -> dict[str, Any]:
    if (not isinstance(spec, Mapping)
            or not isinstance(run_spec_sha256, str)
            or not _SHA256.fullmatch(run_spec_sha256)
            or not isinstance(clarification_id, str)
            or not _ID.fullmatch(clarification_id)
            or not isinstance(source_request_sha256, str)
            or not _SHA256.fullmatch(source_request_sha256)
            or arm not in _ARMS or spec.get("arms") != list(_ARMS)
            or type(repetition) is not int
            or not isinstance(spec.get("repetitions"), list)
            or repetition not in spec["repetitions"]
            or not isinstance(spec.get("tasks"), list)
            or not any(isinstance(row, Mapping)
                       and row.get("task_id") == task_id
                       and row.get("source_request_sha256") == source_request_sha256
                       for row in spec["tasks"])
            or any(not isinstance(spec.get(name), str)
                   or not _SHA256.fullmatch(spec[name])
                   for name in ("release_sha256", "host_config_sha256",
                                "bm25_host_config_sha256", "host_evidence_key_sha256"))):
        raise ValueError("evaluation arm receipt differs from the frozen run spec")
    config_sha256 = (None if arm == "no_rag" else
                     spec["bm25_host_config_sha256"] if arm == "bm25" else
                     spec["host_config_sha256"])
    return {
        "run_spec_sha256": run_spec_sha256,
        "clarification_id": clarification_id,
        "source_request_sha256": source_request_sha256,
        "task_id": task_id,
        "repetition": repetition,
        "arm": arm,
        "release_sha256": spec["release_sha256"],
        "host_config_sha256": config_sha256,
        "host_evidence_key_sha256": spec["host_evidence_key_sha256"],
    }


def expected_evaluation_slot_claim_record(
    spec: Mapping[str, Any], run_spec_sha256: str, *,
    clarification_id: str, source_request_sha256: str, arm: str,
    task_id: str, repetition: int,
) -> dict[str, Any]:
    """Reserve a frozen experiment cell before a workflow can be scheduled."""
    context = _validated_arm_context(
        spec, run_spec_sha256, clarification_id=clarification_id,
        source_request_sha256=source_request_sha256, arm=arm,
        task_id=task_id, repetition=repetition)
    return {"schema_version": CLAIM_SCHEMA,
            "slot_id": evaluation_slot_identity(
                run_spec_sha256, task_id, repetition, arm), **context}


def expected_evaluation_arm_record(
    spec: Mapping[str, Any], run_spec_sha256: str, *, workflow_id: str,
    clarification_id: str, source_request_sha256: str, arm: str,
    task_id: str, repetition: int,
) -> dict[str, Any]:
    """Construct the exact host record for one already-frozen source task."""
    if not isinstance(workflow_id, str) or not _ID.fullmatch(workflow_id):
        raise ValueError("evaluation arm receipt needs a valid workflow identity")
    context = _validated_arm_context(
        spec, run_spec_sha256, clarification_id=clarification_id,
        source_request_sha256=source_request_sha256, arm=arm,
        task_id=task_id, repetition=repetition)
    return {"schema_version": SCHEMA,
            "run_spec_sha256": context.pop("run_spec_sha256"),
            "workflow_id": workflow_id, **context}


def expected_evaluation_slot_record(arm_record: Mapping[str, Any]) -> dict[str, Any]:
    """Bind exactly one host workflow to one predeclared task/repetition/arm."""
    if (not isinstance(arm_record, Mapping)
            or arm_record.get("schema_version") != SCHEMA):
        raise ValueError("evaluation slot needs a valid arm record")
    slot_id = evaluation_slot_identity(
        arm_record["run_spec_sha256"], arm_record["task_id"],
        arm_record["repetition"], arm_record["arm"])
    return {"schema_version": SLOT_SCHEMA, "slot_id": slot_id,
            "run_spec_sha256": arm_record["run_spec_sha256"],
            "task_id": arm_record["task_id"],
            "repetition": arm_record["repetition"],
            "arm": arm_record["arm"],
            "workflow_id": arm_record["workflow_id"],
            "clarification_id": arm_record["clarification_id"],
            "arm_record_sha256": canonical_sha256(arm_record)}


def verify_evaluation_arm_receipt(
    host_contract_root: Path, workflow_id: str, spec: Mapping[str, Any],
    run_spec_sha256: str, *, arm: str, clarification_id: str,
    source_request_sha256: str, task_id: str, repetition: int,
) -> dict[str, Any]:
    """Recheck the immutable host HMAC and all expected workflow-arm pins."""
    expected = expected_evaluation_arm_record(
        spec, run_spec_sha256, workflow_id=workflow_id,
        clarification_id=clarification_id,
        source_request_sha256=source_request_sha256, arm=arm,
        task_id=task_id, repetition=repetition)
    expected_slot = expected_evaluation_slot_record(expected)
    expected_claim = expected_evaluation_slot_claim_record(
        spec, run_spec_sha256, clarification_id=clarification_id,
        source_request_sha256=source_request_sha256, arm=arm,
        task_id=task_id, repetition=repetition)
    slot_id = expected_slot["slot_id"]
    root = Path(host_contract_root)
    key_path = root / ".host-evidence-key"
    record_dir = root / "clarifications" / workflow_id
    record_path = record_dir / f"{STAGE}.json"
    slot_dir = root / "clarifications" / slot_id
    slot_path = slot_dir / f"{SLOT_STAGE}.json"
    claim_path = slot_dir / f"{CLAIM_STAGE}.json"
    if (not root.is_absolute() or root.is_symlink() or not root.is_dir()
            or key_path.is_symlink() or not key_path.is_file()
            or (root / "clarifications").is_symlink()
            or record_dir.is_symlink() or record_path.is_symlink()
            or slot_dir.is_symlink() or slot_path.is_symlink()
            or claim_path.is_symlink()):
        raise ValueError("evaluation arm receipt host path is missing or redirected")
    key = key_path.read_bytes()
    if (len(key) != 32
            or hashlib.sha256(key).hexdigest() != spec["host_evidence_key_sha256"]):
        raise ValueError("evaluation arm receipt host evidence key differs from run spec")
    if not record_path.is_file():
        raise ValueError("evaluation arm receipt is missing")
    store = HostContractStore(
        root, {"schema_version": REGISTRY_SCHEMA, "tasks": {}},
        source_fingerprint="read-only-rag-experiment")
    record = store.load_clarification(workflow_id, STAGE)
    if record != expected:
        raise ValueError("evaluation arm receipt differs from frozen arm, task, repetition or run spec")
    if not slot_path.is_file():
        raise ValueError("evaluation slot receipt is missing")
    slot = store.load_clarification(slot_id, SLOT_STAGE)
    if slot != expected_slot:
        raise ValueError("evaluation slot receipt differs from frozen workflow or repetition")
    if not claim_path.is_file():
        raise ValueError("evaluation slot pre-schedule claim is missing")
    claim = store.load_clarification(slot_id, CLAIM_STAGE)
    if claim != expected_claim:
        raise ValueError("evaluation slot pre-schedule claim differs from frozen task or workflow")
    return {"record": record,
            "host_record_sha256": hashlib.sha256(record_path.read_bytes()).hexdigest(),
            "slot_record_sha256": hashlib.sha256(slot_path.read_bytes()).hexdigest(),
            "claim_record_sha256": hashlib.sha256(claim_path.read_bytes()).hexdigest(),
            "host_evidence_key_sha256": hashlib.sha256(key).hexdigest()}


__all__ = ["SCHEMA", "STAGE", "SLOT_SCHEMA", "SLOT_STAGE",
           "CLAIM_SCHEMA", "CLAIM_STAGE",
           "evaluation_slot_identity", "expected_evaluation_arm_record",
           "expected_evaluation_slot_record", "expected_evaluation_slot_claim_record",
           "verify_evaluation_arm_receipt"]
