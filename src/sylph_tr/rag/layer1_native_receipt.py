"""Read and verify a host-authenticated asynchronous Layer1 trial.

The submission fixes the pre-handoff request. This module never invokes a
provider or writes a host record; it only reads the existing host trust root.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re
from typing import Any

from sylph_tr.acceptance.host_contracts import HostContractStore, REGISTRY_SCHEMA
from sylph_tr.hashing import canonical_sha256, text_sha256
from sylph_tr.requirements.layer1_bundle import validate_handoff
from sylph_tr.requirements.requirement_outline import validate_outline_request


_ID = re.compile(r"[0-9a-f]{24}\Z")
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def _record_sha256(root: Path, identity: str, stage: str) -> str | None:
    path = root / "clarifications" / identity / f"{stage}.json"
    if path.is_symlink():
        raise ValueError("layer1 native host record is redirected")
    return hashlib.sha256(path.read_bytes()).hexdigest() if path.is_file() else None


def verify_layer1_submission(
    host_contract_root: Path, clarification_id: str, *, expected_request_sha256: str,
) -> dict[str, Any]:
    """Return a terminal Layer1 outcome tied to a frozen source request.

    Missing terminal results remain incomplete; a missing resolution after a
    completed extraction is a visible non-ready outcome, not an approved handoff.
    """
    root = Path(host_contract_root)
    if (not root.is_absolute() or root.is_symlink() or not root.is_dir()
            or not (root / ".host-evidence-key").is_file()
            or (root / ".host-evidence-key").is_symlink()):
        raise ValueError("layer1 native host trust root is missing or redirected")
    if (not isinstance(clarification_id, str) or not _ID.fullmatch(clarification_id)
            or not isinstance(expected_request_sha256, str)
            or not _SHA256.fullmatch(expected_request_sha256)):
        raise ValueError("layer1 native submission identity or request hash is invalid")
    store = HostContractStore(
        root, {"schema_version": REGISTRY_SCHEMA, "tasks": {}},
        source_fingerprint="read-only-layer1-experiment")
    submitted = store.load_clarification(clarification_id, "async-submission")
    result = store.load_clarification(clarification_id, "async-result")
    if (not isinstance(submitted, dict)
            or set(submitted) != {"schema_version", "request", "request_sha256", "owner"}
            or submitted["schema_version"] != "sylph-tr.layer1-submission-request/1.0"
            or not isinstance(submitted["request"], dict)
            or not isinstance(submitted["owner"], str)
            or not submitted["owner"].strip()
            or submitted["request_sha256"] != canonical_sha256(submitted["request"])
            or submitted["request_sha256"] != expected_request_sha256):
        raise ValueError("layer1 native request differs from the frozen task")
    validate_outline_request(submitted["request"])
    if (not isinstance(result, dict)
            or set(result) != {"request_sha256", "status", "error"}
            or result["request_sha256"] != expected_request_sha256
            or result["status"] not in {"complete", "failed", "interrupted"}
            or (result["status"] == "complete" and result["error"] is not None)
            or (result["status"] != "complete" and
                (not isinstance(result["error"], str) or not result["error"].strip()))):
        raise ValueError("layer1 native result is missing, unbound or nonterminal")
    handoff = None
    generation_input = None
    outcome = result["status"]
    resolution = store.load_clarification(clarification_id, "resolution")
    if outcome == "complete":
        if not isinstance(store.load_clarification(clarification_id, "draft"), dict):
            raise ValueError("layer1 completed extraction has no authenticated draft")
        if resolution is None:
            outcome = "not_ready"
        else:
            generation_input = resolution.get("generation_input")
            if (resolution.get("clarification_id") != clarification_id
                    or not isinstance(generation_input, dict)
                    or not isinstance(generation_input.get("layer1_output"), dict)):
                raise ValueError("layer1 native resolution lacks a reviewed handoff")
            handoff = validate_handoff(generation_input["layer1_output"])
            binding = handoff["binding"]
            if (binding["protocol_id"] != submitted["request"]["protocol_id"]
                    or binding["task_mode"] != submitted["request"]["task_mode"]
                    or binding["source_sha256"] != text_sha256(
                        submitted["request"]["natural_language"])):
                raise ValueError("layer1 reviewed handoff differs from the frozen source")
            outcome = "ready"
    elif resolution is not None:
        raise ValueError("layer1 failed submission unexpectedly has a resolution")
    return {
        "clarification_id": clarification_id,
        "request_sha256": expected_request_sha256,
        "request": submitted["request"],
        "outcome": outcome,
        "error": result["error"],
        "handoff": handoff,
        "generation_input": generation_input,
        "host_record_sha256": {
            stage: _record_sha256(root, clarification_id, stage)
            for stage in ("async-submission", "async-result", "draft", "resolution")
        },
        "host_evidence_key_sha256": hashlib.sha256(
            (root / ".host-evidence-key").read_bytes()).hexdigest(),
    }


__all__ = ["verify_layer1_submission"]
