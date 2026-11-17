"""Atomic local configuration switch for a preflighted reviewed-card release."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Callable, Mapping


ACCEPTANCE_SCHEMA = "sylph-tr.rag-release-acceptance/1.0"
REQUIRED_GATES = frozenset({"independent_claim_review", "frozen_gold_retrieval",
    "actual_end_to_end", "source_provenance", "isolation_and_revocation"})
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _checked_preflight(path: Path, preflight: Callable[[Path], Any]) -> dict[str, Any]:
    runtime = preflight(path)
    try:
        config = runtime.config
        if not isinstance(config, Mapping):
            raise ValueError("preflight returned no reviewed-card configuration")
        return dict(config)
    finally:
        close = getattr(runtime, "close", None)
        if callable(close):
            close()


def _validate_acceptance(acceptance: Mapping[str, Any], config: Mapping[str, Any]) -> None:
    if (not isinstance(acceptance, Mapping)
            or set(acceptance) != {"schema_version", "release_sha256", "source_ledger_sha256",
                                  "index_manifest_sha256", "encoder_fingerprint_sha256",
                                  "gates", "evidence"}
            or acceptance["schema_version"] != ACCEPTANCE_SCHEMA
            or not isinstance(acceptance["gates"], Mapping)
            or set(acceptance["gates"]) != REQUIRED_GATES
            or any(value != "passed" for value in acceptance["gates"].values())
            or not isinstance(acceptance["evidence"], Mapping)
            or set(acceptance["evidence"]) != REQUIRED_GATES):
        raise ValueError("reviewed-card acceptance gates are incomplete")
    pins = {"release_sha256": "expected_release_sha256",
            "source_ledger_sha256": "expected_source_ledger_sha256",
            "index_manifest_sha256": "expected_index_manifest_sha256",
            "encoder_fingerprint_sha256": "expected_encoder_fingerprint_sha256"}
    for key, config_key in pins.items():
        expected = config.get(config_key)
        observed = acceptance[key]
        if expected is None and observed is None:
            continue
        if (not isinstance(expected, str) or not _SHA256.fullmatch(expected)
                or observed != expected):
            raise ValueError("reviewed-card acceptance release/index pins differ")
    for gate, item in acceptance["evidence"].items():
        if (not isinstance(item, Mapping) or set(item) != {"path", "sha256"}
                or not isinstance(item["path"], str)
                or not Path(item["path"]).is_absolute()
                or not isinstance(item["sha256"], str)
                or not _SHA256.fullmatch(item["sha256"])):
            raise ValueError(f"reviewed-card acceptance evidence is incomplete for {gate}")
        if _sha256(Path(item["path"]).read_bytes()) != item["sha256"]:
            raise ValueError(f"reviewed-card acceptance evidence changed for {gate}")


def _distinct_paths(*paths: Path) -> tuple[Path, ...]:
    resolved = tuple(Path(path).resolve() for path in paths)
    if len(set(resolved)) != len(resolved):
        raise ValueError("release switch input, active and history paths must be distinct")
    return resolved


def _atomic_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(prefix=".rag-config-", suffix=".json",
                                     dir=path.parent, delete=False) as stream:
        temp = Path(stream.name)
        try:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        except BaseException:
            temp.unlink(missing_ok=True)
            raise
    try:
        os.replace(temp, path)
    except BaseException:
        temp.unlink(missing_ok=True)
        raise


def activate_config(candidate_path: Path, *, active_path: Path, previous_path: Path,
                    acceptance: Mapping[str, Any],
                    preflight: Callable[[Path], Any]) -> dict[str, Any]:
    """Preflight candidate and evidence, preserve prior bytes, then switch."""
    candidate, active, previous = _distinct_paths(candidate_path, active_path, previous_path)
    if previous.exists():
        raise ValueError("previous configuration snapshot path must be unused")
    config = _checked_preflight(candidate, preflight)
    _validate_acceptance(acceptance, config)
    candidate_bytes = candidate.read_bytes()
    if json.loads(candidate_bytes) != config:
        raise ValueError("candidate configuration changed after reviewed-card preflight")
    current_bytes = active.read_bytes() if active.exists() else None
    if current_bytes is not None:
        _atomic_write(previous, current_bytes)
    _atomic_write(active, candidate_bytes)
    return {"action": "activate", "active_config_sha256": _sha256(candidate_bytes),
            "previous_config_sha256": _sha256(current_bytes) if current_bytes else None,
            "release_sha256": config["expected_release_sha256"],
            "restart_required": True}


def rollback_config(previous_path: Path, *, active_path: Path, retired_path: Path,
                    preflight: Callable[[Path], Any]) -> dict[str, Any]:
    """Revalidate the prior release, including current revocations, before reuse."""
    previous, active, retired = _distinct_paths(previous_path, active_path, retired_path)
    if retired.exists():
        raise ValueError("retired configuration snapshot path must be unused")
    config = _checked_preflight(previous, preflight)
    previous_bytes = previous.read_bytes()
    if json.loads(previous_bytes) != config:
        raise ValueError("previous configuration changed after reviewed-card preflight")
    current_bytes = active.read_bytes() if active.exists() else None
    if current_bytes is not None:
        _atomic_write(retired, current_bytes)
    _atomic_write(active, previous_bytes)
    return {"action": "rollback", "active_config_sha256": _sha256(previous_bytes),
            "retired_config_sha256": _sha256(current_bytes) if current_bytes else None,
            "release_sha256": config["expected_release_sha256"],
            "restart_required": True}
