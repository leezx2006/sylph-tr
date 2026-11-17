"""Atomic local configuration switch for a preflighted reviewed-card release."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Callable, Mapping

from sylph_tr.hashing import canonical_sha256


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


def _validate_source_rights(path: Path, config: Mapping[str, Any]) -> None:
    """Require a source-by-source local-use decision bound to the pinned ledger."""
    ledger_name = config.get("source_ledger_path")
    if not isinstance(ledger_name, str) or not Path(ledger_name).is_absolute():
        raise ValueError("source rights need an absolute host source ledger path")
    try:
        ledger = json.loads(Path(ledger_name).read_text(encoding="utf-8"))
        review = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("source rights ledger or review cannot be read") from exc
    expected = config.get("expected_source_ledger_sha256")
    if (not isinstance(ledger, dict) or not isinstance(ledger.get("sources"), list)
            or canonical_sha256(ledger) != expected
            or not isinstance(review, dict)
            or set(review) != {"schema_version", "source_ledger_sha256", "use_scope",
                               "author_id", "reviewer_id", "sources"}
            or review["schema_version"] != "sylph-tr.rag-source-rights-review/1.0"
            or review["source_ledger_sha256"] != expected
            or review["use_scope"] != "local_sylph_tr_rag_runtime"
            or not isinstance(review["author_id"], str)
            or not review["author_id"].strip()
            or not isinstance(review["reviewer_id"], str)
            or not review["reviewer_id"].strip()
            or review["author_id"].strip() == review["reviewer_id"].strip()
            or not isinstance(review["sources"], list)):
        raise ValueError("source rights review differs from the pinned ledger or use scope")
    sources = ledger["sources"]
    expected_rows = {row["source_id"]: row for row in sources
                     if isinstance(row, dict) and isinstance(row.get("source_id"), str)}
    if len(expected_rows) != len(sources) or len(review["sources"]) != len(sources):
        raise ValueError("source rights review must cover every pinned source")
    seen: set[str] = set()
    for row in review["sources"]:
        if not isinstance(row, dict) or set(row) != {
            "source_id", "raw_sha256", "license", "redistribution", "decision",
            "basis_url", "notice_locator", "review_notes",
        }:
            raise ValueError("source rights review row is incomplete")
        source_id = row["source_id"]
        if not isinstance(source_id, str) or not source_id.strip():
            raise ValueError("source rights review has an invalid source ID")
        source = expected_rows.get(source_id)
        if (source is None or source_id in seen
                or any(row[key] != source.get(key) for key in
                       ("raw_sha256", "license", "redistribution"))
                or row["decision"] != "accepted_for_local_runtime"
                or not isinstance(row["basis_url"], str)
                or not row["basis_url"].startswith("https://")
                or any(not isinstance(row[key], str) or not row[key].strip()
                       for key in ("notice_locator", "review_notes"))):
            raise ValueError("source rights review is unassessed or contradicts the pinned source")
        seen.add(source_id)


def _validate_frozen_retrieval(path: Path, config: Mapping[str, Any]) -> None:
    """Recompute the pinned retrieval report before accepting its gate."""
    from sylph_tr.rag.formal_retrieval_eval import evaluate_frozen_retrieval

    try:
        bundle = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError("frozen retrieval evidence cannot be read") from exc
    backend = config.get("backend")
    if (not isinstance(bundle, dict)
            or set(bundle) != {"schema_version", "selected_backend", "files"}
            or bundle["schema_version"] !=
               "sylph-tr.rag-frozen-retrieval-acceptance-evidence/1.0"
            or backend not in {"bm25", "dense", "bm25_dense_rrf"}
            or bundle["selected_backend"] != backend
            or not isinstance(bundle["files"], dict)
            or set(bundle["files"]) != {"run_spec", "gold", "results", "report"}):
        raise ValueError("frozen retrieval evidence schema or selected backend is invalid")
    values: dict[str, Any] = {}
    for name, item in bundle["files"].items():
        if (not isinstance(item, dict) or set(item) != {"path", "sha256"}
                or not isinstance(item["path"], str)
                or not Path(item["path"]).is_absolute()
                or not isinstance(item["sha256"], str)
                or not _SHA256.fullmatch(item["sha256"])):
            raise ValueError(f"frozen retrieval {name} file reference is invalid")
        try:
            raw = Path(item["path"]).read_bytes()
            values[name] = json.loads(raw)
        except (OSError, UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"frozen retrieval {name} file cannot be read") from exc
        if _sha256(raw) != item["sha256"]:
            raise ValueError(f"frozen retrieval {name} file changed")
    spec = values["run_spec"]
    if (not isinstance(spec, dict)
            or spec.get("reviewed_release_sha256") != config.get("expected_release_sha256")
            or not isinstance(spec.get("host_config_sha256"), dict)
            or spec["host_config_sha256"].get(backend) != canonical_sha256(config)
            or (config.get("expected_index_manifest_sha256") is not None
                and spec.get("index_manifest_sha256") !=
                    config["expected_index_manifest_sha256"])):
        raise ValueError("frozen retrieval run spec differs from the host pins")
    try:
        computed = evaluate_frozen_retrieval(
            spec, values["gold"], values["results"])
    except (TypeError, ValueError, KeyError) as exc:
        raise ValueError("frozen retrieval inputs fail independent scoring") from exc
    expected_report = {**computed,
        "input_files_sha256": {name: bundle["files"][name]["sha256"]
                               for name in ("run_spec", "gold", "results")},
        "evaluation_scope": "offline_scoring_only_not_release_admission"}
    if values["report"] != expected_report or computed["formal_scale_met"] is not True:
        raise ValueError("frozen retrieval report differs or lacks formal scale")
    for group in ("all", "development", "confirmation", "ood"):
        assessment = computed["threshold_assessment_by_group"][group][backend]
        aggregate = computed["aggregates"][group][backend]
        if (assessment["all_evaluable_and_passed"] is not True
                or any(aggregate[name] != 0 for name in (
                    "conflict_promoted_to_ready_count", "unknown_promoted_to_ready_count",
                    "warning_omission_count", "retrieval_error_count"))):
            raise ValueError("frozen retrieval thresholds or hard safety boundaries failed")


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
    _validate_source_rights(Path(acceptance["evidence"]["source_provenance"]["path"]), config)
    _validate_frozen_retrieval(
        Path(acceptance["evidence"]["frozen_gold_retrieval"]["path"]), config)
    from sylph_tr.rag.actual_end_to_end_acceptance import validate_actual_end_to_end

    validate_actual_end_to_end(
        Path(acceptance["evidence"]["actual_end_to_end"]["path"]), config)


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
                    acceptance: Mapping[str, Any],
                    preflight: Callable[[Path], Any]) -> dict[str, Any]:
    """Revalidate the prior release and its acceptance before reuse."""
    previous, active, retired = _distinct_paths(previous_path, active_path, retired_path)
    if retired.exists():
        raise ValueError("retired configuration snapshot path must be unused")
    config = _checked_preflight(previous, preflight)
    _validate_acceptance(acceptance, config)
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
