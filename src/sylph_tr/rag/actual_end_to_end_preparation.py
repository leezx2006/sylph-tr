"""Prepare, but do not certify, a pre-submission native RAG comparison spec."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
from typing import Any, Mapping

from sylph_tr.hashing import canonical_sha256
from sylph_tr.rag.actual_end_to_end_acceptance import (
    COMPARISON_CONFIG_FIELDS, HOST_MAX_MODEL_CALL_BUDGET,
    HOST_TAMARIN_PROOF_ATTEMPT_BUDGET, SPEC_SCHEMA,
)
from sylph_tr.rag.knowledge_release import RELEASE_SCHEMA_V2, load_reviewed_public_release
from sylph_tr.rag.reviewed_card_runtime import (
    CONFIG_SCHEMA, HIERARCHICAL_CONFIG_SCHEMA, PROFILE_CONFIG_SCHEMA, VIEW_CONFIG_SCHEMA,
    _FIELDS, _HIERARCHICAL_FIELDS, _PROFILE_FIELDS, _VIEW_FIELDS,
    load_reviewed_card_runtime,
)
from sylph_tr.rag.card_vector_index import validate_card_encoder_profile
from sylph_tr.rag.card_encoding_view import validate_encoding_view_version
from sylph_tr.rag.source_ledger import verify_source_ledger
from sylph_tr.requirements.requirement_outline import validate_outline_request


PREPARATION_SCHEMA = "sylph-tr.rag-actual-end-to-end-preparation/1.0"
REPORT_SCHEMA = "sylph-tr.rag-actual-end-to-end-preparation-report/1.0"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_CONFIG_SHARED = COMPARISON_CONFIG_FIELDS
_PLAN_FIELDS = {
    "schema_version", "tasks", "repetitions", "sampling_seed_control", "provider",
    "model", "common_workflow_options", "model_call_budget", "tamarin_call_budget",
}


def _read_pinned_json(path: Path, expected_sha256: str, label: str) -> tuple[bytes, Any]:
    if (not path.is_absolute() or path.is_symlink() or not path.is_file()
            or not isinstance(expected_sha256, str)
            or not _SHA256.fullmatch(expected_sha256)):
        raise ValueError(f"{label} file or external SHA-256 is invalid")
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != expected_sha256:
        raise ValueError(f"{label} differs from its pinned file SHA-256")
    try:
        return raw, json.loads(raw)
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{label} is not JSON") from exc


def _absolute_file(value: Any, label: str) -> Path:
    if not isinstance(value, str) or not value or value.startswith("~"):
        raise ValueError(f"{label} must be an absolute file path")
    path = Path(value)
    if not path.is_absolute() or path.is_symlink() or not path.is_file():
        raise ValueError(f"{label} must be an existing direct absolute file")
    return path


def _check_config_pins(selected: Mapping[str, Any], bm25: Mapping[str, Any]) -> dict[str, Any]:
    schema = selected.get("schema_version")
    fields = (_FIELDS if schema == CONFIG_SCHEMA else _HIERARCHICAL_FIELDS
              if schema == HIERARCHICAL_CONFIG_SCHEMA else _PROFILE_FIELDS
              if schema == PROFILE_CONFIG_SCHEMA else _VIEW_FIELDS if schema == VIEW_CONFIG_SCHEMA else None)
    if (fields is None or set(selected) != fields or set(bm25) != fields
            or bm25.get("schema_version") != schema
            or selected.get("backend") not in {"bm25", "dense", "bm25_dense_rrf"}
            or bm25.get("backend") != "bm25"
            or any(selected.get(field) != bm25.get(field) for field in _CONFIG_SHARED)
            or any(bm25.get(field) is not None for field in (
                "index_path", "expected_index_manifest_sha256", "model_cache_path",
                "expected_encoder_fingerprint_sha256", "encoder_profile", "encoding_view_version"))):
        raise ValueError("selected and BM25 host configs differ from the comparison contract")
    if schema in {PROFILE_CONFIG_SCHEMA, VIEW_CONFIG_SCHEMA}:
        if selected["backend"] == "bm25":
            if selected["encoder_profile"] is not None:
                raise ValueError("BM25 comparison config cannot select an encoder profile")
        else:
            validate_card_encoder_profile(selected["encoder_profile"])
    if schema == VIEW_CONFIG_SCHEMA:
        if selected['backend'] == 'bm25':
            if selected['encoding_view_version'] is not None:
                raise ValueError('BM25 comparison config cannot select an encoding view version')
        else:
            validate_encoding_view_version(selected['encoding_view_version'])
    source_report: dict[str, Any] | None = None
    for label, config in (("selected", selected), ("BM25", bm25)):
        release_path = _absolute_file(config["release_path"], f"{label} release")
        source_path = _absolute_file(config["source_ledger_path"], f"{label} source ledger")
        revocations_path = _absolute_file(config["revocations_path"], f"{label} revocations")
        try:
            source = json.loads(source_path.read_bytes())
            revocations = json.loads(revocations_path.read_bytes())
        except (UnicodeError, json.JSONDecodeError) as exc:
            raise ValueError("host release dependency is not JSON") from exc
        if (not isinstance(config.get("expected_source_ledger_sha256"), str)
                or canonical_sha256(source) != config["expected_source_ledger_sha256"]
                or not isinstance(revocations, Mapping)
                or set(revocations) != {"schema_version", "revoked_release_sha256"}
                or revocations["schema_version"] != "sylph-tr.rag-revocations/1.0"
                or not isinstance(revocations["revoked_release_sha256"], list)):
            raise ValueError("host source or revocation pin is invalid")
        try:
            verified = verify_source_ledger(
                source_path, root=Path(__file__).resolve().parents[3])
        except (ValueError, TypeError, KeyError, OSError, UnicodeError) as exc:
            raise ValueError("host source ledger verification failed") from exc
        if verified.get("ok") is not True:
            raise ValueError("host source ledger files or passages differ")
        if source_report is None:
            source_report = verified
        release = json.loads(release_path.read_bytes())
        if not isinstance(release, Mapping) or release.get("schema_version") != RELEASE_SCHEMA_V2:
            raise ValueError("end-to-end comparison needs a claim-reviewed release v2")
        load_reviewed_public_release(
            release_path,
            expected_release_sha256=config["expected_release_sha256"],
            revoked_release_sha256=revocations["revoked_release_sha256"],
        )
    assert source_report is not None
    return source_report


def _validate_plan(plan: Any) -> list[dict[str, str]]:
    if (not isinstance(plan, Mapping) or set(plan) != _PLAN_FIELDS
            or plan.get("schema_version") != PREPARATION_SCHEMA
            or plan.get("provider") not in {"deepseek", "codex_app_cli"}
            or not isinstance(plan.get("model"), str) or not plan["model"].strip()
            or plan.get("sampling_seed_control") not in {
                "provider_seed_verified", "provider_seed_unavailable_repeated_runs"}
            or type(plan.get("model_call_budget")) is not int
            or not 1 <= plan["model_call_budget"] <= HOST_MAX_MODEL_CALL_BUDGET
            or type(plan.get("tamarin_call_budget")) is not int
            or plan["tamarin_call_budget"] != HOST_TAMARIN_PROOF_ATTEMPT_BUDGET
            or not isinstance(plan.get("common_workflow_options"), Mapping)):
        raise ValueError("comparison preparation plan is invalid")
    options = plan["common_workflow_options"]
    if (options.get("provider") != plan["provider"]
            or options.get("model") != plan["model"]
            or type(options.get("model_call_budget")) is not int
            or options["model_call_budget"] != plan["model_call_budget"]
            or type(options.get("tamarin_call_budget")) is not int
            or options["tamarin_call_budget"] != plan["tamarin_call_budget"]
            or "text_rag_enabled" in options):
        raise ValueError("common workflow options differ from the frozen budgets")
    tasks = plan.get("tasks")
    repetitions = plan.get("repetitions")
    if (not isinstance(tasks, list) or not 12 <= len(tasks) <= 24
            or not isinstance(repetitions, list) or len(repetitions) < 3
            or any(type(value) is not int or value < 0 for value in repetitions)
            or len(set(repetitions)) != len(repetitions)):
        raise ValueError("comparison task or repetition coverage is invalid")
    frozen_tasks: list[dict[str, str]] = []
    for row in tasks:
        if (not isinstance(row, Mapping) or set(row) != {"task_id", "source_request"}
                or not isinstance(row["task_id"], str) or not row["task_id"].strip()
                or not isinstance(row["source_request"], dict)):
            raise ValueError("comparison task identity or source request is invalid")
        request = row["source_request"]
        validate_outline_request(request)
        if request.get("task_mode") != options.get("task_mode"):
            raise ValueError("Layer1 task mode differs from common workflow task mode")
        frozen_tasks.append({"task_id": row["task_id"],
                             "source_request_sha256": canonical_sha256(request)})
    if (len({row["task_id"] for row in frozen_tasks}) != len(frozen_tasks)
            or len({row["source_request_sha256"] for row in frozen_tasks}) != len(frozen_tasks)):
        raise ValueError("comparison task IDs and source requests must be distinct")
    return frozen_tasks


def _validate_runtime_config(config_path: Path, config: Mapping[str, Any]) -> None:
    """Load and revalidate one pinned configuration, then release its resources."""
    repository_root = Path(__file__).resolve().parents[3]
    try:
        runtime = load_reviewed_card_runtime(config_path, repository_root=repository_root)
        try:
            if runtime.config_sha256 != canonical_sha256(config):
                raise ValueError("loaded host runtime differs from the pinned config")
            runtime.revalidate()
        finally:
            runtime.close()
    except RuntimeError as exc:
        raise ValueError("host runtime preflight rejected the active index or model") from exc


def _validate_runtime_pair(selected_path: Path, bm25_path: Path,
                           selected: Mapping[str, Any], bm25: Mapping[str, Any]) -> None:
    """Preparation explicitly checks both backends before publishing a spec."""
    _validate_runtime_config(selected_path, selected)
    _validate_runtime_config(bm25_path, bm25)


def prepare_actual_end_to_end_run_spec(
    plan_path: Path, expected_plan_sha256: str,
    selected_config_path: Path, expected_selected_config_sha256: str,
    bm25_config_path: Path, expected_bm25_config_sha256: str,
    host_artifacts_root: Path, output_dir: Path,
) -> dict[str, Any]:
    """Write a pinned spec candidate; external registration and review remain separate."""
    plan_path, selected_config_path, bm25_config_path = map(
        Path, (plan_path, selected_config_path, bm25_config_path))
    host_artifacts_root, output_dir = Path(host_artifacts_root), Path(output_dir)
    if (not host_artifacts_root.is_absolute() or host_artifacts_root.is_symlink()
            or not host_artifacts_root.is_dir() or not output_dir.is_absolute()
            or output_dir.exists() or output_dir.is_symlink()
            or not output_dir.parent.is_dir() or output_dir.parent.is_symlink()):
        raise ValueError("host artifacts root or unused absolute output directory is invalid")
    trust_root = host_artifacts_root / "host-trust-v1"
    key_path = trust_root / ".host-evidence-key"
    if (trust_root.is_symlink() or not trust_root.is_dir()
            or key_path.is_symlink() or not key_path.is_file()):
        raise ValueError("host trust root or evidence key is missing or redirected")
    key = key_path.read_bytes()
    if len(key) != 32:
        raise ValueError("host evidence key must be 32 bytes")
    key_sha256 = hashlib.sha256(key).hexdigest()
    plan_raw, plan = _read_pinned_json(plan_path, expected_plan_sha256, "plan")
    _, selected = _read_pinned_json(
        selected_config_path, expected_selected_config_sha256, "selected config")
    _, bm25 = _read_pinned_json(bm25_config_path, expected_bm25_config_sha256,
                               "BM25 config")
    if not isinstance(selected, Mapping) or not isinstance(bm25, Mapping):
        raise ValueError("comparison host configs must be JSON objects")
    source_report = _check_config_pins(selected, bm25)
    _validate_runtime_pair(selected_config_path, bm25_config_path, selected, bm25)
    frozen_tasks = _validate_plan(plan)
    spec = {
        "schema_version": SPEC_SCHEMA,
        "release_sha256": selected["expected_release_sha256"],
        "host_config_sha256": canonical_sha256(selected),
        "bm25_host_config_sha256": canonical_sha256(bm25),
        "selected_backend": selected["backend"],
        "tasks": frozen_tasks,
        "repetitions": plan["repetitions"],
        "sampling_seed_control": plan["sampling_seed_control"],
        "arms": ["no_rag", "bm25", "selected"],
        "provider": plan["provider"],
        "model": plan["model"],
        "common_workflow_options": plan["common_workflow_options"],
        "model_call_budget": plan["model_call_budget"],
        "tamarin_call_budget": plan["tamarin_call_budget"],
        "host_contract_root": str(trust_root),
        "host_evidence_key_sha256": key_sha256,
    }
    spec_raw = (json.dumps(spec, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
    report = {
        "schema_version": REPORT_SCHEMA,
        "status": "prepared_not_externally_frozen",
        "run_spec_sha256": hashlib.sha256(spec_raw).hexdigest(),
        "source_requests_sha256": expected_plan_sha256,
        "selected_config_file_sha256": expected_selected_config_sha256,
        "bm25_config_file_sha256": expected_bm25_config_sha256,
        "host_evidence_key_sha256": key_sha256,
        "source_ledger_verified": True,
        "source_count": source_report["source_count"],
        "passage_count": source_report["passage_count"],
        "task_count": len(frozen_tasks),
        "repetition_count": len(plan["repetitions"]),
        "cell_count": len(frozen_tasks) * len(plan["repetitions"]) * 3,
        "external_freeze_verified": False,
        "human_reviewer_identity_authenticated": False,
        "runtime_preflight_verified": True,
        "formal_acceptance_verified": False,
        "formal_release_activated": False,
    }
    if (hashlib.sha256(plan_path.read_bytes()).hexdigest() != expected_plan_sha256
            or hashlib.sha256(selected_config_path.read_bytes()).hexdigest() !=
               expected_selected_config_sha256
            or hashlib.sha256(bm25_config_path.read_bytes()).hexdigest() !=
               expected_bm25_config_sha256
            or hashlib.sha256(key_path.read_bytes()).hexdigest() != key_sha256):
        raise ValueError("pinned preparation input changed before publication")
    _check_config_pins(selected, bm25)
    _validate_runtime_pair(selected_config_path, bm25_config_path, selected, bm25)
    output_dir.mkdir()
    (output_dir / "source-requests.json").write_bytes(plan_raw)
    (output_dir / "run-spec.json").write_bytes(spec_raw)
    (output_dir / "preparation-report.json").write_bytes(
        (json.dumps(report, ensure_ascii=False, indent=2) + "\n").encode("utf-8"))
    return report
