#!/usr/bin/env python3
"""Build and integrity-check the 15-task Phase-4 repair benchmark."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re
from typing import Any, Mapping

import yaml

from sylph_tr.benchmark.phase4_contract import (
    canonical_json,
    dataset_sha256,
    normalized_artifact_sha256,
)


ROOT = Path(__file__).resolve().parents[2]
OUTPUT = ROOT / "benchmarks" / "effectiveness" / "verifier-search-repair-v1.json"
GOVERNANCE_DOCUMENTS = ROOT / "knowledge_base" / "governance" / "documents.jsonl"
PHASE4_BENCHMARK_BUILD_VERSION = "phase4-benchmark-builder/2.1"


CASES: tuple[dict[str, Any], ...] = (
    {
        "task_id": "pqc_mlkem_parse", "reference": "knowledge_base/sources/sylph-tr-phase2-models/mlkem_handshake.spthy",
        "family": "post_quantum", "required_properties": ["executability"], "verification_sources": ["model"],
        "expected_failure_codes": ["parse_error"], "mutation": "remove_final_end",
    },
    {
        "task_id": "mls_group_lifecycle", "reference": "knowledge_base/sources/sylph-tr-phase2-models/mls_group_key_update.spthy",
        "family": "group_key", "required_properties": ["executability"], "verification_sources": ["model"],
        "expected_failure_codes": ["action_fact_mismatch", "executability_failure"], "mutation": "break_mls_update_action",
    },
    {
        "task_id": "oauth_pkce_source", "reference": "knowledge_base/sources/sylph-tr-phase2-models/oauth_pkce_fixed.spthy",
        "family": "oauth_oidc", "required_properties": ["executability"], "verification_sources": ["model"],
        "expected_failure_codes": ["missing_source"], "mutation": "remove_first_fresh_source",
    },
    {
        "task_id": "openid4vci_message", "reference": "knowledge_base/sources/sylph-tr-phase2-models/openid4vci_holder_binding_fixed.spthy",
        "family": "oauth_oidc", "required_properties": ["executability"], "verification_sources": ["model"],
        "expected_failure_codes": ["missing_message_rule", "well_formedness_error"], "mutation": "remove_first_rule",
    },
    {
        "task_id": "tee_attestation_auth", "reference": "benchmarks/effectiveness/phase4-references/rats_tee_attestation_fixed.spthy",
        "family": "trusted_execution", "required_properties": ["executability"], "verification_sources": ["model"],
        "expected_failure_codes": ["executability_failure", "action_fact_mismatch"], "mutation": "break_attestation_action",
    },
    {
        "task_id": "replay_action_fact", "reference": "knowledge_base/sources/sylph-tr-phase2-models/replay_repair_pattern.spthy",
        "family": "replay_defense", "required_properties": ["authentication", "executability"], "verification_sources": ["model"],
        "expected_failure_codes": ["action_fact_mismatch"], "mutation": "rename_first_action_in_lemma",
    },
    {
        "task_id": "signal_honest_trace", "reference": "knowledge_base/sources/sylph-tr-phase2-models/signal_double_ratchet.spthy",
        "family": "signal_ratchet", "required_properties": ["executability"], "verification_sources": ["model"],
        "expected_failure_codes": ["missing_honest_trace"], "mutation": "remove_exists_trace_lemma",
    },
    {
        "task_id": "state_recovery_secrecy", "reference": "knowledge_base/sources/sylph-tr-phase2-models/state_compromise_recovery.spthy",
        "family": "state_compromise", "required_properties": ["executability"], "verification_sources": ["model"],
        "expected_failure_codes": ["executability_failure", "action_fact_mismatch"], "mutation": "break_recovery_action",
    },
    {
        "task_id": "tls13_equations", "reference": "knowledge_base/sources/sylph-tr-phase2-models/tls13_handshake.spthy",
        "family": "tls", "required_properties": ["executability"], "verification_sources": ["model"],
        "expected_failure_codes": ["unsupported_equational_theory"], "mutation": "inject_unsupported_equation",
    },
    {
        "task_id": "v2x_lemma_mapping", "reference": "knowledge_base/sources/sylph-tr-phase2-models/v2x_pseudonym_rotation.spthy",
        "family": "v2x", "required_properties": ["executability"], "verification_sources": ["model"],
        "expected_failure_codes": ["action_fact_mismatch", "executability_failure"], "mutation": "rename_first_action_in_lemma",
    },
    {
        "task_id": "smoke_executability", "reference": "benchmarks/sylph_tr_legacy/cases/smoke_executable/reference.spthy",
        "family": "nonce_transport", "required_properties": ["executability", "secrecy"],
        "verification_sources": ["hidden_reachability", "hidden_properties"],
        "expected_failure_codes": ["action_fact_mismatch", "executability_failure"], "mutation": "break_generated_action",
    },
    {
        "task_id": "shared_key_unbound", "reference": "benchmarks/sylph_tr_legacy/cases/shared_key_message/reference.spthy",
        "family": "shared_key", "required_properties": ["authentication", "executability", "secrecy"],
        "verification_sources": ["hidden_reachability", "hidden_properties"],
        "expected_failure_codes": ["missing_source", "well_formedness_error"], "mutation": "remove_first_fresh_source",
    },
    {
        "task_id": "public_key_wellformed", "reference": "benchmarks/sylph_tr_legacy/cases/public_key_encryption/reference.spthy",
        "family": "public_key", "required_properties": ["executability", "secrecy"],
        "verification_sources": ["hidden_reachability", "hidden_properties"],
        "expected_failure_codes": ["missing_source", "well_formedness_error"], "mutation": "remove_first_fresh_source",
    },
    {
        "task_id": "signed_identity_auth", "reference": "benchmarks/sylph_tr_legacy/cases/signed_identity_binding/reference.spthy",
        "family": "signed_authentication", "required_properties": ["authentication", "executability"],
        "verification_sources": ["hidden_reachability", "hidden_properties"],
        "expected_failure_codes": ["authentication_failure"], "mutation": "remove_signed_identity_binding",
    },
    {
        "task_id": "signed_dh_hash_binding", "reference": "benchmarks/sylph_tr_legacy/cases/signed_dh_binding/reference.spthy",
        "family": "signed_dh", "required_properties": ["authentication", "executability"],
        "verification_sources": ["hidden_reachability", "hidden_properties"],
        "expected_failure_codes": ["hash_binding_failure"], "mutation": "remove_signed_dh_share_binding",
    },
)


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _legacy_artifacts(reference: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    case_dir = reference.parent
    oracle_path = case_dir / "oracle.yaml"
    if not oracle_path.is_file():
        return [], []
    oracle = yaml.safe_load(oracle_path.read_text(encoding="utf-8"))
    obligations = [
        {
            "id": str(item["id"]), "lemma": str(item["lemma"]),
            "expected": str(item["expected"]), "category": str(item["category"]),
            "mandatory": bool(item.get("mandatory", True)),
        }
        for section in ("executability", "properties")
        for item in oracle[section]["obligations"]
    ]
    artifact_paths = [
        ("oracle", oracle_path),
        ("hidden_reachability", case_dir / str(oracle["executability"]["hidden_lemmas"])),
        ("hidden_properties", case_dir / str(oracle["properties"]["hidden_lemmas"])),
    ]
    artifacts = [
        {
            "kind": kind, "path": path.relative_to(ROOT).as_posix(),
            "source_sha256": digest(path.read_bytes()),
            "normalized_ast_sha256": normalized_artifact_sha256(path),
        }
        for kind, path in artifact_paths
    ]
    return artifacts, obligations


def _model_obligations(reference: Path, required_properties: list[str]) -> list[dict[str, Any]]:
    source = reference.read_text(encoding="utf-8")
    blocks = re.findall(
        r"(?ims)^\s*lemma\s+([^:\n]+):\s*(.*?)"
        r"(?=^\s*(?:lemma|rule|restriction|equations|end)\b|\Z)", source,
    )
    if not blocks:
        raise ValueError(f"model verification source has no lemmas: {reference}")
    obligations: list[dict[str, Any]] = []
    for name, body in blocks:
        category = "executability" if "exists-trace" in body else (
            "authentication" if "authentication" in required_properties else required_properties[0]
        )
        obligations.append({
            "id": name.strip(), "lemma": name.strip(), "expected": "verified",
            "category": category, "mandatory": True,
        })
    return obligations


def task_rows() -> list[dict[str, Any]]:
    tasks: list[dict[str, Any]] = []
    for definition in CASES:
        relative = str(definition["reference"])
        path = ROOT / relative
        artifacts, obligations = _legacy_artifacts(path)
        if not obligations:
            obligations = _model_obligations(path, list(definition["required_properties"]))
        observed_categories = sorted({str(row["category"]) for row in obligations})
        if observed_categories != sorted(definition["required_properties"]):
            raise ValueError(
                f"property contract mismatch for {definition['task_id']}: "
                f"declared={sorted(definition['required_properties'])}, observed={observed_categories}"
            )
        row = {
            "task_id": definition["task_id"],
            "natural_language": (
                f"Repair the {definition['family']} Tamarin model and restore its declared "
                f"properties: {', '.join(definition['required_properties'])}."
            ),
            "protocol_family": definition["family"],
            "required_properties": list(definition["required_properties"]),
            "verification_sources": list(definition["verification_sources"]),
            "verification_obligations": obligations,
            "expected_failure_codes": list(definition["expected_failure_codes"]),
            "repair_mutation": definition["mutation"],
            "verified_reference_path": relative,
            "verified_reference_sha256": digest(path.read_bytes()),
            "verified_reference_normalized_ast_sha256": normalized_artifact_sha256(path),
            "verification_artifacts": artifacts,
            "split": "phase4_dev",
            "rag_authorized": False,
            "oracle_authorized_for_generation": False,
        }
        row["content_sha256"] = digest(canonical_json(row).encode("utf-8"))
        tasks.append(row)
    return tasks


def build_payload() -> dict[str, Any]:
    payload = {
        "schema_version": "sylph-tr.verifier-search-benchmark/2.0",
        "build_version": PHASE4_BENCHMARK_BUILD_VERSION,
        "status": "frozen_phase4_dev_v2",
        "generated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "conditions": [
            "single_generation", "naive_retry", "rag_retry",
            "no_candidate_dedup", "no_transposition_table",
            "no_verification_cache", "no_trajectory_retrieval",
            "full_verifier_guided_search",
            "full_search_no_graphrag",
        ],
        "task_count": len(CASES),
        "tasks": task_rows(),
        "leakage_policy": (
            "Every reference, oracle, and hidden property is denied by source and normalized-AST "
            "fingerprint. rag_authorized=false forces closed-book retrieval at runtime."
        ),
    }
    payload["dataset_sha256"] = dataset_sha256(payload)
    return payload


def generation_leakage_violations(
    payload: Mapping[str, Any], documents_path: Path = GOVERNANCE_DOCUMENTS,
) -> list[dict[str, str]]:
    """Find benchmark artifacts still authorized for generation retrieval."""

    if not documents_path.is_file():
        raise FileNotFoundError(f"governance documents are missing: {documents_path}")
    exact: dict[str, str] = {}
    normalized: dict[str, str] = {}
    for task in payload["tasks"]:
        exact[str(task["verified_reference_sha256"])] = str(task["task_id"])
        normalized[str(task["verified_reference_normalized_ast_sha256"])] = str(task["task_id"])
        for artifact in task.get("verification_artifacts", []):
            exact[str(artifact["source_sha256"])] = str(task["task_id"])
            normalized[str(artifact["normalized_ast_sha256"])] = str(task["task_id"])
    violations: list[dict[str, str]] = []
    for line in documents_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        document = json.loads(line)
        if "generation" not in document.get("allowed_capabilities", []):
            continue
        content = str(document.get("content_sha256") or "")
        ast_hash = str(document.get("normalized_ast_sha256") or "")
        matched = exact.get(content) or normalized.get(ast_hash)
        if matched:
            violations.append({
                "task_id": matched, "document_id": str(document.get("document_id")),
                "match": "source_sha256" if content in exact else "normalized_ast_sha256",
            })
    return violations


def validate_frozen(payload: Mapping[str, Any]) -> None:
    if int(payload.get("task_count", -1)) != 15 or len(payload.get("tasks", [])) != 15:
        raise ValueError("Phase-4 benchmark must contain exactly 15 tasks")
    if payload.get("dataset_sha256") != dataset_sha256(payload):
        raise ValueError("Phase-4 dataset hash does not match its content")
    expected_by_id = {row["task_id"]: row for row in task_rows()}
    for actual in payload["tasks"]:
        expected = expected_by_id.get(actual.get("task_id"))
        if actual != expected:
            raise ValueError(f"frozen task drift: {actual.get('task_id')}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--check", action="store_true", help="Validate the frozen file without rewriting it")
    parser.add_argument("--skip-leakage-scan", action="store_true", help="Bootstrap only; rebuild governance next")
    args = parser.parse_args()
    output = args.output.resolve()
    if args.check:
        payload = json.loads(output.read_text(encoding="utf-8"))
        validate_frozen(payload)
    else:
        payload = build_payload()
    if not args.skip_leakage_scan:
        violations = generation_leakage_violations(payload)
        if violations:
            raise ValueError("generation RAG contains benchmark leakage: " + canonical_json(violations))
    if not args.check:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps({
        "path": str(output), "task_count": len(payload["tasks"]),
        "dataset_sha256": payload["dataset_sha256"], "leakage_violations": 0,
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
