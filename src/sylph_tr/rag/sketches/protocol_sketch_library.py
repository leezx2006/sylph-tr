"""Verified-sketch catalog and provider-neutral LLM selection boundary.

The LLM may select one executable host sketch and fill only its finite holes.
Retrieved security patterns are design evidence, never proof evidence.  The host
validates benchmark isolation and deterministically compiles the accepted result.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any, Mapping, Sequence

from sylph_tr.hashing import canonical_sha256

from sylph_tr.generation.json_schema import validate_json_schema
from sylph_tr.generation.protocol_sketch import ProtocolSketchError
from sylph_tr.generation.protocol_sketch import compile_protocol_sketch
from sylph_tr.generation.protocol_sketch import protocol_sketch_completion_contract
from sylph_tr.generation.protocol_sketch import validate_sketch_completion
from sylph_tr.rag.sketches.certified_protocol_sketch import list_certified_protocol_sketches


LIBRARY_SCHEMA_VERSION = "sylph-tr.verified-sketch-library/1.0"
LLM_SELECTION_SCHEMA_VERSION = "sylph-tr.llm-sketch-selection/1.0"
BENCHMARK_ISOLATION_VERSION = "sylph-tr.sketch-benchmark-isolation/1.0"
_ROOT = Path(__file__).resolve().parents[4]
DEFAULT_PATTERN_PATH = _ROOT / "knowledge_base" / "verified_sketches" / "patterns.json"
DEFAULT_VERIFICATION_STATUS_PATH = _ROOT / "knowledge_base" / "verified_sketches" / "verification_status.json"


class ProtocolSketchLibraryError(ValueError):
    """Raised when library data, LLM output, or isolation evidence fails closed."""


def _load_pattern_document(path: Path = DEFAULT_PATTERN_PATH) -> dict[str, Any]:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProtocolSketchLibraryError(f"cannot load security pattern library: {exc}") from exc
    if not isinstance(document, dict) or document.get("authority") != "design_evidence_only":
        raise ProtocolSketchLibraryError("security patterns must declare design_evidence_only authority")
    rows = document.get("patterns")
    if not isinstance(rows, list) or not rows:
        raise ProtocolSketchLibraryError("security pattern library is empty")
    seen: set[str] = set()
    required = {
        "pattern_id", "title", "summary", "preconditions", "supports",
        "prevents", "negative_conditions", "proof_obligations", "provenance",
    }
    for index, row in enumerate(rows):
        if not isinstance(row, dict) or not required.issubset(row):
            raise ProtocolSketchLibraryError(f"security pattern {index} is incomplete")
        pattern_id = str(row["pattern_id"])
        if not pattern_id or pattern_id in seen:
            raise ProtocolSketchLibraryError(f"duplicate or empty pattern id: {pattern_id}")
        seen.add(pattern_id)
        if not isinstance(row["provenance"], list) or not row["provenance"]:
            raise ProtocolSketchLibraryError(f"pattern has no provenance: {pattern_id}")
    result = copy.deepcopy(document)
    result["library_sha256"] = canonical_sha256(document)
    return result


def _normalized_isolation(policy: Mapping[str, Any] | None) -> dict[str, Any]:
    raw = dict(policy or {})
    allowed = {
        "evaluation_case_id", "excluded_sketch_ids", "excluded_family_ids",
        "excluded_source_ids", "excluded_source_revisions",
        "excluded_certificate_sha256", "excluded_artifact_sha256",
    }
    extras = sorted(set(raw) - allowed)
    if extras:
        raise ProtocolSketchLibraryError(f"unknown benchmark isolation fields: {', '.join(extras)}")
    result = {
        "schema_version": BENCHMARK_ISOLATION_VERSION,
        "evaluation_case_id": str(raw.get("evaluation_case_id", "development")),
        "excluded_sketch_ids": sorted({str(x) for x in raw.get("excluded_sketch_ids", [])}),
        "excluded_family_ids": sorted({str(x) for x in raw.get("excluded_family_ids", [])}),
        "excluded_source_ids": sorted({str(x) for x in raw.get("excluded_source_ids", [])}),
        "excluded_source_revisions": sorted({str(x) for x in raw.get("excluded_source_revisions", [])}),
        "excluded_certificate_sha256": sorted({str(x) for x in raw.get("excluded_certificate_sha256", [])}),
        "excluded_artifact_sha256": sorted({str(x) for x in raw.get("excluded_artifact_sha256", [])}),
    }
    result["policy_sha256"] = canonical_sha256(result)
    return result


def _pattern_is_excluded(row: Mapping[str, Any], isolation: Mapping[str, Any]) -> bool:
    excluded_ids = set(isolation["excluded_source_ids"])
    excluded_revisions = set(isolation["excluded_source_revisions"])
    for source in row.get("provenance", []):
        if source.get("source_id") in excluded_ids or source.get("revision") in excluded_revisions:
            return True
    return False


def verified_sketch_library(
    *,
    isolation: Mapping[str, Any] | None = None,
    pattern_path: Path = DEFAULT_PATTERN_PATH,
    verification_status_path: Path = DEFAULT_VERIFICATION_STATUS_PATH,
) -> dict[str, Any]:
    policy = _normalized_isolation(isolation)
    excluded_sketches = set(policy["excluded_sketch_ids"])
    try:
        status_doc = json.loads(verification_status_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ProtocolSketchLibraryError(f"cannot load sketch verification status: {exc}") from exc
    certifications = status_doc.get("certifications") if isinstance(status_doc, dict) else None
    if not isinstance(certifications, list):
        raise ProtocolSketchLibraryError("sketch verification status has no certifications")
    status_evidence = {
        "schema_version": status_doc.get("schema_version"),
        "certifications": certifications,
        "observations": status_doc.get("observations", []),
    }
    if status_doc.get("evidence_sha256") != canonical_sha256(status_evidence):
        raise ProtocolSketchLibraryError("sketch verification status evidence hash mismatch")
    sketches = []
    excluded_families = set(policy["excluded_family_ids"]) | set(policy["excluded_source_ids"])
    excluded_certificates = set(policy["excluded_certificate_sha256"]) | set(policy["excluded_source_revisions"])
    excluded_artifacts = set(policy["excluded_artifact_sha256"])
    for row in list_certified_protocol_sketches():
        certificate = row["certificate"]
        if row["sketch_id"] in excluded_sketches:
            continue
        if row["source_family_id"] in excluded_families:
            continue
        if certificate["sha256"] in excluded_certificates:
            continue
        if certificate["source_model_sha256"] in excluded_artifacts:
            continue
        enriched = copy.deepcopy(row)
        enriched["completion_contract"] = protocol_sketch_completion_contract(row["sketch_id"])
        enriched["reference_verification"] = {
            "status": "certified_pair_template_only",
            "certificate_sha256": certificate["sha256"],
            "instance_reverification_required": True,
        }
        sketches.append(enriched)
    patterns_doc = _load_pattern_document(pattern_path)
    patterns = [row for row in patterns_doc["patterns"] if not _pattern_is_excluded(row, policy)]
    payload = {
        "schema_version": LIBRARY_SCHEMA_VERSION,
        "authority_separation": {
            "executable_sketches": "host_compiled_requires_instance_reverification",
            "security_patterns": "design_evidence_only",
            "retrieval_can_satisfy_proof_endpoint": False,
        },
        "benchmark_isolation": policy,
        "executable_sketches": sketches,
        "security_patterns": patterns,
        "counts": {"executable_sketches": len(sketches), "security_patterns": len(patterns)},
        "pattern_source_sha256": patterns_doc["library_sha256"],
        "verification_status_sha256": status_doc["evidence_sha256"],
        "certified_family_count": len(sketches),
    }
    payload["library_sha256"] = canonical_sha256(payload)
    return payload


def protocol_sketch_selection_contract(
    *, isolation: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    library = verified_sketch_library(isolation=isolation)
    branches: list[dict[str, Any]] = []
    for sketch in library["executable_sketches"]:
        branches.append({
            "type": "object",
            "properties": {
                "schema_version": {"const": LLM_SELECTION_SCHEMA_VERSION},
                "sketch_id": {"const": sketch["sketch_id"]},
                "completion": sketch["completion_contract"],
                "selected_pattern_ids": {
                    "type": "array",
                    "items": {"type": "string", "enum": [row["pattern_id"] for row in library["security_patterns"]]},
                    "maxItems": 8,
                },
                "requirement_coverage": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 16},
                "uncovered_requirements": {"type": "array", "items": {"type": "string"}, "maxItems": 16},
                "rationale": {"type": "string", "minLength": 1, "maxLength": 4000}
            },
            "required": ["schema_version", "sketch_id", "completion", "selected_pattern_ids", "requirement_coverage", "uncovered_requirements", "rationale"],
            "additionalProperties": False,
        })
    branches.append({
        "type": "object",
        "properties": {
            "decision": {"const": "no_applicable_sketch"},
            "uncovered_requirements": {
                "type": "array", "items": {"type": "string"},
                "minItems": 1, "maxItems": 16,
            },
            "reason": {"type": "string", "minLength": 1, "maxLength": 4000},
        },
        "required": ["decision", "uncovered_requirements", "reason"],
        "additionalProperties": False,
    })
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", "title": "LLM protocol sketch selection", "oneOf": branches}


def build_llm_sketch_request(
    requirement: str,
    *,
    security_goals: Sequence[str] = (),
    threat_model: str = "Dolev-Yao network attacker; no compromise unless explicitly stated",
    isolation: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    requirement = requirement.strip()
    if not requirement:
        raise ProtocolSketchLibraryError("requirement must be non-empty")
    library = verified_sketch_library(isolation=isolation)
    compact_sketches = [{
        "sketch_id": row["sketch_id"], "title": row["title"], "summary": row["summary"],
        "family": row["family"], "frozen_skeleton": row["frozen_skeleton"],
        "holes": row["holes"], "hole_constraints": row["hole_constraints"],
        "applicability": row["applicability"],
        "negative_conditions": row["negative_conditions"],
        "unsupported_requirements": row["unsupported_requirements"],
        "proof_obligations": row["proof_obligations"],
        "certificate": row["certificate"],
    } for row in library["executable_sketches"]]
    compact_patterns = [{
        "pattern_id": row["pattern_id"], "title": row["title"], "summary": row["summary"],
        "preconditions": row["preconditions"], "supports": row["supports"],
        "prevents": row["prevents"], "negative_conditions": row["negative_conditions"],
        "proof_obligations": row["proof_obligations"], "authority": "design_evidence_only",
    } for row in library["security_patterns"]]
    system = (
        "You are the finite-hole sketch selector for Sylph-TR. Select one host-owned executable "
        "sketch only when it covers the requirement; otherwise return no_applicable_sketch and "
        "list the uncovered requirements. Fill only declared holes. Never emit Protocol DSL, Tamarin, "
        "rules, lemmas, code, or undeclared fields. Security patterns are design evidence only. "
        "Do not claim that retrieval proves security. List every requirement the frozen sketch "
        "cannot represent in uncovered_requirements; do not hide semantic mismatch."
    )
    user_payload = {
        "requirement": requirement,
        "security_goals": list(security_goals),
        "threat_model": threat_model,
        "eligible_executable_sketches": compact_sketches,
        "eligible_security_patterns": compact_patterns,
        "benchmark_isolation_sha256": library["benchmark_isolation"]["policy_sha256"],
        "library_sha256": library["library_sha256"],
    }
    return {
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": json.dumps(user_payload, ensure_ascii=False, sort_keys=True)},
        ],
        "response_schema": protocol_sketch_selection_contract(isolation=isolation),
        "library_sha256": library["library_sha256"],
        "benchmark_isolation": library["benchmark_isolation"],
    }


def validate_llm_sketch_selection(
    selection: Mapping[str, Any], *, isolation: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    schema = protocol_sketch_selection_contract(isolation=isolation)
    report = validate_json_schema(selection, schema, target="$.selection")
    if not report["passed"]:
        codes = ", ".join(row["constraint_id"] for row in report["violations"])
        raise ProtocolSketchLibraryError(f"LLM sketch selection violates host schema: {codes}")
    if selection.get("decision") == "no_applicable_sketch":
        normalized = copy.deepcopy(dict(selection))
        normalized["selection_sha256"] = canonical_sha256(normalized)
        return {
            "passed": True,
            "decision": "no_applicable_sketch",
            "selection": normalized,
            "schema_report": report,
            "benchmark_isolation": _normalized_isolation(isolation),
        }
    policy = _normalized_isolation(isolation)
    sketch_id = str(selection["sketch_id"])
    if sketch_id in set(policy["excluded_sketch_ids"]):
        raise ProtocolSketchLibraryError(f"benchmark-isolated sketch selected: {sketch_id}")
    completion = validate_sketch_completion(sketch_id, selection["completion"])
    if selection.get("uncovered_requirements"):
        raise ProtocolSketchLibraryError(
            "selected sketch leaves requirements uncovered; return no_applicable_sketch"
        )
    selected_pattern_ids = list(selection["selected_pattern_ids"])
    if len(selected_pattern_ids) != len(set(selected_pattern_ids)):
        raise ProtocolSketchLibraryError("selected_pattern_ids must not contain duplicates")
    known_patterns = {row["pattern_id"] for row in verified_sketch_library(isolation=isolation)["security_patterns"]}
    unknown = sorted(set(selected_pattern_ids) - known_patterns)
    if unknown:
        raise ProtocolSketchLibraryError(f"benchmark-isolated or unknown security patterns: {', '.join(unknown)}")
    normalized = copy.deepcopy(dict(selection))
    normalized["completion"] = completion["completion"]
    normalized["selection_sha256"] = canonical_sha256(normalized)
    return {"passed": True, "selection": normalized, "schema_report": report, "benchmark_isolation": policy}


def compile_llm_sketch_selection(
    selection: Mapping[str, Any], *, isolation: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    candidate = {
        key: copy.deepcopy(value)
        for key, value in selection.items()
        if key != "selection_sha256"
    }
    accepted = validate_llm_sketch_selection(candidate, isolation=isolation)
    if accepted.get("decision") == "no_applicable_sketch":
        raise ProtocolSketchLibraryError("no_applicable_sketch cannot be compiled")
    normalized = accepted["selection"]
    compiled = compile_protocol_sketch(normalized["sketch_id"], normalized["completion"])
    return {
        "selection": normalized,
        "selection_validation": accepted,
        "compiled": compiled,
        "proof_authority": "none_until_real_tamarin_reverification",
        "retrieval_evidence_accepted_as_proof": False,
    }


def canonical_sketch_workflow_payload(
    selection: Mapping[str, Any],
    *,
    isolation: Mapping[str, Any] | None = None,
    timeout_seconds: int = 180,
) -> dict[str, Any]:
    """Translate accepted LLM output into the one canonical sketch Job input."""

    if not isinstance(timeout_seconds, int) or not 10 <= timeout_seconds <= 600:
        raise ProtocolSketchLibraryError("timeout_seconds must be an integer from 10 to 600")
    candidate = {
        key: copy.deepcopy(value)
        for key, value in selection.items()
        if key != "selection_sha256"
    }
    accepted = validate_llm_sketch_selection(candidate, isolation=isolation)
    if accepted.get("decision") == "no_applicable_sketch":
        raise ProtocolSketchLibraryError("no_applicable_sketch cannot start a canonical workflow")
    normalized = accepted["selection"]
    normalized_selection = {
        key: copy.deepcopy(value)
        for key, value in normalized.items()
        if key != "selection_sha256"
    }
    policy = accepted["benchmark_isolation"]
    return {
        "workflow_kind": "sketch",
        "sketch_id": normalized["sketch_id"],
        "completion": normalized["completion"],
        "timeout_seconds": timeout_seconds,
        "llm_selection": normalized_selection,
        "benchmark_isolation": {
            "evaluation_case_id": policy["evaluation_case_id"],
            "excluded_sketch_ids": list(policy["excluded_sketch_ids"]),
            "excluded_family_ids": list(policy["excluded_family_ids"]),
            "excluded_source_ids": list(policy["excluded_source_ids"]),
            "excluded_source_revisions": list(policy["excluded_source_revisions"]),
            "excluded_certificate_sha256": list(policy["excluded_certificate_sha256"]),
            "excluded_artifact_sha256": list(policy["excluded_artifact_sha256"]),
        },
    }
