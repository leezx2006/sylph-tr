"""Source-bound Tamarin front-end attestations for NativeFragment-v1."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import re
from typing import Any, Mapping

from .native_ir import canonical_hash, diagnostic


TAMARIN_ATTESTATION_SCHEMA_VERSION = "sylph-tr.tamarin-frontend-attestation/1.0"
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")


def build_tamarin_frontend_attestation(
    *,
    source: str,
    tamarin_version: str,
    executable_sha256: str,
    parse_stage: Mapping[str, Any],
    wellformed_stage: Mapping[str, Any],
    environment: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    row = {
        "schema_version": TAMARIN_ATTESTATION_SCHEMA_VERSION,
        "candidate_source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "tamarin_version": tamarin_version,
        "executable_sha256": executable_sha256,
        "parse_stage": deepcopy(dict(parse_stage)),
        "wellformed_stage": deepcopy(dict(wellformed_stage)),
        "environment": deepcopy(dict(environment or {})),
    }
    row["attestation_sha256"] = canonical_hash(row)
    return row


def validate_tamarin_frontend_attestation(source: str, raw: Any) -> dict[str, Any]:
    diagnostics: list[dict[str, Any]] = []
    if not isinstance(raw, Mapping):
        diagnostics.append(diagnostic("native.tamarin_attestation_missing", "tamarin_attestation", raw, "a source-bound parse and wellformedness attestation", "Structural observation alone cannot enter the certification-supported set.", category="missing"))
        return {"passed": False, "verdict": "unknown", "diagnostics": diagnostics, "attestation": None}
    attestation = deepcopy(dict(raw))
    supplied_hash = attestation.pop("attestation_sha256", None)
    if raw.get("schema_version") != TAMARIN_ATTESTATION_SCHEMA_VERSION:
        diagnostics.append(diagnostic("native.tamarin_attestation_schema", "tamarin_attestation.schema_version", raw.get("schema_version"), TAMARIN_ATTESTATION_SCHEMA_VERSION, "Unknown evidence schemas are not trusted.", category="provenance_error"))
    source_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
    if raw.get("candidate_source_sha256") != source_hash:
        diagnostics.append(diagnostic("native.tamarin_attestation_source", "tamarin_attestation.candidate_source_sha256", raw.get("candidate_source_sha256"), source_hash, "The Tamarin front-end result may belong to another candidate.", category="provenance_error"))
    if supplied_hash != canonical_hash(attestation):
        diagnostics.append(diagnostic("native.tamarin_attestation_hash", "tamarin_attestation.attestation_sha256", supplied_hash, canonical_hash(attestation), "The Tamarin front-end record was modified after binding.", category="provenance_error"))
    if not isinstance(raw.get("tamarin_version"), str) or not str(raw.get("tamarin_version")).strip():
        diagnostics.append(diagnostic("native.tamarin_version_missing", "tamarin_attestation.tamarin_version", raw.get("tamarin_version"), "a non-empty pinned version", "The parser/prover semantics are not versioned.", category="provenance_error"))
    if not isinstance(raw.get("executable_sha256"), str) or not _SHA256.fullmatch(str(raw.get("executable_sha256"))):
        diagnostics.append(diagnostic("native.tamarin_executable_hash", "tamarin_attestation.executable_sha256", raw.get("executable_sha256"), "a SHA-256 digest", "The exact Tamarin executable is not bound.", category="provenance_error"))
    for field, required_flags in (
        ("parse_stage", {"--parse-only"}),
        ("wellformed_stage", {"--precompute-only", "--quit-on-warning"}),
    ):
        stage = raw.get(field)
        if not isinstance(stage, Mapping):
            diagnostics.append(diagnostic("native.tamarin_stage_missing", f"tamarin_attestation.{field}", stage, "a complete passing stage", "The candidate has not passed the trusted Tamarin front-end.", category="missing"))
            continue
        command = {str(item).split("=", 1)[0] for item in stage.get("command", [])} if isinstance(stage.get("command"), list) else set()
        if not required_flags.issubset(command):
            diagnostics.append(diagnostic("native.tamarin_stage_command", f"tamarin_attestation.{field}.command", stage.get("command"), sorted(required_flags), "The recorded command did not execute the required validation stage.", category="provenance_error"))
        if stage.get("outcome") != "pass" or stage.get("return_code") != 0 or stage.get("timed_out") is not False:
            diagnostics.append(diagnostic("native.tamarin_stage_not_passed", f"tamarin_attestation.{field}", {key: stage.get(key) for key in ("outcome", "return_code", "timed_out")}, {"outcome": "pass", "return_code": 0, "timed_out": False}, "A parse failure, warning, timeout, or missing result must reject certification.", category="unknown" if stage.get("timed_out") else "fail"))
        transcript = stage.get("transcript")
        if not isinstance(transcript, Mapping) or not _SHA256.fullmatch(str(transcript.get("uncompressed_sha256", ""))) or not _SHA256.fullmatch(str(transcript.get("gzip_sha256", ""))):
            diagnostics.append(diagnostic("native.tamarin_transcript_hash", f"tamarin_attestation.{field}.transcript", transcript, "hash-bound full stdout/stderr transcript metadata", "The front-end verdict cannot be audited against complete output.", category="provenance_error"))
    categories = {row["category"] for row in diagnostics}
    verdict = "provenance_error" if "provenance_error" in categories else "unknown" if categories & {"unknown", "missing"} else "fail" if diagnostics else "pass"
    return {"passed": not diagnostics, "verdict": verdict, "diagnostics": diagnostics, "attestation": deepcopy(dict(raw))}


__all__ = ["TAMARIN_ATTESTATION_SCHEMA_VERSION", "build_tamarin_frontend_attestation", "validate_tamarin_frontend_attestation"]
