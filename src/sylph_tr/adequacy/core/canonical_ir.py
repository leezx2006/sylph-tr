"""Canonical, source-witnessed observation used by the production pipeline.

The structural parser is intentionally not trusted as a replacement for
Tamarin.  ``supported_f`` requires both a supported structural observation and
a source-bound, passing Tamarin parse/wellformedness attestation.  This makes
the implementation/formal correspondence obligation explicit and auditable.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
from typing import Any, Iterable, Mapping

from ..native_frontend import observe_native_fragment
from ..native_ir import canonical_hash, diagnostic
from ..tamarin_attestation import validate_tamarin_frontend_attestation
from .status import CertificationVerdict, combine_verdicts


CANONICAL_OBSERVATION_SCHEMA_VERSION = "sylph-tr.paper-a-canonical-observation/1.0"


def _iter_named_witnesses(observation: Mapping[str, Any]) -> Iterable[tuple[str, str, Mapping[str, Any]]]:
    syntax = observation.get("syntax")
    if not isinstance(syntax, Mapping):
        return
    for collection, singular in (("rules", "rule"), ("lemmas", "lemma"), ("restrictions", "restriction")):
        rows = syntax.get(collection)
        if not isinstance(rows, list):
            continue
        for index, row in enumerate(rows):
            if not isinstance(row, Mapping) or not isinstance(row.get("witness"), Mapping):
                continue
            name = str(row.get("name") or f"{singular}-{index}")
            yield f"{singular}:{name}", f"syntax.{collection}[{index}]", row["witness"]


def _validate_witness(source: str, raw: Mapping[str, Any], path: str) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    witness = deepcopy(dict(raw))
    diagnostics: list[dict[str, Any]] = []
    supplied_hash = witness.pop("witness_sha256", None)
    expected_hash = canonical_hash(witness)
    if supplied_hash != expected_hash:
        diagnostics.append(
            diagnostic(
                "canonical.witness_hash",
                f"{path}.witness_sha256",
                supplied_hash,
                expected_hash,
                "A source witness was modified after parsing.",
                category="provenance_error",
            )
        )
    source_hash = hashlib.sha256(source.encode("utf-8")).hexdigest()
    if raw.get("source_sha256") != source_hash:
        diagnostics.append(
            diagnostic(
                "canonical.witness_source",
                f"{path}.source_sha256",
                raw.get("source_sha256"),
                source_hash,
                "The witness does not refer to the canonical source closure.",
                category="provenance_error",
            )
        )
    span = raw.get("span")
    if not isinstance(span, Mapping):
        diagnostics.append(
            diagnostic(
                "canonical.witness_span",
                f"{path}.span",
                span,
                "a bounded source span",
                "The evaluator result cannot be traced to source bytes.",
                category="provenance_error",
            )
        )
    else:
        start = span.get("start_offset")
        end = span.get("end_offset")
        if (
            isinstance(start, bool)
            or isinstance(end, bool)
            or not isinstance(start, int)
            or not isinstance(end, int)
            or start < 0
            or end < start
            or end > len(source)
        ):
            diagnostics.append(
                diagnostic(
                    "canonical.witness_span",
                    f"{path}.span",
                    {"start": start, "end": end, "source_length": len(source)},
                    "0 <= start <= end <= source length",
                    "The reported witness is outside the canonical source.",
                    category="provenance_error",
                )
            )
        elif raw.get("source_text") != source[start:end]:
            diagnostics.append(
                diagnostic(
                    "canonical.witness_text",
                    f"{path}.source_text",
                    raw.get("source_text"),
                    source[start:end],
                    "The source excerpt is not the bytes named by its span.",
                    category="provenance_error",
                )
            )
    return deepcopy(dict(raw)), diagnostics


def _structural_verdict(observation: Mapping[str, Any]) -> CertificationVerdict:
    status = str(observation.get("status", "unknown"))
    if status == "supported":
        return CertificationVerdict.PASS
    if status == "fail":
        return CertificationVerdict.FAIL
    if status == "provenance_error":
        return CertificationVerdict.PROVENANCE_ERROR
    return CertificationVerdict.UNKNOWN


def build_canonical_observation(
    *,
    source: str,
    tamarin_attestation: Mapping[str, Any] | None,
    source_path: str | None = None,
    allowed_root: str | None = None,
) -> dict[str, Any]:
    structural = observe_native_fragment(
        source,
        source_path=source_path,
        allowed_root=allowed_root,
    )
    canonical_source = str(structural.get("source_closure", {}).get("source", source))
    witness_index: dict[str, dict[str, Any]] = {}
    witness_diagnostics: list[dict[str, Any]] = []
    for witness_id, path, raw in _iter_named_witnesses(structural):
        validated, rows = _validate_witness(canonical_source, raw, path)
        witness_index[witness_id] = {
            "path": path,
            "witness": validated,
            "valid": not rows,
        }
        witness_diagnostics.extend(rows)

    attestation_validation = validate_tamarin_frontend_attestation(source, tamarin_attestation)
    structural_interpretable = bool(structural.get("supported"))
    structural_supported = structural.get("status") == "supported"
    witness_integrity = bool(witness_index) and not witness_diagnostics
    tamarin_frontend_accepted = bool(attestation_validation.get("passed"))
    supported_f = structural_supported and witness_integrity and tamarin_frontend_accepted
    component_verdicts = {
        "structural_observer": _structural_verdict(structural).value,
        "source_witness_integrity": (
            CertificationVerdict.PASS.value if witness_integrity else CertificationVerdict.PROVENANCE_ERROR.value
        ),
        "tamarin_frontend_attestation": str(attestation_validation.get("verdict", "unknown")),
    }
    diagnostics = [
        *deepcopy(list(structural.get("diagnostics", []))),
        *deepcopy(witness_diagnostics),
        *deepcopy(list(attestation_validation.get("diagnostics", []))),
    ]
    syntax = structural.get("syntax", {})
    profile = syntax.get("equational_profile", {}) if isinstance(syntax, Mapping) else {}
    result = {
        "schema_version": CANONICAL_OBSERVATION_SCHEMA_VERSION,
        "fragment_id": structural.get("fragment_id"),
        "candidate_source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "canonical_source_closure_sha256": hashlib.sha256(canonical_source.encode("utf-8")).hexdigest(),
        "structural_observation_sha256": structural.get("observation_sha256"),
        "equational_profile": {
            "profile_id": profile.get("profile_id"),
            "profile_sha256": profile.get("profile_sha256"),
            "status": profile.get("status"),
        },
        "witness_index": witness_index,
        "component_verdicts": component_verdicts,
        "structural_supported": structural_supported,
        "structural_interpretable": structural_interpretable,
        "tamarin_frontend_accepted": tamarin_frontend_accepted,
        "witness_integrity": witness_integrity,
        "supported_f": supported_f,
        "verdict": combine_verdicts(component_verdicts.values()).value,
        "diagnostics": diagnostics,
        "tcb": {
            "trusted": [
                "Tamarin parser and wellformedness checker named by the attestation",
                "Tamarin trace semantics and prover for referenced proof obligations",
                "registered equational profile named by profile_id/profile_sha256",
                "Python NativeFragment parser and canonical-IR constructor",
                "SHA-256 collision resistance and filesystem/transcript integrity",
                "human interpretation from external requirement to contract",
            ],
            "not_claimed": [
                "semantic preservation for unrestricted .spthy",
                "sound normalization of arbitrary custom equations",
                "completeness of natural-language requirement interpretation",
                "symbolic-model-to-implementation or computational security",
            ],
        },
        # The evaluator consumes this in-memory value.  Certificates bind it by
        # hash and witness references rather than treating it as external truth.
        "structural_observation": deepcopy(structural),
        "tamarin_attestation_validation": deepcopy(attestation_validation),
    }
    result["canonical_observation_sha256"] = canonical_hash(result)
    return result


def validate_canonical_observation(raw: Any) -> dict[str, Any]:
    errors: list[str] = []
    if not isinstance(raw, Mapping):
        return {"valid": False, "errors": ["canonical.not_object"]}
    if raw.get("schema_version") != CANONICAL_OBSERVATION_SCHEMA_VERSION:
        errors.append("canonical.schema_version")
    supplied = raw.get("canonical_observation_sha256")
    payload = deepcopy(dict(raw))
    payload.pop("canonical_observation_sha256", None)
    if supplied != canonical_hash(payload):
        errors.append("canonical.sha256")
    expected_supported = bool(
        raw.get("structural_supported")
        and raw.get("tamarin_frontend_accepted")
        and raw.get("witness_integrity")
    )
    if raw.get("supported_f") is not expected_supported:
        errors.append("canonical.supported_f")
    return {"valid": not errors, "errors": errors, "supported_f": expected_supported}


__all__ = [
    "CANONICAL_OBSERVATION_SCHEMA_VERSION",
    "build_canonical_observation",
    "validate_canonical_observation",
]
