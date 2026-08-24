"""Theorem-guided semantic-adequacy firewall for native Tamarin candidates."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

from .contracts import contract_sha256, validate_requirement_contract
from .annotation import validate_oracle_evidence
from .source_certificate import assess_tamarin_source_adequacy
from .theorem_registry import load_theorem_registry


FIREWALL_SCHEMA_VERSION = "sylph-tr.semantic-adequacy-firewall/1.0"
FIREWALL_CERTIFICATE_SCHEMA_VERSION = "sylph-tr.semantic-adequacy-certificate/1.0"

_ACCEPTANCE_COMPONENTS = (
    "contract_anchor",
    "candidate_independence",
    "artifact_binding",
    "required_traces",
    "forbidden_traces",
    "bindings",
    "exceptions",
    "vacuity",
    "declared_obligations",
)
_VERDICT_PRECEDENCE = ("provenance_error", "fail", "unknown", "missing", "pass")


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _hash(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def _text_hash(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _without(value: Mapping[str, Any], field: str) -> dict[str, Any]:
    result = deepcopy(dict(value))
    result.pop(field, None)
    return result


def _diagnostic(
    code: str,
    path: str,
    actual: Any,
    expected: Any,
    semantic_impact: str,
    *,
    category: str,
    theorem_ids: list[str],
) -> dict[str, Any]:
    row = {
        "code": code,
        "path": path,
        "actual": deepcopy(actual),
        "expected": deepcopy(expected),
        "semantic_impact": semantic_impact,
        "category": category,
        "theorem_ids": theorem_ids,
    }
    row["evidence_hash"] = _hash(row)
    return row


def _combine(verdicts: list[str]) -> str:
    if not verdicts:
        return "missing"
    normalized = [value if value in _VERDICT_PRECEDENCE else "unknown" for value in verdicts]
    for verdict in _VERDICT_PRECEDENCE:
        if verdict in normalized:
            return verdict
    return "unknown"


def _component(
    verdict: str,
    *,
    theorem_ids: list[str],
    obligation_ids: list[str] | None = None,
    evidence: Any = None,
) -> dict[str, Any]:
    return {
        "verdict": verdict,
        "passed": verdict == "pass",
        "theorem_ids": theorem_ids,
        "obligation_ids": obligation_ids or [],
        "evidence": deepcopy(evidence),
    }


def _obligation_components(obligation: Mapping[str, Any]) -> list[str]:
    kind = obligation.get("kind")
    if kind == "tamarin_formal_certificate":
        return ["required_traces", "bindings"]
    if kind == "tamarin_positive_trace":
        return ["required_traces"]
    if kind == "tamarin_formula_pattern":
        component = obligation.get("component")
        return [str(component)] if component in {"forbidden_traces", "exceptions"} else []
    if kind == "contract_component_policy":
        component = obligation.get("component")
        return [str(component)] if component in {"forbidden_traces", "exceptions"} else []
    if kind == "tamarin_action_producer_coverage":
        return ["vacuity"]
    return []


def _normalize_source_diagnostics(source_certificate: Mapping[str, Any]) -> list[dict[str, Any]]:
    normalized: list[dict[str, Any]] = []
    theorem_by_kind = {
        "tamarin_action_producer_coverage": ["T1", "T6"],
        "tamarin_positive_trace": ["T6"],
        "tamarin_reference_action_coverage": ["T4"],
        "tamarin_formal_certificate": ["T6", "T7", "T8"],
        "tamarin_formula_pattern": ["T3", "T5", "T8"],
        "contract_component_policy": ["T2", "T3"],
    }
    for result in source_certificate.get("obligations", []):
        if not isinstance(result, Mapping):
            continue
        kind = str(result.get("kind"))
        for raw in result.get("diagnostics", []):
            if not isinstance(raw, Mapping):
                continue
            row = deepcopy(dict(raw))
            row.setdefault("theorem_ids", theorem_by_kind.get(kind, ["T2"]))
            row.setdefault("category", "fail")
            row.setdefault("semantic_impact", "The declared requirement obligation is not certified.")
            row.setdefault("actual", None)
            row.setdefault("expected", None)
            row.setdefault("path", f"obligations.{result.get('id')}")
            row.setdefault("code", "adequacy.obligation")
            row.setdefault("evidence_hash", _hash(_without(row, "evidence_hash")))
            normalized.append(row)
    return normalized


def certify_tamarin_specification(
    *,
    requirement_text: str,
    contract: Mapping[str, Any],
    source: str,
    verifier_results: Mapping[str, Any] | None = None,
    formal_evidence: Mapping[str, Any] | None = None,
    reference_source: str | None = None,
    candidate_label: str = "candidate.spthy",
    require_candidate_blind: bool = True,
    oracle_evidence: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Create an auditable fail-closed certificate for one raw `.spthy` file."""

    theorem_registry = load_theorem_registry()
    contract_validation = validate_requirement_contract(contract)
    source_certificate = assess_tamarin_source_adequacy(
        source,
        contract,
        verifier_results=verifier_results,
        reference_source=reference_source,
        candidate_label=candidate_label,
        formal_evidence=formal_evidence,
        oracle_evidence=oracle_evidence,
    )
    diagnostics = _normalize_source_diagnostics(source_certificate)

    requirement_matches = (
        isinstance(requirement_text, str)
        and requirement_text == contract.get("requirement_text")
        and _text_hash(requirement_text) == contract.get("requirement_sha256")
    )
    contract_violation_codes = {
        str(row.get("code")) for row in contract_validation.get("violations", [])
        if isinstance(row, Mapping)
    }
    provenance_contract_error = any(
        "hash" in code or "provenance" in code or "candidate_access" in code
        for code in contract_violation_codes
    )
    contract_verdict = (
        "pass"
        if contract_validation["passed"] and requirement_matches
        else "provenance_error"
        if not requirement_matches or provenance_contract_error
        else "fail"
    )
    if not requirement_matches:
        diagnostics.append(
            _diagnostic(
                "firewall.requirement_contract_mismatch",
                "contract.requirement_sha256",
                contract.get("requirement_sha256"),
                _text_hash(requirement_text) if isinstance(requirement_text, str) else "valid requirement text",
                "The certificate contract may describe a requirement different from the supplied external anchor.",
                category="provenance_error",
                theorem_ids=["T1", "T8"],
            )
        )

    oracle_evidence_validation = validate_oracle_evidence(contract, oracle_evidence)
    independent = bool(
        contract_validation.get("oracle_independence_verified") is True
        and oracle_evidence_validation["passed"]
    )
    independence_verdict = "pass" if independent else ("unknown" if require_candidate_blind else "pass")
    if require_candidate_blind and not independent:
        diagnostics.append(
            _diagnostic(
                "firewall.candidate_independence_unverified",
                "contract.oracle_provenance",
                contract.get("oracle_provenance"),
                "hash-bound dual candidate-blind annotations and independent adjudication",
                "A candidate-visible oracle can reproduce the same correlated model-property drift.",
                category="unknown",
                theorem_ids=["T1"],
            )
        )

    formal_reports = [
        row for row in source_certificate.get("formal_bridge_reports", []) if isinstance(row, Mapping)
    ]
    artifact_checks = {
        "candidate_source": source_certificate.get("candidate_source_sha256") == _text_hash(source),
        "contract": source_certificate.get("contract_sha256") == contract_sha256(contract),
        "lean_manifest": bool(formal_reports)
        and all(row.get("lean_manifest_sha256") == theorem_registry["lean_manifest_sha256"] for row in formal_reports),
        "formal_evidence_present": bool(formal_reports),
    }
    artifact_verdicts = [
        "pass" if artifact_checks["candidate_source"] else "provenance_error",
        "pass" if artifact_checks["contract"] else "provenance_error",
    ]
    if not formal_reports:
        artifact_verdicts.append("missing")
    else:
        artifact_verdicts.append(
            "pass" if artifact_checks["lean_manifest"] else "provenance_error"
        )
        artifact_verdicts.extend(
            "provenance_error"
            if row.get("verdict") == "provenance_error"
            else "unknown"
            if row.get("verdict") == "unknown"
            else "pass"
            for row in formal_reports
        )
    artifact_verdict = _combine(artifact_verdicts)
    if artifact_verdict != "pass":
        diagnostics.append(
            _diagnostic(
                "firewall.artifact_binding",
                "input_bindings",
                artifact_checks,
                {key: True for key in artifact_checks},
                "Requirement, candidate, Lean theorem manifest, and proof evidence are not bound to one certification run.",
                category=artifact_verdict,
                theorem_ids=["T8"],
            )
        )

    obligations = {
        str(row.get("id")): row
        for row in source_certificate.get("obligations", [])
        if isinstance(row, Mapping)
    }
    contract_obligations = [row for row in contract.get("obligations", []) if isinstance(row, Mapping)]
    component_rows: dict[str, list[dict[str, Any]]] = {
        name: [] for name in ("required_traces", "forbidden_traces", "bindings", "exceptions", "vacuity")
    }
    for obligation in contract_obligations:
        result = obligations.get(str(obligation.get("id")))
        if result is None:
            continue
        for component_name in _obligation_components(obligation):
            component_rows[component_name].append(result)

    theorem_ids = {
        "required_traces": ["T6", "T8"],
        "forbidden_traces": ["T3", "T8"],
        "bindings": ["T4", "T7"],
        "exceptions": ["T5"],
        "vacuity": ["T1", "T6"],
    }
    components: dict[str, dict[str, Any]] = {
        "contract_anchor": _component(
            contract_verdict,
            theorem_ids=["T1", "T3"],
            evidence={"validation": contract_validation, "requirement_matches": requirement_matches},
        ),
        "candidate_independence": _component(
            independence_verdict,
            theorem_ids=["T1"],
            evidence={
                "required": require_candidate_blind,
                "verified": independent,
                "oracle_provenance": deepcopy(contract.get("oracle_provenance")),
                "oracle_evidence_validation": oracle_evidence_validation,
            },
        ),
        "artifact_binding": _component(
            artifact_verdict,
            theorem_ids=["T8"],
            evidence=artifact_checks,
        ),
    }
    for name, rows in component_rows.items():
        verdict = _combine([str(row.get("verdict", "unknown")) for row in rows])
        components[name] = _component(
            verdict,
            theorem_ids=theorem_ids[name],
            obligation_ids=[str(row.get("id")) for row in rows],
            evidence=[
                {"id": row.get("id"), "kind": row.get("kind"), "verdict": row.get("verdict")}
                for row in rows
            ],
        )
        if verdict != "pass":
            diagnostics.append(
                _diagnostic(
                    f"firewall.component.{name}",
                    f"components.{name}",
                    verdict,
                    "pass",
                    "No candidate may be accepted without an explicit passing predicate for every contract component.",
                    category=verdict,
                    theorem_ids=theorem_ids[name],
                )
            )

    all_results = list(obligations.values())
    declared_verdict = _combine([str(row.get("verdict", "unknown")) for row in all_results])
    components["declared_obligations"] = _component(
        declared_verdict,
        theorem_ids=["T2", "T9"],
        obligation_ids=sorted(obligations),
        evidence={"count": len(all_results)},
    )

    decision = _combine([components[name]["verdict"] for name in _ACCEPTANCE_COMPONENTS])
    accepted = decision == "pass"
    if not accepted and not diagnostics:
        diagnostics.append(
            _diagnostic(
                "firewall.nonpass",
                "decision",
                decision,
                "pass",
                "The exact-conjunction certificate gate rejected a non-pass component.",
                category=decision,
                theorem_ids=["T2"],
            )
        )

    proof_rows = formal_evidence.get("proofs") if isinstance(formal_evidence, Mapping) else None
    prover_hashes = sorted(
        {
            str(row.get("prover_sha256"))
            for row in proof_rows
            if isinstance(row, Mapping) and isinstance(row.get("prover_sha256"), str)
        }
    ) if isinstance(proof_rows, list) else []
    transcript_hashes = sorted(
        {
            str(row.get("evidence_sha256"))
            for row in proof_rows
            if isinstance(row, Mapping) and isinstance(row.get("evidence_sha256"), str)
        }
    ) if isinstance(proof_rows, list) else []
    bridge_path = Path(__file__).with_name("verified_bridge.py")
    input_bindings = {
        "requirement_sha256": _text_hash(requirement_text),
        "contract_sha256": contract_sha256(contract),
        "candidate_sha256": _text_hash(source),
        "compiler_sha256": hashlib.sha256(bridge_path.read_bytes()).hexdigest(),
        "lean_manifest_sha256": theorem_registry["lean_manifest_sha256"],
        "oracle_evidence_sha256": oracle_evidence_validation.get(
            "oracle_evidence_sha256"
        ),
        "prover_sha256": prover_hashes,
        "proof_evidence_sha256": transcript_hashes,
    }

    theorem_runtime = {
        "T1": components["candidate_independence"]["verdict"],
        "T2": "pass" if all(name in components for name in _ACCEPTANCE_COMPONENTS) else "missing",
        "T3": components["contract_anchor"]["verdict"],
        "T4": components["bindings"]["verdict"],
        "T5": components["exceptions"]["verdict"],
        "T6": _combine([components["required_traces"]["verdict"], components["vacuity"]["verdict"]]),
        "T7": components["bindings"]["verdict"],
        "T8": _combine([
            components["artifact_binding"]["verdict"],
            components["required_traces"]["verdict"],
            components["forbidden_traces"]["verdict"],
        ]),
        "T9": "design_invariant",
    }
    theorem_coverage = []
    for row in theorem_registry["obligations"]:
        theorem_coverage.append({**deepcopy(row), "runtime_status": theorem_runtime[row["id"]]})

    verdict_payload = {
        "decision": decision,
        "accepted": accepted,
        "components": components,
        "diagnostics": diagnostics,
    }
    certificate = {
        "schema_version": FIREWALL_CERTIFICATE_SCHEMA_VERSION,
        "firewall_schema_version": FIREWALL_SCHEMA_VERSION,
        "decision": decision,
        "accepted": accepted,
        "publication_eligible": bool(accepted and independent),
        "input_bindings": input_bindings,
        "verdict_sha256": _hash(verdict_payload),
        "components": components,
        "diagnostics": diagnostics,
        "feedback": [
            {
                "code": row["code"],
                "path": row["path"],
                "actual": deepcopy(row["actual"]),
                "expected": deepcopy(row["expected"]),
                "semantic_impact": row["semantic_impact"],
            }
            for row in diagnostics
        ],
        "theorem_coverage": theorem_coverage,
        "source_certificate_sha256": source_certificate.get("certificate_sha256"),
        "source_certificate": source_certificate,
        "scope": {
            "proved": "contract-relative claims and the checked bounded reference fragment",
            "conditional": "unrestricted Tamarin results depend on bound proof transcripts and verifier soundness",
            "not_claimed": [
                "complete natural-language requirement capture",
                "support for unrestricted Tamarin syntax",
                "symbolic-model to implementation security",
                "completeness for natural semantic drift",
            ],
        },
    }
    certificate["certificate_sha256"] = _hash(certificate)
    return certificate


def verify_firewall_certificate(certificate: Mapping[str, Any]) -> dict[str, Any]:
    """Verify the self-binding and exact fail-closed decision of a certificate."""

    violations: list[str] = []
    if certificate.get("schema_version") != FIREWALL_CERTIFICATE_SCHEMA_VERSION:
        violations.append("certificate.schema_version")
    supplied_hash = certificate.get("certificate_sha256")
    if supplied_hash != _hash(_without(certificate, "certificate_sha256")):
        violations.append("certificate.hash")
    components = certificate.get("components")
    if not isinstance(components, Mapping):
        violations.append("certificate.components")
        components = {}
    missing = [name for name in _ACCEPTANCE_COMPONENTS if name not in components]
    if missing:
        violations.append("certificate.component_coverage")
    expected_decision = _combine(
        [str(components[name].get("verdict", "unknown")) for name in _ACCEPTANCE_COMPONENTS if isinstance(components.get(name), Mapping)]
    )
    if certificate.get("decision") != expected_decision:
        violations.append("certificate.decision")
    if certificate.get("accepted") != (expected_decision == "pass"):
        violations.append("certificate.accepted")
    verdict_payload = {
        "decision": certificate.get("decision"),
        "accepted": certificate.get("accepted"),
        "components": deepcopy(certificate.get("components")),
        "diagnostics": deepcopy(certificate.get("diagnostics")),
    }
    if certificate.get("verdict_sha256") != _hash(verdict_payload):
        violations.append("certificate.verdict_hash")
    return {"passed": not violations, "violations": violations}


def render_firewall_audit_markdown(certificate: Mapping[str, Any]) -> str:
    """Render a deterministic read-only reviewer report."""

    lines = [
        "# Semantic Adequacy Firewall Audit",
        "",
        f"Decision: `{certificate.get('decision')}`  ",
        f"Accepted: `{str(bool(certificate.get('accepted'))).lower()}`  ",
        f"Publication eligible: `{str(bool(certificate.get('publication_eligible'))).lower()}`  ",
        f"Certificate SHA-256: `{certificate.get('certificate_sha256')}`",
        "",
        "## Bound inputs",
        "",
        "| Artifact | SHA-256 / values |",
        "|---|---|",
    ]
    for name, value in certificate.get("input_bindings", {}).items():
        display = ", ".join(value) if isinstance(value, list) else str(value)
        lines.append(f"| `{name}` | `{display}` |")
    lines.extend(["", "## Certificate components", "", "| Component | Verdict | Theorems | Obligations |", "|---|---|---|---|"])
    for name, row in certificate.get("components", {}).items():
        lines.append(
            f"| `{name}` | `{row.get('verdict')}` | "
            f"{', '.join(row.get('theorem_ids', []))} | {', '.join(row.get('obligation_ids', []))} |"
        )
    lines.extend(["", "## Diagnostics", ""])
    diagnostics = certificate.get("diagnostics", [])
    if not diagnostics:
        lines.append("No non-pass diagnostics.")
    else:
        for row in diagnostics:
            lines.extend(
                [
                    f"### `{row.get('code')}`",
                    "",
                    f"- Path: `{row.get('path')}`",
                    f"- Category: `{row.get('category')}`",
                    f"- Actual: `{json.dumps(row.get('actual'), ensure_ascii=False, sort_keys=True)}`",
                    f"- Expected: `{json.dumps(row.get('expected'), ensure_ascii=False, sort_keys=True)}`",
                    f"- Semantic impact: {row.get('semantic_impact')}",
                    "",
                ]
            )
    lines.extend(["## Formal boundary", ""])
    for item in certificate.get("scope", {}).get("not_claimed", []):
        lines.append(f"- Not claimed: {item}")
    return "\n".join(lines) + "\n"


__all__ = [
    "FIREWALL_CERTIFICATE_SCHEMA_VERSION",
    "FIREWALL_SCHEMA_VERSION",
    "certify_tamarin_specification",
    "render_firewall_audit_markdown",
    "verify_firewall_certificate",
]
