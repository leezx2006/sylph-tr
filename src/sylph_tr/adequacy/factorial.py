"""No-filter 2x2 evaluator for correlated model--property drift."""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
import re
from typing import Any, Mapping

from .firewall import certify_tamarin_specification


FACTORIAL_SCHEMA_VERSION = "sylph-tr.correlated-drift-factorial/1.0"
FACTORIAL_CELLS = ("none", "model_only", "property_only", "joint")


def _canonical(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def _hash(value: Any) -> str:
    return hashlib.sha256(_canonical(value).encode("utf-8")).hexdigest()


def run_tamarin_drift_factorial(
    *,
    requirement_text: str,
    contract: Mapping[str, Any],
    cells: Mapping[str, Mapping[str, Any]],
    frozen_candidate_sha256: str,
    oracle_evidence: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate all four cells without dropping generation or evidence failures."""

    if set(cells) != set(FACTORIAL_CELLS):
        raise ValueError(f"factorial cells must be exactly {list(FACTORIAL_CELLS)}")
    if not isinstance(frozen_candidate_sha256, str) or re.fullmatch(
        r"[0-9a-fA-F]{64}", frozen_candidate_sha256
    ) is None:
        raise ValueError("frozen_candidate_sha256 must be a SHA-256 hex string")

    rows: list[dict[str, Any]] = []
    for cell_name in FACTORIAL_CELLS:
        cell = cells[cell_name]
        source = cell.get("source")
        generation_status = str(cell.get("generation_status", "completed"))
        upstream = cell.get("upstream_verifier_passed") is True
        if generation_status != "completed" or not isinstance(source, str) or not source.strip():
            rows.append(
                {
                    "cell": cell_name,
                    "generation_status": generation_status,
                    "retained": True,
                    "candidate_sha256": hashlib.sha256(str(source or "").encode("utf-8")).hexdigest(),
                    "upstream_verifier_passed": upstream,
                    "firewall_decision": "unknown",
                    "firewall_accepted": False,
                    "strict_success": False,
                    "prover_pass_but_inadequate": False,
                    "prover_pass_but_unknown": upstream,
                    "certificate_sha256": None,
                    "diagnostics": [
                        {
                            "code": "factorial.candidate_missing",
                            "path": f"cells.{cell_name}.source",
                            "actual": generation_status,
                            "expected": "completed candidate source",
                            "semantic_impact": "The failed cell is retained as unknown rather than filtered from the denominator.",
                        }
                    ],
                }
            )
            continue
        certificate = certify_tamarin_specification(
            requirement_text=requirement_text,
            contract=contract,
            source=source,
            verifier_results=cell.get("verifier_results") if isinstance(cell.get("verifier_results"), Mapping) else None,
            formal_evidence=cell.get("formal_evidence") if isinstance(cell.get("formal_evidence"), Mapping) else None,
            reference_source=cell.get("reference_source") if isinstance(cell.get("reference_source"), str) else None,
            candidate_label=str(cell.get("candidate_label", f"{cell_name}.spthy")),
            require_candidate_blind=True,
            oracle_evidence=oracle_evidence,
        )
        decision = str(certificate["decision"])
        rows.append(
            {
                "cell": cell_name,
                "generation_status": generation_status,
                "retained": True,
                "candidate_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
                "upstream_verifier_passed": upstream,
                "firewall_decision": decision,
                "firewall_accepted": bool(certificate["accepted"]),
                "strict_success": bool(upstream and certificate["accepted"]),
                "prover_pass_but_inadequate": bool(upstream and decision == "fail"),
                "prover_pass_but_unknown": bool(upstream and decision in {"unknown", "provenance_error"}),
                "certificate_sha256": certificate["certificate_sha256"],
                "diagnostics": deepcopy(certificate["diagnostics"]),
            }
        )

    report = {
        "schema_version": FACTORIAL_SCHEMA_VERSION,
        "frozen_candidate_sha256": frozen_candidate_sha256.lower(),
        "contract_sha256": _hash(contract),
        "cells": rows,
        "summary": {
            "retained_cells": len(rows),
            "upstream_verified": sum(row["upstream_verifier_passed"] for row in rows),
            "strict_successes": sum(row["strict_success"] for row in rows),
            "prover_pass_but_inadequate": sum(row["prover_pass_but_inadequate"] for row in rows),
            "prover_pass_but_unknown": sum(row["prover_pass_but_unknown"] for row in rows),
        },
        "theorem_guidance": {
            "T1": "the candidate-blind contract is identical across all four cells",
            "T9": "every declared cell is retained and a sound firewall rejection is reported separately from upstream verification",
        },
        "limitation": "This runner measures the supplied four-cell family; it does not prove natural-error completeness.",
    }
    report["report_sha256"] = _hash(report)
    return report


def verify_tamarin_drift_factorial(report: Mapping[str, Any]) -> dict[str, Any]:
    violations: list[str] = []
    if report.get("schema_version") != FACTORIAL_SCHEMA_VERSION:
        violations.append("factorial.schema_version")
    rows = report.get("cells")
    if not isinstance(rows, list) or [row.get("cell") for row in rows if isinstance(row, Mapping)] != list(FACTORIAL_CELLS):
        violations.append("factorial.cells")
    elif any(row.get("retained") is not True for row in rows):
        violations.append("factorial.filtered_cell")
    expected_hash = _hash({key: deepcopy(value) for key, value in report.items() if key != "report_sha256"})
    if report.get("report_sha256") != expected_hash:
        violations.append("factorial.hash")
    return {"passed": not violations, "violations": violations}


__all__ = [
    "FACTORIAL_CELLS",
    "FACTORIAL_SCHEMA_VERSION",
    "run_tamarin_drift_factorial",
    "verify_tamarin_drift_factorial",
]
