"""Machine-readable separation of Paper-A theorem and empirical claim scopes."""

from __future__ import annotations

from typing import Any, Mapping

from .native_ir import canonical_hash


DECLARED_E_SCHEMA_VERSION = "sylph-tr.paper-a-declared-E/1.0"


def project_declared_e(
    observation: Mapping[str, Any],
    *,
    verifier_results: Mapping[str, Any] | None,
) -> dict[str, Any]:
    """Project exactly the coarse endogenous observation used by T1/RQ2.

    This projection deliberately excludes source terms, requirement text,
    contract obligations, and source witnesses.  A richer gate is not covered
    by an impossibility result instantiated with this E.
    """

    syntax = observation.get("syntax", {})
    producers = observation.get("binding_graph", {}).get("action_producers", {})
    action_interface = sorted(
        (str(action), sorted({int(row.get("arity", -1)) for row in rows if isinstance(row, Mapping)}))
        for action, rows in producers.items()
        if isinstance(rows, list)
    )
    lemma_interface = sorted(
        (str(row.get("name")), str(row.get("trace_quantifier")))
        for row in syntax.get("lemmas", [])
        if isinstance(row, Mapping)
    ) if isinstance(syntax, Mapping) else []
    verdict_multiset = sorted(
        str(value.get("verdict", value)) if isinstance(value, Mapping) else str(value)
        for value in (verifier_results or {}).values()
    )
    result = {
        "schema_version": DECLARED_E_SCHEMA_VERSION,
        "e_id": "E_native_coarse_v1",
        "fields": {
            "fragment_parse_status": observation.get("status"),
            "action_name_arity_interface": action_interface,
            "lemma_name_quantifier_interface": lemma_interface,
            "verifier_verdict_multiset": verdict_multiset,
        },
        "excluded": [
            "external requirement and contract",
            "term-level action arguments",
            "formula structure beyond lemma name and quantifier",
            "source witnesses and provenance",
        ],
    }
    result["e_sha256"] = canonical_hash(result)
    return result


def e_equivalent(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    return left.get("schema_version") == right.get("schema_version") and left.get("fields") == right.get("fields")


def claim_scope_manifest() -> dict[str, Any]:
    """Keep three non-interchangeable claims explicit in every report."""

    result = {
        "schema_version": "sylph-tr.paper-a-claim-scope/1.0",
        "claims": {
            "T1_observation_relative_impossibility": {
                "kind": "mathematical",
                "statement": "Every deterministic gate G=g o E is constant on each declared E-equivalence class.",
                "requires": ["the exact declared E", "G factors through E", "an adequacy-different E-equivalent witness pair"],
                "does_not_claim": "all internal gates fail",
            },
            "RQ2_internal_baseline_bypass": {
                "kind": "empirical",
                "statement": "Measured survival of named concrete baselines on retained experimental cells.",
                "requires": ["frozen baseline implementations", "real retained outcomes", "reported denominators"],
                "does_not_follow_from": "T1 alone",
            },
            "T10_bounded_certificate_soundness": {
                "kind": "conditional_formal",
                "statement": "Supported_F and valid evidence and all required PASS verdicts imply contract-relative bounded adequacy.",
                "requires": ["declared fragment", "source-bound Tamarin evidence", "per-evaluator refinement hypotheses", "candidate-independent contract"],
                "does_not_claim": "natural-language completeness or implementation security",
            },
        },
    }
    result["manifest_sha256"] = canonical_hash(result)
    return result


__all__ = ["DECLARED_E_SCHEMA_VERSION", "claim_scope_manifest", "e_equivalent", "project_declared_e"]
