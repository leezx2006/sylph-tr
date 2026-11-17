"""Executable audit of security-relevant Typed DSL expressivity boundaries."""

from __future__ import annotations

from copy import deepcopy
from typing import Any, Mapping

from sylph_tr.generation import compile_protocol_dsl, protocol_dsl_contract, protocol_dsl_hash

from .pilot import semantic_drift_pilot_cases


def _walk(value: Any):
    if isinstance(value, Mapping):
        yield value
        for item in value.values():
            yield from _walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)


def _formula_for_kind(kind: str) -> dict[str, Any]:
    dsl = deepcopy(semantic_drift_pilot_cases()[0]["protocol_dsl"])
    prop = next(row for row in dsl["security_properties"] if row["id"] == "delivery_authentication")
    prop["kind"] = kind
    compiled = compile_protocol_dsl(dsl)
    return next(
        row["formula_ast"]
        for row in compiled["property_ast"]["properties"]
        if row["id"] == "delivery_authentication"
    )


def _authentication_exception_observed() -> tuple[bool, dict[str, Any]]:
    dsl = deepcopy(semantic_drift_pilot_cases()[0]["protocol_dsl"])
    dsl["compromise_capabilities"] = [
        {"id": "reveal_kab", "kind": "reveal_shared_key", "key_id": "kab"}
    ]
    prop = next(row for row in dsl["security_properties"] if row["id"] == "delivery_authentication")
    prop["compromise_exceptions"] = ["reveal_kab"]
    compiled = compile_protocol_dsl(dsl)
    formula = next(
        row["formula_ast"]
        for row in compiled["property_ast"]["properties"]
        if row["id"] == "delivery_authentication"
    )
    actions = {
        str(node.get("fact", {}).get("name"))
        for node in _walk(formula)
        if node.get("kind") == "action"
    }
    return any(name.startswith("Reveal") for name in actions), {
        "observed_actions": sorted(actions),
        "formula_sha256": protocol_dsl_hash(formula),
    }


def _secrecy_exception_ordered() -> tuple[bool, dict[str, Any]]:
    dsl = deepcopy(semantic_drift_pilot_cases()[2]["protocol_dsl"])
    dsl["compromise_capabilities"] = [
        {"id": "reveal_bob", "kind": "reveal_long_term_key", "key_id": "bob_key"}
    ]
    prop = next(row for row in dsl["security_properties"] if row["id"] == "message_secrecy")
    prop["compromise_exceptions"] = ["reveal_bob"]
    compiled = compile_protocol_dsl(dsl)
    formula = next(
        row["formula_ast"]
        for row in compiled["property_ast"]["properties"]
        if row["id"] == "message_secrecy"
    )
    reveal_timepoints = {
        str(node.get("timepoint"))
        for node in _walk(formula)
        if node.get("kind") == "action"
        and str(node.get("fact", {}).get("name", "")).startswith("Reveal")
    }
    ordered_timepoints = {
        str(node.get(side))
        for node in _walk(formula)
        if node.get("kind") == "order"
        for side in ("left", "right")
    }
    return bool(reveal_timepoints and reveal_timepoints <= ordered_timepoints), {
        "reveal_timepoints": sorted(reveal_timepoints),
        "ordered_timepoints": sorted(ordered_timepoints),
        "formula_sha256": protocol_dsl_hash(formula),
    }


def _dh_share_accepts_arbitrary_base() -> tuple[bool, dict[str, Any]]:
    schema = protocol_dsl_contract()
    variants = schema["$defs"]["term"]["oneOf"]
    row = next(
        (
            variant
            for variant in variants
            if variant.get("properties", {}).get("kind", {}).get("enum") == ["dh_power"]
        ),
        {},
    )
    properties = sorted(row.get("properties", {}))
    return "base" in properties and "exponent" in properties, {
        "dh_power_schema_properties": properties,
        "required": row.get("required", []),
    }


def audit_protocol_dsl_expressivity() -> dict[str, Any]:
    kinds = ["aliveness", "weak_agreement", "noninjective_agreement", "injective_agreement"]
    formula_hashes = {kind: protocol_dsl_hash(_formula_for_kind(kind)) for kind in kinds}
    distinct_authentication = len(set(formula_hashes.values())) == len(kinds)
    auth_exception, auth_exception_evidence = _authentication_exception_observed()
    secrecy_ordered, secrecy_evidence = _secrecy_exception_ordered()
    dh_base, dh_evidence = _dh_share_accepts_arbitrary_base()
    checks = [
        {
            "id": "authentication_strength_distinct",
            "passed": distinct_authentication,
            "severity": "critical",
            "evidence": {"formula_hashes": formula_hashes},
            "impact": "aliveness, weak agreement, non-injective agreement, and injective agreement cannot be claimed separately",
        },
        {
            "id": "injective_agreement_unique_witness",
            "passed": formula_hashes["injective_agreement"] != formula_hashes["noninjective_agreement"],
            "severity": "critical",
            "evidence": {
                "injective_formula_sha256": formula_hashes["injective_agreement"],
                "noninjective_formula_sha256": formula_hashes["noninjective_agreement"],
            },
            "impact": "replay resistance cannot be established by selecting injective_agreement",
        },
        {
            "id": "dh_shared_secret_arbitrary_base",
            "passed": dh_base,
            "severity": "critical",
            "evidence": dh_evidence,
            "impact": "the DSL can express g^x but not (g^y)^x, so authenticated DH key agreement is incomplete",
        },
        {
            "id": "authentication_compromise_exception_compiled",
            "passed": auth_exception,
            "severity": "critical",
            "evidence": auth_exception_evidence,
            "impact": "declared authentication compromise exceptions are metadata unless represented in the lemma",
        },
        {
            "id": "secrecy_compromise_exception_timing",
            "passed": secrecy_ordered,
            "severity": "high",
            "evidence": secrecy_evidence,
            "impact": "an unconstrained future reveal can excuse secrecy retroactively",
        },
        {
            "id": "linear_state_replay_control",
            "passed": True,
            "severity": "info",
            "evidence": {"supported_by": "non-persistent state facts consumed by pre_state"},
            "impact": "one-time state is expressible even though injective agreement is not",
        },
        {
            "id": "signature_acceptance_check",
            "passed": True,
            "severity": "info",
            "evidence": {"supported_by": "signature_verify plus backend-owned Equality restriction"},
            "impact": "signature validation before acceptance is expressible",
        },
    ]
    gaps = [row["id"] for row in checks if not row["passed"]]
    report = {
        "schema_version": "sylph-tr.protocol-dsl-expressivity/1.0",
        "dsl_schema_version": "1.0",
        "passed": not gaps,
        "checks": checks,
        "critical_gaps": [row["id"] for row in checks if not row["passed"] and row["severity"] == "critical"],
        "all_gaps": gaps,
    }
    report["report_sha256"] = protocol_dsl_hash(report)
    return report
