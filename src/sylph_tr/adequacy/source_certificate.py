"""Adequacy certificates for persisted free-form Tamarin generations.

Raw ``.spthy`` remains the candidate language.  The optional formal evidence
path translation-validates a bounded typed view, four semantic-slot bridges,
cross-rule ``Fr`` provenance, Lean theorem-manifest binding, and exact Tamarin
proof transcripts without introducing a new protocol DSL.
"""

from __future__ import annotations

from copy import deepcopy
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

from sylph_tr.rag.model_catalog import SourceModel, classify_model
from sylph_tr.rag.paper_aligned import SourceSpec

from .contracts import contract_sha256, validate_requirement_contract
from .annotation import validate_oracle_evidence
from .formula_pattern import match_formula_pattern
from .verified_bridge import assess_verified_tamarin_bridge


SOURCE_CERTIFICATE_SCHEMA_VERSION = "1.0"
SOURCE_OBLIGATION_KINDS = frozenset(
    {
        "tamarin_action_producer_coverage",
        "tamarin_positive_trace",
        "tamarin_reference_action_coverage",
        "tamarin_formal_certificate",
        "tamarin_formula_pattern",
        "contract_component_policy",
    }
)


def _canonical_hash(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _classify(source: str, label: str) -> dict[str, Any]:
    path = Path(label or "candidate.spthy")
    spec = SourceSpec(
        path=path.parent,
        source_tier="benchmark",
        source_family="semantic_adequacy_source_adapter",
        source_url="",
        license_id="unknown",
        quality="generated_candidate",
    )
    model, _ = classify_model(
        SourceModel(
            path=path,
            relative_path=path.as_posix(),
            spec=spec,
            text=source,
            source_sha256=hashlib.sha256(source.encode("utf-8")).hexdigest(),
            aliases=(),
        )
    )
    return model


def _verdicts(raw: Mapping[str, Any] | None) -> dict[str, str]:
    result: dict[str, str] = {}
    for name, value in (raw or {}).items():
        if isinstance(value, str):
            result[str(name)] = value.lower()
        elif isinstance(value, Mapping) and isinstance(value.get("verdict"), str):
            result[str(name)] = str(value["verdict"]).lower()
    return result


def _diagnostic(
    code: str,
    path: str,
    actual: Any,
    expected: Any,
    semantic_impact: str,
    *,
    category: str,
) -> dict[str, Any]:
    row = {
        "code": code,
        "path": path,
        "actual": deepcopy(actual),
        "expected": deepcopy(expected),
        "semantic_impact": semantic_impact,
        "category": category,
    }
    row["evidence_hash"] = _canonical_hash(row)
    return row


def assess_tamarin_source_adequacy(
    source: str,
    requirement_contract: Mapping[str, Any],
    *,
    verifier_results: Mapping[str, Any] | None = None,
    reference_source: str | None = None,
    candidate_label: str = "candidate.spthy",
    reference_label: str = "reference.spthy",
    formal_evidence: Mapping[str, Any] | None = None,
    oracle_evidence: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate raw Tamarin structure without trusting generated lemmas alone."""

    contract_validation = validate_requirement_contract(requirement_contract)
    candidate = _classify(source, candidate_label)
    reference = _classify(reference_source, reference_label) if isinstance(reference_source, str) else None
    verdicts = _verdicts(verifier_results)
    emitted = set(candidate["dependencies"]["action_facts"])
    unresolved = set(candidate["dependencies"]["unresolved_lemma_action_facts"])
    lemmas = candidate["structure"]["lemmas"]
    witnesses = [lemma for lemma in lemmas if lemma["trace_quantifier"] == "exists-trace"]
    results: list[dict[str, Any]] = []
    formal_bridge_reports: list[dict[str, Any]] = []
    if contract_validation["passed"]:
        formal_by_id: dict[str, dict[str, Any]] = {}
        for obligation in requirement_contract["obligations"]:
            if obligation.get("kind") != "tamarin_formal_certificate":
                continue
            bridge = assess_verified_tamarin_bridge(
                source=source,
                source_structure=candidate,
                contract_obligation=obligation,
                formal_evidence=formal_evidence,
            )
            formal_by_id[str(obligation.get("id"))] = bridge
            formal_bridge_reports.append(bridge)
        trusted_lemmas = {
            str(lemma)
            for bridge in formal_bridge_reports
            if bridge.get("passed") is True
            for lemma in [bridge.get("positive_lemma"), *bridge.get("universal_lemmas", [])]
            if isinstance(lemma, str)
        }
        for obligation in requirement_contract["obligations"]:
            kind = str(obligation.get("kind"))
            passed = False
            verdict = "fail"
            evidence: dict[str, Any] = {}
            diagnostics: list[dict[str, Any]] = []
            if kind == "tamarin_action_producer_coverage":
                declared = obligation.get("actions")
                targets = set(str(item) for item in declared) if isinstance(declared, list) else set().union(
                    *(set(lemma["action_fact_references"]) for lemma in lemmas)
                ) if lemmas else set()
                missing = sorted(targets - emitted)
                passed = bool(targets) and not missing
                verdict = "pass" if passed else "fail"
                evidence = {
                    "scope": "declared" if isinstance(declared, list) else "all_lemma_action_references",
                    "targets": sorted(targets),
                    "emitted_action_facts": sorted(emitted),
                    "missing_action_producers": missing,
                    "parser_unresolved_action_references": sorted(unresolved),
                }
                if not passed:
                    diagnostics.append(
                        _diagnostic(
                            "source.unproduced_action",
                            f"obligations.{obligation.get('id')}",
                            missing or sorted(targets),
                            "every required or property-referenced action has a rule producer",
                            "An all-traces implication may verify vacuously when its guard action is never emitted.",
                            category="fail",
                        )
                    )
            elif kind == "tamarin_positive_trace":
                required_action = obligation.get("required_action")
                eligible = [
                    lemma
                    for lemma in witnesses
                    if not isinstance(required_action, str)
                    or required_action in lemma["action_fact_references"]
                ]
                require_verified = obligation.get("require_verified", True) is not False
                verified = [lemma["name"] for lemma in eligible if verdicts.get(str(lemma["name"])) == "verified"]
                passed = bool(eligible) and (bool(verified) if require_verified else True)
                if passed:
                    verdict = "pass"
                elif require_verified and eligible and not verdicts:
                    verdict = "unknown"
                else:
                    verdict = "fail"
                evidence = {
                    "required_action": required_action,
                    "exists_trace_lemmas": [lemma["name"] for lemma in witnesses],
                    "eligible_witnesses": [lemma["name"] for lemma in eligible],
                    "verified_witnesses": verified,
                    "require_verified": require_verified,
                }
                if not passed:
                    diagnostics.append(
                        _diagnostic(
                            "source.positive_trace_missing" if not eligible else "source.positive_trace_unverified",
                            f"obligations.{obligation.get('id')}",
                            evidence,
                            "a source-bound verified exists-trace witness",
                            "Without a positive execution witness, universal security lemmas may be vacuous.",
                            category="unknown" if verdict == "unknown" else "fail",
                        )
                    )
            elif kind == "tamarin_reference_action_coverage":
                reference_actions = set(reference["dependencies"]["action_facts"]) if reference else set()
                intersection = emitted & reference_actions
                recall = len(intersection) / len(reference_actions) if reference_actions else 0.0
                minimum = float(obligation.get("minimum_recall", 1.0))
                passed = bool(reference_actions) and recall >= minimum
                verdict = "pass" if passed else ("unknown" if reference is None else "fail")
                evidence = {
                    "candidate_actions": sorted(emitted),
                    "reference_actions": sorted(reference_actions),
                    "exact_name_intersection": sorted(intersection),
                    "exact_name_recall": recall,
                    "minimum_recall": minimum,
                    "limitation": "exact names are descriptive and are not invariant to semantics-preserving renaming",
                }
                if not passed:
                    diagnostics.append(
                        _diagnostic(
                            "source.reference_missing" if reference is None else "source.reference_action_coverage",
                            f"obligations.{obligation.get('id')}",
                            evidence,
                            {"minimum_recall": minimum},
                            "Reference-name coverage is auxiliary evidence and cannot replace semantic slot bindings.",
                            category=verdict,
                        )
                    )
            elif kind == "tamarin_formal_certificate":
                bridge = formal_by_id[str(obligation.get("id"))]
                passed = bool(bridge["passed"])
                verdict = str(bridge["verdict"])
                evidence = {
                    "bridge_sha256": bridge["bridge_sha256"],
                    "verdict": bridge["verdict"],
                    "reference_model_sha256": bridge["reference_model_sha256"],
                    "lean_manifest_sha256": bridge["lean_manifest_sha256"],
                    "slot_results": deepcopy(bridge["slot_results"]),
                    "fresh_origin_result": deepcopy(bridge["fresh_origin_result"]),
                    "positive_lemma": bridge["positive_lemma"],
                    "universal_lemmas": list(bridge["universal_lemmas"]),
                    "diagnostics": deepcopy(bridge["diagnostics"]),
                    "formal_claim": deepcopy(bridge["formal_claim"]),
                }
                diagnostics = deepcopy(bridge["diagnostics"])
            elif kind == "tamarin_formula_pattern":
                lemma_name = str(obligation.get("lemma", ""))
                quantifier = str(obligation.get("trace_quantifier", ""))
                typed_units = formal_evidence.get("typed_units") if isinstance(formal_evidence, Mapping) else None
                lemma_row = next(
                    (
                        row for row in typed_units
                        if isinstance(row, Mapping)
                        and row.get("kind") in {"lemma", "source_lemma"}
                        and row.get("name") == lemma_name
                    ),
                    None,
                ) if isinstance(typed_units, list) else None
                if lemma_row is None:
                    verdict = "unknown" if not isinstance(typed_units, list) else "fail"
                    evidence = {"lemma": lemma_name, "typed_lemma_found": False}
                    diagnostics.append(
                        _diagnostic(
                            "source.formula_evidence_missing" if verdict == "unknown" else "source.formula_lemma_missing",
                            f"obligations.{obligation.get('id')}.lemma",
                            lemma_name,
                            "a typed lemma bound by a passing formal bridge",
                            "The candidate property cannot be compared with the independent formula predicate.",
                            category=verdict,
                        )
                    )
                elif obligation.get("require_verified", True) is not False and lemma_name not in trusted_lemmas:
                    verdict = "unknown"
                    evidence = {"lemma": lemma_name, "trusted_lemmas": sorted(trusted_lemmas)}
                    diagnostics.append(
                        _diagnostic(
                            "source.formula_proof_unbound",
                            f"obligations.{obligation.get('id')}.lemma",
                            lemma_name,
                            "a source-bound proof record validated by the formal bridge",
                            "A syntactically matching but unverified property cannot discharge a trace obligation.",
                            category="unknown",
                        )
                    )
                elif lemma_row.get("trace_quantifier") != quantifier:
                    verdict = "fail"
                    evidence = {"lemma": lemma_name, "trace_quantifier": lemma_row.get("trace_quantifier")}
                    diagnostics.append(
                        _diagnostic(
                            "source.formula_quantifier",
                            f"obligations.{obligation.get('id')}.trace_quantifier",
                            lemma_row.get("trace_quantifier"),
                            quantifier,
                            "Changing exists/all trace scope changes the security meaning.",
                            category="fail",
                        )
                    )
                else:
                    match = match_formula_pattern(obligation["pattern"], lemma_row.get("formula"))
                    passed = bool(match["passed"])
                    verdict = "pass" if passed else "fail"
                    evidence = {
                        "lemma": lemma_name,
                        "component": obligation.get("component"),
                        "formula_match": match,
                    }
                    if not passed:
                        first = match["mismatches"][0]
                        diagnostics.append(
                            _diagnostic(
                                "source.formula_pattern_mismatch",
                                f"obligations.{obligation.get('id')}.{first['path']}",
                                first["actual"],
                                first["expected"],
                                "The verified candidate lemma is weaker or structurally different from the independent trace predicate.",
                                category="fail",
                            )
                        )
            elif kind == "contract_component_policy":
                passed = obligation.get("predicate") == "true"
                verdict = "pass" if passed else "fail"
                evidence = {
                    "component": obligation.get("component"),
                    "predicate": obligation.get("predicate"),
                    "rationale": obligation.get("rationale"),
                    "limitation": "This is an explicit trivial contract predicate, not candidate-derived evidence.",
                }
            else:
                evidence = {"error": "obligation is not supported by the raw Tamarin adapter"}
                verdict = "unknown"
                diagnostics.append(
                    _diagnostic(
                        "source.unsupported_obligation",
                        f"obligations.{obligation.get('id')}.kind",
                        kind,
                        sorted(SOURCE_OBLIGATION_KINDS),
                        "No adequacy claim is made for an unsupported evaluator.",
                        category="unknown",
                    )
                )
            results.append(
                {
                    "id": str(obligation.get("id")),
                    "kind": kind,
                    "passed": passed,
                    "verdict": verdict,
                    "evidence": evidence,
                    "diagnostics": diagnostics,
                }
            )
    substantive = bool(
        contract_validation["passed"]
        and results
        and all(row["kind"] in SOURCE_OBLIGATION_KINDS and row["passed"] for row in results)
    )
    provenance = requirement_contract.get("oracle_provenance", {})
    oracle_evidence_validation = validate_oracle_evidence(
        requirement_contract, oracle_evidence
    )
    publication_eligible = bool(
        substantive
        and contract_validation.get("oracle_independence_verified") is True
        and oracle_evidence_validation["passed"]
    )
    report = {
        "schema_version": SOURCE_CERTIFICATE_SCHEMA_VERSION,
        "adapter": "raw_tamarin_source",
        "adequacy_passed": substantive,
        "publication_eligible": publication_eligible,
        "candidate_source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
        "reference_source_sha256": hashlib.sha256(reference_source.encode("utf-8")).hexdigest() if isinstance(reference_source, str) else None,
        "contract_sha256": contract_sha256(requirement_contract),
        "contract_validation_passed": bool(contract_validation["passed"]),
        "contract_violations": deepcopy(contract_validation["violations"]),
        "oracle_evidence_validation": deepcopy(oracle_evidence_validation),
        "verification_all_generated_lemmas_verified": bool(verdicts) and all(value == "verified" for value in verdicts.values()),
        "verifier_results": dict(sorted(verdicts.items())),
        "failed_obligation_ids": [row["id"] for row in results if not row["passed"]],
        "obligations": results,
        "source_structure": {
            "rules": candidate["structure"]["rule_count"],
            "lemmas": candidate["structure"]["lemma_count"],
            "emitted_action_facts": sorted(emitted),
            "unresolved_lemma_action_facts": sorted(unresolved),
        },
        "formal_bridge_reports": formal_bridge_reports,
    }
    report["certificate_sha256"] = _canonical_hash(report)
    return report
